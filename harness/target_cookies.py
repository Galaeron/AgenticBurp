"""Cookie handling for target traffic.

The run's target clients (run_context._target_client: the run's default client, its
fixture clients and every session's client) keep NO cookies between sends. A
Set-Cookie the target answers with stays visible in that response's headers, for
the checks that read it, but is never sent again on its own: the harness manages
identity itself, through the credential headers of a session (identity profile,
session_ref, send_creds). Before this, one shared httpx jar per client carried a
login's session cookie into every later "anonymous" control of the run.

One narrow carry here keeps a request flow that needs a cookie the target just set
(a check's own multi-step conversation uses its GatedAsyncClient's private jar):
- one execute() call's redirect chain: a hop's Set-Cookie goes to the later hops of
  that same call on the same origin (as a browser following the redirect would);
It never adds a cookie to a send that already carries a Cookie header.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

import httpx


# A comma that starts a new cookie in a comma-joined Set-Cookie value ("a=1; Path=/,
# b=2"), not the one inside an Expires date ("Wed, 09 Jun 2027 ...").
_NEXT_COOKIE = re.compile(r",\s*(?=[^;,=\s]+=)")


def set_cookie_values(headers) -> list[str]:
    """Every Set-Cookie value in `headers`: an httpx.Headers (one per header line)
    or a plain dict, whose repeated Set-Cookie lines were joined with commas."""
    if isinstance(headers, httpx.Headers):
        raw = headers.get_list("set-cookie")
    else:
        raw = [v for k, v in (headers or {}).items() if str(k).lower() == "set-cookie"]
    out: list[str] = []
    for value in raw:
        for item in value if isinstance(value, list) else [value]:
            out.extend(p for p in _NEXT_COOKIE.split(str(item)) if p.strip())
    return out


def _origin(url: str) -> str:
    p = urlsplit(url or "")
    return f"{p.scheme}://{p.netloc}".lower() if p.scheme and p.netloc else ""


class CookieCarry:
    """The cookies one bounded request flow was set, per exact origin (see the module
    docstring). A cookie set with an empty value or
    Max-Age=0 / a past Expires is removed."""

    def __init__(self):
        self._by_origin: dict[str, dict[str, str]] = {}

    def observe(self, url: str, headers) -> None:
        origin = _origin(url)
        if not origin:
            return
        for item in set_cookie_values(headers):
            first, _, attrs = item.partition(";")
            name, eq, value = first.partition("=")
            name, value = name.strip(), value.strip()
            if not eq or not name:
                continue
            jar = self._by_origin.setdefault(origin, {})
            if not value or _deletes(attrs):
                jar.pop(name, None)
            else:
                jar[name] = value

    def apply(self, url: str, headers: dict) -> dict:
        """`headers` plus a Cookie header with this flow's cookies for `url`'s origin,
        unless `headers` already carries a Cookie header (explicit wins)."""
        jar = self._by_origin.get(_origin(url))
        if not jar or any(str(k).lower() == "cookie" for k in headers):
            return headers
        return {**headers, "Cookie": "; ".join(f"{n}={v}" for n, v in jar.items())}


def _deletes(attrs: str) -> bool:
    low = attrs.lower()
    if re.search(r"(?:^|;)\s*max-age\s*=\s*(?:0|-\d+)\s*(?:;|$)", low):
        return True
    m = re.search(r"(?:^|;)\s*expires\s*=\s*([^;]+)", attrs, re.I)
    if m:
        from email.utils import parsedate_to_datetime
        import datetime as _dt
        try:
            when = parsedate_to_datetime(m.group(1).strip())
        except (TypeError, ValueError):
            return False
        if when.tzinfo is None:
            when = when.replace(tzinfo=_dt.timezone.utc)
        return when < _dt.datetime.now(_dt.timezone.utc)
    return False
