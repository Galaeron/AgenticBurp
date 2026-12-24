"""Passive hygiene notes on one captured exchange (reporting.passive_hygiene, off).

Information only: every note is an unconfirmed `info` finding, one per exchange, and nothing
is sent. Checked, each from the capture alone:

  - browser protection headers missing on an HTML page: X-Content-Type-Options: nosniff,
    Referrer-Policy, Permissions-Policy;
  - an authenticated answer with content that does not say Cache-Control: no-store;
  - a token-named parameter with a value in the request URL (the value is never quoted);
  - on a page served over https: a form that posts to http://, and http:// scripts, styles,
    frames or media.

The confirmed counterparts stay with their own checks (WSTG-CONF-14, WSTG-SESS-04).
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlsplit

from harness.models import Finding, HttpExchange
from harness.security import is_identity_credential_header

HYGIENE_CLASS = "passive_hygiene"
_TOKEN_PARAM = re.compile(r"^(?:access|auth|id|refresh|session|api)?[_-]?(?:token|jwt|sessionid|apikey|key)$"
                          r"|^(?:sid|session|phpsessid|jsessionid)$", re.I)
_PATH_SESSION = re.compile(r";(jsessionid|sid)=[^;/?#]+", re.I)
_LOADED = {"script": "src", "iframe": "src", "img": "src", "audio": "src", "video": "src",
           "source": "src", "embed": "src", "object": "data"}
_MAX_BODY = 512 * 1024


class _Cleartext(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = self.loads = 0

    def handle_starttag(self, tag, attrs):
        got = {k: (v or "").strip().lower() for k, v in attrs}
        if tag == "form":
            self.forms += got.get("action", "").startswith("http://")
        elif tag == "link":
            self.loads += "stylesheet" in got.get("rel", "") and got.get("href", "").startswith("http://")
        elif tag in _LOADED:
            self.loads += got.get(_LOADED[tag], "").startswith("http://")


def notes(exchange: HttpExchange) -> list[str]:
    """What the capture shows, one plain sentence each; [] when nothing or not a 2xx answer."""
    status = exchange.response_status
    if not isinstance(status, int) or not 200 <= status < 300:
        return []
    headers = {str(k).lower(): str(v or "") for k, v in (exchange.response_headers or {}).items()}
    body = (exchange.response_body or "")[:_MAX_BODY]
    parts, out = urlsplit(exchange.url or ""), []
    html = "html" in headers.get("content-type", "").lower()
    if html and body:
        missing = [name for name, held in (
            ("X-Content-Type-Options: nosniff",
             headers.get("x-content-type-options", "").split(",")[0].strip().lower() == "nosniff"),
            ("Referrer-Policy", bool(headers.get("referrer-policy", "").strip())),
            ("Permissions-Policy", bool(headers.get("permissions-policy", "").strip()))) if not held]
        if missing:
            out.append("The page does not send " + ", ".join(missing) + ".")
    signed_in = any(is_identity_credential_header(k) and v for k, v in (exchange.request_headers or {}).items())
    if signed_in and body.strip() and "no-store" not in headers.get("cache-control", "").lower():
        out.append("The answer to a signed-in request does not send Cache-Control: no-store.")
    named = sorted({k for k, v in parse_qsl(parts.query) if v and _TOKEN_PARAM.match(k)}
                   | {m.group(1) for m in _PATH_SESSION.finditer(parts.path)})
    if named:
        out.append(f"The request URL carries a token in {', '.join(named)}; URLs reach logs and history.")
    if html and parts.scheme == "https":
        page = _Cleartext()
        page.feed(body)
        if page.forms:
            out.append(f"{page.forms} form(s) on this https page post to an http:// address.")
        if page.loads:
            out.append(f"{page.loads} script, style, frame or media link(s) on this https page use http://.")
    return out


def findings_from_exchange(exchange: HttpExchange) -> list[Finding]:
    """One informational, unconfirmed finding holding every note, or []."""
    found = notes(exchange)
    if not found:
        return []
    return [Finding(vulnerability_class=HYGIENE_CLASS, confidence=0.3, severity="info", basis="derived",
                    summary=f"Hygiene, information only: {len(found)} note(s)", evidence=" ".join(found),
                    suggested_test="None: information only, not a vulnerability claim.")]
