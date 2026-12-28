"""Requests built from a sanitised capture: which credential, session or token fields were
withheld from it, and their live values.

A stored capture, a drafted create request and a journaled exchange hold a placeholder
where a secret was (security.redact_headers / redact_secrets_in_url / redact_secrets_in_body).
A placeholder sent to the target makes a request no user made, and its refusal says nothing
about the target. `fill` puts the value the sending session has now in its place, field by
field, and names the fields it has no value for: such a request is not sent
(run_context_send.admit_hop, and issue_retest before it starts).

A field gets a session's value only under the same name: a header from the session's header,
a query parameter or body field from its cookie or header of that name (ignoring case,
`-`/`_` and a leading `X-`). Nothing is guessed. Pure; no I/O.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import quote, unquote_plus

from harness import security

_ENCODED = quote(security.SECRET_VALUE_PLACEHOLDER, safe="").lower()
_HEADER_MARK = "[REDACTED -- "      # REDACTED_PLACEHOLDER and the JWT-header form
_URL_PAIR = re.compile(r"([;?&])([^=;?&#/\s]+)=([^;&#/?]*)")
_REASON_NAMES, _NAME_CAP = 10, 80   # how many withheld fields a reason names, and how much of each


def marked(value) -> bool:
    """Whether `value` holds a placeholder one of the harness's redactors left."""
    if not isinstance(value, str) or "redacted" not in value.lower():
        return False
    return (security.SECRET_VALUE_PLACEHOLDER in value or _HEADER_MARK in value or _ENCODED in value.lower())


def _key(name) -> str:
    key = str(name or "").strip().lower().replace("-", "_").replace(" ", "_")
    return key.removeprefix("x_")


@dataclass
class Filled:
    """A request with its withheld fields filled; `missing` names those left without a value."""
    url: str
    headers: dict
    body: str | None
    filled: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    @property
    def reason(self) -> str:
        """Why the request cannot be sent; "" when it can."""
        if not self.missing:
            return ""
        named = [n if len(n) <= _NAME_CAP else n[:_NAME_CAP] + "..." for n in self.missing[:_REASON_NAMES]]
        if len(self.missing) > len(named):
            named.append(f"{len(self.missing) - len(named)} more")
        return ("the captured value of " + ", ".join(named)
                + " was withheld and the run has no live session value for it")


class _Live:
    """A session's values by header name and by field name."""

    def __init__(self, headers: Mapping | None):
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items() if v and not marked(str(v))}
        self.fields = {_key(k): v for k, v in self.headers.items() if k != "cookie"}
        for pair in self.headers.get("cookie", "").split(";"):
            name, eq, value = pair.strip().partition("=")
            if eq and value:
                self.fields.setdefault(_key(name), value)

    def header(self, name: str) -> str | None:
        found = self.headers.get(name.lower())
        return found if found is not None or name.lower() == "cookie" else self.fields.get(_key(name))


def _fill_url(url: str, live: _Live, out: Filled) -> str:
    def one(m):
        if not marked(m.group(3)):
            return m.group(0)
        name = unquote_plus(m.group(2))
        value = live.fields.get(_key(name))
        (out.missing if value is None else out.filled).append(f"URL parameter {name}")
        return m.group(0) if value is None else f"{m.group(1)}{m.group(2)}={quote(value, safe='')}"
    filled = _URL_PAIR.sub(one, url)
    if marked(filled) and not out.missing:
        out.missing.append("part of the URL")
    return filled


def _fill_json(node, live: _Live, out: Filled):
    if isinstance(node, dict):
        done = {}
        for name, value in node.items():
            if marked(value):
                found = live.fields.get(_key(name))
                (out.missing if found is None else out.filled).append(f"body field {name}")
                done[name] = value if found is None else found
            else:
                done[name] = _fill_json(value, live, out)
        return done
    if isinstance(node, list):
        return [_fill_json(v, live, out) for v in node]
    if marked(node):
        out.missing.append("part of the body")
    return node


def _pair(part: str) -> tuple[str, str, str] | None:
    """(name, everything up to the value, value) of one `name=value` or `name: value`,
    split at its first `:` or `=`; None without a name. Linear in the length of `part`."""
    at = min((i for i in (part.find(":"), part.find("=")) if i >= 0), default=-1)
    name = part[:at].strip() if at > 0 else ""
    if not name:
        return None
    value = part[at + 1:].lstrip()
    return name, part[:len(part) - len(value)], value


def _fill_text(body: str, live: _Live, out: Filled) -> str:
    """A form or `key: value` body, line by line and field by field."""
    lines = []
    for line in body.split("\n"):
        parts = []
        for part in line.split("&"):
            if not marked(part):
                parts.append(part)
                continue
            pair = _pair(part)
            name = unquote_plus(pair[0]) if pair and marked(pair[2]) else ""
            value = live.fields.get(_key(name)) if name else None
            if value is None or pair is None:
                out.missing.append(f"body field {name}" if name else "part of the body")
                parts.append(part)
            else:
                out.filled.append(f"body field {name}")
                parts.append(pair[1] + (quote(value, safe="") if "=" in pair[1] else value))
        lines.append("&".join(parts))
    return "\n".join(lines)


def _fill_body(body: str, live: _Live, out: Filled) -> str:
    try:
        parsed = json.loads(body)
        if isinstance(parsed, (dict, list)):
            return json.dumps(_fill_json(parsed, live, out))
    except RecursionError:   # nested deeper than the parser goes: its fields cannot be named
        out.missing.append("part of the body")
        return body
    except ValueError:
        pass
    return _fill_text(body, live, out)


def withheld_reason(url: str, headers: Mapping | None = None, body=None) -> str:
    """Why this request cannot be sent as it is: the fields still withheld in it, or ""."""
    return fill(url, headers, body, None).reason


def fill(url: str, headers: Mapping | None, body, live_headers: Mapping | None) -> Filled:
    """The request with every withheld field replaced by the live value `live_headers` (the
    sending session's headers) has for it. A request without a placeholder comes back as it is."""
    out = Filled(url=url, headers=dict(headers or {}), body=body)
    withheld = [k for k, v in out.headers.items() if marked(v)]
    if not (withheld or marked(url) or marked(body)):
        return out
    live = _Live(live_headers)
    for name in withheld:
        value = live.header(name)
        if value is None:
            out.missing.append(f"header {name}")
        else:
            out.headers[name] = value
            out.filled.append(f"header {name}")
    if marked(url):
        out.url = _fill_url(url, live, out)
    if marked(body):
        out.body = _fill_body(body, live, out)
    out.missing = list(dict.fromkeys(out.missing))
    return out
