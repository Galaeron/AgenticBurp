"""What browser_isolation reads from a capture before it opens anything: what kind of answer it
is, the names a script tag would leave a value under, and an address of an object that does not
exist. Pure."""
from __future__ import annotations

import re
import secrets
import uuid
from urllib.parse import parse_qsl, urlsplit

from harness.models import HttpExchange

from . import address_parts as ap

_NAME = r"[A-Za-z_$][\w$]{0,60}"
_PATH = rf"{_NAME}(?:\.{_NAME}){{0,4}}"
_CALLBACK_NAME = re.compile(r"^(?:_?(?:callback|jsonp|cb|jsoncallback|callbackname|function|func))$", re.I)
_CALLED = re.compile(rf"(?:^|[;\n}}]|&&|\*/)\s*(?:typeof\s+{_PATH}\s*===?\s*['\"]function['\"]\s*&&\s*)?({_PATH})\s*\(\s*[\[{{\"'\d]")
_ASSIGNED = re.compile(rf"(?:^|[;\n{{}}]|\*/)\s*(?:var\s+|let\s+|const\s+)?({_PATH})\s*=(?!=)")
_DECLARED = re.compile(rf"(?:^|[;\n]|\*/)\s*(?:let|const|class)\s+({_NAME})")
_KEYWORDS = frozenset("if for while switch return function var let const typeof new void delete throw catch this "
                      "window self document globalThis top parent frames location console Object Array JSON Math "
                      "String Number Boolean Promise Date RegExp Symbol Reflect Proxy".split())
_ID = re.compile(r"\d{1,20}|[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|[0-9a-fA-F]{12,64}|"
                 r"(?=[\w-]*\d)[\w-]{4,64}")
_ID_NAME = re.compile(r"^(?:id|uuid|guid|key|ref|no|number)$|(?:[_-](?:id|uuid|ref|no)|Id|ID|Ref|Uuid)$")


def content_type(exchange: HttpExchange) -> str:
    value = next((v for k, v in (exchange.response_headers or {}).items() if k.lower() == "content-type"), "")
    return str(value or "").split(";", 1)[0].strip().lower()


def not_a_script(exchange: HttpExchange) -> str:
    """Why no script tag would take the captured answer, or ""."""
    kind, body = content_type(exchange), (exchange.response_body or "").lstrip()
    if re.match(r"(?:image|font|audio|video)/|application/(?:pdf|zip|octet-stream)", kind):
        return "the captured answer is a file, not a script or data"
    if body.startswith("<") or ("html" in kind and not _CALLED.match(body[:2000])):
        return "the captured answer is a page, not a script or data"
    if not kind and not body:
        return "the capture does not show what the address answers"
    return ""


def _usable(path: str) -> str:
    """The path without `window.`, or "" when it names something of the language or the browser."""
    names = path.split(".")
    if names[0] in ("window", "self", "globalThis"):
        names = names[1:]
    return "" if not names or names[0] in _KEYWORDS else ".".join(names)


def script_plan(exchange: HttpExchange) -> dict[str, list[str]]:
    """The names a page of another site prepares before it loads the address: functions the script
    calls with data (`callbacks`), objects it writes into (`objects`), names it declares (`names`)."""
    body = (exchange.response_body or "")[:200_000]
    asked = [v for k, v in parse_qsl(urlsplit(exchange.url).query) if _CALLBACK_NAME.match(k)]
    called = [p for p in (_usable(m) for m in (*[a for a in asked if re.fullmatch(_PATH, a)], *_CALLED.findall(body))) if p]
    assigned = [p for p in map(_usable, _ASSIGNED.findall(body)) if p]
    objects = [p.rsplit(".", 1)[0] for p in assigned if "." in p]
    declared = [n for n in _DECLARED.findall(body) if n not in _KEYWORDS]
    names = [*declared, *(p.split(".", 1)[0] for p in assigned)]

    def first(items: list[str], most: int) -> list[str]:
        return [x for x in dict.fromkeys(items)][:most]
    return {"callbacks": [c for c in first(called, 12) if c not in assigned],
            "objects": [o for o in first(objects, 12) if o.split(".", 1)[0] not in declared],
            "names": first(names, 40)}


def id_parts(url: str) -> list[ap.Part]:
    """The parts of the address that may name one object, the last path segment first."""
    parts = [p for p in ap.parts_of(url) if p.value and _ID.fullmatch(p.value)]
    return [p for p in reversed(parts) if p.kind == ap.SEGMENT] + [
        p for p in parts if p.kind == ap.QUERY and _ID_NAME.search(p.name)]


def missing_id(value: str) -> str:
    """A random id of the same form, which no object has as far as chance goes."""
    if value.isdigit():
        return "9" + "".join(secrets.choice("0123456789") for _ in range(max(len(value), 10) - 1))
    if len(value) == 36 and value.count("-") == 4:
        return str(uuid.uuid4())
    if re.fullmatch(r"[0-9a-fA-F]+", value):
        return "".join(secrets.choice("0123456789abcdef") for _ in range(len(value)))
    head = re.match(r"[A-Za-z]+[-_]", value)
    return (head[0] if head else "") + "9" + "".join(secrets.choice("0123456789") for _ in range(max(len(value), 10) - 1))
