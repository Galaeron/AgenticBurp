"""The JSON body a write route wants, learned from its own refusals (hidden_inputs, part B).

Send `{}`, read which fields the refusal names (JSON error structures first, sentences
second), add them with harmless values of the type the refusal asks for, and repeat, at
most MAX_SENDS times. An accepted request ends it.

These are writes. The caller sends them under validators.allow_mutating_replay and their
own ceiling; this module decides what may be in them:

  - a field about money, credentials, roles or recipients is never filled, nor one whose
    name reads as an act (`refused_field`). When the refusal asks for one, the search ends;
  - values are fixed and inert (VALUES); no address, link or phone number is among them;
  - names are plain (hidden_names.NAME), at most MAX_FIELDS of them, MAX_DEPTH deep.

The refusal is hostile text: it is cut to MAX_TEXT, parsed as JSON once, walked with a
limit, and its sentences are matched by bounded patterns.
"""
from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from harness import destructive_urls
from harness.hidden_names import NAME

__all__ = ["Learned", "MAX_SENDS", "asked_fields", "learn", "refused_field"]

MAX_SENDS = 6
MAX_FIELDS = 20
MAX_DEPTH = 3
MAX_TEXT = 50_000
_MAX_NODES = 2_000

VALUES: dict[str, object] = {
    "string": "test", "integer": 1, "number": 1, "boolean": False, "array": [], "object": {},
    "date": "2030-01-01", "datetime": "2030-01-01T00:00:00Z", "uuid": "00000000-0000-4000-8000-000000000000"}

# Words of a field name this module never fills, and the longer ones also inside a word.
_REFUSED_WORDS = frozenset("""
    amount price total cost fee sum balance currency payment pay card iban bic account acct bank credit
    debit discount coupon voucher tip salary refund invoice cvv cvc money wallet
    password passwd pwd pass passphrase pin otp totp mfa token secret key apikey credential credentials
    auth authorization signature session cookie login username captcha nonce code
    role roles admin permission permissions privilege privileges scope scopes group groups owner
    superuser staff tenant verified approved level
    to cc bcc recipient recipients email mail phone mobile tel sms fax webhook callback url uri link href
    host endpoint destination target receiver invitee assignee contact contacts
    """.split())
_REFUSED_PARTS = ("password", "passwd", "secret", "token", "credential", "admin", "permission", "privilege",
                  "amount", "price", "payment", "balance", "recipient", "email", "phone", "webhook", "callback")
_NEVER = frozenset({"__proto__", "prototype", "constructor"})
_WORDS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+")

# Where frameworks put a field's name in an error entry, and its path.
_PATH_KEYS = ("loc", "path", "instancePath", "dataPath", "propertyPath", "pointer")
_NAME_KEYS = ("field", "param", "name", "property", "key", "attribute")
_MESSAGE_KEYS = ("msg", "message", "type", "code", "expected", "defaultMessage", "reason", "detail", "title",
                 "description", "keyword", "error", "errorMessage")
_PLACES = frozenset({"body", "payload", "data", "attributes", "json", "request"})
_ELSEWHERE = frozenset({"query", "header", "headers", "path", "cookie", "params"})
# Keys of the envelope around the errors, never themselves a field ...
_ENVELOPE = frozenset("""error errors message messages msg detail details issues violations fielderrors
    validationerrors validation_errors invalid_params invalidparams invalid-params non_field_errors
    formerrors statuscode traceid requestid request_id success ok instance""".split())
# ... and those that are one only when a list of complaints stands under them.
_EITHER = frozenset("status code title type path timestamp description reason name".split())
_COMPLAINT = re.compile(r"\b(?:required|missing|must|blank|null|empty|undefined|invalid|expected|valid|should|"
                        r"cannot|can't|at least|not a)\b", re.IGNORECASE)
_KINDS = (
    ("uuid", re.compile(r"\b(?:uuid|guid)\b", re.I)),
    ("datetime", re.compile(r"\b(?:date-?time|timestamp|iso ?8601)\b", re.I)),
    ("date", re.compile(r"\bdate\b", re.I)),
    ("boolean", re.compile(r"\bbool(?:ean)?(?:_|\b)", re.I)),
    ("integer", re.compile(r"\bint(?:eger)?(?:_|\b)", re.I)),
    ("number", re.compile(r"\b(?:number|numeric|float|decimal)(?:_|\b)", re.I)),
    ("array", re.compile(r"\b(?:array|list)(?:_|\b)", re.I)),
    ("object", re.compile(r"\b(?:object|dict(?:ionary)?|map|record|model)(?:_|\b)", re.I)),
    ("string", re.compile(r"\b(?:string|str|text)(?:_|\b)", re.I)),
)
_GOT = re.compile(r"\b(?:received|got|but)\b", re.I)
_LENGTH = re.compile(r"\bat least (\d{1,2}) character", re.I)

_FIELD = r"[\"'`]?([A-Za-z_][A-Za-z0-9_-]{0,39}(?:\.[A-Za-z_][A-Za-z0-9_-]{0,39}){0,2})[\"'`]?"
_SENTENCES = (
    re.compile(r"(?<![\w.-])" + _FIELD + r"\s{1,3}(?:field\s{1,3})?(?:is\s{1,3}(?:a\s{1,3})?(?:required|missing)|"
               r"must\s{1,3}(?:be|not\s{1,3}be|have)|should\s{1,3}(?:be|not\s{1,3}be)|"
               r"(?:can(?:no|')t|can\s{1,3}not|may\s{1,3}not)\s{1,3}be\s{1,3}(?:blank|null|empty))\b([^\n.;]{0,60})", re.I),
    re.compile(r"\b(?:missing|required)\s{1,3}(?:(?:required|body|request|json)\s{1,3}){0,2}"
               r"(?:field|parameter|property|key|attribute|value)s?\s{0,3}:?\s{0,3}" + _FIELD, re.I),
)
_NOT_A_FIELD = frozenset("""the a an this that field fields parameter property value values body request it input
    data payload json is are required missing one something anything nothing following which object key and or of for""".split())

Path = tuple[str, ...]


def refused_field(name: str) -> bool:
    """Whether a field of this name is never filled."""
    words = {w.lower() for w in _WORDS.findall(name)}
    low = name.lower()
    return (low in _NEVER or bool(words & _REFUSED_WORDS) or any(p in low.replace("_", "") for p in _REFUSED_PARTS)
            or destructive_urls.state_change(f"/?{name}=x") is not None)


def _kind(text: str) -> str:
    """The type a complaint asks for, not the one it says it got."""
    text = _GOT.split(text, maxsplit=1)[0]
    return next((kind for kind, pattern in _KINDS if pattern.search(text)), "")


def _plain(parts) -> Path:
    """A field path made of plain names, or () when any part is not one."""
    path = [str(p) for p in parts if str(p) != ""]
    if path and path[0].lower() in _ELSEWHERE and len(path) > 1:
        return ()
    while path and path[0].lower() in _PLACES and len(path) > 1:
        path = path[1:]
    if not path or len(path) > MAX_DEPTH or not all(NAME.fullmatch(p) for p in path):
        return ()
    return tuple(path)


def _split(value) -> Path:
    if isinstance(value, list):
        return _plain(value[:MAX_DEPTH + 2]) if len(value) > 1 or str(value[:1]) != "['body']" else ()
    text = str(value)[:200]
    if text.strip("/$.").lower() in _PLACES | {""}:
        return ()
    return _plain(re.split(r"[/.]", text.strip("/$.")))


def _entry(entry: dict, root: bool) -> Iterator[tuple[Path, str]]:
    """The field one error entry is about, and what it says. At the root of the document
    only `field` and `param` name one: `path` and `name` describe the error itself there."""
    if str(entry.get("location", "body")).lower() in _ELSEWHERE:
        return
    said = " ".join(str(entry[k])[:200] for k in _MESSAGE_KEYS if isinstance(entry.get(k), str))
    if not said:
        return
    place: Path = ()
    named = False
    source = entry.get("source")
    for holder in (entry, source if isinstance(source, dict) else {}):
        for key in () if root else _PATH_KEYS:
            if isinstance(holder.get(key), (str, list)) and not named:
                named, place = True, _split(holder[key])
    params = entry.get("params")
    missing = params.get("missingProperty") if isinstance(params, dict) else None
    if isinstance(missing, str):
        yield _plain([*place, missing]), "required"
        return
    if not named:
        name = next((entry[k] for k in _NAME_KEYS[:2 if root else None] if isinstance(entry.get(k), str)), "")
        place = _split(name) if name else ()
    if place:
        yield place, said


def _structures(document) -> Iterator[tuple[Path, str]]:
    """(field, what is said about it) from the JSON shapes frameworks answer with."""
    level: list[tuple[object, Path]] = [(document, ())]
    seen = 0
    while level:
        deeper: list[tuple[object, Path]] = []
        for node, where in level:
            seen += 1
            if seen > _MAX_NODES:
                return
            if isinstance(node, list):
                deeper.extend((n, where) for n in node[:MAX_FIELDS * 2] if isinstance(n, dict))
            if not isinstance(node, dict):
                continue
            about = list(_entry(node, node is document))
            if about:
                yield from about
                continue
            for key, value in list(node.items())[:MAX_FIELDS * 4]:
                if str(key).lower() in _ENVELOPE and not where:
                    deeper.append((value, ()))
                    continue
                if str(key).lower() in _EITHER and not where and not isinstance(value, list):
                    continue
                path = _split(key) if "." in str(key) else _plain([*where, key])
                texts = [value] if isinstance(value, str) else [v for v in value if isinstance(v, str)] \
                    if isinstance(value, list) else []
                said = " ".join(t[:200] for t in texts[:5])
                if path and said and _COMPLAINT.search(said):
                    yield path, said
                elif path and isinstance(value, dict):
                    deeper.append((value, path))
        level = deeper


def _sentences(text: str) -> Iterator[tuple[Path, str]]:
    for pattern in _SENTENCES:
        for match in pattern.finditer(text):
            path = _split(match[1])
            if path and path[0].lower() not in _NOT_A_FIELD:
                yield path, match[2] if match.lastindex and match.lastindex > 1 else "required"


def _strings(document) -> Iterator[str]:
    level, seen = [document], 0
    while level and seen < _MAX_NODES:
        node = level.pop()
        seen += 1
        if isinstance(node, str):
            yield node[:2_000]
        elif isinstance(node, (dict, list)):
            level.extend(list(node.values() if isinstance(node, dict) else node)[:100])


def asked_fields(body: str) -> dict[Path, str]:
    """The fields a refusal names -> what it says about each. Sentences are read only when
    no structure names one."""
    text = (body or "")[:MAX_TEXT]
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        document = None
    found: dict[Path, str] = {}
    if document is not None:
        for path, said in _structures(document):
            if path:
                found[path] = f"{found.get(path, '')} {said}".strip()[:300]
        if not found:
            text = "\n".join(_strings(document))[:MAX_TEXT]
    if not found:
        for path, said in _sentences(text):
            found[path] = f"{found.get(path, '')} {said}".strip()[:300]
    return dict(list(found.items())[:MAX_FIELDS])


@dataclass
class Learned:
    body: dict = field(default_factory=dict)
    sends: int = 0
    status: int | None = None       # of the last answer
    accepted: bool = False          # answered 2xx: something may have been created
    complete: bool = False          # every field it asked for is there
    ended: str = ""                 # why the search ended
    answer: Any = None           # the last answer
    refused: list[str] = field(default_factory=list)    # fields it asked for and never got


def _put(body: dict, path: Path, said: str) -> bool:
    """Add or correct one field; whether the body changed."""
    kind = _kind(said)
    value = VALUES[kind or "string"]
    length = _LENGTH.search(said)
    if length and kind in ("", "string"):
        value = "test" + "t" * max(0, int(length[1]) - 4)
    node = body
    for part in path[:-1]:
        child = node.get(part)
        if not isinstance(child, dict):
            child = node[part] = {}
        node = child
    name = path[-1]
    if name in node:
        # Corrected only when the refusal says another type; a filled object keeps its fields.
        if not (kind or length) or node[name] == value or (isinstance(node[name], dict) and node[name]):
            return False
    node[name] = dict(value) if isinstance(value, dict) else list(value) if isinstance(value, list) else value
    return True


def _count(node) -> int:
    return sum(1 + _count(v) for v in node.values()) if isinstance(node, dict) else 0


async def learn(send: Callable[[dict], Awaitable[Any]], *, max_sends: int = MAX_SENDS) -> Learned:
    """Learn a body with `send(body) -> an answer with .status and .body`; what it
    raises ends the search. The first body is `{}`."""
    result = Learned()
    while result.sends < min(max_sends, MAX_SENDS):
        answer = await send(result.body)
        result.sends += 1
        result.answer, result.status = answer, answer.status
        if 200 <= answer.status < 300:
            result.accepted, result.complete = True, bool(result.body)
            result.ended = "accepted"
            return result
        if answer.status not in (400, 422):
            # Past the check of its fields: the route now objects to something else.
            result.complete = bool(result.body) and answer.status in (404, 409)
            result.ended = f"answered {answer.status}"
            return result
        fields = asked_fields(answer.body)
        result.refused = sorted({".".join(p) for p in fields if any(refused_field(part) for part in p)})
        if result.refused:
            result.ended = "asks for a field that is never filled"
            return result
        body = json.loads(json.dumps(result.body))
        changed = [_put(body, path, said) for path, said in fields.items()]
        if not any(changed):
            result.ended = "the refusal names no field" if not fields else "the refusal repeats itself"
            return result
        if _count(body) > MAX_FIELDS:
            result.ended = "asks for too many fields"
            return result
        result.body = body
    result.ended = "still refused after the last request"
    return result
