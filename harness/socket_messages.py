"""A message sent over a WebSocket, shown as a request, and that request as a message again (validators.messages.websocket, P25).

The checks know requests: an address, a method, fields. A captured message becomes one with an address of its own below the
socket's, `/live/~socket-message~/getOrder-3f9a2c11`. A message that certainly only reads is a GET whose query holds its fields;
every other one is a POST, and a write, whose JSON body holds them. Nothing with such an address goes to the target as it stands:
socket_client turns it back into the message, and the safety gate refuses it to every other sender.

What a message needs besides its fields (the socket's address, the subprotocol, the messages that open the conversation, its own
form) travels with the capture in the header HEADER, and `learn` keeps it for checks that send no captured header. It holds no
credential: the import puts the harness's placeholder there, and the sending account's own value takes its place, or nothing is sent.

Certain to read are: a GraphQL document with queries and subscriptions only, the messages that open a graphql-ws or socket.io
connection, and the names the operator lists in validators.messages.read_messages. A name that sounds like a read is no proof.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness import message_settings, security
from harness.graphql_document import REQUEST_KEYS, GraphQLSyntaxError, parse
from harness.models import HttpExchange

HEADER = "X-Harness-Socket-Message"
MARK = "/~socket-message~/"
JSON, SOCKET_IO, GRAPHQL = "json", "socket.io", "graphql"
MAX_LEAD = 3                    # messages that open a conversation again
_MAX_KNOWN = 2000
_MAX_TEMPLATE = 32_768
NAMES = ("type", "action", "event", "op", "operation", "method", "command", "cmd")
_LEADS = frozenset({"connection_init", "auth", "authenticate", "authorization", "authorize", "hello", "init", "connect"})
_GRAPHQL_STARTS = frozenset({"subscribe", "start"})
_SECRET = re.compile(r"token|jwt|secret|passw|pwd|credential|api_?key|^auth(?:orization)?$|^session(?:_?id)?$|^sid$", re.I)
_BEARER = re.compile(r"token|jwt", re.I)
_PACKET = re.compile(r"42(/[^,\[]*,)?(\d*)(\[.*\])", re.S)


@dataclass(frozen=True)
class Conversation:
    """What a message needs besides its fields."""
    path: str                   # the socket's own path and query
    kind: str                   # JSON, SOCKET_IO or GRAPHQL
    protocol: str               # the subprotocol
    lead: tuple[str, ...]       # the messages that open the conversation
    before: str                 # what stands before the JSON of a socket.io packet
    message: Any                # the captured message


_KNOWN: OrderedDict[str, Conversation] = OrderedDict()


def is_message(url: str) -> bool:
    return MARK in urlsplit(url or "").path


def _key(url: str) -> str:
    return urlsplit(url).path.rpartition("/")[2]


def learn(exchanges: Iterable[Any]) -> None:
    """Keep the conversations of captured messages (exchanges, or their dumps) for the checks that send no captured header."""
    for exchange in exchanges:
        get = exchange.get if isinstance(exchange, dict) else lambda name, e=exchange: getattr(e, name, None)
        url = get("url")
        if isinstance(url, str) and is_message(url):
            _keep(url, get("request_headers"))


def _keep(url: str, headers: Any) -> Conversation | None:
    text = next((v for k, v in (headers or {}).items() if k.lower() == HEADER.lower()), None)
    if text is None:
        return None
    try:
        raw = json.loads(text)
        found = Conversation(**{**raw, "lead": tuple(map(str, raw["lead"]))[:MAX_LEAD]})
    except (ValueError, TypeError, KeyError, RecursionError):
        return None
    if not str(found.path).startswith("/") or MARK in found.path or found.kind not in (JSON, SOCKET_IO, GRAPHQL):
        return None
    _KNOWN[_key(url)] = found
    _KNOWN.move_to_end(_key(url))
    while len(_KNOWN) > _MAX_KNOWN:
        _KNOWN.popitem(last=False)
    return found


def conversation(url: str, headers: Any) -> Conversation | None:
    return _keep(url, headers) or _KNOWN.get(_key(url))


# --- fields ------------------------------------------------------------------

def _fields_at(kind: str, message: Any, reading: bool) -> Any:
    """The part of a message that holds its fields."""
    if kind == GRAPHQL:
        payload = message.get("payload")
        return payload.setdefault("variables", {}) if reading and isinstance(payload, dict) else payload
    if kind == SOCKET_IO:
        return message[1] if len(message) == 2 and isinstance(message[1], dict) else message
    return message


def _leaves(value: Any, pointer: str = "", depth: int = 0) -> Iterator[tuple[str, Any]]:
    rows = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for key, inner in rows:
        here = f"{pointer}/{str(key).replace('~', '~0').replace('/', '~1')}"
        if isinstance(inner, (dict, list)):
            if depth < 8:
                yield from _leaves(inner, here, depth + 1)
        elif isinstance(inner, (str, int, float)) and not isinstance(inner, bool):
            yield (str(key) if not pointer and isinstance(value, dict) else here), inner


def _set(part: Any, name: str, text: str) -> None:
    """Field `name` of `part` as `text`; a number stays a number while the text is one."""
    steps = [name]
    if name.startswith("/") and (isinstance(part, list) or name not in part):
        steps = [s.replace("~1", "/").replace("~0", "~") for s in name.split("/")[1:]]
    for step in steps[:-1]:
        part = part[int(step)] if isinstance(part, list) else part[step]
    key: Any = int(steps[-1]) if isinstance(part, list) else steps[-1]
    old = part[key] if isinstance(part, list) or key in part else ""
    value: Any = text
    if isinstance(old, (int, float)) and not isinstance(old, bool):
        try:
            number = json.loads(text)
            value = number if type(number) is type(old) and str(number) == text else text
        except (ValueError, RecursionError):
            pass
    part[key] = value


def text_of(spoken: Conversation, url: str, body: str | None) -> str | None:
    """The JSON text of the message this request stands for; None when it stands for none."""
    message = copy.deepcopy(spoken.message)
    try:
        if body:
            new = json.loads(body)
            if spoken.kind == GRAPHQL:
                message["payload"] = new
            elif spoken.kind == SOCKET_IO and _fields_at(SOCKET_IO, message, False) is not message:
                message[1] = new
            elif spoken.kind == SOCKET_IO and not isinstance(new, list):
                return None
            else:
                message = new
        part = _fields_at(spoken.kind, message, not body)
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            _set(part, name, value)
        return json.dumps(message, ensure_ascii=False)
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
        return None


# --- what a message is ---------------------------------------------------------

def name_of(kind: str, message: Any) -> str:
    if kind == SOCKET_IO:
        return str(message[0]) if isinstance(message, list) and message else ""
    if not isinstance(message, dict):
        return ""
    return next((message[k] for k in NAMES if isinstance(message.get(k), str)), "")


def only_reads(kind: str, message: Any) -> bool:
    """Whether the message is certain to read only."""
    name = name_of(kind, message)
    if name and name in message_settings.current().read_messages:
        return True
    if kind != GRAPHQL or not isinstance(message, dict):
        return False
    if name in ("connection_init", "ping", "pong"):
        return True
    payload = message.get("payload")
    if name not in _GRAPHQL_STARTS or not isinstance(payload, dict) or set(payload) - REQUEST_KEYS or payload.get("extensions"):
        return False
    try:
        operations = parse(payload.get("query") or "").operations
    except (GraphQLSyntaxError, RecursionError, TypeError):
        return False
    return bool(operations) and all(o.type in ("query", "subscription") for o in operations)


def _loads(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def answer_body(kind: str, answers: list[str]) -> tuple[str, str]:
    """(body, content type) of the messages that came back: one as it is, several as a list."""
    texts = [p[3] if kind == SOCKET_IO and (p := re.fullmatch(r"4[23](/[^,\[]*,)?(\d*)(\[.*\])", a, re.S)) else a for a in answers]
    if texts and all(isinstance(_loads(t), (dict, list)) for t in texts):
        return (texts[0] if len(texts) == 1 else "[" + ",".join(texts) + "]"), "application/json"
    return "\n".join(texts), "text/plain; charset=utf-8"


def with_own_credentials(text: str, headers: Any) -> str:
    """`text` with a withheld token replaced by the sending session's bearer token. Fields of the same name as a header or
    cookie are filled by withheld_values; what is left withheld is not sent."""
    bearer = next((v.partition(" ")[2] for k, v in (headers or {}).items()
                   if k.lower() == "authorization" and v.lower().startswith("bearer ")), "")
    message = _loads(text) if bearer and security.SECRET_VALUE_PLACEHOLDER in text else None

    def fill(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: bearer if v == security.SECRET_VALUE_PLACEHOLDER and _BEARER.search(str(k)) else fill(v) for k, v in node.items()}
        return [fill(v) for v in node] if isinstance(node, list) else node
    return text if message is None else json.dumps(fill(message), ensure_ascii=False)


# --- a recording -----------------------------------------------------------------

def _without_credentials(node: Any, known: set[str]) -> Any:
    if isinstance(node, dict):
        return {k: security.SECRET_VALUE_PLACEHOLDER if isinstance(v, str) and v and _SECRET.search(str(k)) else
                _without_credentials(v, known) for k, v in node.items()}
    if isinstance(node, list):
        return [_without_credentials(v, known) for v in node]
    return security.SECRET_VALUE_PLACEHOLDER if isinstance(node, str) and any(k in node for k in known) else node


def _credentials(headers: list[tuple[str, str]]) -> set[str]:
    found = set()
    for name, value in headers:
        if name.lower() == "cookie":
            found |= {pair.partition("=")[2].strip() for pair in value.split(";")}
        elif name.lower() == "authorization":
            found.add(value.rpartition(" ")[2])
    return {v for v in found if len(v) >= 8}


def _read(text: str, engine: bool, graphql: bool) -> tuple[str, str, Any]:
    """(kind, what stands before the JSON, message) of a sent text; message None when it cannot be read."""
    if engine:
        packet = _PACKET.fullmatch(text)
        return (SOCKET_IO, f"42{packet[1] or ''}{packet[2]}", _loads(packet[3])) if packet else (SOCKET_IO, "", None)
    message = _loads(text)
    return GRAPHQL if graphql else JSON, "", message if isinstance(message, dict) else None


def _socket_path(url: str, engine: bool) -> str:
    """The socket's path and query for a connection of our own: no session of the old one, no credential."""
    at = urlsplit(url)
    pairs = [(k, security.SECRET_VALUE_PLACEHOLDER if _SECRET.search(k) and v else v)
             for k, v in parse_qsl(at.query, keep_blank_values=True) if not (engine and k in ("sid", "t"))]
    return (at.path or "/") + (f"?{urlencode(pairs)}" if pairs else "")


def from_recording(url: str, headers: list[tuple[str, str]], messages: list[tuple[str, str]]) -> list[tuple[HttpExchange, bool]]:
    """(the request that stands for it, whether its answer is known) of each sent message of one socket. `url` is http(s);
    `messages` are ("send" or "receive", text) in their order."""
    engine = "EIO=" in urlsplit(url).query
    protocol = next((v.split(",")[0].strip() for k, v in headers if k.lower() == "sec-websocket-protocol"), "")
    graphql = protocol in ("graphql-transport-ws", "graphql-ws")
    known = _credentials(headers)
    lead: list[str] = ["40"] if engine else []
    found = []
    for at, (direction, text) in enumerate(messages):
        if direction != "send" or len(text) > _MAX_TEMPLATE:
            continue
        if engine and text.startswith("40"):
            start = text.find("{")
            opened = _loads(text[start:]) if start > 0 else None
            if opened is not None:
                text = text[:start] + json.dumps(_without_credentials(opened, known))
            lead = [text]
            continue
        kind, before, message = _read(text, engine, graphql)
        if message is None:
            continue
        message = _without_credentials(message, known)
        name = name_of(kind, message)
        if kind != SOCKET_IO and name.lower() in _LEADS:
            lead = [*lead, json.dumps(message)][:MAX_LEAD]
            continue
        if kind == GRAPHQL and (name not in _GRAPHQL_STARTS or not isinstance(message.get("payload"), dict)):
            continue
        answers = []
        for other, answer in messages[at + 1:]:
            if other == "send" and answer not in ("3", "2"):
                break
            if other == "receive" and answer not in ("3", "2"):
                answers.append(answer)
        spoken = Conversation(_socket_path(url, engine), kind, protocol, tuple(lead), before, message)
        answers = _belonging(kind, before, message, answers)
        found.append((_exchange(url, headers, spoken, answers), bool(answers)))
    return found


def _belonging(kind: str, before: str, message: Any, answers: list[str]) -> list[str]:
    """The answers that name the message they belong to, as socket_client keeps them; else all."""
    if kind == SOCKET_IO and before[-1:].isdigit() and before != "42":
        return [a for a in answers if a.startswith(f"43{before[2:]}")]
    if kind == GRAPHQL:
        read = [(a, _loads(a)) for a in answers]
        return [a for a, m in read if isinstance(m, dict) and m.get("id") == message.get("id") and m.get("type") != "complete"]
    return answers


def _label(spoken: Conversation) -> str:
    name = name_of(spoken.kind, spoken.message)
    query = ""
    if spoken.kind == GRAPHQL:
        query = str(spoken.message["payload"].get("query"))
        named = re.search(r"\b(?:query|mutation|subscription)\s+(\w+)", query) or re.search(r"\{\s*(\w+)", query)
        name = named[1] if named else name
    names = sorted(n for n, _ in _leaves(_fields_at(spoken.kind, copy.deepcopy(spoken.message), False)))
    form = json.dumps([spoken.path, spoken.kind, spoken.protocol, spoken.lead, spoken.before, names, name, query])
    return f"{re.sub(r'[^A-Za-z0-9_.-]', '_', name)[:60] or 'message'}-{hashlib.sha256(form.encode()).hexdigest()[:8]}"


def _exchange(url: str, headers: list[tuple[str, str]], spoken: Conversation, answers: list[str]) -> HttpExchange:
    at = urlsplit(url)
    address = f"{at.scheme}://{at.netloc}{at.path.rstrip('/')}{MARK}{_label(spoken)}"
    message = copy.deepcopy(spoken.message)
    reading = only_reads(spoken.kind, message)
    part = _fields_at(spoken.kind, message, reading)
    body = "" if reading else json.dumps(part)
    if reading:
        skip = NAMES if spoken.kind == JSON else ()
        query = urlencode([(n, str(v)) for n, v in _leaves(part) if n not in skip and not (spoken.kind == SOCKET_IO and n == "/0")])
        address += f"?{query}" if query else ""
    text, kind = answer_body(spoken.kind, answers)
    sent = {k: v for k, v in headers if not k.lower().startswith("sec-") and k.lower() not in ("content-type", HEADER.lower())}
    sent |= {HEADER: json.dumps(asdict(spoken)), **({} if reading else {"Content-Type": "application/json"})}
    return HttpExchange(url=address, method="GET" if reading else "POST", request_headers=sent, request_body=body,
                        response_status=200 if answers else None, response_headers={"Content-Type": kind} if answers else {},
                        response_body=text)


__all__ = ["Conversation", "HEADER", "MARK", "NAMES", "answer_body", "conversation", "from_recording", "is_message", "learn", "name_of",
           "only_reads", "text_of", "with_own_credentials"]
