"""Clean-twin pages that speak other protocols than plain requests: SOAP, a record kept as XML, streams of events, gRPC-web in
its text form and WebSocket messages. message_server.World answers the first three."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from typing import Any
from urllib.parse import quote
from xml.etree import ElementTree

from websockets.frames import Frame, Opcode
from websockets.server import ServerProtocol

from harness.grpc_web import fields, frames, packed, varint
from .clean_twin_core import TEXT, Capture, Reply, Request, Twin, page
from .message_server import JSON, RECORD, STREAM, XML, World, ask, envelope

_G = "protocols"
_GRPC = "application/grpc-web-text"


def _cities(name: str, vulnerable: bool) -> tuple[list[str], str]:
    """(the cities of that person, the database's error)"""
    db = sqlite3.connect(":memory:")
    try:
        db.execute("create table p(name text, city text)")
        db.execute("insert into p values('anna', 'Rome')")
        rows = db.execute(f"select city from p where name='{name}'") if vulnerable else db.execute("select city from p where name=?", (name,))
        return [str(r[0]) for r in rows], ""
    except sqlite3.Error as error:
        return [], f"sqlite3.OperationalError: {error}"
    finally:
        db.close()


def _world(name: str, safe: str, flaw: str) -> Callable[[Twin, Request, bool], Reply]:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        world: World = twin.of(name, lambda: World(flaw if vulnerable else safe))
        status, headers, body = world(req.method, req.raw_path.removeprefix(f"/{name}") or "/", req.headers, req.body)
        return Reply(body, status, headers.get("Content-Type", TEXT))
    return handler


page("soap-desk", legs="soap_action", proves="soap_action_mismatch", group=_G,
     captures=tuple(Capture("/soap-desk/soap", "POST", "alice", ask(name, **more), XML["Content-Type"], (("SOAPAction", f'"urn:shop/{name}"'),))
                    for name, more in (("getAccounts", {"all": "yes"}), ("listProducts", {"q": "tea"}))),
     looks="does not care for the SOAPAction: the body alone says what is asked, and who may ask it")(_world("soap-desk", "", "by-header"))

page("record-card", legs="xml_value", proves="xml_value_injection", group=_G,
     captures=(Capture("/record-card/record", "PUT", "alice", json.dumps(RECORD), JSON["Content-Type"]), Capture("/record-card/record", user="alice")),
     looks="keeps the record as XML and gives a text with tags back as it came")(_world("record-card", "", "joined"))

page("ticker", legs="stream_event", proves="stream_event_injection", group=_G,
     captures=(Capture("/ticker/feed?room=tea"), Capture("/ticker/events"),
               Capture("/ticker/say", "POST", "alice", '{"text": "good morning"}', JSON["Content-Type"])),
     looks="shows a value in its stream, each line of it as data of the same event")(_world("ticker", "lines repeats-events", "raw repeats-events"))


@page("order-stream", legs="cross_identity", proves="idor", group=_G, owners={"/order-stream/1/events": "alice"},
      captures=(Capture("/order-stream/1/events", user="alice"), Capture("/order-stream/news", user="alice")),
      looks="one stream is the owner's alone, the other is the same news for everybody")
def order_stream(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if req.path == "/order-stream/news":
        return Reply('event: news\ndata: {"id": 1, "headline": "New teas have arrived"}\n\n', type=STREAM["Content-Type"])
    if not req.user:
        return Reply({"error": "sign in first"}, 401)
    if req.path != "/order-stream/1/events":
        return Reply({"error": "no such order"}, 404)
    if req.user != "alice" and not vulnerable:
        return Reply({"error": "this order belongs to another account"}, 403)
    return Reply('event: order\ndata: {"id": 1, "total": 1299, "owner": "alice", "street": "Elm Road 5"}\n\n', type=STREAM["Content-Type"])


@page("soap-stock", legs="inband_injection", proves="sqli", group=_G,
      captures=Capture("/soap-stock", "POST", "alice", ask("findCity", name="anna"), XML["Content-Type"], (("SOAPAction", '"urn:shop/findCity"'),)),
      looks="looks the name up with a bound value and repeats it in its answer")
def soap_stock(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    try:
        name = ElementTree.fromstring(req.body)[0][0][0].text or ""
    except (ElementTree.ParseError, IndexError):
        return Reply(envelope("<s:Fault><faultstring>unreadable</faultstring></s:Fault>"), 500, XML["Content-Type"])
    found, error = _cities(name, vulnerable)
    answer = ElementTree.Element("answer")
    for tag, texts in (("asked", [name]), ("city", found), ("error", [error] if error else [])):
        for text in texts:
            ElementTree.SubElement(answer, tag).text = "".join(c for c in text if c.isprintable())
    return Reply(envelope(ElementTree.tostring(answer, "unicode")), type=XML["Content-Type"])


def _field(number: int, text: str) -> bytes:
    data = text.encode()
    return bytes([number << 3 | 2]) + varint(len(data)) + data


@page("grpc-desk", legs="inband_injection", proves="sqli", group=_G,
      captures=Capture("/grpc-desk/shop.Cities/Find", "POST", "alice", packed([(0, _field(1, "anna") + _field(2, "good morning"))]), _GRPC),
      looks="looks the name up with a bound value and repeats the message in its answer")
def grpc_desk(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    try:
        message = frames(req.body)[0][1]
        name = next((message[f.start:f.end].decode("utf-8", "replace") for f in fields(message) if (f.number, f.wire) == (1, 2)), "")
    except Exception:  # boundary: a body that is no message is the sender's mistake
        return Reply(packed([(0x80, b"grpc-status: 3\r\ngrpc-message: unreadable\r\n")]), type=_GRPC)
    found, error = _cities(name, vulnerable)
    end = f"grpc-status: {2 if error else 0}\r\ngrpc-message: {quote(error)}\r\n".encode()
    return Reply(packed([(0, message + b"".join(_field(3, city) for city in found)), (0x80, end)]), type=_GRPC)


def _said(kind: str, answer: dict[str, Any], **more: Any) -> Capture:
    return Capture("/chat-desk", user="alice", said=(("send", json.dumps({"type": kind, **more})), ("receive", json.dumps(answer))))


@page("chat-desk", legs="inband_injection", proves="sqli", group=_G,
      captures=(_said("find", {"type": "found", "cities": ["Rome"]}, name="anna"), _said("repeat", {"type": "repeat", "text": "good morning"}, text="good morning"),
                _said("getNotice", {"type": "notice", "id": 7, "text": "New teas have arrived"}, id=7)),
      looks="a WebSocket that looks a name up with a bound value, repeats a message, and has a notice everybody may read")
def chat_desk(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if "upgrade" not in req.headers.get("connection", "").lower():
        return Reply({"error": "a WebSocket"}, 426)
    if not req.user:
        return Reply({"error": "sign in first"}, 401)
    talk = ServerProtocol()
    talk.receive_data(("\r\n".join([f"GET {req.raw_path} HTTP/1.1", *(f"{k}: {v}" for k, v in req.headers.items())]) + "\r\n\r\n").encode("latin-1", "replace"))
    talk.send_response(talk.accept(talk.events_received()[0]))      # type: ignore[arg-type]
    req.sock.settimeout(20)
    try:
        while True:
            req.sock.sendall(b"".join(talk.data_to_send()))
            if not (data := req.sock.recv(65_536)):
                break
            talk.receive_data(data)
            for event in talk.events_received():
                if isinstance(event, Frame) and event.opcode is Opcode.TEXT:
                    talk.send_text(json.dumps(_chat(bytes(event.data).decode("utf-8", "replace"), vulnerable)).encode())
            if talk.close_expected():
                req.sock.sendall(b"".join(talk.data_to_send()))
                break
    except OSError:
        pass
    return Reply("")


def _chat(text: str, vulnerable: bool) -> dict[str, Any]:
    try:
        read = json.loads(text)
    except ValueError:
        read = None
    message: dict[str, Any] = read if isinstance(read, dict) else {}
    kind = message.get("type")
    if kind == "find":
        found, error = _cities(str(message.get("name")), vulnerable)
        return {"type": "error", "error": error} if error else {"type": "found", "cities": found}
    if kind == "repeat":
        return message
    return {"type": "notice", "id": message.get("id"), "text": "New teas have arrived"} if kind == "getNotice" else {"type": "error", "error": "unknown"}
