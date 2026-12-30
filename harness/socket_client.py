"""Sending one captured WebSocket message on a connection of our own (validators.messages.websocket, P25).

`run_context.TargetTransport` hands over a request that stands for a message (socket_messages). The handshake, each message that
opens the conversation, and the message itself pass the run's policy one by one, as requests to the socket's own address with
their text as the body: scope, target policy, listed accounts, the address rule, the gate, the pace and the budget. They all pass
before anything connects. A message that is not certain to read only is a POST there, so it counts as a write.

What came back is a plain answer: 200 with the messages that came, 204 when none came, the status of a refused handshake, 401 or
403 for a close code that says so. Pings of the protocols are answered; they are no messages of ours. The answer ends with the
reply that belongs to the message (GraphQL id, socket.io acknowledgement), else when nothing came for QUIET_SECONDS, and after
validators.messages.connection_seconds or max_stream_bytes in any case; the outcome then says that it was cut. The whole exchange,
a server that never reads what is written included, has an end at transport.max_seconds_per_answer (answer_limits).
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import time
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

import httpx
from websockets.client import ClientProtocol
from websockets.exceptions import PayloadTooBig
from websockets.frames import Frame, Opcode
from websockets.uri import WebSocketURI

from harness import answer_limits, message_settings, origin_quiet, socket_messages, transport_politeness
from harness.admitted_socket import connect_address
from harness.run_context_requests import ExecutionOutcome, TypedRequest
from harness.run_context_scope import ScopePolicy
from harness.run_context_send import SendCall, SendHop, admit_call, admit_hop, after_response, ok_outcome, send_failed
from harness.socket_messages import GRAPHQL, SOCKET_IO, Conversation

QUIET_SECONDS = 0.5
_CLOSED = {1008: 403, 1011: 500, 3000: 401, 3003: 403, 4401: 401, 4403: 403}


class _Socket:
    """One open connection: whole text messages in, text messages out."""

    def __init__(self, reader: Any, writer: Any, protocol: ClientProtocol, room: int, until: float) -> None:
        self.until, self.limits = until, answer_limits.current()      # when the whole exchange is given up
        self.cut = ""               # why the answer is not known to be whole
        self.reader, self.writer, self.protocol, self.room = reader, writer, protocol, room
        self.ready: list[str] = []
        self.parts: list[bytes] = []
        self.text = False
        self.ended = False

    async def flush(self) -> None:
        self.writer.writelines([d for d in self.protocol.data_to_send() if d])
        await answer_limits.ended_by(self.until, self.writer.drain(), self.limits)

    async def more(self, until: float) -> list[Any]:
        """What the next bytes bring; TimeoutError when none come by `until`. What came is never lost to that time."""
        async with asyncio.timeout_at(until):
            data = await self.reader.read(65_536)
        if data:
            self.protocol.receive_data(data)
        else:
            self.protocol.receive_eof()
            self.ended = True
        await self.flush()
        return self.protocol.events_received()

    def take(self, events: list[Any]) -> None:
        for frame in events:
            if not isinstance(frame, Frame):
                continue
            if frame.opcode is Opcode.CLOSE:
                self.ended = True
            if frame.opcode not in (Opcode.TEXT, Opcode.BINARY, Opcode.CONT):
                continue
            if frame.opcode is not Opcode.CONT:
                self.parts, self.text = [], frame.opcode is Opcode.TEXT
            self.parts.append(bytes(frame.data))
            if frame.fin and self.text:
                self.ready.append(b"".join(self.parts).decode("utf-8", "replace"))
        if isinstance(self.protocol.parser_exc, PayloadTooBig):
            raise answer_limits.AnswerTooLarge(f"the answer was cut: a message of more than {self.room} bytes")
        if self.protocol.parser_exc is not None:        # broken frames
            self.ended = True

    async def receive(self, until: float) -> str | None:
        """The next message, or None when the time is over or the connection has ended."""
        while not self.ready and not self.ended:
            now = time.monotonic()
            if now >= self.until:
                raise self.limits.too_slow()
            if now >= until:
                return None
            try:
                self.take(await self.more(min(until, self.until)))
            except TimeoutError:
                continue            # the loop says which of the two times is over
            except OSError as error:
                if isinstance(error, ConnectionError):
                    self.ended = True
                return None
        return self.ready.pop(0) if self.ready else None

    async def say(self, text: str) -> None:
        if not self.ended:
            self.protocol.send_text(text.encode("utf-8", "replace"))
            await self.flush()


def _heartbeat(kind: str, text: str) -> str | None:
    """The reply to a ping of the protocol above the socket, or None when `text` is none."""
    if kind == SOCKET_IO:
        return "3" if text == "2" else None
    if kind == GRAPHQL and '"ping"' in text:
        message = socket_messages._loads(text)
        return '{"type":"pong"}' if isinstance(message, dict) and message.get("type") == "ping" else None
    return None


async def _hear(sock: _Socket, spoken: Conversation, seconds: float, ends: Any) -> list[str]:
    """The messages that come until `ends(message)`, or a quiet time after the first, or the time is over."""
    over = time.monotonic() + seconds
    quiet, heard, room = over, list[str](), sock.room
    sock.cut = ""
    while (text := await sock.receive(min(over, quiet))) is not None:
        if (reply := _heartbeat(spoken.kind, text)) is not None:
            await sock.say(reply)
            continue
        if spoken.kind == GRAPHQL and '"ka"' in text and socket_messages._loads(text) == {"type": "ka"}:
            continue
        heard.append(text)
        room -= len(text)
        if ends(text):
            return heard
        if room <= 0:
            sock.cut = f"the answer was cut after {sock.room} bytes (validators.messages.max_stream_bytes)"
            return heard
        quiet = time.monotonic() + QUIET_SECONDS
    if not sock.ended and time.monotonic() >= over:
        sock.cut = (f"messages still came after {seconds:g} s" if heard else f"no message came within {seconds:g} s")
    return heard


def _ending(spoken: Conversation, text: str) -> tuple[Any, Any]:
    """(whether a message ends the answer, whether it belongs to it) for the message `text`."""
    if spoken.kind == SOCKET_IO and (number := spoken.before.rpartition(",")[2].removeprefix("42")):
        reply = f"43{spoken.before[2:]}"
        return (lambda t: t.startswith(reply)), (lambda t: t.startswith(reply)) if number else None
    if spoken.kind == GRAPHQL:
        own = json.loads(text).get("id")

        def about(t: str) -> dict:
            message = socket_messages._loads(t)
            return message if isinstance(message, dict) and message.get("id") == own else {}
        return (lambda t: about(t).get("type") in ("complete", "error")), (lambda t: about(t).get("type") not in (None, "complete"))
    return (lambda _t: False), (lambda _t: True)


def _opens(spoken: Conversation) -> Any:
    """Whether a message is the server's yes to the conversation."""
    if spoken.kind == SOCKET_IO:
        return lambda t: t.startswith(("40", "44"))
    if spoken.kind == GRAPHQL:
        return lambda t: "connection_ack" in t or "connection_error" in t
    return lambda _t: False


async def _talk(sock: _Socket, spoken: Conversation, lead: list[str], text: str) -> tuple[int, str, str]:
    """(status, body, content type) of the message `text` on an open socket."""
    seconds = message_settings.current().connection_seconds
    if spoken.kind == SOCKET_IO:
        await _hear(sock, spoken, seconds, lambda t: t.startswith("0"))
    for message in lead:
        await sock.say(message)
        await _hear(sock, spoken, seconds if spoken.kind != socket_messages.JSON else min(seconds, QUIET_SECONDS), _opens(spoken))
    if not lead:
        await _hear(sock, spoken, min(seconds, QUIET_SECONDS), lambda _t: False)     # a greeting is no answer
    await sock.say(spoken.before + text)
    ends, belongs = _ending(spoken, text)
    heard = await _hear(sock, spoken, seconds, ends)
    own = [t for t in heard if belongs(t)] or [t for t in heard if spoken.kind == socket_messages.JSON]
    if own:
        return 200, *socket_messages.answer_body(spoken.kind, own)
    closed = sock.protocol.close_rcvd
    return _CLOSED.get(closed.code, 204) if closed else 204, "", "text/plain"


async def _exchange(ctx: Any, url: str, headers: dict, spoken: Conversation, lead: list[str], text: str) -> tuple[int, str, str, str]:
    """(status, body, content type, why it is not known to be whole)."""
    settings = message_settings.current()
    host, address, port = await connect_address(ctx, url)
    at = urlsplit(url)
    limits = answer_limits.current()
    until, timeout = limits.until(), min(float(ctx.timeout), limits.seconds)
    tls = ctx.tls_policy.profile_for(url).context if at.scheme == "https" else None
    if tls is not None:
        tls.set_alpn_protocols(["http/1.1"])        # set per connect, as httpcore does
    reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port, ssl=tls, server_hostname=host if tls else None), timeout)
    try:
        protocol = ClientProtocol(WebSocketURI(at.scheme == "https", host, port, at.path or "/", at.query), max_size=settings.max_stream_bytes)
        request = protocol.connect()
        given = {k: v for k, v in headers.items() if not k.lower().startswith("sec-websocket-")}
        if spoken.protocol:
            given["Sec-WebSocket-Protocol"] = spoken.protocol
            protocol.available_subprotocols = [spoken.protocol]     # type: ignore[list-item]
        if not any(k.lower() == "origin" for k in given):
            given["Origin"] = ScopePolicy.origin_of(url)
        for name, value in given.items():
            request.headers[name] = value
        protocol.send_request(request)
        sock = _Socket(reader, writer, protocol, settings.max_stream_bytes, until)
        await sock.flush()
        events: list[Any] = []
        by = min(until, time.monotonic() + timeout)
        while protocol.handshake_exc is None and not events:
            events = await sock.more(by)
            if sock.ended and not events:
                break
        if protocol.handshake_exc is not None or not events:
            answer = getattr(protocol.handshake_exc, "response", None)
            if answer is None:
                raise ConnectionError("the server did not finish the WebSocket handshake")
            return answer.status_code, bytes(answer.body or b"").decode("utf-8", "replace"), answer.headers.get("Content-Type", "text/plain"), ""
        sock.take(events)
        try:
            return *await _talk(sock, spoken, lead, text), sock.cut
        finally:
            if not sock.ended and protocol.parser_exc is None:
                sock.until = time.monotonic() + 1       # a goodbye, and no part of the answer
                with contextlib.suppress(OSError, httpx.TransportError):
                    protocol.send_close(1000)
                    await sock.flush()
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (asyncio.TimeoutError, OSError):
            pass


async def _admit(transport: Any, call: SendCall, url: str, headers: dict, spoken: Conversation,
                 texts: list[str]) -> tuple[list[SendHop], ExecutionOutcome | None]:
    """The handshake and every message through the run's policy; the refusal of the first that may not go."""
    hops: list[SendHop] = []
    session = call.session.headers if call.session else {}
    for number, text in enumerate([None, *texts]):
        method, body = "GET", text
        if text is not None:
            start = text.find("{") if text.startswith("40") else 0      # a socket.io connect packet: digits, then its JSON
            body = socket_messages.with_own_credentials(text[start:], session) if start >= 0 else ""
            opening = number < len(texts) and (spoken.kind == SOCKET_IO)
            method = "GET" if opening or socket_messages.only_reads(spoken.kind, socket_messages._loads(body)) else "POST"
        hop = await admit_hop(transport, call, method, url, headers if text is None else {}, body)
        if isinstance(hop, ExecutionOutcome):
            return hops, hop
        if text is not None:
            hop = replace(hop, body=(text[:start] if start >= 0 else text) + str(hop.body or ""))
        hops.append(hop)
    return hops, None


async def send(transport: Any, request: TypedRequest, *, capability: str, session_ref: str | None, case_ref: str,
               allow_cancelled_cleanup: bool = False) -> ExecutionOutcome:
    """The message `request` stands for, sent and answered; the outcome speaks of `request`."""
    ctx, settings = transport.ctx, message_settings.current()
    at = urlsplit(request.url)
    spoken = socket_messages.conversation(request.url, request.headers) if settings.websocket else None
    url = f"{at.scheme}://{at.netloc}{spoken.path if spoken else at.path}"
    headers = {k: v for k, v in (request.headers or {}).items() if k.lower() not in (socket_messages.HEADER.lower(), "content-type")}
    call = await admit_call(transport, replace(request, url=url, headers=headers), capability=capability, session_ref=session_ref,
                            case_ref=case_ref, allow_cancelled_cleanup=allow_cancelled_cleanup)
    if isinstance(call, ExecutionOutcome):
        return call
    text = socket_messages.text_of(spoken, request.url, request.body) if spoken else None
    if spoken is None or text is None or request.wait_seconds is not None or request.host_name or request.raw_body is not None:
        why = ("validators.messages.websocket is off" if not settings.websocket else "the message's conversation is not known" if spoken is None
               else "a message cannot carry this request")
        return call.refuse(transport, "blocked", request.url, "socket_message", f"not sent: {why}")
    if (request.method or "GET").upper() != "POST" and not socket_messages.only_reads(spoken.kind, socket_messages._loads(text)):
        return call.refuse(transport, "blocked", request.url, "socket_message",
                           "not sent: the message may change something, and was asked for as a read")      # a guess of the discovery
    texts = [*spoken.lead, text]
    if ctx.socket_messages + len(texts) > settings.max_messages:
        return call.refuse(transport, "blocked", request.url, "socket_message", "not sent: validators.messages.max_messages is spent")
    ctx.socket_messages += len(texts)
    hops, refused = await _admit(transport, call, url, headers, spoken, texts)
    if refused is not None:
        return refused
    started = time.perf_counter()
    try:
        async with (origin_quiet.entered(ScopePolicy.origin_of(url), lambda: ctx.cancel.cancelled and not allow_cancelled_cleanup),
                    transport_politeness.in_flight(ctx, url, capability)):
            with answer_limits.for_run(ctx):
                status, body, kind, cut = await _exchange(ctx, hops[0].url, hops[0].send_headers, spoken,
                                                          [str(h.body) for h in hops[1:-1]], str(hops[-1].body))
    except Exception as error:  # boundary: transport error -> honest artifact, never a crash
        return send_failed(transport, call, request.url, error)
    answer = httpx.Response(status, headers={"content-type": kind}, content=body.encode("utf-8", "replace"), request=httpx.Request("GET", url),
                            extensions={answer_limits.CUT: cut})
    shown = replace(hops[0], method=(request.method or "GET").upper(), url=request.url, body=hops[-1].body, route_key=hops[-1].route_key)
    await after_response(transport, call, shown, answer)
    return ok_outcome(transport, call, shown, answer, (time.perf_counter() - started) * 1000.0)


__all__ = ["send"]
