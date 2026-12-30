"""Synchronised race bursts for TargetTransport (`TargetTransport.execute_burst`).

A race leg (race_condition, toctou, the business-flow settlement race) sends N
copies of a state-changing request and needs them to ARRIVE together: many
check-then-act windows are a few milliseconds wide. Releasing N `execute()` calls
on one asyncio Event overlaps them, but each copy still opens or picks a
connection, completes TLS and writes its whole request at its own pace, so the
arrival spread is connection set-up plus jitter. `transport.burst_sync` chooses
how a burst is sent:

  gather (default)  today's path: each copy is one `execute()` call, released
                    together on an Event. Nothing below is used.
  last_byte         HTTP/1.1 on N pre-opened connections (TCP to the run-pinned
                    address, TLS with SNI and the run's TLS policy for that
                    destination). Each request is written except its final byte;
                    once every copy is primed the final bytes are written in one
                    tight loop, then each response is read (h11).
  single_packet     HTTP/2 when the server selects `h2` by ALPN and the `h2`
                    package is importable (optional; not a core dependency): every
                    stream's headers and body but its last frame are sent, then all
                    final frames in one write. Otherwise it falls back to last_byte
                    and the dispatch record says why.

Policy. Every copy is admitted by the same code as a single send
(run_context_send.admit_call / admit_hop: cancellation, scope, target_policy, the
route circuit, gate.authorize, the host pause, origin pacing, the budget, the
credential-forwarding rule, header filtering, the User-Agent label, the
anonymous-cookie rule) BEFORE any copy is sent; the connect address comes from the
run's AddressPins, which refuse special-purpose addresses exactly as the pinned
httpx backend does. A refused copy is not sent and keeps its refusal outcome; the
rest are still released together. No redirect is followed and no copy is retried
(transport_politeness retries would break the synchronisation and repeat a state
change). Every answered copy is fed back and recorded like a normal send
(run_context_send.after_response / ok_outcome: artifact, sent_count, route circuit,
429/503 observation, session feedback) and offered to the run's change log. Each copy is
counted in flight (transport.max_in_flight_per_origin) and never held: a held copy
would wait on its own primed siblings.

Cancellation. Admission checks the run's cancel
token as a single send does. A synchronised burst checks it once more after every copy
is primed and before the release: a run cancelled in between abandons the burst. The
primed connections are closed with each final byte (or HTTP/2 final frame) unwritten,
so the server never sees a complete request; each primed copy's outcome is `cancelled`
(artifact outcome `burst_abandoned`) and the dispatch record carries `abandoned` with
the reason. The budget the copies reserved at admission stays spent. A burst sent with
`allow_cancelled_cleanup` is released as before. `gather` is unchanged (each copy is an
execute() call, which checks the token itself).

The request bytes are what the copy's httpx client would send (`build_request`:
its default headers, the session's cookie jar), with `Connection: close`.
Bursts still need the gate's `authorize_burst` (validators.max_burst_size >= 2,
default 1): each caller authorizes the burst before calling this.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import h11
import httpx

from harness import answer_limits
from harness.admitted_socket import connect_address

log = logging.getLogger("harness.transport_burst")

GATHER, LAST_BYTE, SINGLE_PACKET = "gather", "last_byte", "single_packet"
MODES = (GATHER, LAST_BYTE, SINGLE_PACKET)
_READ_CHUNK = 65536
# Hop-by-hop names HTTP/2 forbids (RFC 9113 8.2.2); Host becomes :authority.
_H2_DROPPED = frozenset({b"connection", b"keep-alive", b"proxy-connection",
                         b"transfer-encoding", b"upgrade", b"host"})

# Patched by tests: the clock the release spread is measured with.
_clock = time.perf_counter


def burst_sync(config: dict | None) -> str:
    """The run's `transport.burst_sync` mode; anything unknown is `gather`."""
    transport = (config or {}).get("transport") if isinstance(config, dict) else None
    mode = str((transport or {}).get("burst_sync") or GATHER).strip().lower() \
        if isinstance(transport, dict) else GATHER
    if mode not in MODES:
        log.warning("transport.burst_sync %r is not one of %s; using gather", mode, MODES)
        return GATHER
    return mode


def mode_for(run_context) -> str:
    """The burst mode of a validator's run (gather without a run or a config)."""
    return burst_sync(getattr(run_context, "config", None))


class BurstOutcomes(list):
    """One ExecutionOutcome per request, in order; `.dispatch` is the burst record."""

    def __init__(self, outcomes, dispatch: dict):
        super().__init__(outcomes)
        self.dispatch = dispatch


def _h2_module():
    """The optional `h2` package, or None when it is not importable."""
    try:
        import h2.config
        import h2.connection
        import h2.events
        return h2
    except ImportError:
        return None


@dataclass
class _Copy:
    index: int
    call: Any      # run_context_send.SendCall
    hop: Any       # run_context_send.SendHop
    request: Any = None   # the httpx.Request, once built
    client: Any = None
    reader: Any = None
    writer: Any = None
    data: bytes = b""
    released_at: float | None = None
    completed_at: float | None = None
    abandoned: bool = False
    response: httpx.Response | None = None
    error: BaseException | None = None
    alpn: str | None = None
    h11: Any = None
    stream_id: int = 0
    chunks: list = field(default_factory=list)
    size: int = 0
    status: int | None = None
    headers: list = field(default_factory=list)


async def execute_burst(transport, requests: list, *, capability: str,
                        session_ref: str | None = None, session_refs: list | None = None,
                        case_ref: str = "", sync: str | None = None,
                        allow_cancelled_cleanup: bool = False) -> BurstOutcomes:
    ctx = transport.ctx
    n = len(requests)
    refs = list(session_refs) if session_refs is not None else [session_ref] * n
    if len(refs) != n:
        raise ValueError("execute_burst: session_refs must name one session per request")
    mode = burst_sync({"transport": {"burst_sync": sync}}) if sync else burst_sync(ctx.config)
    if mode == GATHER:
        return await _gather(transport, requests, refs, capability=capability, case_ref=case_ref,
                             allow_cancelled_cleanup=allow_cancelled_cleanup)
    from harness import run_context_send as rc, transport_politeness
    outcomes: list = [None] * n
    copies: list[_Copy] = []
    # 1. Every copy passes the transport's policy before anything is sent.
    for i, (request, ref) in enumerate(zip(requests, refs)):
        call = await rc.admit_call(transport, request, capability=capability, session_ref=ref,
                                   case_ref=case_ref, allow_cancelled_cleanup=allow_cancelled_cleanup)
        if isinstance(call, rc.ExecutionOutcome):
            outcomes[i] = call
            continue
        hop = await rc.admit_hop(transport, call, (request.method or "GET").upper(), request.url,
                                 dict(request.headers or {}), request.body)
        if isinstance(hop, rc.ExecutionOutcome):
            outcomes[i] = hop
            continue
        copy = _Copy(i, call, hop)
        try:
            copy.client = rc.client_for(transport, call, hop)
            copy.request = copy.client.build_request(
                hop.method, hop.url, headers=hop.send_headers or None,
                content=hop.body if isinstance(hop.body, str) else None)
        except Exception as e:  # boundary: an unbuildable request: an honest error, never a crash
            copy.error = e
        copies.append(copy)
    used, fallback = mode, ""
    if mode == SINGLE_PACKET:
        fallback = _single_packet_unavailable(copies)
        if fallback:
            used = LAST_BYTE
    dispatch = {"mode": used, "requested_mode": mode, "fallback": fallback, "copies": n,
                "admitted": len(copies), "sent": 0, "connections": 0, "spread_ms": None,
                "release_ms": [None] * n, "complete_ms": [None] * n}
    # 2. Send: every live copy counted in flight (never held) until it is answered.
    async with contextlib.AsyncExitStack() as stack:
        for c in copies:
            await stack.enter_async_context(transport_politeness.in_flight(
                ctx, c.hop.url, capability, burst=True))
        if used == SINGLE_PACKET:
            reason = await _single_packet(ctx, copies, dispatch)
            if reason:   # the server did not select h2: nothing was sent on that connection
                dispatch["mode"] = used = LAST_BYTE
                dispatch["fallback"] = reason
        if used == LAST_BYTE:
            await _last_byte(ctx, copies, dispatch)
    # 3. Each copy's outcome, fed back and recorded like a normal send.
    for c in copies:
        if c.abandoned:   # primed, never released: refused as cancelled, nothing completed
            outcomes[c.index] = c.call.refuse(transport, "cancelled", c.hop.url,
                                              "burst_abandoned", dispatch["abandoned"])
            continue
        if c.response is None:
            outcomes[c.index] = rc.send_failed(transport, c.call, c.hop.url,
                                               c.error or RuntimeError("no response"))
            continue
        if not c.hop.anonymous:
            with contextlib.suppress(Exception):   # the session's own jar, as httpx would
                c.client.cookies.extract_cookies(c.response)
        await rc.after_response(transport, c.call, c.hop, c.response)
        elapsed = ((c.completed_at - c.released_at) * 1000.0
                   if c.completed_at is not None and c.released_at is not None else 0.0)
        outcomes[c.index] = rc.ok_outcome(transport, c.call, c.hop, c.response, elapsed)
    dispatch.pop("_first", None)
    for request, outcome in zip(requests, outcomes):
        transport.observe(request, outcome, capability=capability, case_ref=case_ref)
    return BurstOutcomes(outcomes, dispatch)


async def _gather(transport, requests, refs, *, capability, case_ref, allow_cancelled_cleanup):
    """`gather`: each copy is one execute() call (no redirects), released together."""
    release, n = asyncio.Event(), len(requests)
    starts: list = [None] * n
    completes: list = [None] * n

    async def one(i, request, ref):
        await release.wait()
        starts[i] = _clock()
        try:
            return await transport.execute(request, capability=capability, session_ref=ref,
                                           case_ref=case_ref, max_redirects=0,
                                           allow_cancelled_cleanup=allow_cancelled_cleanup)
        finally:
            completes[i] = _clock()

    tasks = [asyncio.ensure_future(one(i, r, s)) for i, (r, s) in enumerate(zip(requests, refs))]
    await asyncio.sleep(0)
    released = _clock()
    release.set()
    outcomes = await asyncio.gather(*tasks)
    sent = [s for s in starts if s is not None]

    def rel(v):
        return None if v is None else round((v - released) * 1000.0, 3)
    dispatch = {"mode": GATHER, "requested_mode": GATHER, "fallback": "", "copies": n,
                "admitted": n, "sent": len(sent),
                "spread_ms": round((max(sent) - min(sent)) * 1000.0, 3) if sent else None,
                "release_ms": [rel(v) for v in starts], "complete_ms": [rel(v) for v in completes]}
    return BurstOutcomes(outcomes, dispatch)


def _single_packet_unavailable(copies) -> str:
    """Why single_packet cannot run before any connection opens ("" when it may try)."""
    if _h2_module() is None:
        return "the optional h2 package is not importable"
    live = [c for c in copies if c.error is None]
    if not live:
        return ""
    if {(urlsplit(c.hop.url).scheme or "").lower() for c in live} != {"https"}:
        return "plain HTTP: h2 is only negotiated by ALPN over TLS"
    from harness.run_context_scope import ScopePolicy
    if len({ScopePolicy.origin_of(c.hop.url) for c in live}) != 1:
        return "the copies target more than one origin (one HTTP/2 connection carries one)"
    return ""


async def _connect(ctx, url: str, alpn: list[str]):
    """(reader, writer, selected ALPN): TCP to the run-pinned address (a special-purpose
    one is refused before any socket opens), then TLS with SNI under the run's policy."""
    tls = (urlsplit(url).scheme or "").lower() == "https"
    host, address, port = await connect_address(ctx, url)
    reader, writer = await asyncio.open_connection(address, port)
    with contextlib.suppress(Exception):
        writer.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    selected = None
    if tls:
        context = ctx.tls_policy.profile_for(url).context
        context.set_alpn_protocols(alpn)   # as httpcore does for its own connects
        await writer.start_tls(context, server_hostname=host)
        ssl_object = writer.get_extra_info("ssl_object")
        selected = ssl_object.selected_alpn_protocol() if ssl_object is not None else None
    return reader, writer, selected


def _h11_bytes(request: httpx.Request):
    """(h11 connection, the HTTP/1.1 bytes of `request` with `Connection: close`);
    the connection then parses the response."""
    conn = h11.Connection(our_role=h11.CLIENT)
    headers = [(k, v) for k, v in request.headers.raw if k.lower() != b"connection"]
    headers.append((b"Connection", b"close"))
    data = conn.send(h11.Request(method=request.method.encode("ascii"),
                                 target=request.url.raw_path, headers=headers))
    if request.content:
        data += conn.send(h11.Data(data=request.content))
    return conn, data + conn.send(h11.EndOfMessage())


def _close(copy: _Copy) -> None:
    if copy.writer is not None:
        with contextlib.suppress(Exception):
            copy.writer.close()


def _abandon_if_cancelled(ctx, primed: list[_Copy], dispatch: dict) -> bool:
    """After priming, before the release: a run cancelled meanwhile abandons the burst.
    Each primed copy is marked abandoned and its connection closed with the final byte
    unwritten; nothing is released. True when the burst was abandoned."""
    if not primed or not ctx.cancel.cancelled or primed[0].call.allow_cancelled_cleanup:
        return False
    for c in primed:
        c.abandoned = True
        _close(c)
    dispatch["abandoned"] = (
        f"burst abandoned: the run was cancelled after {len(primed)} cop"
        f"{'y was' if len(primed) == 1 else 'ies were'} primed and before the release; "
        f"the primed connection(s) were closed and nothing was released (the request "
        f"budget reserved at admission stays spent)")
    log.info("transport_burst: %s", dispatch["abandoned"])
    return True


async def _last_byte(ctx, copies: list[_Copy], dispatch: dict) -> None:
    timeout = min(float(ctx.timeout), answer_limits.current().seconds)

    async def prime(c: _Copy):
        c.h11, c.data = _h11_bytes(c.request)
        c.reader, c.writer, c.alpn = await _connect(ctx, c.hop.url, ["http/1.1"])
        if c.alpn not in (None, "http/1.1"):
            raise ConnectionError(f"the server selected {c.alpn!r} where only http/1.1 was offered")
        c.writer.write(c.data[:-1])
        await c.writer.drain()

    async def primed(c: _Copy):
        try:
            await asyncio.wait_for(prime(c), timeout)
        except BaseException as e:  # boundary: recorded on the copy; a cancel is re-raised  # noqa: BLE001
            c.error = e
            _close(c)
            if isinstance(e, asyncio.CancelledError):
                raise

    live = [c for c in copies if c.error is None]
    try:
        await asyncio.gather(*(primed(c) for c in live))
        ready = [c for c in live if c.error is None]
        dispatch["connections"] = len(ready)
        if _abandon_if_cancelled(ctx, ready, dispatch):
            return
        # Every copy is primed: write every final byte in one tight loop.
        for c in ready:
            c.writer.write(c.data[-1:])
            c.released_at = _clock()
        _record_release(copies, dispatch)
        await asyncio.gather(*(_read_h11(c, timeout, dispatch) for c in ready))
    finally:
        for c in copies:
            _close(c)


def _record_release(copies: list[_Copy], dispatch: dict) -> None:
    released = [c.released_at for c in copies if c.released_at is not None]
    dispatch["sent"] = len(released)
    if not released:
        return
    first = min(released)
    dispatch["spread_ms"] = round((max(released) - first) * 1000.0, 3)
    dispatch["_first"] = first
    for c in copies:
        if c.released_at is not None:
            dispatch["release_ms"][c.index] = round((c.released_at - first) * 1000.0, 3)


def _finish(c: _Copy, dispatch: dict) -> None:
    c.completed_at = _clock()
    first = dispatch.get("_first")
    if first is not None:
        dispatch["complete_ms"][c.index] = round((c.completed_at - first) * 1000.0, 3)


def _response(c: _Copy, status: int, headers: list, body: bytes, version: bytes) -> httpx.Response:
    """The parsed answer as an httpx.Response (Content-Encoding decoded on read)."""
    resp = httpx.Response(status, headers=headers, stream=httpx.ByteStream(body),
                          request=c.request, extensions={"http_version": version})
    return answer_limits.read_whole(resp, answer_limits.current())


async def _read_h11(c: _Copy, timeout: float, dispatch: dict) -> None:
    limits = answer_limits.current()

    async def read():
        conn = c.h11
        status, headers, body, size = None, [], [], 0
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                conn.receive_data(await c.reader.read(_READ_CHUNK))
                continue
            if isinstance(event, h11.Response):
                status = event.status_code
                headers = [(k.decode("latin-1"), v.decode("latin-1"))
                           for k, v in event.headers.raw_items()]
            elif isinstance(event, h11.Data):
                body.append(bytes(event.data))
                size += len(event.data)
                if size > limits.max_bytes:
                    raise limits.too_large()
            elif isinstance(event, (h11.EndOfMessage, h11.ConnectionClosed)):
                break
        if status is None:
            raise ConnectionError("the connection closed before a response")
        return status, headers, b"".join(body)

    try:
        status, headers, body = await asyncio.wait_for(read(), timeout)
        _finish(c, dispatch)
        c.response = _response(c, status, headers, body, b"HTTP/1.1")
    except asyncio.TimeoutError:
        _finish(c, dispatch)
        c.error = limits.too_slow(timeout)
    except Exception as e:  # boundary: recorded on the copy: an honest error outcome
        _finish(c, dispatch)
        c.error = e


async def _single_packet(ctx, copies: list[_Copy], dispatch: dict) -> str:
    """Send the burst on one HTTP/2 connection; returns a fallback reason (nothing
    sent) when the server does not select h2, else "" once the burst ran."""
    h2 = _h2_module()
    live = [c for c in copies if c.error is None]
    if not live:
        return ""
    timeout = min(float(ctx.timeout), answer_limits.current().seconds)
    url = live[0].hop.url
    try:
        reader, writer, alpn = await asyncio.wait_for(_connect(ctx, url, ["h2", "http/1.1"]), timeout)
    except Exception as e:  # boundary: no connection: every copy fails here, nothing was sent
        for c in live:
            c.error = e
        return ""
    if alpn != "h2":
        with contextlib.suppress(Exception):
            writer.close()
        return f"the server did not select h2 by ALPN (selected {alpn or 'nothing'})"
    dispatch["connections"] = 1
    conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True,
                                                                header_encoding=None))
    by_stream: dict[int, _Copy] = {}
    try:
        conn.initiate_connection()
        finals = []
        for c in live:
            try:
                c.stream_id = conn.get_next_available_stream_id()
                body = c.request.content or b""
                conn.send_headers(c.stream_id, _h2_headers(c.request))
                if len(body) > 1:
                    conn.send_data(c.stream_id, body[:-1])
                finals.append((c, body[-1:]))
                by_stream[c.stream_id] = c
            except Exception as e:  # boundary: this stream could not be framed; the rest go
                c.error = e
        writer.write(conn.data_to_send())
        await asyncio.wait_for(writer.drain(), timeout)
        if _abandon_if_cancelled(ctx, [c for c, _last in finals if c.error is None], dispatch):
            return ""   # the finally closes the connection: no stream ends
        # Every stream is primed: all final frames go out in one write.
        for c, last in finals:
            if c.error is None:
                conn.send_data(c.stream_id, last, end_stream=True)
        payload = conn.data_to_send()
        start = _clock()
        writer.write(payload)
        end = _clock()
        for c, _last in finals:
            if c.error is None:
                c.released_at = start
        _record_release(copies, dispatch)
        dispatch["spread_ms"] = round((end - start) * 1000.0, 3) if dispatch["sent"] else None
        await asyncio.wait_for(_read_h2(h2, conn, reader, writer, by_stream, dispatch), timeout)
    except Exception as e:  # boundary: recorded on every unanswered copy
        if isinstance(e, asyncio.TimeoutError):
            e = answer_limits.current().too_slow(timeout)
        for c in by_stream.values():
            if c.response is None and c.error is None:
                c.error = e
                if c.released_at is not None:
                    _finish(c, dispatch)
    finally:
        with contextlib.suppress(Exception):
            writer.close()
    return ""


def _h2_headers(request: httpx.Request) -> list:
    raw = request.headers.raw
    authority = next((v for k, v in raw if k.lower() == b"host"), request.url.netloc)
    out = [(b":method", request.method.encode("ascii")), (b":authority", authority),
           (b":scheme", request.url.scheme.encode("ascii")), (b":path", request.url.raw_path)]
    out += [(k.lower(), v) for k, v in raw if k.lower() not in _H2_DROPPED
            and not (k.lower() == b"te" and v.lower() != b"trailers")]
    return out


async def _read_h2(h2, conn, reader, writer, by_stream: dict, dispatch: dict) -> None:
    pending = {sid for sid, c in by_stream.items() if c.error is None}
    limits = answer_limits.current()
    while pending:
        data = await reader.read(_READ_CHUNK)
        if not data:
            raise ConnectionError("the HTTP/2 connection closed before every stream ended")
        for event in conn.receive_data(data):
            c = by_stream.get(getattr(event, "stream_id", None))
            if isinstance(event, h2.events.ResponseReceived) and c is not None:
                for k, v in event.headers:
                    if k == b":status":
                        c.status = int(v)
                    elif not k.startswith(b":"):
                        c.headers.append((k.decode("latin-1"), v.decode("latin-1")))
            elif isinstance(event, h2.events.DataReceived) and c is not None:
                if c.stream_id in pending:
                    c.chunks.append(bytes(event.data))
                    c.size += len(event.data)
                    if c.size > limits.max_bytes:       # the other copies are read on
                        _finish(c, dispatch)
                        c.error = limits.too_large()
                        c.chunks.clear()
                        pending.discard(c.stream_id)
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.StreamEnded) and c is not None and c.stream_id in pending:
                _finish(c, dispatch)
                try:
                    c.response = _response(c, c.status or 0, c.headers, b"".join(c.chunks), b"HTTP/2")
                except httpx.HTTPError as e:    # this copy's body does not decode, or unpacks to too much
                    c.error = e
                pending.discard(c.stream_id)
            elif isinstance(event, h2.events.StreamReset) and c is not None and c.stream_id in pending:
                _finish(c, dispatch)
                c.error = ConnectionError(f"the server reset stream {c.stream_id} "
                                          f"(error code {event.error_code})")
                pending.discard(c.stream_id)
            elif isinstance(event, h2.events.ConnectionTerminated):
                raise ConnectionError(f"the server ended the HTTP/2 connection "
                                      f"(error code {event.error_code})")
        outgoing = conn.data_to_send()
        if outgoing:
            writer.write(outgoing)
