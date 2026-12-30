"""Wire-level target sends: a byte-exact HTTP/1.1 send and an HTTP/2
single-packet send.

The run's TargetTransport sends through httpx, which writes its own framing: it
cannot put a request on the wire with both Content-Length and
Transfer-Encoding, a duplicated header, or a body that disagrees with its
length, and it cannot hold N requests back so their last bytes leave together.
The request-smuggling probe needs the first, and the race and TOCTOU bursts the
second. This module does both on a socket of its own, under the same policy as
every other target send, in the same order:

  1. cancel, session and credential checks (TargetTransport's rules),
  2. scope (ScopePolicy) and the target request policy, which carries the
     engagement terms (window, excluded hosts, max_phase) and the path exclusions,
  3. the run's safety gate, once per request,
  4. the connect address: the run's AddressPins (one address per name for the
     run, special-purpose addresses refused) BEFORE any socket opens,
  5. the origin's pace (global_throttle) and the request budget, one unit per
     request, reserved only once the connection is open (a refused destination
     spends nothing),
  6. evidence: a PLANNED_ACTION and an EXECUTION/AUTHORIZATION_DECISION event per
     request, and the run's change log and handoff, as TargetTransport.execute.

The Host header and request target always come from the URL that was checked:
a caller supplies the method, the URL, an ordered header list (duplicates and
framing headers allowed, Host not) and the body bytes. What is written is
returned byte for byte (`WireResult.sent`).

`KeptConnection` carries several requests one after the other on one connection, HTTP/1.1 or
HTTP/2, for the checks that ask whether two servers cut a request in the same place. Every
request passes the same steps, and so does a request that is hidden in another one's body.

Not applied here (TargetTransport-only): redirect following (a wire send never
follows one), the per-route 5xx circuit, passive observers (server_errors,
observations, route_feed, self_ownership) and session health feedback.
"""
from __future__ import annotations

import asyncio
import logging
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urlsplit

import httpx

from harness import answer_limits, global_throttle, origin_quiet
from harness.admitted_socket import connect_address
from harness import listed_accounts, masked_values, practice_targets, traffic_marker, withheld_values
from harness.run_context import (DestinationBlocked, ExecutionOutcome, ScopePolicy,
                                 TargetTransport, TypedRequest, _case_attribution,
                                 _session_expired_message, case_ref_of,
                                 is_transport_controlled_header)
from harness.safety_gate import ActionRiskTier
from harness.security import is_identity_credential_header

if TYPE_CHECKING:
    from harness.run_context import RunContext

log = logging.getLogger("harness.wire_raw")

MODE_RAW_H1 = "raw_h1"
MODE_H2_SINGLE_PACKET = "h2_single_packet"
MODE_RAW_H2 = "raw_h2"              # HTTP/2 with the header list as the caller wrote it
MODE_NOT_SENT = "not_sent"          # refused, or the connection never carried a request
MODE_NOT_H2 = "not_h2"              # the target did not negotiate HTTP/2; nothing was sent

_HEAD_LIMIT = 65536
_H2_MAX_BODY = 16384     # held bodies stay inside the initial flow-control window
# Request headers an HTTP/2 request may not carry (RFC 9113 8.2.2) or that the
# h2 send writes itself.
_H2_DROPPED = frozenset({"connection", "keep-alive", "proxy-connection", "transfer-encoding",
                         "upgrade", "te", "host", "content-length", "accept-encoding"})


@dataclass
class WireResponse:
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def header_dict(self) -> dict:
        joined: dict[str, str] = {}
        for k, v in self.headers:
            joined[k] = f"{joined[k]}, {v}" if k in joined else v
        return joined


@dataclass
class WireResult:
    """What a wire send did. `outcomes` holds one ExecutionOutcome per request
    (each with its evidence artifact); `sent` the exact bytes written for a raw
    HTTP/1.1 send; `dispatch` the timing of an HTTP/2 single-packet send."""
    mode: str
    outcomes: list[ExecutionOutcome] = field(default_factory=list)
    responses: list[WireResponse | None] = field(default_factory=list)
    sent: bytes = b""
    error: str = ""
    dispatch: dict = field(default_factory=dict)

    @property
    def framing_sent(self) -> bool:
        """The caller's bytes really went out on a socket, as written."""
        return self.mode == MODE_RAW_H1 and bool(self.sent)

    @property
    def executed(self) -> bool:
        """At least one request reached the network."""
        return self.mode in (MODE_RAW_H1, MODE_RAW_H2, MODE_H2_SINGLE_PACKET)

    @property
    def response(self) -> WireResponse | None:
        return self.responses[0] if self.responses else None


@dataclass(frozen=True)
class WireRequest:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""


# What each pseudo-header may look like: servers that join the parts as text and servers that parse them then name the same host.
_HOST = r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9._-]*)(?::[0-9]{1,5})?"
_WHOLE = rf"https?://{_HOST}/[^\\#]*"
_NAMED = {":path": re.compile(rf"/(?!/)[^\\#]*|{_WHOLE}"), ":scheme": re.compile(rf"https?|{_WHOLE}"),
          ":authority": re.compile(rf"{_HOST}(?:/(?!/)[^\\#]*)?"), "host": re.compile(rf"{_HOST}(?:/(?!/)[^\\#]*)?")}


@dataclass(frozen=True)
class Pseudo:
    """HTTP/2 pseudo-headers as given, and a Host header beside them. An empty field is written from the checked URL; more than one
    value goes out as several headers. `named` is every address they name: the send asks scope and policy about each."""
    path: tuple[str, ...] = ()
    authority: tuple[str, ...] = ()
    scheme: tuple[str, ...] = ()
    host: str = ""

    def written(self, url: str) -> list[tuple[str, str]]:
        parts = urlsplit(url)
        fields = ((":scheme", self.scheme or (parts.scheme.lower(),)), (":authority", self.authority or (_authority(url),)),
                  (":path", self.path or ((parts.path or "/") + (f"?{parts.query}" if parts.query else ""),)))
        return [(k, v) for k, values in fields for v in values] + ([("host", self.host)] if self.host else [])

    def named(self, url: str) -> list[str]:
        """The checked URL, each path that is an address itself, and each scheme, authority or Host and path put together."""
        fields = self.written(url)

        def of(*names: str) -> list[str]:
            return [v for k, v in fields if k in names]
        paths = of(":path")
        found = [url, *(p for p in paths if "://" in p.split("?")[0])]
        found += [f"{s}://{a}{p if p.startswith('/') else '/' + p}" for s in of(":scheme") for a in of(":authority", "host") for p in paths]
        return list(dict.fromkeys(found))


# ---------------------------------------------------------------------------
# Whether a wire send can be used at all
# ---------------------------------------------------------------------------

def real_network(ctx: "RunContext") -> bool:
    """True when `ctx` is a RunContext (or a dispatched check's view of one) whose HTTP clients reach the network
    themselves. Another run object (its own executor), or a run whose client
    factory or httpx send was replaced (a recorded, replayed or fake transport),
    keeps every send on that path: a wire send would go around it."""
    import httpx
    from harness import run_context, run_context_destination
    factory = run_context_destination._target_client
    if isinstance(ctx, run_context.CaseRun):
        ctx = ctx.run       # a dispatched check's view of the run: it sends through the same clients
    return (isinstance(ctx, run_context.RunContext)
            and getattr(factory, "__module__", "") == "harness.run_context_destination"
            and getattr(factory, "__qualname__", "") == "_target_client"
            and getattr(httpx.AsyncClient.request, "__module__", "") == "httpx._client")


def h2_candidate(ctx: "RunContext", url: str) -> bool:
    """Whether an HTTP/2 single-packet send is worth trying for `url`: HTTPS (the
    target chooses h2 by ALPN, nothing is sent otherwise), or cleartext when the
    run's transport.http2 is on (prior knowledge, as the run's clients do)."""
    if not real_network(ctx):
        return False
    scheme = urlsplit(url).scheme.lower()
    if scheme == "https":
        return True
    return scheme == "http" and ctx.transport_settings().http2 is True


# ---------------------------------------------------------------------------
# Policy: TargetTransport's checks before any socket opens
# ---------------------------------------------------------------------------

class _Refused(Exception):
    def __init__(self, outcome: str, error: str, artifact_outcome: str = ""):
        super().__init__(error)
        self.outcome = outcome
        self.error = error
        self.artifact_outcome = artifact_outcome or outcome


@dataclass
class _Send:
    """One request's bookkeeping across the policy steps."""
    ctx: "RunContext"
    request: WireRequest
    capability: str
    session_ref: str | None
    case_ref: str
    finding_ref: str
    mutation_key: str       # the caller's own case_ref: what the per-finding ceiling counts by
    transport: TargetTransport
    headers: list[tuple[str, str]] = field(default_factory=list)
    counted: bool = False   # admitted as a write that counts against the finding's ceiling
    pseudo: "Pseudo | None" = None

    def shown(self) -> dict[str, str]:
        """The headers for the evidence; a name that went out twice shows both values."""
        own: dict[str, str] = {}
        for k, v in [*self.headers, *(self.pseudo.written(self.request.url) if self.pseudo else [])]:
            own[k] = f"{own[k]} | {v}" if k in own else v
        return own

    def artifact(self, outcome: str, **kw):
        return self.transport._artifact(self.request.url, outcome, self.session_ref,
                                        case_ref=self.case_ref, finding_ref=self.finding_ref, **kw)

    def refused(self, refusal: _Refused) -> ExecutionOutcome:
        return ExecutionOutcome(outcome=refusal.outcome, final_url=self.request.url,
                                error=refusal.error,
                                artifact=self.artifact(refusal.artifact_outcome))


def _planned(send: _Send) -> None:
    if not send.case_ref:
        return
    try:
        from harness import evidence_ledger, security
        method, url = send.request.method, security.redact_secrets_in_url(send.request.url)
        evidence_ledger.emit(
            evidence_ledger.EventType.PLANNED_ACTION, send.finding_ref, f"{method} {url}"[:500],
            data={"request": f"{method} {url}", "capability": send.capability},
            provenance=evidence_ledger.Provenance.capture(config=send.ctx.config),
            case_ref=send.case_ref, run_id=send.ctx.run_id,
            attribution=_case_attribution(send.ctx, send.case_ref))
    except Exception:  # boundary: evidence-ledger bookkeeping; never changes the send
        pass


def _admit(send: _Send) -> None:
    """Steps 1-3 for one request; raises _Refused. Fills send.headers with what
    goes on the wire (the session's credentials attached on its own origin)."""
    ctx, req = send.ctx, send.request
    if ctx.cancel.cancelled:
        raise _Refused("cancelled", "run cancelled")
    session = ctx.sessions.get(send.session_ref)
    if send.session_ref and session is None:
        raise _Refused("unknown_session", f"unknown session reference: {send.session_ref}")
    if not send.session_ref and any(is_identity_credential_header(k) for k, _ in req.headers):
        raise _Refused("blocked", "credential-bearing request requires an explicit session reference",
                       "credentials_require_session")
    origin = ScopePolicy.origin_of(req.url)
    if session and origin not in session.allowed_origins:
        raise _Refused("blocked", "session is not authorized for the requested destination",
                       "credential_destination_blocked")
    if session and session.health in ("expired", "stale"):
        raise _Refused("session_expired", _session_expired_message(session))
    if any((k or "").lower() == "host" for k, _ in req.headers):
        raise _Refused("blocked", "a wire send writes Host from the checked URL; none may be supplied")
    if not ctx.scope.in_scope(req.url):
        raise _Refused("out_of_scope", "destination is out of scope")
    if practice := practice_targets.send_refusal(ctx, send.capability, req.url):
        raise _Refused("blocked", practice)
    reason = ctx.target_policy.denial_reason(
        req.url, [*(session.headers if session else {}).items(), *req.headers])
    if reason:
        raise _Refused("blocked", reason)
    masked = masked_values.refusal(req.url, req.headers, req.body)
    if masked:
        raise _Refused("blocked", masked, "masked_value")
    if listed := listed_accounts.refusal(ctx, send.capability, req.url, req.body):
        raise _Refused("blocked", listed, "listed_account")
    body_text = req.body.decode("utf-8", errors="replace") if req.body else None
    withheld = withheld_values.withheld_reason(req.url, dict(req.headers), body_text)
    if withheld:   # a byte-exact send takes its bytes as given: nothing is filled in
        ctx.withheld_refusals.append(withheld)
        raise _Refused("blocked", f"not sent: {withheld}", "withheld_value")
    decision = ctx.gate.authorize(validator_name=send.capability, method=req.method.upper(),
                                  url=req.url, body=body_text,
                                  finding_id=send.mutation_key or None)
    if not decision.allowed:
        raise _Refused("blocked", decision.reason)
    send.counted = bool(send.mutation_key) and decision.tier == ActionRiskTier.MUTATING
    try:
        marker = traffic_marker.of(ctx)
    except traffic_marker.TrafficMarkerRefused as e:   # never sent unmarked
        raise _Refused("blocked", str(e), "traffic_marker_refused") from None
    headers = list(req.headers)   # identity credentials without a session were refused above
    if session is not None:
        present = {k.lower() for k, _ in headers}
        headers += [(k, v) for k, v in session.headers.items() if k.lower() not in present]
    send.headers = marker.apply_pairs(headers)


async def _reserve(ctx: "RunContext", sends: list[_Send], hidden: tuple[WireRequest, ...] = ()) -> None:
    """Step 5: pace each request on its origin, then reserve the budget for all. A `hidden` one, in the body of another,
    is a request here as well."""
    capability = sends[0].capability
    for request in (*(send.request for send in sends), *hidden):
        if getattr(ctx.budget, "remaining", None) != 0 and not global_throttle.pacing_exempt(ctx):
            await global_throttle.acquire_origin(ScopePolicy.origin_of(request.url), capability=capability)
    if ctx.cancel.cancelled:
        raise _Refused("cancelled", "run cancelled")
    n = len(sends) + len(hidden)
    admission = getattr(ctx, "admission", None)
    if admission is not None:       # an unsafe agent run: each request is admitted as it leaves
        asked = [(send.request, send.headers, send.session_ref or "") for send in sends] + [(h, list(h.headers), "") for h in hidden]
        for i, (request, headers, identity) in enumerate(asked):
            refused = await admission.admit(request.method, request.url, headers, request.body, capability=capability,
                                            identity=identity)
            if refused is not None:
                admission.give_back(i)
                raise _Refused(refused.outcome, refused.reason, "not_admitted")
    ok = ctx.budget.reserve(n, label=capability) if hasattr(ctx.budget, "by_label") else ctx.budget.reserve(n)
    if not ok:
        if admission is not None:
            admission.give_back(n)
        raise _Refused("budget_exhausted", f"request budget cannot cover {n} request(s)")


def _record(send: _Send, outcome: ExecutionOutcome) -> ExecutionOutcome:
    """Step 6 for an executed request: the run's change log and handoff."""
    for counter in getattr(send.ctx, "send_counters", ()):
        counter[0] += 1
    request = TypedRequest(method=send.request.method.upper(), url=send.request.url,
                           headers=dict(send.headers),
                           body=send.request.body.decode("utf-8", errors="replace") or None)
    send.transport.observe(request, outcome, capability=send.capability, case_ref=send.case_ref)
    return outcome


def _ok(send: _Send, response: WireResponse, elapsed_ms: float) -> ExecutionOutcome:
    hdrs = response.header_dict()
    text = response.text
    return _record(send, ExecutionOutcome(
        outcome="ok", status=response.status, body=text, headers=hdrs,
        final_url=send.request.url,
        artifact=send.artifact("ok", status=response.status, method=send.request.method.upper(),
                               req_headers=send.shown(),
                               req_body=send.request.body.decode("utf-8", errors="replace") or None,
                               resp_headers=hdrs, resp_body=text, capability=send.capability,
                               elapsed_ms=elapsed_ms, size_bytes=len(response.body))))


def _error(send: _Send, e: BaseException) -> ExecutionOutcome:
    if isinstance(e, answer_limits.AnswerCut):
        answer_limits.note(send.ctx, str(e), lost=True)
    return _record(send, ExecutionOutcome(
        outcome="error", final_url=send.request.url, error=str(e) or type(e).__name__,
        artifact=send.artifact(f"error:{type(e).__name__}")))


def _sends(ctx, requests, *, capability, session_ref, case_ref) -> list[_Send]:
    mutation_key = case_ref
    case = case_ref_of(ctx) or case_ref
    transport = ctx.target_transport()
    return [_Send(ctx, r, capability, session_ref, case, mutation_key or case, mutation_key, transport)
            for r in requests]


def _uncount(sends: list[_Send]) -> None:
    """Nothing left for the target: the writes counted at admission go back to their finding."""
    for send in sends:
        if send.counted:
            send.ctx.gate.give_back(send.mutation_key, send.capability)
            send.counted = False


def _refuse_all(sends: list[_Send], refusal: _Refused) -> WireResult:
    _uncount(sends)
    return WireResult(MODE_NOT_SENT, outcomes=[s.refused(refusal) for s in sends],
                      responses=[None] * len(sends), error=refusal.error)


# ---------------------------------------------------------------------------
# The socket
# ---------------------------------------------------------------------------

async def _open(address: str, port: int, *, ssl_context, server_hostname, timeout: float):
    """Open the TCP (and TLS) connection to an already-checked address."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(address, port, ssl=ssl_context,
                                server_hostname=server_hostname if ssl_context else None),
        timeout=timeout)
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    return reader, writer


def _tls_context(ctx: "RunContext", url: str, alpn: list[str]) -> ssl.SSLContext | None:
    if urlsplit(url).scheme.lower() != "https":
        return None
    context = ctx.tls_policy.profile_for(url).context
    context.set_alpn_protocols(alpn)   # set per connect, as httpcore does
    return context


async def _close(writer) -> None:
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=2)
    except Exception:  # boundary: closing a socket we are done with
        pass


# ---------------------------------------------------------------------------
# Byte-exact HTTP/1.1
# ---------------------------------------------------------------------------

def _authority(url: str) -> str:
    """The URL's host and port as written; an internationalised name as it is contacted."""
    netloc = urlsplit(url).netloc
    return netloc if netloc.isascii() else urlsplit(ScopePolicy.origin_of(url)).netloc


def build_h1(method: str, url: str, headers, body: bytes) -> bytes:
    """The exact HTTP/1.1 request bytes: request line and Host from `url`, then
    `headers` in order and spelling as given, a blank line, then `body`. No
    header is added, dropped, merged or re-framed."""
    parts = urlsplit(url)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    lines = [f"{method} {target} HTTP/1.1", f"Host: {_authority(url)}"]
    lines += [f"{k}: {v}" for k, v in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b"")


def _decoded(body: bytes, headers) -> bytes:
    """`body` with its Content-Encoding undone (as the run's clients do); raises
    ValueError when it does not decode, so the send is an error, never a
    readable answer."""
    decoder = answer_limits.decoder_for(headers, answer_limits.current())
    if decoder.unknown:
        raise ValueError(f"unsupported content-encoding {decoder.unknown[0]!r}")
    try:
        return decoder.decode(body) + decoder.flush()
    except httpx.DecodingError as e:
        raise ValueError(f"response body could not be decoded ({type(e.__cause__).__name__})") from e


async def _read_h1(reader: asyncio.StreamReader, method: str) -> WireResponse:
    response = await _read_h1_raw(reader, method)
    response.body = _decoded(response.body, response.headers)
    return response


async def _read_h1_raw(reader: asyncio.StreamReader, method: str) -> WireResponse:
    limits = answer_limits.current()
    while True:
        head = await reader.readuntil(b"\r\n\r\n")
        if len(head) > _HEAD_LIMIT:
            raise ValueError("response head too large")
        lines = head.decode("latin-1").split("\r\n")
        status_parts = lines[0].split(" ", 2)
        if len(status_parts) < 2 or not status_parts[0].startswith("HTTP/"):
            raise ValueError(f"not an HTTP/1 response: {lines[0][:80]!r}")
        status = int(status_parts[1])
        headers = [(k.strip(), v.strip()) for k, _, v in
                   (line.partition(":") for line in lines[1:] if line)]
        if 100 <= status < 200 and status != 101:
            continue
        break
    lower = {k.lower(): v for k, v in headers}
    if method.upper() == "HEAD" or status in (204, 304):
        return WireResponse(status, headers)
    if "chunked" in lower.get("transfer-encoding", "").lower():
        body = bytearray()
        while True:
            size_line = await reader.readuntil(b"\r\n")
            size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
            if size < 0:
                raise ValueError("a chunk with a negative size")
            if size == 0:
                while (await reader.readuntil(b"\r\n")) != b"\r\n":
                    pass
                break
            if len(body) + size > limits.max_bytes:
                raise limits.too_large()
            body += await reader.readexactly(size)
            await reader.readexactly(2)
        return WireResponse(status, headers, bytes(body))
    if "content-length" in lower:
        n = int(lower["content-length"])
        if n > limits.max_bytes:
            raise limits.too_large()
        return WireResponse(status, headers, await reader.readexactly(n))
    rest = bytearray()
    while data := await reader.read(65536):
        rest += data
        if len(rest) > limits.max_bytes:
            raise limits.too_large()
    return WireResponse(status, headers, bytes(rest))


async def send_raw_h1(ctx: "RunContext", method: str, url: str, **kwargs: Any) -> WireResult:
    """One byte-exact HTTP/1.1 request (_send_raw_h1), never while a proof by delay holds
    the origin (origin_quiet)."""
    async with origin_quiet.together(ctx, url):
        with answer_limits.for_run(ctx):
            return await _send_raw_h1(ctx, method, url, **kwargs)


async def _send_raw_h1(ctx: "RunContext", method: str, url: str, *,
                       headers=(), body: bytes = b"", capability: str,
                       session_ref: str | None = None, case_ref: str = "",
                       timeout: float = 10.0) -> WireResult:
    """Write one byte-exact HTTP/1.1 request on a fresh connection, read the first
    response, and close. Counts one request against the budget. The connection is
    never reused, so anything left over on it (a smuggled prefix) reaches only the
    server, never a later send of this run."""
    req = WireRequest(method, url, tuple(headers), body or b"")
    [send] = _sends(ctx, [req], capability=capability, session_ref=session_ref,
                    case_ref=case_ref)
    _planned(send)
    try:
        _admit(send)
        host, address, port = await connect_address(ctx, url)
    except _Refused as r:
        return _refuse_all([send], r)
    except DestinationBlocked as e:
        return _refuse_all([send], _Refused("blocked", str(e), "destination_blocked"))
    except Exception as e:  # boundary: resolve failure, nothing sent
        return _refuse_all([send], _Refused("error", f"resolve: {e}", f"error:resolve:{type(e).__name__}"))
    raw = build_h1(method, url, send.headers, req.body)
    writer = None
    try:
        try:
            reader, writer = await _open(address, port, ssl_context=_tls_context(ctx, url, ["http/1.1"]),
                                         server_hostname=host, timeout=timeout)
            await _reserve(ctx, [send])
        except _Refused as r:
            return _refuse_all([send], r)
        except Exception as e:  # boundary: connect failure, nothing sent
            return _refuse_all([send], _Refused("error", f"connect: {e}", f"error:{type(e).__name__}"))
        started = time.perf_counter()
        limits = answer_limits.current()
        seconds = min(timeout, limits.seconds)          # for the request and its answer together
        until = asyncio.get_running_loop().time() + seconds
        try:
            writer.write(raw)
            await answer_limits.ended_by(until, writer.drain(), limits, seconds)
        except Exception as e:  # boundary: the write may have partly reached the server
            return WireResult(MODE_RAW_H1, outcomes=[_error(send, e)], responses=[None],
                              sent=raw, error=str(e))
        try:
            response = await answer_limits.ended_by(until, _read_h1(reader, method), limits, seconds)
        except Exception as e:  # boundary: sent, no readable answer
            name = "timeout" if isinstance(e, answer_limits.AnswerTooSlow) else type(e).__name__
            return WireResult(MODE_RAW_H1, outcomes=[_error(send, e)], responses=[None],
                              sent=raw, error=f"{name}: {e}")
        elapsed = (time.perf_counter() - started) * 1000.0
        return WireResult(MODE_RAW_H1, outcomes=[_ok(send, response, elapsed)],
                          responses=[response], sent=raw)
    finally:
        if writer is not None:
            await _close(writer)


# ---------------------------------------------------------------------------
# One connection for several requests
# ---------------------------------------------------------------------------

def _admit_hidden(send: _Send, hidden: tuple[WireRequest, ...]) -> None:
    """A request inside another one's body is a request to the target too: scope, practice targets,
    request policy and the gate decide about it by itself. It may only read."""
    ctx = send.ctx
    for req in hidden:
        if req.method.upper() != "GET":
            raise _Refused("blocked", "a hidden request may only be a GET")
        if ScopePolicy.origin_of(req.url) != ScopePolicy.origin_of(send.request.url) or not ctx.scope.in_scope(req.url):
            raise _Refused("out_of_scope", "the hidden request is out of scope")
        reason = (practice_targets.send_refusal(ctx, send.capability, req.url)
                  or ctx.target_policy.denial_reason(req.url, list(req.headers)))
        if reason:
            raise _Refused("blocked", reason)
        decision = ctx.gate.authorize(validator_name=send.capability, method="GET", url=req.url, body=None,
                                      finding_id=send.mutation_key or None)
        if not decision.allowed:
            raise _Refused("blocked", decision.reason)


def _admit_named(send: _Send, pseudo: Pseudo) -> None:
    """Every address the pseudo-headers name is one the target may take the request for: scope, practice targets, the
    session's origins, request policy and the gate decide about each. Such a request may only read."""
    ctx, session = send.ctx, send.ctx.sessions.get(send.session_ref)
    if send.request.method.upper() != "GET" or send.request.body:
        raise _Refused("blocked", "a request with pseudo-headers of its own may only be a GET without a body")
    if any(not v.isascii() or not v.isprintable() or " " in v for _, v in pseudo.written(send.request.url)):
        raise _Refused("blocked", "a pseudo-header may hold printable characters without spaces only")
    if name := next((k for k, v in pseudo.written(send.request.url) if not _NAMED[k].fullmatch(v)), ""):
        raise _Refused("blocked", f"{name} has a form that servers read as different addresses")
    for url in pseudo.named(send.request.url):
        try:
            parts = urlsplit(url)
            usable = parts.scheme in ("http", "https") and bool(parts.hostname) and (parts.port or 1) > 0 and "@" not in parts.netloc
            origin = ScopePolicy.origin_of(url) if usable else ""
        except ValueError:
            origin = ""
        if not origin or not ctx.scope.in_scope(url):
            raise _Refused("out_of_scope", "an address named by a pseudo-header is out of scope")
        if session and origin not in session.allowed_origins:
            raise _Refused("blocked", "session is not authorized for an address named by a pseudo-header",
                           "credential_destination_blocked")
        reason = (practice_targets.send_refusal(ctx, send.capability, url)
                  or ctx.target_policy.denial_reason(url, [*(session.headers if session else {}).items(), *send.request.headers]))
        if reason:
            raise _Refused("blocked", reason)
        decision = ctx.gate.authorize(validator_name=send.capability, method="GET", url=url, body=None,
                                      finding_id=send.mutation_key or None)
        if not decision.allowed:
            raise _Refused("blocked", decision.reason)


def _request_line(req: WireRequest) -> bytes:
    parts = urlsplit(req.url)
    return f"{req.method.upper()} {parts.path or '/'}{'?' + parts.query if parts.query else ''} HTTP/1.1".encode("latin-1", "replace")


def carried(request: WireRequest, hidden: tuple[WireRequest, ...]) -> tuple[WireRequest, ...]:
    """Those of `hidden` that are in the body of `request`: they reach the target, so each is a request of its own."""
    return tuple(h for h in hidden if _request_line(h) in request.body)


class KeptConnection:
    """One connection that carries requests one after the other, each answered before the next.

    Every `send` passes the policy steps of this module; the first one opens the connection, once it
    is admitted. With `http2` the header values go out as given, framing headers and line breaks
    included, and the names in lower case, as HTTP/2 requires. `screen` sees each answer before anything is written down about it and returns
    what may be kept. The caller closes the connection (`async with`)."""

    def __init__(self, ctx: "RunContext", *, capability: str, case_ref: str = "", session_ref: str | None = None,
                 http2: bool = False, timeout: float = 10.0,
                 screen: Callable[[WireResponse], WireResponse] | None = None) -> None:
        self.ctx, self.capability, self.case_ref, self.session_ref = ctx, capability, case_ref, session_ref
        self.http2, self.timeout, self.screen = http2, timeout, screen
        self.mode = MODE_RAW_H2 if http2 else MODE_RAW_H1
        self.origin = ""
        self.usable = True          # False once the connection ended, or its answers no longer have a known place
        self._reader: Any = None
        self._writer: Any = None
        self._h2: Any = None

    async def __aenter__(self) -> "KeptConnection":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    async def send(self, request: WireRequest, *, hidden: tuple[WireRequest, ...] = (),
                   held: bytes = b"", hold: float = 0.0, pseudo: Pseudo | None = None) -> WireResult:
        """One request and its answer. `held`: the end of the body, written only after the answer came or
        `hold` seconds passed; `dispatch["early"]` says whether the answer came before it. `hidden`: requests that must be
        allowed before this one goes out; each that is in its body is paced, admitted and counted like a request of its own.
        `pseudo`: HTTP/2 pseudo-headers in place of the URL's; every address they name must be allowed."""
        async with origin_quiet.together(self.ctx, request.url):
            with answer_limits.for_run(self.ctx):
                return await self._send(request, hidden, held, hold, pseudo)

    async def _send(self, request: WireRequest, hidden: tuple[WireRequest, ...], held: bytes, hold: float,
                    pseudo: Pseudo | None) -> WireResult:
        whole = WireRequest(request.method, request.url, tuple(request.headers), request.body + held)
        [send] = _sends(self.ctx, [whole], capability=self.capability, session_ref=self.session_ref, case_ref=self.case_ref)
        send.pseudo = pseudo
        _planned(send)
        try:
            if not self.usable:
                raise _Refused("error", "the connection has ended", "error:connection_ended")
            origin = ScopePolicy.origin_of(request.url)
            if self.origin and origin != self.origin:
                raise _Refused("blocked", "a kept connection serves one origin")
            if held and self.http2:
                raise _Refused("blocked", "a held body is an HTTP/1.1 send")
            if pseudo and not self.http2:
                raise _Refused("blocked", "pseudo-headers are an HTTP/2 send")
            _admit(send)
            if pseudo:
                _admit_named(send, pseudo)
            _admit_hidden(send, hidden)
            if self._writer is None:
                await self._connect(request.url)
                self.origin = origin
            await _reserve(self.ctx, [send], carried(request, hidden))
        except _Refused as r:
            refused = _refuse_all([send], r)
            if r.artifact_outcome == MODE_NOT_H2:
                self.usable, refused.mode = False, MODE_NOT_H2
            return refused
        except DestinationBlocked as e:
            return _refuse_all([send], _Refused("blocked", str(e), "destination_blocked"))
        except Exception as e:  # boundary: resolve or connect failure, nothing sent
            self.usable = False
            return _refuse_all([send], _Refused("error", f"connect: {e}", f"error:{type(e).__name__}"))
        started, dispatch, raw = time.perf_counter(), {}, b""
        seconds = min(self.timeout, answer_limits.current().seconds) + (hold if held else 0.0)      # for the request and its answer together
        try:
            async with asyncio.timeout(seconds):
                if self.http2:
                    response = await self._ask_h2(send)
                else:
                    raw = build_h1(request.method, request.url, send.headers, request.body)
                    response, dispatch["early"] = await self._ask_h1(raw, request.method, held, hold)
                    raw += held
        except Exception as e:  # boundary: sent, no readable answer
            self.usable = False
            name = "timeout" if isinstance(e, (asyncio.TimeoutError, TimeoutError)) else type(e).__name__
            return WireResult(self.mode, outcomes=[_error(send, e)], responses=[None], sent=raw, error=f"{name}: {e}",
                              dispatch=dispatch)
        if self.screen is not None:
            response = self.screen(response)
        elapsed = (time.perf_counter() - started) * 1000.0
        return WireResult(self.mode, outcomes=[_ok(send, response, elapsed)], responses=[response], sent=raw,
                          dispatch=dispatch)

    async def _connect(self, url: str) -> None:
        host, address, port = await connect_address(self.ctx, url)
        tls = _tls_context(self.ctx, url, ["h2" if self.http2 else "http/1.1"])
        self._reader, self._writer = await _open(address, port, ssl_context=tls, server_hostname=host, timeout=self.timeout)
        if not self.http2:
            return
        import h2.config
        import h2.connection
        if tls is not None and self._writer.get_extra_info("ssl_object").selected_alpn_protocol() != "h2":
            raise _Refused("error", "target did not negotiate h2 by ALPN", MODE_NOT_H2)
        self._h2 = h2.connection.H2Connection(h2.config.H2Configuration(
            client_side=True, header_encoding="latin-1", validate_outbound_headers=False, normalize_outbound_headers=False))
        self._h2.initiate_connection()
        try:
            self._writer.write(self._h2.data_to_send())
            await asyncio.wait_for(self._writer.drain(), self.timeout)
            spoken = await _h2_settle(self._reader, self._writer, self._h2, min(self.timeout, 5.0))
        except (OSError, asyncio.TimeoutError):     # it hung up on the preface, or waits for a request it can read
            spoken = False
        if not spoken:
            raise _Refused("error", "target did not answer the h2 preface", MODE_NOT_H2)

    async def _ask_h1(self, raw: bytes, method: str, held: bytes, hold: float) -> tuple[WireResponse, bool]:
        self._writer.write(raw)
        await self._writer.drain()
        answer = asyncio.ensure_future(_read_h1(self._reader, method))
        try:
            early = False
            if held:
                early = bool((await asyncio.wait({answer}, timeout=hold))[0])
                self._writer.write(held)
                await self._writer.drain()
            response = await answer
        finally:
            answer.cancel()
        names = {k.lower(): v.lower() for k, v in response.headers}
        framed = "content-length" in names or "chunked" in names.get("transfer-encoding", "") or response.status in (204, 304)
        if "close" in names.get("connection", "") or not (framed or method.upper() == "HEAD"):
            self.usable = False
        return response, early

    async def _ask_h2(self, send: _Send) -> WireResponse:
        import h2.events as ev
        conn, req = self._h2, send.request
        own = [(":method", req.method.upper()), *(send.pseudo or Pseudo()).written(req.url)]
        sid = conn.get_next_available_stream_id()
        if len(req.body) > _H2_MAX_BODY:
            raise ValueError("a body larger than the initial h2 window")
        conn.send_headers(sid, [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in [*own, *send.headers]],
                          end_stream=not req.body)
        if req.body:
            conn.send_data(sid, req.body, end_stream=True)
        self._writer.write(conn.data_to_send())
        await self._writer.drain()
        status, headers, body, limits = 0, [], bytearray(), answer_limits.current()
        while True:
            data = await self._reader.read(65536)
            if not data:
                raise ConnectionError("the connection ended before the answer")
            for event in conn.receive_data(data):
                if isinstance(event, ev.ConnectionTerminated):
                    raise ConnectionError("the server ended the connection")
                if isinstance(event, ev.DataReceived):
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                if getattr(event, "stream_id", None) != sid:
                    continue
                if isinstance(event, ev.StreamReset):
                    raise ConnectionError("the server reset the stream")
                if isinstance(event, ev.ResponseReceived):
                    pairs = [(str(k), str(v)) for k, v in event.headers]
                    status = int(dict(pairs)[":status"])
                    headers = [(k, v) for k, v in pairs if not k.startswith(":")]
                if isinstance(event, ev.DataReceived):
                    body += event.data
                    if len(body) > limits.max_bytes:
                        raise limits.too_large()
                if isinstance(event, ev.StreamEnded):
                    return WireResponse(status, headers, _decoded(bytes(body), headers))
            self._writer.write(conn.data_to_send())
            await self._writer.drain()

    async def renew(self) -> None:
        """When the server has ended the connection, the next send opens a new one."""
        if self.usable and not (self._reader is not None and self._reader.at_eof()):
            return
        await self.close()
        self._reader = self._writer = self._h2 = None
        self.usable = True

    async def empty(self, seconds: float = 0.2) -> int:
        """Read what is still on the connection, for no longer than one answer may take, and throw it away; how many bytes came that
        belong to no request."""
        seen, until = 0, time.monotonic() + self.timeout
        while self._reader is not None and time.monotonic() < until:
            try:
                data = await asyncio.wait_for(self._reader.read(65536), timeout=seconds)
            except Exception:  # boundary: nothing more came, or the connection broke
                break
            if not data:
                break
            seen += 0 if self.http2 else len(data)
        self.usable = False
        return seen

    async def close(self) -> None:
        self.usable = False
        if self._writer is not None:
            await _close(self._writer)


# ---------------------------------------------------------------------------
# HTTP/2 single packet
# ---------------------------------------------------------------------------

def _h2_headers(req: WireRequest, headers) -> list[tuple[str, str]]:
    parts = urlsplit(req.url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    out = [(":method", req.method.upper()), (":scheme", parts.scheme.lower()),
           (":authority", _authority(req.url)), (":path", path)]
    out += [(k.lower(), v) for k, v in headers
            if k.lower() not in _H2_DROPPED and not is_transport_controlled_header(k)]
    if req.body:
        out.append(("content-length", str(len(req.body))))
    return out


async def _h2_settle(reader, writer, conn, timeout: float) -> bool:
    """Read until the server's SETTINGS arrive; False if what came back is not h2."""
    import h2.events
    import h2.exceptions
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        data = await asyncio.wait_for(reader.read(65536), timeout=max(0.05, deadline - time.monotonic()))
        if not data:
            return False
        try:
            events = conn.receive_data(data)
        except h2.exceptions.ProtocolError:
            return False
        writer.write(conn.data_to_send())
        await asyncio.wait_for(writer.drain(), timeout=max(0.05, deadline - time.monotonic()))
        if any(isinstance(e, h2.events.RemoteSettingsChanged) for e in events):
            return True
    return False


async def send_h2_single_packet(ctx: "RunContext", requests: list[WireRequest], **kwargs: Any) -> WireResult:
    """One single-packet burst (_send_h2_single_packet), never while a proof by delay holds
    the origin (origin_quiet)."""
    async with origin_quiet.together(ctx, requests[0].url if requests else ""):
        with answer_limits.for_run(ctx):
            return await _send_h2_single_packet(ctx, requests, **kwargs)


async def _send_h2_single_packet(ctx: "RunContext", requests: list[WireRequest], *,
                                 capability: str, session_ref: str | None = None,
                                 case_ref: str = "", timeout: float = 15.0,
                                 hold_ms: float = 50.0) -> WireResult:
    """Send `requests` on ONE HTTP/2 connection so that their final frames leave
    in a single write: each request's HEADERS and all of its body but the last
    byte go first, then after `hold_ms` one write carries every request's closing
    DATA frame. Every request is admitted (scope, terms, gate) before the
    connection opens and the budget is reserved for all of them once it is open.

    If the target does not negotiate HTTP/2 the connection is closed with no
    request sent and mode is MODE_NOT_H2 (the caller falls back to its burst)."""
    # Imported first, as the send's steps need them: without h2 the call fails before admission.
    import h2.config  # noqa: F401
    import h2.connection  # noqa: F401
    import h2.events  # noqa: F401
    if not requests:
        return WireResult(MODE_NOT_SENT)
    origins = {ScopePolicy.origin_of(r.url) for r in requests}
    sends = _sends(ctx, requests, capability=capability, session_ref=session_ref,
                   case_ref=case_ref)
    if len(origins) != 1:
        return _refuse_all(sends, _Refused("blocked", "a single-packet send targets one origin"))
    if any(len(r.body) > _H2_MAX_BODY for r in requests):
        return WireResult(MODE_NOT_H2, error="a body larger than the initial h2 window")
    for s in sends:
        _planned(s)
    try:
        for s in sends:
            _admit(s)
        host, address, port = await connect_address(ctx, requests[0].url)
    except _Refused as r:
        return _refuse_all(sends, r)
    except DestinationBlocked as e:
        return _refuse_all(sends, _Refused("blocked", str(e), "destination_blocked"))
    except Exception as e:  # boundary: resolve failure, nothing sent
        return _refuse_all(sends, _Refused("error", f"resolve: {e}", f"error:resolve:{type(e).__name__}"))
    run = _H2SinglePacket(ctx, sends, timeout, hold_ms)
    try:
        refused = await run.connect(requests[0].url, host, address, port)
        if refused is not None:
            _uncount(sends)
            return refused
        await run.release()
        await run.read_responses()
        return run.result()
    finally:
        if run.writer is not None:
            await _close(run.writer)


class _H2SinglePacket:
    """One send_h2_single_packet call after admission: the connection, the streams
    and what each stream answered. The caller closes `writer`."""

    def __init__(self, ctx: "RunContext", sends: list, timeout: float, hold_ms: float) -> None:
        self.ctx, self.sends, self.hold_ms = ctx, sends, hold_ms
        self.limits = answer_limits.current()
        self.timeout = min(timeout, self.limits.seconds)
        self.writer: Any = None
        self.streams: dict[int, int] = {}
        self.status: dict[int, int] = {}
        self.done: dict[int, float] = {}
        self.errors: dict[int, str] = {}
        self.cut: set[int] = set()      # the streams whose answer went past the limit

    async def connect(self, url: str, host: str, address: str, port: int) -> WireResult | None:
        """Open the h2 connection and reserve the budget; a WireResult when nothing may be sent."""
        import h2.config
        import h2.connection
        sends, timeout = self.sends, self.timeout
        tls = _tls_context(self.ctx, url, ["h2"])
        try:
            self.reader, self.writer = await _open(address, port, ssl_context=tls, server_hostname=host,
                                                   timeout=timeout)
        except Exception as e:  # boundary: connect failure, nothing sent
            return _refuse_all(sends, _Refused("error", f"connect: {e}", f"error:{type(e).__name__}"))
        writer = self.writer
        if tls is not None and writer.get_extra_info("ssl_object").selected_alpn_protocol() != "h2":
            return WireResult(MODE_NOT_H2, error="target did not negotiate h2 by ALPN")
        conn = self.conn = h2.connection.H2Connection(h2.config.H2Configuration(
            client_side=True, header_encoding="utf-8"))
        conn.initiate_connection()
        try:
            writer.write(conn.data_to_send())
            await asyncio.wait_for(writer.drain(), timeout)
            if not await _h2_settle(self.reader, writer, conn, min(timeout, 5.0)):
                return WireResult(MODE_NOT_H2, error="target did not answer the h2 preface")
        except Exception as e:  # boundary: no h2 on this connection; no request was sent
            return WireResult(MODE_NOT_H2, error=f"h2 preface: {type(e).__name__}")
        if conn.remote_settings.max_concurrent_streams < len(sends):
            return WireResult(MODE_NOT_H2, error=(
                f"target allows {conn.remote_settings.max_concurrent_streams} concurrent "
                f"streams, fewer than {len(sends)}"))
        try:
            await _reserve(self.ctx, sends)
        except _Refused as r:
            return _refuse_all(sends, r)
        return None

    async def release(self) -> None:
        """Every request but its last body byte, then after hold_ms all last frames in one write."""
        conn, writer, sends = self.conn, self.writer, self.sends
        for i, s in enumerate(sends):
            sid = conn.get_next_available_stream_id()
            self.streams[sid] = i
            conn.send_headers(sid, _h2_headers(s.request, s.headers), end_stream=False)
            if len(s.request.body) > 1:
                conn.send_data(sid, s.request.body[:-1])
        self.started = time.perf_counter()
        self.deadline = time.monotonic() + self.timeout + self.hold_ms / 1000.0      # for the requests and their answers together
        writer.write(conn.data_to_send())
        await self._taken()
        await asyncio.sleep(self.hold_ms / 1000.0)
        for sid, i in self.streams.items():
            conn.send_data(sid, sends[i].request.body[-1:], end_stream=True)
        self.final = conn.data_to_send()
        self.released = time.perf_counter()
        writer.write(self.final)          # every request's last frame: one write
        await self._taken()

    async def _taken(self) -> None:
        """Wait until the server has read what was written; one that does not in time leaves its streams unanswered."""
        try:
            await asyncio.wait_for(self.writer.drain(), max(0.05, self.deadline - time.monotonic()))
        except (asyncio.TimeoutError, OSError) as e:
            log.debug("h2 single-packet write stopped: %s", e)

    async def read_responses(self) -> None:
        """Read the streams' answers until each ended or failed, or the timeout."""
        streams, conn, writer = self.streams, self.conn, self.writer
        self.hdrs: dict[int, list] = {sid: [] for sid in streams}
        self.bodies: dict[int, bytearray] = {sid: bytearray() for sid in streams}
        deadline = self.deadline
        try:
            while len(self.done) + len(self.errors) < len(streams) and time.monotonic() < deadline:
                data = await asyncio.wait_for(self.reader.read(65536),
                                              timeout=max(0.05, deadline - time.monotonic()))
                if not data:
                    break
                for ev in conn.receive_data(data):
                    self._event(ev)
                writer.write(conn.data_to_send())
                await asyncio.wait_for(writer.drain(), timeout=max(0.05, deadline - time.monotonic()))
        except Exception as e:  # boundary: sent; unanswered streams are errors below
            log.debug("h2 single-packet read stopped: %s", e)

    def _event(self, ev) -> None:
        import h2.events
        sid = int(getattr(ev, "stream_id", None) or 0)
        if isinstance(ev, h2.events.ResponseReceived):
            for raw_k, raw_v in ev.headers or ():
                k = raw_k.decode() if isinstance(raw_k, bytes) else str(raw_k)
                v = raw_v.decode() if isinstance(raw_v, bytes) else str(raw_v)
                if k == ":status":
                    self.status[sid] = int(v)
                elif sid in self.hdrs:
                    self.hdrs[sid].append((k, v))
        elif isinstance(ev, h2.events.DataReceived):
            if sid in self.bodies and sid not in self.cut:
                self.bodies[sid] += ev.data or b""
                if len(self.bodies[sid]) > self.limits.max_bytes:
                    self.bodies[sid].clear()
                    self.cut.add(sid)
                    self.errors[sid] = str(self.limits.too_large())
            self.conn.acknowledge_received_data(ev.flow_controlled_length or 0, sid)
        elif isinstance(ev, h2.events.StreamEnded):
            self.done[sid] = time.perf_counter()
        elif isinstance(ev, h2.events.StreamReset):
            self.errors[sid] = f"stream reset (code {ev.error_code})"
        elif isinstance(ev, h2.events.ConnectionTerminated):
            for other in self.streams:
                if other not in self.done:
                    self.errors.setdefault(other, "connection terminated")

    def result(self) -> WireResult:
        """One outcome and response per stream, in send order, and the dispatch record."""
        done, errors = self.done, self.errors
        outcomes: list[ExecutionOutcome] = []
        responses: list[WireResponse | None] = []
        for sid, i in self.streams.items():
            s = self.sends[i]
            response = None
            if sid in done and sid in self.status and sid not in self.cut:
                try:
                    response = WireResponse(self.status[sid], self.hdrs[sid],
                                            _decoded(bytes(self.bodies[sid]), self.hdrs[sid]))
                except answer_limits.AnswerTooLarge as e:
                    self.cut.add(sid)
                    errors[sid] = str(e)
                except ValueError as e:
                    errors[sid] = str(e)
            if response is not None:
                outcomes.append(_ok(s, response, (done[sid] - self.started) * 1000.0))
                responses.append(response)
            else:
                kind = answer_limits.AnswerTooLarge if sid in self.cut else ValueError if sid in done else TimeoutError
                outcomes.append(_error(s, kind(errors.get(sid) or (str(self.limits.too_slow(self.timeout)) if sid in self.status
                                                                   else "no response"))))
                responses.append(None)

        def rel(t):
            return round((t - self.released) * 1000.0, 3)
        dispatch = {"mode": MODE_H2_SINGLE_PACKET, "copies": len(self.sends), "sent": len(self.sends),
                    "spread_ms": 0.0, "final_write_bytes": len(self.final),
                    "hold_ms": self.hold_ms,
                    "complete_ms": [rel(done[sid]) if sid in done else None for sid in self.streams]}
        return WireResult(MODE_H2_SINGLE_PACKET, outcomes=outcomes, responses=responses,
                          dispatch=dispatch)
