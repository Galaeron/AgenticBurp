"""tool_proxy.py -- an external tool's traffic is accounted to the owning run.

A tool such as sqlmap makes its own HTTP requests, which the run's TargetTransport
never sees: they would escape the run's request budget, scope, gate, cancellation
and TLS policy. Instead of the real target, the tool is given a loopback REVERSE
PROXY for that one target origin. Every request the tool makes to the proxy is
replayed through `run.target_transport()` -- one budget unit each, the run's scope
and gate, its TLS trust and credential sessions -- and the response handed back.
The tool never learns the real origin, so it has no address to bypass the proxy
with. Redirects are handed back origin-relative -- the same path on the proxy
(same origin) or a refusal path (another origin) -- so the tool follows them on
the proxy address it actually used: 127.0.0.1 on the host, host.docker.internal
from a container.

When the run refuses a request because its budget is exhausted or it was
cancelled, `stop_requested` turns true; the tool runner polls it with the run's
cancel signal and stops the tool's process tree.

HTTP/1.1, one request per connection (`Connection: close`), text bodies only (the
transport carries text); a body that is not UTF-8 is refused, never sent. A client
must send its request, and accept the response, within `client_timeout`; close()
ends every accepted connection within a bound, so a stalled or half-open client
cannot hold the tool's caller.
"""
from __future__ import annotations

import asyncio
import logging
import re
from collections import Counter
from urllib.parse import urljoin, urlsplit, urlunsplit

log = logging.getLogger("harness.tool_proxy")

_MAX_HEADER_BYTES = 64 * 1024
_MAX_BODY_BYTES = 4 * 1024 * 1024
_ADDRESS = re.compile(r"(?:[A-Za-z0-9._~%!$&'()*+,;=-]*@)?(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?\Z")
_OFF_ORIGIN_PATH = "/__harness_off_origin__"
_CLIENT_TIMEOUT_SECONDS = 30.0   # a tool writes its whole request at once
_CLOSE_TIMEOUT_SECONDS = 2.0
# Answered with an empty page: a 403 reads as a firewall, and the tool then disguises what it sends.
_QUIET_REFUSALS = frozenset({"command_not_a_marker"})
_HOP_BY_HOP = {"connection", "keep-alive", "proxy-connection", "proxy-authorization",
               "proxy-authenticate", "te", "trailer", "transfer-encoding", "upgrade",
               "host", "content-length"}
_RESPONSE_DROP = {"connection", "keep-alive", "transfer-encoding", "content-length",
                  "content-encoding"}
_REASONS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 408: "Request Timeout",
            411: "Length Required",
            413: "Payload Too Large", 415: "Unsupported Media Type", 502: "Bad Gateway",
            503: "Service Unavailable"}


def _origin(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), "", "", ""))


class ToolProxy:
    """Loopback reverse proxy for one target origin, forwarding through a run."""

    def __init__(self, run, target_url: str, *, capability: str,
                 bind_host: str = "127.0.0.1",
                 client_timeout: float | None = None,
                 max_forwarded: int | None = None, cap_stops: bool = False,
                 case_ref: str = "", withhold=None, judge=None):
        self.run = run
        # The case the tool's sends belong to. Given, each mutating send is counted
        # against that case's mutating ceiling (SafetyGate._reserve_mutating, under
        # `capability`), and once the ceiling is spent nothing more is sent and the
        # scan ends (stop_reason "mutating_ceiling"). Empty: not counted (read-only
        # tools such as ffuf).
        self.case_ref = case_ref
        # A caller's own share of the run budget (discovery's probe budget for
        # ffuf): past it nothing more is sent, so a 13k-line wordlist cannot spend
        # more than the sweep it stands in for.
        self.max_forwarded = max_forwarded
        # With cap_stops the cap also ends the scan (stop_reason "tool_cap"), for a
        # tool whose every request may create state (sqlmap on a create endpoint);
        # without it the tool is answered 404 and finishes its list (ffuf).
        self.cap_stops = cap_stops
        # withhold(url) -> True for an address the caller must not request (discovery's
        # state-changing words): not sent, answered 404 so the tool goes on.
        self.withhold = withhold
        # judge(method, url, headers, body) -> why an outside tool may not send this, or "".
        # With it an absolute address of another origin is refused, named in `foreign` and
        # ends the scan; without it the address is read as one of the target's.
        self.judge = judge
        self.foreign: list[str] = []
        # Paths whose response actually came back through the run (a transport
        # error or a refusal is not one): what the tool really saw.
        self.forwarded_paths: set[str] = set()
        self.target_origin = _origin(target_url)
        self.capability = capability
        self.bind_host = bind_host
        self.client_timeout = _CLIENT_TIMEOUT_SECONDS if client_timeout is None else client_timeout
        self.port: int | None = None
        self.forwarded = 0
        # How often the target gave each (status, path a redirect leads to).
        self.answers: Counter[tuple[int, str]] = Counter()
        self.refused: dict[str, int] = {}
        self.stop_reason = ""
        self._server: asyncio.base_events.Server | None = None
        self._closing = False
        self._handlers: set[asyncio.Task] = set()
        self._writers: set[asyncio.StreamWriter] = set()

    # --- lifecycle --------------------------------------------------------------
    async def start(self) -> "ToolProxy":
        self._server = await asyncio.start_server(self._handle, self.bind_host, 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def close(self) -> None:
        """Stop listening, then end every accepted connection within a bound: a
        handler still reading or forwarding is cancelled and its socket aborted.
        Server.wait_closed() alone waits for each client to finish."""
        server, self._server = self._server, None
        if server is None:
            return
        self._closing = True
        server.close()
        for task in list(self._handlers):
            task.cancel()
        if self._handlers:
            await asyncio.wait(set(self._handlers), timeout=_CLOSE_TIMEOUT_SECONDS)
        for writer in list(self._writers):
            writer.transport.abort()
        try:
            await asyncio.wait_for(server.wait_closed(), _CLOSE_TIMEOUT_SECONDS)
        except asyncio.TimeoutError:
            log.warning("tool proxy: a client connection outlived close()")

    async def __aenter__(self) -> "ToolProxy":
        return await self.start()

    async def __aexit__(self, *exc) -> None:
        await self.close()

    # --- what the tool is given -------------------------------------------------
    @property
    def origin(self) -> str:
        return f"http://{self.bind_host}:{self.port}"

    def url_for(self, target_url: str) -> str:
        """The proxy URL standing in for `target_url` (same path and query)."""
        p = urlsplit(target_url)
        if _origin(target_url) != self.target_origin:
            raise ValueError("the tool proxy serves exactly one target origin")
        return urlunsplit(("http", f"{self.bind_host}:{self.port}", p.path or "/", p.query, ""))

    @property
    def stop_requested(self) -> bool:
        return bool(self.stop_reason)

    def receipt(self) -> dict:
        return {"proxy_forwarded": self.forwarded, "proxy_refused": dict(self.refused),
                "proxy_stop_reason": self.stop_reason}

    # --- one connection, one request ---------------------------------------------
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        self._handlers.add(task)
        self._writers.add(writer)
        try:
            if self._closing:
                return                  # accepted as close() began: never read or forward
            try:
                status, headers, body = await self._serve(reader)
            except Exception as exc:  # boundary: never let one bad request take the proxy down
                log.debug("tool proxy request failed: %s", type(exc).__name__)
                status, headers, body = 502, {}, b"harness tool proxy: request failed"
            head = [f"HTTP/1.1 {status} {_REASONS.get(status, 'Response')}"]
            for k, v in headers.items():
                head.append(f"{k}: {v}")
            head += [f"Content-Length: {len(body)}", "Connection: close", "", ""]
            writer.write("\r\n".join(head).encode("latin-1", errors="replace") + body)
            try:
                await asyncio.wait_for(writer.drain(), self.client_timeout)
            except asyncio.TimeoutError:
                writer.transport.abort()    # a client that never reads its response
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # boundary: cleanup
                pass
            self._writers.discard(writer)
            self._handlers.discard(task)

    async def _serve(self, reader: asyncio.StreamReader):
        # One deadline for the whole request, head and body: a client that stalls or
        # half-opens the connection gets a 408, not a handler that waits forever.
        deadline = asyncio.get_running_loop().time() + self.client_timeout
        try:
            async with asyncio.timeout_at(deadline):
                raw = await reader.readuntil(b"\r\n\r\n")
        except TimeoutError:
            return self._timed_out()
        except asyncio.LimitOverrunError:
            return 400, {}, b"harness tool proxy: header too large"
        except asyncio.IncompleteReadError:
            return 400, {}, b"harness tool proxy: incomplete request"
        if len(raw) > _MAX_HEADER_BYTES:
            return 400, {}, b"harness tool proxy: header too large"
        lines = raw.decode("latin-1").split("\r\n")
        try:
            method, target, _version = lines[0].split(" ", 2)
        except ValueError:
            return 400, {}, b"harness tool proxy: malformed request line"
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line:
                continue
            name, _, value = line.partition(":")
            headers[name.strip()] = value.strip()
        lower = {k.lower(): v for k, v in headers.items()}
        if "chunked" in lower.get("transfer-encoding", "").lower():
            return 411, {}, b"harness tool proxy: chunked request bodies are not supported"
        length = int(lower.get("content-length") or 0)
        if length > _MAX_BODY_BYTES:
            return 413, {}, b"harness tool proxy: request body too large"
        try:
            async with asyncio.timeout_at(deadline):
                body_bytes = await reader.readexactly(length) if length else b""
        except TimeoutError:
            return self._timed_out()
        try:
            body = body_bytes.decode("utf-8") if body_bytes else None
        except UnicodeDecodeError:
            self._refuse("binary_body")
            return 415, {}, b"harness tool proxy: non-UTF-8 request bodies are not forwarded"

        p = urlsplit(target)            # origin-form ("/x?y") or absolute-form
        if p.path == _OFF_ORIGIN_PATH:
            self._refuse("off_origin_redirect")
            return 403, {}, b"harness tool proxy: redirect target is outside the tool's origin"
        url = self.target_origin + (p.path or "/") + (f"?{p.query}" if p.query else "")
        unsent = self._held(p, method, url, headers, body)
        if unsent is not None:
            return unsent
        if self.case_ref and self._ceiling_spent(method):
            self._refuse("mutating_ceiling")
            self.stop_reason = self.stop_reason or "mutating_ceiling"
            return 503, {}, b"harness tool proxy: not sent, the case's mutating ceiling is spent"
        send_headers = {k: v for k, v in headers.items() if k.lower() not in _HOP_BY_HOP}

        out = await self.run.target_transport().send_creds(
            method.upper(), url, capability=self.capability, headers=send_headers,
            body=body, case_ref=self.case_ref, max_redirects=0)
        if out.outcome in ("ok", "error"):
            self.forwarded += 1
        if out.outcome == "ok":
            self.forwarded_paths.add(p.path or "/")
        if out.outcome != "ok":
            self._refuse(out.outcome)
            # A run that stopped the tool's traffic (budget, cancel, an expired session,
            # a paused route) ends the scan: what the tool saw is incomplete, not a 403.
            if out.outcome in ("budget_exhausted", "cancelled", "session_expired",
                               "route_unavailable", "host_paused"):
                self.stop_reason = self.stop_reason or out.outcome
                return 503, {}, f"harness tool proxy: run {out.outcome}".encode()
            if out.outcome == "error":
                return 502, {}, b"harness tool proxy: upstream transport error"
            return 403, {}, f"harness tool proxy: refused by the run ({out.outcome})".encode()

        resp_headers = {k: v for k, v in (out.headers or {}).items()
                        if k.lower() not in _RESPONSE_DROP}
        location = next((k for k in resp_headers if k.lower() == "location"), None)
        self.answers[(out.status or 502, urlsplit(resp_headers[location]).path if location else "")] += 1
        if location:
            resp_headers[location] = self._rewrite_location(url, resp_headers[location])
        return out.status or 502, resp_headers, (out.body or "").encode("utf-8")

    def _own_address(self, netloc: str) -> bool:
        """Whether a tool that names `netloc` means this proxy."""
        host, _, port = netloc.lower().rpartition(":")
        return port == str(self.port) and host in ("127.0.0.1", "localhost", "host.docker.internal")

    def _held(self, asked, method: str, url: str, headers: dict, body: str | None) -> "tuple[int, dict, bytes] | None":
        """The answer to a request that is not sent at all; None when it may go out."""
        return self._elsewhere(asked) or self._not_sent(url) or self._judged(method, url, headers, body)

    def _elsewhere(self, asked) -> "tuple[int, dict, bytes] | None":
        """The answer to an outside tool that names another address, or None."""
        if self.judge is None or not asked.netloc or self._own_address(asked.netloc):
            return None
        if asked.scheme.lower() not in ("http", "https") or not _ADDRESS.match(asked.netloc):
            self._refuse("bad_request")     # "//path", or a scanner's malformed target
            return 400, {}, b"harness tool proxy: not a request target"
        if len(self.foreign) < 10:
            self.foreign.append(asked.netloc.rpartition("@")[2][:260])
        self._refuse("out_of_scope")
        self.stop_reason = self.stop_reason or "out_of_scope"
        return 403, {}, b"harness tool proxy: not the tool's target"

    def _judged(self, method: str, url: str, headers: dict, body: str | None) -> "tuple[int, dict, bytes] | None":
        reason = self.judge(method.upper(), url, headers, body) if self.judge is not None else ""
        if not reason:
            return None
        self._refuse(reason)
        if reason in _QUIET_REFUSALS:
            return 200, {}, b""
        return 403, {}, f"harness tool proxy: not sent ({reason})".encode()

    def _not_sent(self, url: str) -> "tuple[int, dict, bytes] | None":
        """The answer to a request the caller withholds or its share no longer covers;
        None when it may go out."""
        if self.withhold is not None and self.withhold(url):
            self._refuse("state_changing")
            return 404, {}, b"harness tool proxy: not sent, the address looks state-changing"
        if self.max_forwarded is not None and self.forwarded >= self.max_forwarded:
            # Answered as not-found, so the tool finishes its list with the
            # hits it has (it filters 404s) instead of being killed mid-scan -- or,
            # with cap_stops, the scan ends here.
            self._refuse("tool_cap")
            if self.cap_stops:
                self.stop_reason = self.stop_reason or "tool_cap"
                return 503, {}, b"harness tool proxy: not sent, the tool's request cap is reached"
            return 404, {}, b"harness tool proxy: not sent, the tool's request share is spent"
        return None

    def _rewrite_location(self, request_url: str, location: str) -> str:
        """The redirect as the tool must follow it, always origin-relative: the tool
        resolves it against the proxy address it used, which only the tool knows
        (a container reaches the proxy as host.docker.internal, not 127.0.0.1)."""
        resolved = urljoin(request_url, location)
        p = urlsplit(resolved)
        # A path starting "//" would read as a network-path reference to another host.
        if _origin(resolved) == self.target_origin and not p.path.startswith("//"):
            return (p.path or "/") + (f"?{p.query}" if p.query else "")
        return _OFF_ORIGIN_PATH

    def _ceiling_spent(self, method: str) -> bool:
        from harness.safety_gate import ActionRiskTier
        gate = self.run.gate
        if gate.classify(method) != ActionRiskTier.MUTATING:
            return False
        return gate.mutating_headroom(self.case_ref, self.capability)[0] <= 0

    def _timed_out(self):
        self._refuse("client_timeout")
        return 408, {}, b"harness tool proxy: request not received in time"

    def _refuse(self, reason: str) -> None:
        self.refused[reason] = self.refused.get(reason, 0) + 1
