"""Connect-time destination policy (AddressPins and the pinned network
backend) and the target client built on it, split from run_context.py. Import these names from
harness.run_context. This module never imports that facade: it owns the resolver, the
pinned backend and the cookie jar its client reads, so a test patches them here
(`run_context_destination._default_resolver` reaches AddressPins).
"""
from __future__ import annotations

import http.cookiejar
import ipaddress
import socket
import threading

import httpcore
import httpx

from harness import answer_limits, cancel_guard
from harness.address_ranges import special_purpose_reason


# ---------------------------------------------------------------------------
# Connect-time destination policy -- one address per name for the whole run.
#
# ScopePolicy authorizes HOSTNAMES, not resolved addresses (see its docstring). A
# name whose DNS answer changes during a run (DNS rebinding) could otherwise move a
# later request or redirect hop to another address -- an internal service, the
# tester's own loopback services, or cloud metadata. Every client a run builds
# therefore connects through AddressPins: each name is resolved ONCE per run and
# that first answer holds for every later request and redirect hop. A name that
# resolves to a special-purpose address (harness/address_ranges.py: link-local incl.
# 169.254.169.254, multicast, unspecified, reserved, carrier-grade NAT, cloud
# metadata, and an IPv6 spelling that carries one of those IPv4 ranges) is refused
# before any socket opens. An IP-literal URL is connected as written (scope must
# already list that literal) after the same check.
#
# The pin sits in the httpcore network backend, so the Host header, TLS SNI and
# certificate hostname checks stay on the name, and nothing changes for clients that
# never open a socket (mock transports). ON by default; `security.pin_connect_address:
# false` is an explicit opt-out. Target clients never honour HTTP(S)_PROXY /
# ALL_PROXY from the environment (trust_env=False), so a proxy can never take over
# resolving the target and bypass the pin; the harness has no configured upstream
# proxy for target traffic. A name whose FIRST answer is private or loopback is
# accepted -- lab targets do that.
# ---------------------------------------------------------------------------

class DestinationBlocked(Exception):
    """A connect the run's destination policy refused before any socket opened."""


def _default_resolver(host: str) -> str:
    """Resolve `host` to a single IP once. Prefers IPv4; raises on failure so the
    caller records an honest error artifact rather than sending unpinned."""
    infos = socket.getaddrinfo(host, None)
    for family in (socket.AF_INET, socket.AF_INET6):
        for info in infos:
            if info[0] == family:
                return info[4][0]
    return infos[0][4][0]


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class AddressPins:
    """Per-run name -> address pins; the first answer for a name holds for the run."""

    def __init__(self, resolver=None):
        self.resolver = resolver or _default_resolver
        self._pins: dict[str, str] = {}
        self._lock = threading.Lock()

    def pinned(self) -> dict:
        with self._lock:
            return dict(self._pins)

    async def address_for(self, host: str) -> str:
        if not self._known(host):
            import asyncio
            self._pin(host, await asyncio.to_thread(self.resolver, host))   # raises on failure
        return self._checked(host)

    def address_now(self, host: str) -> str:
        """address_for for a caller that holds no event loop (a blocking socket)."""
        if not self._known(host):
            self._pin(host, self.resolver(host))   # raises on failure
        return self._checked(host)

    def _known(self, host: str) -> bool:
        with self._lock:
            return _is_ip_literal(host) or host.lower() in self._pins

    def _pin(self, host: str, resolved: str) -> None:
        with self._lock:
            self._pins.setdefault(host.lower(), resolved)   # a racing first answer wins

    def _checked(self, host: str) -> str:
        literal = _is_ip_literal(host)
        with self._lock:
            ip = host if literal else self._pins[host.lower()]
        reason = special_purpose_reason(ip)
        if reason:
            reason = reason.replace("resolved to", "is", 1) if literal else reason
            raise DestinationBlocked(f"{host} {reason}; no connection was opened")
        return ip


class _CancelSafeBackend(httpcore.AsyncNetworkBackend):
    """httpcore's anyio network backend with the connect cancel-safe: a cancel the
    task received during the connect (anyio's happy-eyeballs scope can swallow one,
    harness/cancel_guard.py) closes the new connection and raises before any byte of
    the request is sent."""

    def __init__(self):
        self._inner = httpcore.AnyIOBackend()

    async def _address(self, host):
        return host

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        address = await self._address(host)
        with cancel_guard.keep_cancel() as guard:
            stream = await self._inner.connect_tcp(address, port, timeout=timeout,
                                                   local_address=local_address,
                                                   socket_options=socket_options)
            if guard.lost():
                await stream.aclose()
        return stream

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        with cancel_guard.keep_cancel() as guard:
            stream = await self._inner.connect_unix_socket(path, timeout=timeout,
                                                           socket_options=socket_options)
            if guard.lost():
                await stream.aclose()
        return stream

    async def sleep(self, seconds: float) -> None:
        with cancel_guard.keep_cancel():
            await self._inner.sleep(seconds)


class _PinnedBackend(_CancelSafeBackend):
    """The cancel-safe backend, connecting a name to its run-pinned address."""

    def __init__(self, pins: AddressPins):
        super().__init__()
        self._pins = pins

    async def _address(self, host):
        return await self._pins.address_for(host)


class _CancelSafeStream(httpx.AsyncByteStream):
    """A response body whose reads and close re-raise a cancel anyio swallowed."""

    def __init__(self, inner):
        self._inner = inner

    async def __aiter__(self):
        chunks = self._inner.__aiter__()
        while True:
            with cancel_guard.keep_cancel():
                try:
                    chunk = await chunks.__anext__()
                except StopAsyncIteration:
                    return
            yield chunk

    async def aclose(self) -> None:
        with cancel_guard.keep_cancel():
            await self._inner.aclose()


class _CancelSafeTransport(httpx.AsyncHTTPTransport):
    """The run clients' transport: a cancel the task received during a send (the
    connection pool's waits and anyio's read/write timeouts can swallow one, or turn
    it into a timeout error) is raised as a CancelledError, never lost and never
    reported as a transport error. The connect itself is guarded by the backend."""

    async def handle_async_request(self, request):
        return await answer_limits.forward(self._send, request)      # an end in time and size

    async def _send(self, request):
        with cancel_guard.keep_cancel() as guard:
            response = await super().handle_async_request(request)
            if guard.lost():
                await response.aclose()
        response.stream = _CancelSafeStream(response.stream)
        return response


def _pinned_backend(pins: "AddressPins | None"):
    """The connect backend for a run's clients: pinned, or (pins off) by name; both
    cancel-safe."""
    return _PinnedBackend(pins) if pins is not None else _CancelSafeBackend()


def _cookieless_jar() -> http.cookiejar.CookieJar:
    """A cookie jar that never stores a cookie, so never sends one."""
    return http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))


def _target_client(*, verify, timeout: float, http2: bool,
                   pins: "AddressPins | None") -> httpx.AsyncClient:
    """An httpx client for target traffic whose connections honour the run's pins.

    trust_env=False on the client and its transport, so no environment
    proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY), .netrc or SSL_CERT_* setting is
    applied: every send connects to the pinned target address itself.

    A run client keeps no cookies. The default client carries every
    leg's session-less sends (and a session's client every leg's sends as that
    session, the anonymous one included), so a Set-Cookie one send received would
    otherwise go out on every later send through it, whichever leg made it -- an
    "anonymous" control carrying a login's cookie. A send carries a cookie only
    from its own headers: a registered session's, or the caller's (a
    GatedAsyncClient keeps its own per-client jar for a leg's multi-step flow)."""
    transport = _CancelSafeTransport(verify=verify, http2=http2, trust_env=False)
    transport._pool._network_backend = _pinned_backend(pins)   # always cancel-safe
    # A CookieJar (not an httpx.Cookies, which the client would copy without its
    # policy) is used as-is, policy included.
    return httpx.AsyncClient(follow_redirects=False, verify=verify, timeout=timeout,
                             cookies=_cookieless_jar(),
                             http2=http2, transport=transport, trust_env=False)


def _address_pins_from_config(config: dict | None) -> "AddressPins | None":
    """The run's address pins, or None when security.pin_connect_address is off."""
    from harness import config_model
    pin = config_model.section_of(config, "security").pin_connect_address
    return AddressPins() if pin else None

