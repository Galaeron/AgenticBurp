"""The one way a check opens a socket of its own to the target.

`TargetTransport` applies the run's policy to every HTTP send. A check that needs a
socket (a TLS handshake, a WebSocket upgrade) opens it with `open_socket`, which applies
the same policy before anything connects: cancellation, scope, the target request policy
(captured-only operation, excluded paths, and the engagement terms' window, excluded hosts
and phase), the safety gate, the run's address pins and the request budget. A policy that
cannot be evaluated refuses the connect. `ctx` is the run (run_context.RunContext).

`destination` and `connect_address` give the host a socket connects to in the spelling
scope was checked on. A name handed to the socket module as written would be encoded
there by the standard library's older IDNA rules, which can name another host. The
adapters that admit their requests themselves (wire_raw, transport_burst) use these too.
"""
from __future__ import annotations

import socket
from typing import Any, Callable

from harness import withheld_values
from harness.run_context_destination import DestinationBlocked
from harness.scope_lock import parse_scope_url


class SocketRefused(Exception):
    """The run's policy refused this connect; no socket was opened."""


def destination(url: str) -> tuple[str, int]:
    """(host, port) of an http(s) URL, the host as scope compares it."""
    parsed = parse_scope_url(url)
    if parsed is None:
        raise DestinationBlocked("the destination is not a valid URL; no connection was opened")
    return parsed.host, parsed.port


async def connect_address(ctx: Any, url: str) -> tuple[str, str, int]:
    """(host, address to connect to, port) for `url`, through the run's address pins."""
    host, port = destination(url)
    pins = ctx.address_pins
    return host, await pins.address_for(host) if pins is not None else host, port


def _denial(ctx: Any, url: str, capability: str) -> str:
    if ctx.cancel.cancelled:
        return "run cancelled"
    if not ctx.scope.in_scope(url):
        return "destination is out of scope"
    reason = ctx.target_policy.denial_reason(url) or withheld_values.withheld_reason(url)
    if reason:
        return reason
    decision = ctx.gate.authorize(validator_name=capability, method="GET", url=url)
    return "" if decision.allowed else decision.reason


def open_socket(ctx: Any, url: str, *, capability: str, timeout: float,
                connect: Callable[..., Any] | None = None) -> Any:
    """A connected TCP socket to `url`'s host (`url` is http or https, also for a
    WebSocket). Raises SocketRefused when the run's policy refuses it, and OSError when
    the name does not resolve or the connect fails."""
    if ctx is None:   # nothing is sent outside a run
        raise SocketRefused("no run")
    try:
        reason = _denial(ctx, url, capability)
    except Exception as e:  # boundary: a policy that cannot be evaluated refuses the send
        raise SocketRefused(f"the target policy could not be evaluated ({type(e).__name__})") from e
    if reason:
        raise SocketRefused(reason)
    try:
        host, port = destination(url)
        address = ctx.address_pins.address_now(host) if ctx.address_pins is not None else host
    except DestinationBlocked as e:
        raise SocketRefused(str(e)) from e
    admission = getattr(ctx, "admission", None)
    if admission is not None:       # an unsafe agent run: a socket cannot wait for an answer
        refused = admission.admit_now("GET", url, capability=capability)
        if refused is not None:
            raise SocketRefused(refused.reason)
    if not ctx.budget.reserve(1):
        if admission is not None:
            admission.give_back()
        raise SocketRefused("request budget exhausted")
    return (connect or socket.create_connection)((address, port), timeout=timeout)
