"""One run of one outside tool: container, egress proxy, the run's own transport.

An HTTP tool is given a loopback `ToolProxy` in place of the target, so each request it
makes is replayed as a send of the run. A TLS tool is given a `ToolTunnel`, whose sockets
the run admits one by one. Around both stands the egress proxy in outside-tool mode, which
is used here whatever `security.tool_egress_proxy` says: the container reaches our own
address and nothing else, and the first other address it asks for ends its run.
"""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from urllib.parse import urlsplit

from harness import destructive_urls, request_meaning, tool_runner, tool_runner_sandbox, traffic_marker
from harness.outside_tools import contract
from harness.outside_tools.contract import ToolEntry, ToolReport
from harness.tool_proxy import ToolProxy
from harness.tool_tunnel import ToolTunnel

_CREDENTIAL_HEADERS = frozenset({"authorization", "proxy-authorization"})


def capability_of(entry: ToolEntry) -> str:
    return f"outside_tool_{entry.name}"


def judge(run, entry: ToolEntry, *, allow_actions: bool, given: list[str] | None = None) -> Callable[..., str]:
    """judge(method, url, headers, body): why the tool may not send this, or "". What a
    request asks for is read as a server could read it: overriding headers and fields too.
    `given` holds the address of the launch that runs now."""
    writes = [0]
    policy = run.target_policy

    def why_not(method: str, url: str, headers: dict, body: str | None) -> str:
        if _CREDENTIAL_HEADERS & {name.lower() for name in headers}:
            return "login_attempt"
        parts = urlsplit(url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        # The Host header names our own proxy; the send replaces it.
        sent = [(name, value) for name, value in headers.items() if name.lower() != "host"]
        if policy.listed_wire_denial(f"{parts.scheme}://{parts.netloc}", target, sent):
            return "listed_login"
        # A scanner's address is a guess: its words are read as discovery reads its own list.
        for asked in (target, *request_meaning.rewrite_targets(headers)):
            if destructive_urls.withheld(asked, allow_actions=allow_actions, guessed=True) is not None:
                return "state_changing"
        if entry.request_rule is not None and (why := entry.request_rule(contract.ToolRequest(
                method, url, tuple(sent), body or "", given[0] if given else url))):
            return why
        if request_meaning.writes(request_meaning.asked_methods(method, url, headers, body)):
            if writes[0] >= entry.max_writes:
                return "write_not_declared"
            writes[0] += 1
        return ""
    return why_not


def pinned_image(entry: ToolEntry, image: str) -> tuple[str | None, str]:
    """The local image's ID to run (never pulled), or None and why."""
    from harness import ffuf_runner
    usable, reason = tool_runner.available()
    if not usable:
        return None, reason
    pinned, reason = ffuf_runner.pin_image(image or entry.image)
    if pinned is not None:
        tool_runner_sandbox.remember_image(pinned, entry.name)
    return pinned, reason


def _stop_reason(way, receipt: dict) -> str:
    """Why the run stopped the tool, or "": another address first, then its limits."""
    foreign = (receipt.get("egress_proxy") or {}).get("foreign") or way.foreign
    if foreign:
        return "it asked for an address outside the scope: " + ", ".join(foreign)
    return way.stop_reason


async def _launch(entry: ToolEntry, image: str, way, url: str, run, *, seconds: int, tunnel: bool,
                  receipt: dict) -> tuple[int, str, str]:
    """Start the container and wait for it; the seam a test replaces."""
    alias = tool_runner._HOST_ALIAS
    if tunnel:
        egress = tool_runner.EgressPolicy(allowed_hosts=(way.host,), always_proxied=True,
                                          destinations=((way.host, way.target_port),),
                                          chain=(alias, way.port))
    else:
        egress = tool_runner.EgressPolicy(allowed_hosts=(alias,), always_proxied=True,
                                          destinations=((alias, way.port),))
    broker = tool_runner.ToolBroker(
        image=image, timeout=float(seconds), max_output=entry.max_output, egress=egress, enforce_egress=True,
        require_digest=True, category=entry.category,
        phase="exploitation" if entry.max_writes else "scanning")
    return await tool_runner.call_cancellable(
        broker.run, entry.arguments(url, seconds), receipt=receipt, target_url=way_target(way),
        cancel=lambda: run.cancel.cancelled or way.stop_requested)


def way_target(way) -> str:
    """The target address the engagement terms are asked about (never the proxy's own)."""
    return way.url if isinstance(way, ToolTunnel) else way.target_origin + "/"


async def run_tool(entry: ToolEntry, run, base_url: str, *, image: str = "", max_requests: int,
                   max_seconds: int, max_leads: int, addresses: tuple[str, ...] = (),
                   allow_actions: bool = False) -> ToolReport:
    """Run `entry` against `base_url`'s origin and read its report."""
    parts = urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}".lower()
    report = ToolReport(entry.name, image=image or entry.image)
    tunnel = entry.route == contract.TLS
    if tunnel and parts.scheme != "https":
        report.reason = "the target is not https"
        return report
    targets = [a for a in addresses if a.lower().startswith(origin + "/")] if entry.per_input else [origin + "/"]
    if not targets:
        report.reason = "no captured address has a parameter"
        return report
    if not run.gate.config.active_enabled:
        report.reason = "validators.active_enabled is off; nothing was sent"
        return report
    refused = run.target_policy.denial_reason(origin + "/")
    if refused or not run.scope.in_scope(origin + "/"):
        report.reason = refused or "the target is out of scope"
        return report
    pinned, reason = pinned_image(entry, image)
    if pinned is None:
        report.reason = reason
        return report
    way: ToolProxy | ToolTunnel
    given = [""]
    if tunnel:
        way = ToolTunnel(run, origin + "/", capability=capability_of(entry), max_connections=max_requests)
    else:
        way = ToolProxy(run, origin, capability=capability_of(entry), max_forwarded=max_requests, cap_stops=True,
                        case_ref=capability_of(entry) if entry.max_writes else "",
                        judge=judge(run, entry, allow_actions=allow_actions, given=given))
    seconds = max(30, max_seconds // len(targets))
    async with way:
        with traffic_marker.bound(traffic_marker.of(run)):
            for target in targets:
                given[0] = target
                shown = target if tunnel else tool_runner.localhost_url(
                    way.url_for(target))    # type: ignore[union-attr]
                if not await _one_target(entry, pinned, way, shown, run, report, origin=origin, seconds=seconds,
                                         tunnel=tunnel, max_leads=max_leads):
                    break
    report.requests, report.refused = way.forwarded, dict(way.refused)
    return report


def _nothing_sent(refused: dict[str, int], code: int | None) -> str:
    if not refused:
        return f"it sent nothing (exit code {code})"
    return f"it sent nothing: {sum(refused.values())} requests refused ({', '.join(sorted(refused))})"


async def _one_target(entry, pinned, way, shown, run, report, *, origin, seconds, tunnel, max_leads) -> bool:
    """One launch; whether the tool may go on with its next address."""
    receipt: dict = {}
    text, ended, code = "", "", None
    try:
        code, text, _err = await _launch(entry, pinned, way, shown, run, seconds=seconds, tunnel=tunnel,
                                          receipt=receipt)
    except tool_runner.ToolCleanupFailed:
        raise       # a container that may still run is no ordinary failure
    except subprocess.TimeoutExpired as exc:
        ended = f"its {seconds} seconds were over"
        text = exc.output if isinstance(exc.output, str) else ""
    except tool_runner.ToolRunCancelled as exc:
        ended = "the run stopped it"
        text = getattr(getattr(exc, "result", None), "stdout", "") or ""
    except Exception as exc:  # boundary: the tool did not run; its report says why
        report.status, report.reason = "not_run", f"not launched ({type(exc).__name__}): {str(exc)[:300]}"
        return False
    foreign = (receipt.get("egress_proxy") or {}).get("foreign") or way.foreign
    report.out_of_scope.extend(x for x in foreign if x not in report.out_of_scope)
    ended = _stop_reason(way, receipt) or ended
    report.status, report.reason = ("stopped", ended) if ended else ("ran", report.reason)
    if receipt.get("stdout_dropped"):
        report.status, report.reason = "unreadable", "the report is over the size limit; no lead was taken from it"
        return False
    try:
        contract.take_leads(entry.name, entry.reader(text) if text.strip() else (),
                            seen_origins=("{0.scheme}://{0.netloc}".format(urlsplit(shown)),), asked=shown,
                            target_origin=origin, limit=max_leads, report=report)
    except contract.ReportUnreadable as exc:
        if not ended:
            report.status, report.reason = "unreadable", str(exc)
    if not ended and not way.forwarded:
        report.status, report.reason = "not_run", _nothing_sent(way.refused, code)
    return not way.stop_requested and not report.out_of_scope
