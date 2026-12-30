"""traffic_marker_check.py -- the run-start check of the traffic marker.

A run refuses to start when its marker is on but unusable (traffic_marker.problems),
or when a send path does not carry it: `self_check` drives each path (TargetTransport
and the raw/h2 wire send over a fake transport, the ffuf and sqlmap argv builders,
the egress proxy's request rewrite) with a probe run, and the sends made without a
run (GatedAsyncClient with no RunContext over a stub client, ffuf's and sqlmap's
argv with no run) with traffic_marker.outside_run()'s marker, and names every path
whose output lacks its marker. Nothing leaves the process. Turning the marker off is
allowed and logged.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import logging
import threading
import types
from typing import Any

from harness import traffic_marker

log = logging.getLogger("harness.traffic_marker")
_PROBE_HOST = "marker-self-check.test"


def _carries(headers, marker: traffic_marker.Marker) -> bool:
    pairs = headers.items() if isinstance(headers, dict) else headers
    return any(str(k).lower() == marker.header.lower() and v == marker.value for k, v in pairs)


class _StubClient:
    """The probe run's client: records what the transport hands it, answers 200. A
    plain object, so no patch of httpx in the process can redirect the probe."""

    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def request(self, method, url, *, headers=None, content=None, **_kw):
        self.sent.append(dict(headers or {}))
        return types.SimpleNamespace(status_code=200, headers={}, text="ok", content=b"ok")

    @contextlib.asynccontextmanager
    async def stream(self, method, url, *, headers=None, content=None):
        """The same for a send that reads its answer piece by piece (event_streams)."""
        answer = await self.request(method, url, headers=headers, content=content)

        async def aread() -> bytes:
            return answer.content
        answer.aread = aread
        yield answer

    async def aclose(self) -> None:
        return None


async def _check_transport(marker_config: dict) -> list[str]:
    """TargetTransport and the raw/h2 wire send, each over a fake transport."""
    from harness import wire_raw
    from harness.run_context import RunContext
    client = _StubClient()
    ctx = RunContext.create(run_id=traffic_marker.PROBE_RUN_ID, allowed_hosts=[_PROBE_HOST],
                            config={"traffic_marker": marker_config}, max_requests=4)
    ctx.pacing_exempt = True
    ctx._default_client = client  # type: ignore[assignment]
    seen = client.sent
    marker = traffic_marker.of(ctx)
    failing = []
    try:
        url = f"http://{_PROBE_HOST}/"
        outcome = await ctx.target_transport().send("GET", url, capability="traffic_marker_check",
                                                    headers={marker.header: "spoofed"})
        if outcome.outcome != "ok" or not seen or not _carries(seen[-1], marker):
            failing.append("target_transport")
        send = wire_raw._sends(ctx, [wire_raw.WireRequest("GET", url)],
                               capability="traffic_marker_check", session_ref=None, case_ref="")[0]
        wire_raw._admit(send)
        if not _carries(send.headers, marker):
            failing.append("wire_raw")
    finally:
        await ctx.aclose()
    return failing


def _check_tools(marker: traffic_marker.Marker) -> list[str]:
    from harness import egress_proxy, ffuf_runner
    from harness.models import HttpExchange
    from harness.validators import sqlmap
    failing = []
    url = f"http://{_PROBE_HOST}/item?id=1"
    args = ffuf_runner.build_args(url, marker=marker)
    if f"{marker.header}: {marker.value}" not in args:
        failing.append("ffuf_argv")
    with traffic_marker.bound(marker):
        cmd, _ = sqlmap.SqlmapValidator()._request_step_command(
            HttpExchange(url=url, method="GET"), None, sqlmap._LaunchLimits(False, "", 0, ""))
    if f"{marker.header}: {marker.value}" not in cmd:
        failing.append("sqlmap_argv")
    head = f"GET {url} HTTP/1.1\r\nHost: {_PROBE_HOST}\r\n\r\n".encode("latin-1")
    upstream = egress_proxy.parse_request_head(head, marker=marker.pair())[3].decode("latin-1")
    if f"\r\n{marker.header}: {marker.value}\r\n" not in upstream:
        failing.append("egress_proxy")
    return failing


async def _check_outside_run() -> list[str]:
    """The sends made without a run -- GatedAsyncClient with no RunContext (over a
    stub client), ffuf's launch argv and sqlmap's command with no run -- each carry
    traffic_marker.outside_run()'s marker. Run where no marker is bound."""
    from harness import ffuf_runner, safety_gate
    from harness.models import HttpExchange
    from harness.validators import sqlmap
    expected = traffic_marker.outside_run()
    if not expected.enabled:
        return []
    failing = []
    url = f"http://{_PROBE_HOST}/item?id=1"
    gate = safety_gate.SafetyGate(safety_gate.SafetyGateConfig(allowed_hosts=frozenset({_PROBE_HOST})))
    gated = safety_gate.GatedAsyncClient(gate, "traffic_marker_check")
    await gated._client.aclose()
    stub = _StubClient()
    gated._client = stub  # type: ignore[assignment]
    await gated.request("GET", url, headers={expected.header.lower(): "spoofed"})
    if not stub.sent or not _carries(stub.sent[-1], expected) or _named(stub.sent[-1], expected) != 1:
        failing.append("gated_client_no_run")
    if f"{expected.header}: {expected.value}" not in ffuf_runner.launch_args(url):
        failing.append("ffuf_no_run")
    cmd, _ = sqlmap.SqlmapValidator()._request_step_command(
        HttpExchange(url=url, method="GET"), None, sqlmap._LaunchLimits(False, "", 0, ""))
    if f"{expected.header}: {expected.value}" not in cmd:
        failing.append("sqlmap_no_run")
    return failing


def _named(headers: dict, marker: traffic_marker.Marker) -> int:
    return sum(1 for k in headers if str(k).lower() == marker.header.lower())


_CHECKED: dict[tuple, list[str]] = {}
_CHECK_LOCK = threading.Lock()


def self_check(config: Any) -> list[str]:
    """The send paths that fail to carry the configured marker (empty: all carry it).
    Each path is driven with a probe run over a fake transport; nothing is sent.
    The result is kept per marker setting for the life of the process."""
    s = traffic_marker.settings(config)
    key = (s.enabled, s.header, s.value)
    with _CHECK_LOCK:
        if key in _CHECKED:
            return list(_CHECKED[key])
    marker_config = {"enabled": s.enabled, "header": s.header, "value": s.value}
    marker = traffic_marker.build({"traffic_marker": marker_config}, traffic_marker.PROBE_RUN_ID)
    failing: list[str] = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            failing += pool.submit(asyncio.run, _check_transport(marker_config)).result()
    except Exception as exc:  # boundary: a crashing check is a failing path, named
        failing.append(f"target_transport ({type(exc).__name__}: {exc})")
    try:
        failing += _check_tools(marker)
    except Exception as exc:  # boundary: a crashing check is a failing path, named
        failing.append(f"tool_argv ({type(exc).__name__}: {exc})")
    try:
        # A pool thread starts with an empty context: no run's marker is bound there.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            failing += pool.submit(asyncio.run, _check_outside_run()).result()
    except Exception as exc:  # boundary: a crashing check is a failing path, named
        failing.append(f"outside_run ({type(exc).__name__}: {exc})")
    with _CHECK_LOCK:
        _CHECKED[key] = list(failing)
    return failing


def check_run_start(config: Any) -> dict:
    """Refuse a run whose marker is on but unusable, or whose send paths do not carry
    it (TrafficMarkerRefused names the problem or the failing path). A disabled
    marker is logged. Returns the marker settings in use (Marker.describe form)."""
    found = traffic_marker.problems(config)
    if found:
        log.warning("run refused: %s", "; ".join(found))
        raise traffic_marker.TrafficMarkerRefused("; ".join(found))
    s = traffic_marker.settings(config)
    if not s.enabled:
        log.warning("traffic marker is OFF (traffic_marker.enabled: false): this run's "
                    "requests carry no marker header")
        return traffic_marker.Marker(False, "", "", s.value).describe()
    failing = self_check(config)
    if failing:
        reason = "traffic marker self-check failed; these send paths do not carry it: " + \
                 ", ".join(failing)
        log.warning("run refused: %s", reason)
        raise traffic_marker.TrafficMarkerRefused(reason)
    return {"enabled": True, "header": s.header.strip(), "value_template": s.value}
