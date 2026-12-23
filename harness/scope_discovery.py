"""
Autonomous scope-discovery MVP.

Deliberately the smallest real slice of this project's largest known
architectural gap (see REVIEW.md's #3/#8 and HANDOVER.md's "the harness has
no autonomous action capability" note): every real exploit tested against
this harness has been manually crafted and sent by a human -- nothing in
the pipeline reacts to "this exchange just proved a privilege escalation"
by looking any further.

This is GET-only by design (SAFE tier per safety_gate.py's own
classification -- see that module's classify()), so it never needs
allow_mutating_replay authorization. It is opt-in via
autonomous_discovery.enabled (config.yaml), off by default, the same
pattern already established for validators.active_enabled/
allow_mutating_replay.

Explicitly NOT a general-purpose crawler -- that's recon_validator.py's
job, already built, already real (it does genuine recursive multi-request
crawling, just triggered by an agent's own "recon"-classified finding, not
by a scope-change signal). This module checks a short, fixed, curated list
of commonly-interesting paths with the SAME credentials a just-proven
privilege escalation used, nothing more.

Deliberately a top-level module, not under validators/: Validator
subclasses (validators/base.py) are dispatched by matching an INDIVIDUAL
finding's vulnerability_class -- that shape doesn't fit "did ANY finding
on this whole exchange indicate a scope change," which needs to look
across all of an exchange's findings at once.
"""
from __future__ import annotations
import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from harness.categories import canonicalize
from harness.models import Finding, HttpExchange
from harness.scope_lock import scope_matches

log = logging.getLogger("harness.scope_discovery")

def is_host_allowed(url: str, allowed_hosts: list[str], *, active_mode: bool = False) -> bool:
    """Decide whether `url`'s host is within the configured engagement scope.

    Uses the conservative intersection shared by transport and gate: exact
    hosts/literal addresses only. Extended forms remain parseable but grant no
    caller authority. See docs/SCOPE_POLICY.md for migration and limitations.

    Empty `allowed_hosts` means "no application-level scope configured". In
    PASSIVE mode that fails open (historical behavior -- passive analysis sends
    nothing), but in ACTIVE mode (`active_mode=True`) it fails CLOSED:
    dispatching live probes against an undeclared scope is precisely what must
    never happen by default. Passive callers omit `active_mode`, so their
    behavior is unchanged.
    """
    return scope_matches(url, allowed_hosts, allow_unset=not active_mode)


def _should_trigger(findings: list[Finding], trigger_categories: list[str]) -> bool:
    trigger_set = set(trigger_categories)
    for f in findings:
        if not f.confirmed:
            continue
        category = canonicalize(f.vulnerability_class)
        if category in trigger_set:
            return True
    return False


async def discover_from_scope_change(
    exchange: HttpExchange,
    findings: list[Finding],
    config: dict,
    allowed_hosts: list[str],
    run_context=None,
) -> list[HttpExchange]:
    """
    Given the exchange just analyzed and the findings it produced, decide
    whether a real, confirmed privilege escalation happened, and if so,
    probe a short list of commonly-interesting paths on the SAME host
    using the SAME credentials (copied verbatim from the triggering
    exchange's own Authorization/Cookie headers -- no new identity/session
    data model needed; confirmed this session that HttpExchange/Finding
    have no identity linkage today, and the credentials that produced the
    escalation are already sitting right there in exchange.request_headers).

    Returns a list of new HttpExchange objects built from real responses,
    ready to be fed back through orchestrator.analyze(). Never raises for
    an individual candidate's failure (connection refused, timeout, 404 --
    a candidate path not existing on this particular target is the normal
    case, not an error); only construction-level misconfiguration (a
    missing config section) is allowed to surface as an exception.
    """
    gate = _discovery_gate(config, findings)
    if gate is None:
        return []
    discovery_cfg, target_policy = gate
    candidate_paths = discovery_cfg.candidate_paths
    max_requests = discovery_cfg.max_new_requests_per_trigger

    parsed = urlparse(exchange.url)
    probe = _DiscoveryProbe(
        base=f"{parsed.scheme}://{parsed.netloc}",
        netloc=parsed.netloc,
        source_url=exchange.url,
        carried_headers={
            k: v for k, v in exchange.request_headers.items()
            if k.lower() in ("authorization", "cookie")
        },
        allowed_hosts=allowed_hosts,
        target_policy=target_policy,
        run_context=run_context,
    )

    discovered: list[HttpExchange] = []
    # No raw client. Without a run the probes send through a standalone one
    # (transport_for): scope, budget and the connect-time pin apply, and an empty
    # scope admits no host.
    _owned = None
    if run_context is None:
        from harness.run_context import transport_for
        probe.transport, _owned = transport_for(None, allowed_hosts=allowed_hosts or [],
                                                active_mode=True, timeout=10.0)
    try:
        for path in candidate_paths[:max_requests]:
            found = await _probe_path(probe, path)
            if found is not None:
                discovered.append(found)
    finally:
        if _owned is not None:
            await _owned.aclose()

    if discovered:
        log.info(
            "scope_discovery: triggered by %s, probed %d candidate path(s), got %d real response(s)",
            exchange.url, min(len(candidate_paths), max_requests), len(discovered),
        )
    return discovered


@dataclass
class _DiscoveryProbe:
    """One trigger's probe run: where it sends, with which credentials, under which policy."""
    base: str
    netloc: str
    source_url: str
    carried_headers: dict[str, str]
    allowed_hosts: list[str]
    target_policy: Any
    run_context: Any
    transport: Any = None


def _discovery_gate(config: dict, findings: list[Finding]) -> tuple[Any, Any] | None:
    """(discovery settings, target policy) when this exchange triggers discovery, else None."""
    from harness import config_model
    from harness.target_request_policy import TargetRequestPolicy
    settings = config_model.settings_from(config)  # a dict is parsed strictly
    discovery_cfg = settings.autonomous_discovery
    target_policy = TargetRequestPolicy.from_config(settings)
    if target_policy.captured_only:
        return None
    if not discovery_cfg.enabled:
        return None
    if not _should_trigger(findings, discovery_cfg.trigger_categories):
        return None
    return discovery_cfg, target_policy


async def _probe_path(probe: _DiscoveryProbe, path: str) -> HttpExchange | None:
    """GET one candidate path with the carried credentials; the exchange, or None when
    the path is out of scope, denied, unreachable or not answered."""
    candidate_url = probe.base + path
    if not is_host_allowed(candidate_url, probe.allowed_hosts):
        log.warning(
            "scope_discovery: skipping %s -- outside server.allowed_hosts scope", candidate_url
        )
        return None
    if probe.target_policy.denial_reason(candidate_url):
        return None
    try:
        outcome = await _send_probe(probe, candidate_url)
    except httpx.HTTPError as e:
        log.debug("scope_discovery: %s unreachable (%s) -- normal, not an error", candidate_url, e)
        return None
    if not outcome.ok:
        return None
    return HttpExchange(
        url=candidate_url,
        method="GET",
        request_headers={"Host": probe.netloc, **probe.carried_headers},
        request_body="",
        response_status=outcome.status,
        response_headers=dict(outcome.headers or {}),
        response_body=outcome.body or "",
        analyst_note=f"Autonomous discovery, triggered by a confirmed finding on {probe.source_url}",
    )


async def _send_probe(probe: _DiscoveryProbe, candidate_url: str) -> Any:
    """Send the GET through the run's executor, or else the standalone transport."""
    run_context = probe.run_context
    if run_context is not None:
        from harness.run_context import TypedRequest
        session_ref, request_headers = run_context.sessions.bind_headers(probe.carried_headers)
        return await run_context.executor().execute(
            TypedRequest("GET", candidate_url, headers=request_headers),
            capability="scope_discovery", session_ref=session_ref)
    from harness import global_throttle
    await global_throttle.acquire()
    return await probe.transport.send_creds("GET", candidate_url,
                                            capability="scope_discovery",
                                            headers=probe.carried_headers, max_redirects=0)
