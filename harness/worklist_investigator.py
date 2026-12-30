"""
Worklist investigator -- Milestone B: per-node multi-step investigation.

Pass 1 fired every agent at every captured request, once each, and gave up when
one shot found nothing. This drives the ITERATIVE agent instead, TOP-DOWN off the
harness's own prioritised worklist (engagement_builder): take the highest-value
node, derive a hypothesis from what the access matrix already knows about it, and
give it a bounded send->observe->adapt investigation -- N steps, stop on confirm
or budget -- rather than a single guess. Findings fold back into the graph, so a
node that's been investigated changes status and sinks in the ranking: the harness
does not re-test what it has already worked.

This is the loop the earlier sessions described ("an agent with a number of
interactions / reasoning steps") wired to coverage + prioritisation: what to test
is chosen by the graph, how hard to test it is the per-node step budget.

`probe_fn` is the investigation seam -- in production it is
orchestrator.run_active_probe (the iterative agent + pivot integration); tests
inject a stub. No LLM or network logic lives here, only the derive -> drive ->
integrate loop.
"""
from __future__ import annotations

import dataclasses
import json
import hashlib
import logging
import re
import time
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from harness import iterative_workers
from harness.models import HttpExchange
from harness.run_steering import SKIP_LEFT_OUT
from harness.safety_gate import SafetyGateBlocked


def captured_nodes(node, base_url, roles, include_probes=False):
    """Yield each observed shape under its own matching supplied identity.

    Access-matrix probe variants (E5b) are replay templates for the coverage
    drive; the worklist investigates full captures, so they are left out unless
    `include_probes`. A variant the coverage drive substituted from another
    identity's capture (engagement.substituted_variant) carries the
    replaying identity's key, so it is yielded under that identity."""
    from harness.engagement import ACCESS_MATRIX_SOURCE, capture_identity_key
    from harness.scope_lock import parse_scope_url
    variants = [v for v in node.get("capture_variants") or []
                if include_probes or v.get("source") != ACCESS_MATRIX_SOURCE]
    if not variants:
        yield node
        return
    origin = parse_scope_url(base_url)
    for variant in variants:
        target = parse_scope_url(variant.get("url", ""))
        if target is None or origin is None or target.origin != origin.origin:
            yield dict(node, capture_error="scope_rejected")
            continue
        matches = [r for r in roles if capture_identity_key(r.headers) == variant.get("identity_key")]
        if not matches:
            yield dict(node, capture_error="missing_principal")
            continue
        template = _read_built_over_guess(variant["template"], node.get("template"))
        for role in matches:
            yield dict(node, template=template, capture=variant,
                       probe_session=role, reachable_roles=[role.role])


def _read_built_over_guess(captured: dict, endpoint_template: dict | None) -> dict:
    """A capture whose body is the crawler's guess replays the endpoint's
    read-built body (engagement._read_built_writes) when both name the same object;
    a captured body, or another object's capture, keeps its own."""
    from harness.engagement import _body_quality, template_body_is_read_built
    if (not template_body_is_read_built(endpoint_template) or _body_quality(captured) != 1
            or list((captured or {}).get("path_ids") or [])
            != list(endpoint_template.get("path_ids") or [])):
        return captured
    return dict(captured, **{k: endpoint_template[k] for k in
                             ("body", "content_type", "body_source", "read_from")})


def node_key(node) -> str:
    """A worklist node's identity across runs (E7): method, normalized route, the
    capture it replays (engagement.stable_capture_id) and its principal. None of them
    depends on a credential value: a resumed run whose roles logged in again (new
    tokens) gives a finished node the same key (r9: the identity key and capture id
    were in the key, so every finished authenticated node ran again). The principal
    stands for the identity: captured_nodes pairs a capture only with the role whose
    credentials sent it."""
    from harness.engagement import stable_capture_id
    capture = node.get("capture") or {}
    principal = getattr(node.get("probe_session"), "principal_id", None)
    return "|".join([str(node.get("method") or "GET").upper(), str(node.get("path") or ""),
                     stable_capture_id(capture) if capture else "",
                     str(principal() if callable(principal) else "")])


def _sha256(text) -> str:
    return hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest()


def _capture_fingerprint(node):
    """What makes one replayed capture the same investigation as another: the
    route and method, the identity (credentials AND principal), the whole request
    (query, object ids, content type, body) and the response it drew (status,
    body hash). Response HEADERS are left out on purpose: a Date or ETag header is
    the whole difference between most repeated captures of one request. None for
    a node with no capture of its own, which is never a duplicate."""
    capture = node.get("capture")
    if not capture:
        return None
    template = capture.get("template") or {}
    principal = getattr(node.get("probe_session"), "principal_id", None)
    return (str(node.get("method") or "GET").upper(), node.get("path"),
            capture.get("identity_key"), principal() if callable(principal) else None,
            template.get("query") or "", tuple(template.get("path_ids") or ()),
            template.get("object_id"), template.get("content_type") or "",
            _sha256(template.get("body")), capture.get("response_status"),
            capture.get("response_body_sha256") or _sha256(capture.get("response_body")))


def _without_duplicate_captures(nodes, duplicates: list):
    """Pass each node through once per distinct capture; a node whose capture is
    identical to an earlier one is recorded in `duplicates` (with the capture that
    covers it) instead of being investigated again."""
    first_seen: dict = {}
    for node in nodes:
        fingerprint = _capture_fingerprint(node)
        if fingerprint is not None:
            if fingerprint in first_seen:
                principal = getattr(node.get("probe_session"), "principal_id", None)
                duplicates.append({"path": node.get("path"),
                                   "method": node.get("method", "GET"),
                                   "principal": principal() if callable(principal) else None,
                                   "capture_id": node["capture"].get("capture_id"),
                                   "covered_by": first_seen[fingerprint]})
                continue
            first_seen[fingerprint] = node["capture"].get("capture_id")
        yield node


def capture_problem(node):
    if node.get("capture_error"):
        return node["capture_error"]
    if node.get("method", "GET").upper() not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
        return "unsupported_method"
    if node.get("capture") and node.get("method", "GET").upper() in {"POST", "PUT", "PATCH"}:
        if not (node.get("template") or {}).get("body"):
            return "missing_body"
    return None

log = logging.getLogger("harness.worklist_investigator")

# Trust order so the driver probes from the LOWEST-privilege identity that can
# reach a node -- proving a bug from a weak role is the stronger result.
_TRUST = {"anonymous": 0, "user": 1, "agent": 2, "service": 2, "manager": 3, "admin": 4}


def _trust(role: str) -> int:
    return _TRUST.get((role or "").lower(), 1)


def _query_names(template: dict) -> list[str]:
    """The distinct query parameter names of a captured template, in order."""
    names: list[str] = []
    for name, _ in parse_qsl(str(template.get("query") or ""), keep_blank_values=True):
        if name and name not in names:
            names.append(name)
    return names


def _has_request_parameters(node: dict) -> bool:
    """Whether the node's captured request carries query, form or JSON parameters."""
    template = node.get("template") or {}
    if _query_names(template):
        return True
    body = str(template.get("body") or "").strip()
    if not body:
        return False
    try:
        return bool(json.loads(body))
    except ValueError:
        return any(k for k, _ in parse_qsl(body, keep_blank_values=True))


def _source_probe(node: dict, method: str, path: str) -> list[tuple[str, str]]:
    """The probe of an input that the application's source shows in a dangerous call (source_stage)."""
    leads = [lead for lead in node.get("source_leads") or [] if lead.get("class") in _SOURCE_INJECTION][:3]
    shown = "; ".join(f"{lead['input'] or 'an input'} ({lead['in']}) reaches {lead['reaches']}" for lead in leads)
    return [("injection", f"In the source of {method} {path}, {shown}. Test that input first, keeping the other captured values.")] if leads else []


def _derive_probe(node: dict) -> list[tuple[str, str]]:
    """Map a worklist node to its (specialty, hypothesis) probes, most important
    first; empty to skip a node with no actionable signal. The signal is what the
    access matrix already established -- object-scoping, an unconfirmed IDOR
    candidate, or a low-trust role reaching a privileged-looking path -- or the
    captured request's own inputs (a write body, query parameters), so the
    hypothesis is grounded, not a blind guess.

    The first probe is the one earlier versions returned alone. A node whose
    captured request carries query parameters (a GET included) also gets an
    injection probe on them -- r5's GET-query nodes got none -- merged into the
    body-injection probe when that is the first one already."""
    method, path = node.get("method", "GET"), node.get("path", "/")
    reach = node.get("reachable_roles", []) or []
    reasons = node.get("reasons", []) or []
    findings = node.get("findings", []) or []
    has_idor = any((f.get("vulnerability_class") or "").lower().startswith(("idor", "insecure direct"))
                   or "object" in (f.get("vulnerability_class") or "").lower() for f in findings)
    low_trust_priv = any("privileged-looking" in r and "reach" in r for r in reasons) or \
        any("authz gap" in r.lower() for r in reasons)
    template = node.get("template") or {}
    query_names = _query_names(template)
    query_text = (f"Test its query parameters ({', '.join(query_names)}) one at a time for "
                  f"injection (SQL, NoSQL, command, template) and missing input validation, "
                  f"keeping the other captured values.")

    probes: list[tuple[str, str]] = []
    probes.extend(from_source := _source_probe(node, method, path))
    if node.get("object_scoped") or has_idor:
        probes.append(("idor", (
            f"Object-scoped endpoint {method} {path} is reachable by {', '.join(reach) or 'unknown roles'}. "
            f"Enumerate the object id to reach another identity's object and confirm broken "
            f"object-level authorization (IDOR/BOLA).")))
    elif low_trust_priv:
        probes.append(("auth", (
            f"{method} {path} is a privileged-looking endpoint reachable by a low-trust role "
            f"({', '.join(reach) or 'unknown'}). Probe for broken function-level authorization / auth bypass.")))
    elif method.upper() in _WRITE_METHODS and (template.get("body") or "").strip():
        from harness.models import body_is_placeholder
        if body_is_placeholder(template.get("body") or ""):
            # r7: the crawler's guessed body is not the endpoint's input list.
            hypothesis = (
                f"{method} {path} accepts a request body, but its fields are unknown: the "
                f"captured body is a placeholder the crawler guessed, so its keys are not "
                f"known parameters. Establish which fields the endpoint reads (error "
                f"messages, echoed fields) before testing any of them for injection (SQL, "
                f"NoSQL, command, template) or missing input validation.")
        else:
            hypothesis = (
                f"{method} {path} accepts a request body ({template.get('content_type') or 'unknown type'}). "
                f"Test its body parameters one at a time for injection (SQL, NoSQL, command, "
                f"template) and missing input validation, keeping the captured body's shape.")
        if query_names:
            hypothesis += " " + query_text
        return [*probes, ("injection", hypothesis)]
    if query_names and not from_source:
        probes.append(("injection", f"{method} {path} takes query parameters. " + query_text))
    return probes


# Classes of a source path (source_map.rules) that the injection specialty tests.
_SOURCE_INJECTION = frozenset({"sqli", "command_injection", "ssti", "path_traversal", "code_eval", "xss", "ssrf"})
_WRITE_METHODS = ("POST", "PUT", "PATCH")


def _with_probe_template(node: dict) -> dict:
    """A write node with no captured template takes the request shape of its
    own access-matrix probe (E5b): the body role_crawl already sent to it from
    the SPA's call shape. Those probes are kept only as variants, so a write
    endpoint that answered 4xx to the probe had no template, warranted no leg
    and was skipped. Nothing new is sent here; replaying the body later still
    goes through the safety gate's mutating ceilings."""
    if node.get("template") or (node.get("method") or "GET").upper() not in _WRITE_METHODS:
        return node
    from harness.engagement import ACCESS_MATRIX_SOURCE
    for variant in node.get("capture_variants") or []:
        template = variant.get("template") or {}
        if variant.get("source") == ACCESS_MATRIX_SOURCE and (template.get("body") or "").strip():
            return dict(node, template=template, template_source=ACCESS_MATRIX_SOURCE)
    return node


# Keywords a derived specialty's confirmation would carry, so the skip check can tell whether
# THIS node's derived check is already proven (skip only the agent re-probe) versus
# the endpoint merely holding some OTHER confirmed class.
_SPECIALTY_KEYWORDS = {
    "idor": ("idor", "insecure direct", "object-level", "object level", "bola",
             "broken access", "access_control", "access control"),
    "auth": ("auth", "bfla", "function-level", "function level", "privilege",
             "missing authorization", "missing_authorization"),
    "injection": ("injection", "sqli", "sql", "nosql", "command", "ssti", "template"),
}


def _derived_class_confirmed(node: dict, specialty: str) -> bool:
    """True iff the node already has a CONFIRMED finding of the derived specialty's
    class -- so we skip only the redundant agent re-probe for that class, not
    all further work on the endpoint."""
    kws = _SPECIALTY_KEYWORDS.get(specialty, (specialty,))
    for f in node.get("findings") or []:
        if f.get("confirmed"):
            cls = (f.get("vulnerability_class") or "").lower()
            if any(k in cls for k in kws):
                return True
    return False


def _parent_template_object_id(state, node: dict) -> str | None:
    """A concrete, real object id borrowed from a PARENT object-scoped route's
    own captured template, for a NESTED child route (e.g.
    /api/tickets/{id}/comments derived from /api/tickets/{id}) that has no
    template -- hence no real id -- of its own.

    Without this, a nested route with no capture of its own falls back to the
    generic id_fill ("1"), which may not correspond to ANY real object for
    ANY identity -- cross-identity replay against a nonexistent object is
    indistinguishable from "properly denied" (a 404, not a 200), so the leg
    can never confirm. The object a SIBLING route (the same {id}, one path
    segment shorter) was captured against DOES exist, so replaying the nested
    route with THAT id gives cross-identity confirmation something real to
    compare (2026-09-17 coverage-recovery plan, Step 3).

    Walks the path's `{id}` occurrences from the LAST toward the first, so a
    doubly-nested route (/a/{id}/b/{id}/c) still tries its immediate parent
    first. Returns None when the node already has its own object id, or no
    ancestor route with one is known -- callers keep their own id_fill."""
    tmpl = node.get("template") or {}
    if tmpl.get("object_id"):
        return None
    path = node.get("path") or "/"
    method = (node.get("method") or "GET").upper()
    segments = path.split("/")
    id_positions = [i for i, s in enumerate(segments) if s == "{id}"]
    for cut in reversed(id_positions):
        parent_path = "/".join(segments[:cut + 1]) or "/"
        if parent_path == path:
            continue  # not actually a proper ancestor
        parent = state.endpoints.get(f"{method} {parent_path}") if state else None
        if parent is not None and parent.template and parent.template.get("object_id"):
            return parent.template["object_id"]
    return None


def _fill_path_ids(path: str, template: dict | None, id_val: str) -> str:
    """Fill the `{id}` slots of a node path.

    A captured template records every path id in order (`path_ids`), so each slot
    gets ITS OWN captured value: /accounts/{id}/orders/{id} replays as
    /accounts/17/orders/42, not /accounts/42/orders/42. Without a recorded list
    that matches the slot count -- a template stored before `path_ids` existed,
    or no template at all -- every slot takes `id_val`, as before."""
    ids = (template or {}).get("path_ids") or []
    if ids and len(ids) == path.count("{id}"):
        values = iter(str(i) for i in ids)
        return re.sub(r"\{id\}", lambda _m: next(values), path)
    return path.replace("{id}", id_val)


def _seed_exchange(base_url: str, node: dict, headers: dict, id_fill: str,
                   template: dict | None = None) -> HttpExchange:
    """Build the probe exchange for a node. When a captured request TEMPLATE exists, replay its real body, query and content-type, and fill `{id}` with the
    OBSERVED object id rather than "1" -- overlaying the probe identity's own auth
    headers so we test AS that identity but with the captured request's real shape.
    With no template it fabricates as before (empty body, id_fill, no query)."""
    template = template or node.get("template") or None
    id_val = (template.get("object_id") if template and template.get("object_id") else id_fill)
    body = (template.get("body", "") if template else "") or ""
    query = (template.get("query", "") if template else "") or ""
    ctype = (template.get("content_type", "") if template else "") or ""

    path = _fill_path_ids(node.get("path", "/"), template, id_val)
    url = base_url.rstrip("/") + path
    if query and "?" not in url:
        url = f"{url}?{query}"

    # Identity headers win (we probe AS the probe identity); the captured
    # Content-Type is carried over when the identity didn't set one -- it is what a
    # shape leg (xxe/form/upload) needs. Other captured headers are NOT replayed
    # (they may carry the captor's own session -- an identity/scope concern).
    merged = dict(headers or {})
    if ctype and not any((k or "").lower() == "content-type" for k in merged):
        merged["Content-Type"] = ctype
    for name, value in ((template or {}).get("protocol_headers") or {}).items():       # of a SOAP or gRPC-web message (message_inputs)
        if not any((k or "").lower() == name.lower() for k in merged):
            merged[name] = value

    return HttpExchange(
        url=url, method=node.get("method", "GET"),
        request_headers=merged, request_body=body,
        response_status=(node.get("capture") or {}).get("response_status"),
        response_headers=(node.get("capture") or {}).get("response_headers", {}),
        response_body=(node.get("capture") or {}).get("response_body", ""),
    )


def _findings_from_outcome(outcome: dict) -> list[dict]:
    """Pull the findings the probe produced (iterative agent + pivot integration),
    as plain dicts ready for EngagementState.ingest_findings."""
    out: list[dict] = []
    ir = (outcome or {}).get("iterative_result", {}) or {}
    out.extend(ir.get("findings", []) or [])
    integ = (outcome or {}).get("integration", {}) or {}
    out.extend(integ.get("held_findings", []) or [])
    return out


# The per-probe diagnostic counts a run sums. Counts and attempt IDs only;
# prompt, payload and response text never leave the iterative result.
DIAGNOSTIC_COUNTS = ("parse_errors", "refusals", "rejected_proposals",
                     "unavailable_selections", "duplicate_proposals", "blocked_attempts",
                     "useful_unique_actions")
_MAX_PROBE_ATTEMPT_IDS = 16
_MAX_RUN_ATTEMPT_IDS = 50


def _bounded_ids(ids, limit: int) -> list[str]:
    return [i for i in ids if isinstance(i, str) and len(i) <= 64][:limit]


def _probe_diagnostics(outcome: dict) -> dict | None:
    """The counts of one probe's `iterative_result.diagnostics`, with its evidence
    attempt IDs as a count plus a bounded list; None when the result has none."""
    diag = ((outcome or {}).get("iterative_result") or {}).get("diagnostics")
    if not isinstance(diag, dict):
        return None
    out = {}
    for k in DIAGNOSTIC_COUNTS:
        try:
            out[k] = max(0, int(diag.get(k) or 0))
        except (TypeError, ValueError):
            out[k] = 0
    ids = diag.get("evidence_attempt_ids")
    ids = list(ids) if isinstance(ids, (list, tuple)) else []
    out["evidence_attempts"] = len(ids)
    out["evidence_attempt_ids"] = _bounded_ids(ids, _MAX_PROBE_ATTEMPT_IDS)
    # The probe's model turns, one transcript entry each (parse errors,
    # duplicates, rejections and the stop decision included), the denominator of
    # duplicate share and parse-error rate. None when no transcript was kept.
    transcript = (outcome.get("iterative_result") or {}).get("transcript")
    out["steps"] = len(transcript) if isinstance(transcript, list) else None
    return out


def iterative_diagnostics(outcomes: list[dict]) -> dict:
    """Sum the per-probe diagnostics over a run, in total and per stop
    reason. `probes` counts agent probes whose outcome recorded diagnostics (resumed
    ones included); `probes_without_diagnostics` counts agent probes that ran but
    recorded none (an errored probe, or a result without the diagnostics block), so a
    missing count is never reported as a zero. A run with no probe reports zeros.
    `steps` is None wherever one summed probe kept no step count (an older journal
    entry), so a partial sum is never reported as the run's step count."""
    def zeros() -> dict:
        return {**{k: 0 for k in DIAGNOSTIC_COUNTS}, "evidence_attempts": 0, "steps": 0}

    totals = dict(zeros(), evidence_attempt_ids=[])
    by_reason: dict[str, dict] = {}
    probes = unreported = 0
    for o in outcomes:
        diag = o.get("diagnostics")
        if not isinstance(diag, dict):
            if o.get("error") or o.get("stop_reason"):
                unreported += 1
            continue
        probes += 1
        row = by_reason.setdefault(str(o.get("stop_reason") or "unknown"), dict(zeros(), probes=0))
        row["probes"] += 1
        for k in (*DIAGNOSTIC_COUNTS, "evidence_attempts"):
            totals[k] += diag.get(k, 0)
            row[k] += diag.get(k, 0)
        steps = diag.get("steps")
        for acc in (totals, row):
            acc["steps"] = (acc["steps"] + steps if isinstance(acc["steps"], int)
                            and isinstance(steps, int) and not isinstance(steps, bool) else None)
        totals["evidence_attempt_ids"].extend(diag.get("evidence_attempt_ids") or [])
    totals["evidence_attempt_ids"] = _bounded_ids(totals["evidence_attempt_ids"],
                                                  _MAX_RUN_ATTEMPT_IDS)
    return {"probes": probes, "probes_without_diagnostics": unreported,
            "totals": totals, "by_stop_reason": by_reason}


# 2026-09-17 coverage-recovery plan, Step 2: the four honest reasons a
# high-priority, applicable node can go uninvestigated. Exhaustive by
# construction -- every skip in investigate_worklist maps to exactly one of
# these, so a caller can tell "we chose not to reach it" apart from "we never
# got the chance."
SKIP_BUDGET_EXHAUSTED = "budget_exhausted"
SKIP_UNREACHABLE = "unreachable"
SKIP_MISSING_TEMPLATE = "missing_template"
SKIP_POLICY_BLOCKED = "policy_blocked"
SKIP_TIME_BUDGET = "time_budget"
# Scanner overlap (reporting.scanner_overlap_appendix, off by default): a node whose only
# findings are scanner-equivalent classes (scanner_overlap.is_scanner_equivalent_node)
# takes no agent-budget slot. Its findings are in the report's appendix.
SKIP_SCANNER_OVERLAP = "scanner_overlap"


def resolve_precondition_legs(value, *, time_boxed: bool) -> int | None:
    """`engagement.max_precondition_legs` as investigate_worklist takes it. `auto`
    (or unset) is no count bound for a time-boxed run, whose deadline bounds the
    legs, and 24 otherwise; `unlimited` is no bound; a number is that bound (0: no
    legs)."""
    word = str(value).strip().lower() if value is not None else "auto"
    if word == "auto":
        return None if time_boxed else 24
    if word == "unlimited":
        return None
    return max(0, int(value))


def _skip_reason(node: dict, eligible: bool, investigated: int, max_nodes: int,
                 policy_blocked_leg: bool, scanner_overlap: bool = False) -> str:
    """Why a node that reached the end of one sweep iteration with no agent
    probe run was left uninvestigated -- checked in priority order so a node
    that is BOTH unreachable and over budget reports the more actionable
    reason (there was never anything to do here vs. we ran out of budget)."""
    if policy_blocked_leg:
        return SKIP_POLICY_BLOCKED
    if not (node.get("reachable_roles") or []):
        return SKIP_UNREACHABLE
    if scanner_overlap:
        return SKIP_SCANNER_OVERLAP
    if eligible and investigated >= max_nodes:
        return SKIP_BUDGET_EXHAUSTED
    if not node.get("template"):
        return SKIP_MISSING_TEMPLATE
    return "no_applicable_hypothesis"


def _guard_url(node: dict) -> str:
    """The node's route with its captured query, for the guard's shape rule."""
    query = str((node.get("template") or {}).get("query") or "")
    return f"http://node{node.get('path') or '/'}" + (f"?{query}" if query else "")


def _precondition_warranted(precondition_fn, node: dict, exchange) -> bool:
    """Whether `precondition_fn` would run any leg on this node. A function
    without a `warranted(node, exchange)` attribute is assumed to warrant one
    (the earlier behaviour), and so is one whose check raises."""
    check = getattr(precondition_fn, "warranted", None)
    if check is None:
        return True
    try:
        return bool(check(node, exchange))
    except Exception:  # boundary: fails safe: an unknown precondition runs the leg
        return True


@dataclasses.dataclass
class _NodePlan:
    """One worklist node's first-pass work: its open probes, whether the agent and the
    shape-driven legs run on it, and the identity and seeded exchange they use."""
    node: dict
    open_probes: list
    overlap_skip: bool
    do_agent: bool
    do_precond: bool
    probe_role: str
    probe_session: Any
    exchange: HttpExchange
    key: str
    guard_reason: str | None = None   # why the run's guard blocked a probe

    @property
    def derived(self) -> tuple[str, str] | None:
        return self.open_probes[0] if self.open_probes else None


@dataclasses.dataclass
class _Started:
    """A probe that is due: its plan, the check it runs for and what the legs found."""
    plan: _NodePlan
    specialty: str | None
    hypothesis: str
    key: str
    runs_agent: bool
    later: bool = False
    node_findings: list[dict] = dataclasses.field(default_factory=list)
    precondition_findings: int = 0
    policy_blocked_leg: bool = False
    guardrail: dict | None = None


@dataclasses.dataclass
class _WorklistSweep:
    """One investigate_worklist sweep: its arguments and the counters it keeps.

    `probe_fn(exchange, hypothesis, specialty, step_budget) -> outcome dict`.

    `confirm_fn(finding_dict, exchange)`, if given, runs a deterministic
    confirmation (e.g. the cross-identity replay) on each AGENT finding BEFORE it
    folds into the graph -- so a confirmed access-control finding lands as
    `validated`, sinks in the ranking, and outranks the agent's unconfirmed
    guesses. It mutates the finding in place (may set confirmed=True + boost
    confidence).

    `precondition_fn(node, exchange) -> list[confirmed finding dicts]`, if given,
    runs the deterministic confirmation legs a node's SHAPE warrants -- object-
    scoped -> cross-identity, JWT-carrying -> jwt-forge, XML body -> xxe, ... --
    REGARDLESS of whether an agent produced a matching finding. This is the fix
    for the detection->confirmation coupling (HANDOVER_6 §3/§4): a perfect leg
    used to contribute nothing unless an agent first flagged that exact class on
    that exact exchange. Driven by shape, a leg runs on every endpoint it could
    prove -- including nodes with NO actionable agent hypothesis at all (a JWT-
    carrying endpoint the agent probe would skip still gets its alg:none forged).
    It returns only CONFIRMED findings (shape is a reason to TRY; confirmation is
    still deterministic), so it never adds unconfirmed shape-guesses as noise.

    `worklist_limit` bounds how much of the ranked worklist is even considered
    (2026-09-17 coverage-recovery plan, Step 2) -- it defaults far above
    `max_nodes` so honest budget/skip accounting covers the real candidate
    set, not a silently-truncated top slice.

    `summary_out`, if given a dict, is updated in place with `eligible`
    (agent-actionable, not-yet-confirmed nodes seen this sweep),
    `investigated` (agent probes actually run), and `skipped` (a list of
    `{path, method, reason}` for every eligible-or-applicable node this sweep
    did NOT investigate, `reason` being one of budget_exhausted, unreachable,
    missing_template, policy_blocked) plus `skipped_by_reason` counts. This is
    what makes a "max coverage" claim checkable instead of asserted: a run
    with a nonempty `skipped_by_reason[budget_exhausted]` reached its node
    budget with eligible work still on the table. It also gets
    `iterative_diagnostics`: the agent probes' diagnostic counts summed per
    run and per stop reason; see `iterative_diagnostics()`.

    `max_precondition_legs` bounds the nodes whose shape-driven legs one sweep
    attempts; past it a warranted node is skipped as budget_exhausted. None means
    no count bound (a time-boxed engagement bounds them by `deadline`).

    `deadline`, a `time.monotonic()` value, stops the sweep starting work on a
    node once passed; every later node that had work due is skipped as
    `time_budget`, and one with nothing to run keeps its own reason.

    `completed` (E7 resume) maps node_key(node) to the outcome an earlier,
    interrupted run recorded for that node. Such a node is not run again: it uses the
    budget it used, folds its stored findings into `state` and returns the stored
    outcome marked `resumed`, without calling probe_fn, confirm_fn or precondition_fn.
    `on_outcome(node_key, outcome)` is called as each node's outcome finishes (an
    errored probe is not reported, so it runs again on resume).

    `legs_done` (retry rounds) holds the node_key of every node whose shape-driven
    legs an earlier sweep of this run already attempted. They are deterministic, so
    they are not sent again: such a node spends no precondition budget, and one with
    no agent work left is passed over without a skip entry. Each node whose legs run
    here is added (not one whose leg raised, so that leg is tried again).

    `scanner_overlap_appendix`: when True, a node whose findings are all
    scanner-equivalent classes and that has no structural signal of its own
    (scanner_overlap.is_scanner_equivalent_node) runs no agent probe and spends no
    `max_nodes` slot; it is skipped as `scanner_overlap` (its shape-driven legs
    still run). A node whose request carries query, form or JSON parameters keeps
    its injection probe either way. The engagement passes its run's
    `reporting.scanner_overlap_appendix`; None or the shipped default is off.

    `only_endpoints` (the coverage gap feed) limits the sweep to the worklist nodes
    whose "METHOD path" key it names; None sweeps the whole worklist."""
    probe_fn: Any
    state: Any
    base_url: str
    roles: Any
    confirm_fn: Any = None
    precondition_fn: Any = None
    stop_on_confirm: bool = False
    max_nodes: int = 8
    max_precondition_legs: int | None = 24
    step_budget: int = 16
    id_fill: str = "1"
    worklist_limit: int = 200
    deadline: float | None = None
    completed: dict[str, dict] | None = None
    on_outcome: Any = None
    legs_done: set[str] | None = None
    scanner_overlap_appendix: bool | None = None
    only_endpoints: set[str] | None = None
    iterative_guard: Any = None
    steer: Any = None       # run_steering.SteerBox, while engagement.steering is on
    outcomes: list[dict] = dataclasses.field(default_factory=list)
    investigated: int = 0
    precondition_run: int = 0
    eligible_count: int = 0
    skipped: list[dict] = dataclasses.field(default_factory=list)
    duplicates: list[dict] = dataclasses.field(default_factory=list)
    # (plan, (specialty, hypothesis)): further probes of nodes whose first probe
    # ran, for the second pass.
    later: list[tuple] = dataclasses.field(default_factory=list)
    extra_probes_run: int = 0

    def nodes(self):
        """The worklist's capture variants, duplicate captures left out (and listed).
        With `only_endpoints`, only the nodes whose "METHOD path" it names."""
        only = self.only_endpoints
        # A named node is swept wherever it ranks, so the limit does not cut it off.
        limit = (max(self.worklist_limit, len(getattr(self.state, "endpoints", None) or ()))
                 if only is not None else self.worklist_limit)
        ranked = (node for node in self.state.worklist(limit)
                  if only is None or f"{node.get('method', 'GET')} {node.get('path')}" in only)
        found = _without_duplicate_captures(
            (variant for node in ranked
             for variant in captured_nodes(node, self.base_url, self.roles)), self.duplicates)
        return found if self.steer is None else self.steer.order(found)

    def _skip(self, node: dict, reason: str, **extra) -> None:
        self.skipped.append({"path": node.get("path"), "method": node.get("method", "GET"),
                             "reason": reason, **extra})

    def _open_probes(self, node: dict) -> tuple[list, bool]:
        """The node's agent probes not yet confirmed here, and whether it is skipped as
        scanner overlap (then it has no open probes)."""
        from harness import scanner_overlap as _scanner_overlap
        # Completion belongs to an (endpoint, check) case, not the whole
        # endpoint -- a "validated" endpoint may still hold UNRELATED vulnerabilities.
        # So we no longer skip a validated endpoint wholesale; we skip only the
        # redundant AGENT re-probe of a derived class already confirmed here.
        # Shape-driven precondition legs (other classes) still run, and because
        # validated endpoints sink in the fused-score ordering they only draw leftover
        # budget. The node's first open probe runs in this pass; any further ones
        # wait for the second pass, so no node's second probe runs before
        # every node had its first.
        open_probes = [p for p in _derive_probe(node) if not _derived_class_confirmed(node, p[0])]
        overlap_skip = bool(self.scanner_overlap_appendix and open_probes
                            and _scanner_overlap.is_scanner_equivalent_node(node))
        if overlap_skip and _has_request_parameters(node):
            # r7: scanner-class findings say nothing about the node's inputs. A node
            # with query, form or JSON parameters keeps its injection probe; only
            # the probes its scanner findings would have prompted are dropped.
            open_probes = [p for p in open_probes if p[0] == "injection"]
            overlap_skip = not open_probes
        if overlap_skip:
            # Out of the agent budget, not counted as eligible work.
            open_probes = []
        return open_probes, overlap_skip

    def _guarded_probes(self, node: dict, probes: list) -> tuple[list, str | None]:
        """The probes the run's guard lets start, and why it blocked the first it did
        not. A node an earlier sweep finished is resumed as before, unguarded."""
        guard = self.iterative_guard
        if (guard is None or not probes
                or (self.completed is not None and node_key(node) in self.completed)):
            return probes, None
        kept, reason = [], None
        for probe in probes:
            why = guard.block_reason(node, probe[0], _guard_url(node))
            if why is None:
                kept.append(probe)
            else:
                guard.note_blocked(why)
                reason = reason or why
        return kept, reason

    def _probe_identity(self, node: dict) -> tuple[str, Any, dict]:
        """The probe role, principal (or None) and headers a node is probed with."""
        from harness.coverage_tracker import _principal_of
        from harness.engagement import principal_reached
        roles = self.roles
        reach = node.get("reachable_roles", []) or []
        # probe from the lowest-trust identity that can reach it (strongest proof).
        probe_role = min(reach, key=_trust) if reach else (roles[0].role if roles else "anonymous")
        # A capture variant carries the identity that made it (or, when substituted,
        # the identity it was substituted for); replay it as that identity. Otherwise, within the probe role, probe as a principal whose
        # OWN cell reached the node, so a same-role principal that was denied is never used.
        probe_session = node.get("probe_session")
        if probe_session is None:
            cells = node.get("access_by_principal") or {}
            probe_session = next((r for r in roles if r.role == probe_role
                                  and principal_reached(cells, reach, _principal_of(r), r.role)), None)
        if probe_session is not None:
            return probe_role, probe_session, dict(probe_session.headers or {})
        role_headers = {r.role: dict(r.headers or {}) for r in roles}
        return probe_role, probe_session, role_headers.get(probe_role, {})

    def plan(self, node: dict) -> _NodePlan | None:
        """The node's first-pass work, or None (with its skip entry, if any) when it has none."""
        if self.steer is not None and self.steer.leaves_out(node):
            self._skip(node, SKIP_LEFT_OUT, next_action="Take the address back in by a new run")
            return None
        problem = capture_problem(node)
        if problem:
            self._skip(node, problem,
                       next_action="Supply an in-scope complete capture and its owning identity")
            return None
        node = _with_probe_template(node)
        open_probes, overlap_skip = self._open_probes(node)
        open_probes, guard_reason = self._guarded_probes(node, open_probes)
        eligible = bool(open_probes)
        if eligible:
            self.eligible_count += 1
        do_agent = eligible and self.investigated < self.max_nodes
        # Step 3 (2026-09-17 coverage-recovery plan): a proven-dead endpoint
        # (every probed role got a server error) or a malformed/encoded
        # discovery artifact must not spend the shared max_precondition_legs
        # budget -- that budget is what a real, live endpoint (e.g. a captured
        # /api/integrations POST) needs to actually get its SSRF/xxe/mass-
        # assignment leg attempted, and it is finite while decoys can be
        # numerous (the same route guessed under a dozen path prefixes).
        is_junk_node = bool(node.get("dead_endpoint")) or bool(node.get("malformed_or_encoded"))
        precond_possible = self.precondition_fn is not None and not is_junk_node
        if not do_agent and not precond_possible:
            # no agent hypothesis AND no shape-driven leg to run -- skip
            self._skip(node, guard_reason or _skip_reason(
                node, eligible, self.investigated, self.max_nodes, False, overlap_skip))
            return None
        probe_role, probe_session, headers = self._probe_identity(node)
        parent_id = _parent_template_object_id(self.state, node)
        exchange = _seed_exchange(self.base_url, node, headers, parent_id or self.id_fill)
        key = (node_key(node) if (self.completed is not None or self.on_outcome is not None
                                  or self.legs_done is not None) else "")
        # 2026-11-03 yield analysis: only a node whose shape warrants a leg spends
        # the precondition budget. Counting every node let the first 24 nodes --
        # most warranting nothing -- exhaust it, so a later write endpoint with a
        # real body was reported as missing_template/no_applicable_hypothesis.
        warrants = precond_possible and _precondition_warranted(self.precondition_fn, node, exchange)
        legs_ran_before = warrants and self.legs_done is not None and key in self.legs_done
        if legs_ran_before:
            warrants = False
        do_precond = warrants and (self.max_precondition_legs is None
                                   or self.precondition_run < self.max_precondition_legs)
        if not do_agent and not do_precond:
            if legs_ran_before and not eligible and guard_reason is None:
                return None  # an earlier sweep of this run attempted its legs; nothing new
            self._skip(node, SKIP_BUDGET_EXHAUSTED if warrants
                       else guard_reason or _skip_reason(node, eligible, self.investigated,
                                                         self.max_nodes, False, overlap_skip))
            return None
        return _NodePlan(node, open_probes, overlap_skip, do_agent, do_precond,
                         probe_role, probe_session, exchange, key, guard_reason)

    def _defer_extra_probes(self, plan: _NodePlan) -> None:
        self.later.extend((plan, extra) for extra in plan.open_probes[1:])

    def _fold_stored(self, exchange, stored: dict) -> bool:
        """Fold a resumed outcome's findings into the graph; whether the sweep stops."""
        node_findings = [dict(f) for f in stored.get("findings_detail") or []]
        if node_findings:
            self.state.ingest_findings(exchange.url, exchange.method, node_findings)
        self.outcomes.append(dict(stored, findings_detail=node_findings, resumed=True))
        return self.stop_on_confirm and any(f.get("confirmed") for f in node_findings)

    def _resume_node(self, plan: _NodePlan) -> bool:
        """E7: a node an earlier run finished uses the budget it used and no other work."""
        stored = self.completed[plan.key] if self.completed is not None else {}
        if plan.do_precond:
            self.precondition_run += 1
        if plan.do_agent and not (self.stop_on_confirm and stored.get("confirmed")):
            self.investigated += 1
            self._defer_extra_probes(plan)
        return self._fold_stored(plan.exchange, stored)

    async def _run_legs(self, plan: _NodePlan) -> tuple[list[dict], bool, dict | None]:
        """The node's shape-driven legs: their findings, whether the gate blocked one,
        and the guardrail its refusal names (harness.guardrails)."""
        node, exchange = plan.node, plan.exchange
        # The precondition budget bounds ATTEMPTS, not confirmations. Count
        # the attempt here (a leg was run on this node) regardless of whether it
        # confirmed -- otherwise max_precondition_legs was a confirmation ceiling
        # that never bit on the far-more-common no-finding path.
        self.precondition_run += 1
        policy_blocked_leg = leg_raised = False
        blocked_guardrail = None
        try:
            async with iterative_workers.proof():
                precond_findings = await self.precondition_fn(node, exchange) or []
        except SafetyGateBlocked as blocked:
            # The leg was attempted but the safety gate denied the send --
            # a concrete, reportable reason (policy_blocked), distinct from
            # "this node's shape warranted nothing."
            policy_blocked_leg = True
            from harness.guardrails import from_authorization
            found = from_authorization(getattr(blocked, "decision", None))
            blocked_guardrail = found.to_dict() if found else None
            precond_findings = []
        except Exception as e:  # boundary: a leg failure must not sink the sweep
            log.debug("precondition_fn failed on %s %s: %s",
                      node.get("method"), node.get("path"), e)
            precond_findings = []
            leg_raised = True
        if self.legs_done is not None and not leg_raised:
            self.legs_done.add(plan.key)
        for f in precond_findings:
            f.setdefault("url", exchange.url)
        return precond_findings, policy_blocked_leg, blocked_guardrail

    async def _agent_probe(self, exchange, hypothesis, specialty):
        """One iterative agent probe: its findings (url-stamped and passed through
        confirm_fn), stop reason and diagnostics. probe_fn's exception propagates."""
        outcome = await self.probe_fn(exchange, hypothesis, specialty, self.step_budget)
        agent_findings = _findings_from_outcome(outcome)
        for f in agent_findings:
            f.setdefault("url", exchange.url)  # stamp the concrete url for chain/capability linking
        if self.confirm_fn is not None:
            for f in agent_findings:
                try:
                    async with iterative_workers.proof():
                        await self.confirm_fn(f, exchange)  # deterministic confirmation, mutates f in place
                except Exception as e:  # boundary: confirmation is a bonus -- never sink the finding
                    log.debug("confirm_fn failed on %s: %s", exchange.url, e)
        return (agent_findings, (outcome or {}).get("iterative_result", {}).get("stop_reason"),
                _probe_diagnostics(outcome))

    def _errored(self, plan: _NodePlan, specialty, e: Exception, precondition_findings: int,
                 node_findings: list[dict]) -> None:
        self.outcomes.append({"path": plan.node.get("path"), "specialty": specialty,
                              "error": repr(e), "precondition_findings": precondition_findings,
                              "findings_detail": list(node_findings)})

    def _record(self, plan: _NodePlan, specialty, key: str, node_findings: list[dict],
                precondition_findings: int, agent_stop, agent_diag) -> bool:
        """Fold a probed node's findings, record its outcome; whether the sweep stops."""
        from harness.coverage_tracker import _principal_of
        exchange, probe_session = plan.exchange, plan.probe_session
        if node_findings:
            self.state.ingest_findings(exchange.url, exchange.method, node_findings)
        outcome = {
            "path": plan.node.get("path"),
            "specialty": specialty,
            "probe_role": plan.probe_role,
            "probe_principal": _principal_of(probe_session) if probe_session is not None else None,
            "findings": len(node_findings),
            "findings_detail": node_findings,
            "precondition_findings": precondition_findings,
            "confirmed": any(f.get("confirmed") for f in node_findings),
            "stop_reason": agent_stop,
        }
        if agent_diag is not None:
            outcome["diagnostics"] = agent_diag
        self.outcomes.append(outcome)
        if self.on_outcome is not None:
            try:
                self.on_outcome(key, outcome)
            except Exception as e:  # boundary: recording a unit never sinks the sweep
                log.warning("investigate_worklist: on_outcome failed: %s", e)
        return self.stop_on_confirm and any(f.get("confirmed") for f in node_findings)

    async def investigate(self, plan: _NodePlan) -> bool:
        """The node's first pass: legs, then its first agent probe; whether the sweep stops."""
        started = await self.begin(plan)
        return started if isinstance(started, bool) else await self.finish(started)

    async def begin(self, plan: _NodePlan) -> "_Started | bool":
        """The node's first pass up to its agent probe: what is due, or, when nothing is
        left to do, whether the sweep stops."""
        # E7: a node an earlier run finished needs no work, so the deadline does not apply.
        if self.completed is not None and plan.key in self.completed:
            return self._resume_node(plan)
        if self.deadline is not None and time.monotonic() >= self.deadline:
            # Work was due here but the investigation time budget is spent.
            self._skip(plan.node, SKIP_TIME_BUDGET)
            return False
        # 1. Proactive, precondition-driven legs (shape, not agent label). Cheap
        #    for a node whose shape warrants nothing (returns [] with no network).
        precond_findings, policy_blocked_leg, guardrail = (
            await self._run_legs(plan) if plan.do_precond else ([], False, None))
        precondition_confirmed = any(f.get("confirmed") for f in precond_findings)
        # 2. The iterative agent probe -- only when a specialty derived and the
        #    agent budget remains. Objective-style runs can stop after a
        #    deterministic confirmation instead of spending their remaining
        #    wall-clock budget on a model pass that cannot improve that verdict.
        derived = plan.derived
        runs_agent = bool(plan.do_agent and derived is not None
                          and not (self.stop_on_confirm and precondition_confirmed))
        if runs_agent:
            self.investigated += 1
            self._defer_extra_probes(plan)
        specialty, hypothesis = derived if derived is not None else (None, "")
        return _Started(plan, specialty, hypothesis, plan.key, runs_agent,
                        node_findings=list(precond_findings), precondition_findings=len(precond_findings),
                        policy_blocked_leg=policy_blocked_leg, guardrail=guardrail)

    async def finish(self, started: _Started) -> bool:
        """The agent probe that is due, and the record of the node; whether the sweep stops."""
        plan, specialty, node_findings = started.plan, started.specialty, started.node_findings
        node, exchange = plan.node, plan.exchange
        agent_stop = agent_diag = None
        if started.runs_agent:
            try:
                agent_findings, agent_stop, agent_diag = await self._agent_probe(
                    exchange, started.hypothesis, specialty)
            except Exception as e:  # boundary: one node's failure must not sink the sweep
                if started.later:
                    log.warning("investigate_worklist: %s probe of %s %s failed: %s", specialty,
                                node.get("method"), node.get("path"), e)
                else:
                    log.warning("investigate_worklist: node %s %s failed: %s",
                                node.get("method"), node.get("path"), e)
                if node_findings:  # still keep any proactively-confirmed findings
                    self.state.ingest_findings(exchange.url, exchange.method, node_findings)
                self._errored(plan, specialty, e, started.precondition_findings, node_findings)
                return False
            if self.iterative_guard is not None:
                self.iterative_guard.record(node, specialty, agent_stop, agent_findings)
            node_findings.extend(agent_findings)
        if not plan.do_agent and not started.precondition_findings:
            # a shape-scan that confirmed nothing -- don't record an empty outcome
            reason = (None if started.policy_blocked_leg else plan.guard_reason) or _skip_reason(
                node, bool(plan.open_probes), self.investigated, self.max_nodes,
                started.policy_blocked_leg, plan.overlap_skip)
            self._skip(node, reason, **({"guardrail": started.guardrail}
                                        if reason == SKIP_POLICY_BLOCKED and started.guardrail else {}))
            return False
        return self._record(plan, specialty, started.key, node_findings,
                            started.precondition_findings, agent_stop, agent_diag)

    async def second_pass(self) -> None:
        """Each node's further probes (e.g. injection on the query of an object-scoped
        node), in worklist order, from what is left of the same max_nodes agent budget.
        A probe the budget or the deadline cannot cover is reported as skipped with its
        specialty."""
        for plan, probe in self.later:
            started = self.begin_later(plan, probe)
            if started is None:
                continue
            if started if isinstance(started, bool) else await self.finish(started):
                break

    def begin_later(self, plan: _NodePlan, probe: tuple[str, str]) -> "_Started | bool | None":
        """A further probe that is due; None when it was skipped or resumed without a
        stop, True when a resumed one ends the sweep."""
        specialty, hypothesis = probe
        node = plan.node
        entry = {"path": node.get("path"), "method": node.get("method", "GET"),
                 "specialty": specialty}
        if self.steer is not None and self.steer.leaves_out(node):
            self.skipped.append(dict(entry, reason=SKIP_LEFT_OUT))
            return None
        if self.investigated >= self.max_nodes:
            self.skipped.append(dict(entry, reason=SKIP_BUDGET_EXHAUSTED))
            return None
        probe_key = f"{plan.key}#{specialty}" if plan.key else ""
        if self.completed is not None and probe_key in self.completed:
            stored = self.completed[probe_key]
            if not (self.stop_on_confirm and stored.get("confirmed")):
                self.investigated += 1
            return True if self._fold_stored(plan.exchange, stored) else None
        if self.iterative_guard is not None:
            why = self.iterative_guard.block_reason(node, specialty, _guard_url(node))
            if why is not None:
                self.iterative_guard.note_blocked(why)
                self.skipped.append(dict(entry, reason=why))
                return None
        if self.deadline is not None and time.monotonic() >= self.deadline:
            self.skipped.append(dict(entry, reason=SKIP_TIME_BUDGET))
            return None
        self.investigated += 1
        self.extra_probes_run += 1
        return _Started(plan, specialty, hypothesis, probe_key, True, later=True)

    def report(self, summary_out: dict | None) -> None:
        """Log the sweep's counts and fill `summary_out` (see the class docstring)."""
        log.info("investigate_worklist: %s -- investigated %d nodes, %d proactive legs attempted, "
                 "%d node(s) skipped (of %d eligible)",
                 self.base_url, self.investigated, self.precondition_run, len(self.skipped),
                 self.eligible_count)
        if summary_out is None:
            return
        from harness.late_hours import NEXT_ACTIONS as _late_hours_actions
        by_reason: dict[str, int] = {}
        for s in self.skipped:
            s.setdefault("next_action", {
                **_late_hours_actions,
                "missing_template": "Capture the actual request and response",
                "no_applicable_hypothesis": "Inspect deterministic coverage or add a supported check",
                "budget_exhausted": "Resume with additional budget",
                "time_budget": "Resume with additional time",
                "policy_blocked": "Review the operation's authorization",
                "unreachable": "Verify access with the supplied identity",
                "scanner_overlap": "Listed in the report's scanner-equivalent appendix; "
                                   "probe manually if its inputs matter",
            }.get(s["reason"], "Inspect the recorded prerequisite"))
            by_reason[s["reason"]] = by_reason.get(s["reason"], 0) + 1
        summary_out.update({
            "eligible": self.eligible_count,
            "investigated": self.investigated,
            # Of `investigated`, the probes beyond a node's first (second pass).
            "extra_probes": self.extra_probes_run,
            "skipped": self.skipped,
            "skipped_by_reason": by_reason,
            # E4: captures identical to an earlier one (same route, identity,
            # request and response) that were not investigated a second time.
            "duplicates_skipped": self.duplicates,
            # The run's summed per-probe diagnostics.
            "iterative_diagnostics": iterative_diagnostics(self.outcomes),
        })


async def investigate_worklist(
    probe_fn,
    state,
    base_url: str,
    roles,
    *,
    confirm_fn=None,
    precondition_fn=None,
    stop_on_confirm: bool = False,
    max_nodes: int = 8,
    max_precondition_legs: int | None = 24,
    step_budget: int = 16,
    id_fill: str = "1",
    worklist_limit: int = 200,
    summary_out: dict | None = None,
    deadline: float | None = None,
    completed: dict[str, dict] | None = None,
    on_outcome=None,
    legs_done: set[str] | None = None,
    scanner_overlap_appendix: bool | None = None,
    iterative_guard=None,
    only_endpoints: set[str] | None = None,
    workers: int = 1,
    steer=None,
) -> list[dict]:
    """Drive `probe_fn` over the top `max_nodes` actionable worklist nodes.

    The arguments are documented on `_WorklistSweep`. A first pass runs each node's
    shape-driven legs and first agent probe; a second pass runs the further probes.

    `iterative_guard` (harness/late_hours.IterativeGuard), one per engagement:
    an agent probe it blocks is not started and spends no `max_nodes` slot (a repeat
    of a target settled unconfirmed, a shape no leg can test, or any probe once its
    unconfirmed streak tripped); the node's shape-driven legs still run. A node an
    earlier sweep finished (`completed`) is resumed as before. Each probe that
    returns is recorded on it. None (the default) changes nothing.
    `workers` (concurrency.max_parallel_iterative) above 1 lets that many agent probes run
    at once (iterative_workers.sweep); the outcomes then stand in the order they ended.
    Returns a per-node outcome list; findings are folded back into `state`."""
    sweep = _WorklistSweep(
        probe_fn, state, base_url, roles, confirm_fn=confirm_fn,
        precondition_fn=precondition_fn, stop_on_confirm=stop_on_confirm, max_nodes=max_nodes,
        max_precondition_legs=max_precondition_legs, step_budget=step_budget, id_fill=id_fill,
        worklist_limit=worklist_limit, deadline=deadline, completed=completed,
        on_outcome=on_outcome, legs_done=legs_done,
        scanner_overlap_appendix=scanner_overlap_appendix, only_endpoints=only_endpoints,
        iterative_guard=iterative_guard, steer=steer)
    if workers > 1:
        await iterative_workers.sweep(sweep, workers)
        sweep.report(summary_out)
        return sweep.outcomes
    stopped = False
    for node in sweep.nodes():
        plan = sweep.plan(node)
        if plan is not None and await sweep.investigate(plan):
            stopped = True
            break
    if not stopped:
        await sweep.second_pass()
    sweep.report(summary_out)
    return sweep.outcomes
