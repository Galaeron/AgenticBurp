"""orchestrator_review.py -- the Phase-0 capture-review passes (split out of
orchestrator_helpers.py): `review_captured_exchanges` (model review of the captured
exchanges, bounded by a count and a deadline) and `universal_header_audit` (the
deterministic header validators over every capture).
"""
from __future__ import annotations

import asyncio
import functools
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from harness import evidence, review_outcome
from harness.models import Finding, HttpExchange
from harness.telemetry import record_error
from harness.orchestrator_helpers import log


def _prompt_fits(resp) -> list[dict]:
    """What was cut from the model prompts of one capture's analysis to fit the
    context window (harness/prompt_budget.py): one {agent or stage, fits, elided}
    per prompt that was fitted; [] when every prompt was sent whole."""
    fitted = []
    for report in getattr(resp, "agent_reports", None) or []:
        fit = getattr(report, "prompt_fit", None)
        if fit:
            fitted.append({"agent": getattr(report, "agent", "?"), "fits": fit.get("fits"),
                           "elided": list(fit.get("elided") or [])})
    for outcome in getattr(resp, "stage_outcomes", None) or []:
        fit = getattr(outcome, "prompt_fit", None)
        if fit:
            fitted.append({"stage": getattr(outcome, "name", "?"), "fits": fit.get("fits"),
                           "elided": list(fit.get("elided") or [])})
    return fitted


def _review_bookkeeping(captured, seen, *, errors, stats, stopped_by, reviewed, run_context=None,
                        produced, grouped, elided, tier_counts, outcome_out,
                        report_left: bool = True) -> None:
    """The end of one review_captured_exchanges call, however it ended: log it, report
    what a bound left unreviewed (unless `report_left` is False: a review that pauses
    and is taken up again later leaves nothing behind), and add its counts to `stats` /
    `outcome_out`."""
    from harness import assessment_health
    from harness.assessment_health import review_frontier
    if reviewed:
        log.info("review_captured_exchanges: reviewed %d captured 2xx exchanges, "
                 "%d produced findings", reviewed, produced)
    if elided:
        log.info("review_captured_exchanges: %d capture(s) had model prompts cut to fit "
                 "the context window (review_stats.elided)", len(elided))
    remaining = 0
    if stopped_by and report_left:
        left = [assessment_health.observation_key(ex) for ex in review_frontier(captured, seen=set(seen))]
        remaining = len(left)
        ledger = review_outcome.ledger_of(run_context)
        if ledger is not None:
            ledger.note_left(left, stopped_by)
        if remaining:
            log.info("review_captured_exchanges: %s reached, %d captured exchange(s) "
                     "not reviewed", stopped_by, remaining)
            if errors is not None:
                errors.append({"phase": "capture_review",
                               "error": f"{stopped_by} reached: {remaining} captured "
                                        "exchange(s) not reviewed"})
    if stats is not None:
        base = assessment_health.new_review_stats()
        for name, empty in base.items():
            stats.setdefault(name, empty)
        stats["reviewed"] += reviewed
        stats["grouped"].extend(grouped)
        stats["elided"].extend(elided)
        stats["unreviewed"] += remaining
        for name, count in tier_counts.items():
            stats["by_tier"][name] = stats["by_tier"].get(name, 0) + count
    if outcome_out is not None:
        outcome_out.update(stopped_by=stopped_by, reviewed=reviewed, produced=produced,
                           remaining=remaining)


async def review_captured_exchanges(orch, state, captured, *, max_reviews: int = 200,
                                    run_context=None, seen=None, errors=None,
                                    deadline: float | None = None, stats: dict | None = None,
                                    group_identical: bool = True,
                                    resumed: dict | None = None, on_review=None,
                                    summary_out: dict | None = None,
                                    model_failed: set | None = None,
                                    journal_key=None, should_stop=None,
                                    outcome_out: dict | None = None,
                                    groups: dict | None = None,
                                    report_left: bool = True) -> int:
    """Phase 0.1: route every substantive 2xx captured during discovery through
    full content-level review and fold its findings into `state`.

    `role_crawl` fetches these response bodies but the access-matrix lens only
    asks "does this differ across identities?". A response correctly scoped to
    its authorized identity that itself leaks (a secret, PII, an internal path)
    produced NO signal there and was dropped without ever becoming an analyzable
    exchange -- a recall hole independent of what any one response contains. Here
    each capture goes through the full `analyze()` pipeline (agents + the
    deterministic confidential-info scan + validators), the same content review a
    captured Burp exchange gets, and its findings fold into the engagement state.

    `_from_discovery=True`: a capture is itself a discovery product, so its own
    analysis must not cascade into another scope-discovery pass (that guard also
    keeps this bounded -- one analyze per capture, not a recursive fan-out).

    `max_reviews` and `deadline` (a `time.monotonic()` value) bound the phase so a
    slow model cannot hold back chaining and coverage driving indefinitely. The
    bounds are checked before a capture is taken from the frontier, so an
    unreviewed capture is never marked seen; any left over are reported in
    `errors` as truncation, keeping the assessment incomplete rather than clean.

    Order (E1): authenticated JSON/API and write captures first, then anonymous
    ones, other non-HTML, and HTML last (see assessment_health.review_frontier).
    With `group_identical`, captures whose response content, identity and security
    headers match one already taken -- and that carry no input or object id of their
    own -- are covered by that representative instead of being reviewed again: each
    is marked in `seen` and recorded in `stats["grouped"]` as {capture, method,
    identity, covered_by, reason}; it is never reported as reviewed or as a finding.

    `stats`, when given, is added to (so one dict can span several calls):
    reviewed, grouped (the entries above), unreviewed (left by a bound),
    by_tier (reviewed per tier name) and elided: one {capture, method, prompts}
    per capture whose model prompts were cut to fit the context window
    (`ollama.num_ctx`), each prompt as {agent or stage, fits, elided parts}.

    E7 resume: `resumed` maps a capture's observation key (review_frontier's) to the
    findings an earlier, interrupted run got from it; such a capture skips
    `orch.analyze` and contributes those findings. `on_review(key, {"findings": [...]})`
    is called for each capture analyzed here, so a journal can record it. `summary_out`
    gets the count of captures taken from `resumed` under "resumed". `journal_key(ex)`,
    when given, is the key `resumed` and `on_review` use instead (the journal's
    credential-free RunJournal.exchange_key); `seen` and `model_failed` keep the
    observation key.

    `model_failed`, when given a set, gets the observation key of each capture whose
    analysis raised, had an agent report a `raw_error` (a model call that failed or
    was cut short by the circuit breaker), or had a stage fail. The capture stays in `seen`; a retry round
    discards it from there to review it again.

    `should_stop()`, when given, is asked before each capture is taken; a reason it
    returns ends the review like a bound does (harness/run_queue.py ReviewOverlap stops a
    background review this way). A cancellation is a bound too: the capture being
    analyzed when it lands, and the captures grouped under it, are put back as
    unreviewed (out of `seen`, out of the counts), the leftovers are reported as
    above, and the cancellation is re-raised. `outcome_out`, when given a dict, gets
    {stopped_by, reviewed, produced, remaining} for this call.

    `groups`, when given a dict, carries `group_identical` across calls that share it
    (harness/run_queue.py IdleReview and the capture_review pass after it): each
    representative whose review finished is kept under its content key, and a later
    call groups an unseen capture with that content under it, as one call over all the
    captures would, instead of reviewing the same content again. `report_left=False`
    (a review that will be taken up again) reports nothing as left unreviewed: no
    truncation error, no `unreviewed` count, `remaining` 0.

    Returns the count of captured exchanges that yielded >=1 finding."""
    from harness import run_handoff
    _handoff = run_handoff.for_run(run_context)
    if _handoff is not None:
        # Whatever ends the review (a bound, an error, a cancellation), the handoff
        # gets the captures it left unreviewed. Bookkeeping only.
        seen = seen if seen is not None else set()
        _handoff.attach_state(state)
    try:
        return await _review_captured_exchanges(
            orch, state, captured, max_reviews=max_reviews, run_context=run_context, seen=seen,
            errors=errors, deadline=deadline, stats=stats, group_identical=group_identical,
            resumed=resumed, on_review=on_review, summary_out=summary_out,
            model_failed=model_failed, journal_key=journal_key,
            should_stop=should_stop, outcome_out=outcome_out, groups=groups,
            report_left=report_left)
    finally:
        if _handoff is not None:
            _note_left_captures(_handoff, captured, seen)


def _note_left_captures(handoff, captured, seen) -> None:
    """Tell the run's handoff which captures the review left unreviewed."""
    try:
        handoff.note_captures(captured, seen)
    except Exception:  # boundary: logged at debug
        log.debug("handoff capture bookkeeping failed", exc_info=True)


@dataclass
class _ReviewRun:
    """One _review_captured_exchanges call: its inputs and what it has counted so far."""
    orch: Any
    state: Any
    run_context: Any
    seen: set
    errors: list | None
    resumed: dict | None
    on_review: Any
    summary_out: dict | None
    model_failed: set | None
    journal_key: Any
    groups: dict | None
    group_identical: bool
    tier_counts: dict
    produced: int = 0
    reviewed: int = 0
    stopped_by: str | None = None
    grouped: list[dict] = field(default_factory=list)
    grouped_keys: list[str] = field(default_factory=list)  # observation_key of each grouped entry
    elided: list[dict] = field(default_factory=list)  # captures whose prompts were cut to fit
    # The capture being analyzed: (its observation key, its tier name, where its
    # grouped followers start). A cancellation puts it back as unreviewed.
    in_flight: tuple | None = None

    def note_grouped(self, member, representative) -> None:
        from harness import assessment_health
        self.grouped_keys.append(assessment_health.observation_key(member))
        self.grouped.append({"capture": member.url, "method": member.method,
                             "identity": assessment_health.identity_kind(member),
                             "covered_by": representative.url,
                             "reason": "identical response content, no input"})


async def _review_captured_exchanges(orch, state, captured, *, max_reviews, run_context,
                                     seen, errors, deadline, stats, group_identical,
                                     resumed, on_review, summary_out, model_failed,
                                     journal_key=None, should_stop=None,
                                     outcome_out=None, groups=None,
                                     report_left=True) -> int:
    from harness import assessment_health
    from harness.assessment_health import review_frontier
    run = _ReviewRun(
        orch=orch, state=state, run_context=run_context,
        seen=seen if seen is not None else set(), errors=errors, resumed=resumed,
        on_review=on_review, summary_out=summary_out, model_failed=model_failed,
        journal_key=journal_key, groups=groups, group_identical=group_identical,
        tier_counts=dict.fromkeys(assessment_health.TIER_NAMES, 0))
    if groups is not None and group_identical:
        _group_known_content(run, captured, groups)
    frontier = review_frontier(captured, seen=run.seen, group_identical=group_identical,
                               on_grouped=run.note_grouped)
    try:
        while True:
            run.stopped_by = _review_bound(run.reviewed, max_reviews, deadline, should_stop)
            if run.stopped_by:
                break
            grouped_before = len(run.grouped)
            cap = next(frontier, None)
            if cap is None:
                break
            try:
                ex = cap if isinstance(cap, HttpExchange) else HttpExchange(**cap)
            except (TypeError, ValueError):
                continue
            await _review_capture(run, ex, grouped_before)
    except asyncio.CancelledError:
        _unwind_in_flight(run)
        run.stopped_by = ((should_stop() if should_stop is not None else None)
                          or ("capture review time budget"
                              if deadline is not None and time.monotonic() >= deadline
                              else "cancellation"))
        raise
    finally:
        _review_bookkeeping(captured, run.seen, errors=errors, stats=stats, run_context=run_context,
                            stopped_by=run.stopped_by, reviewed=run.reviewed,
                            produced=run.produced, grouped=run.grouped, elided=run.elided,
                            tier_counts=run.tier_counts, outcome_out=outcome_out,
                            report_left=report_left)
    return run.produced


def _group_known_content(run: _ReviewRun, captured, groups: dict) -> None:
    """Group each unseen capture whose content an earlier call sharing `groups` already
    reviewed under that call's representative."""
    from harness import assessment_health
    for cap in captured or []:
        try:
            ex = cap if isinstance(cap, HttpExchange) else HttpExchange(**cap)
        except (TypeError, ValueError):
            continue
        key = assessment_health.observation_key(ex)
        if key in run.seen:
            continue
        content = assessment_health._group_key(ex)
        representative = groups.get(content) if content is not None else None
        if representative is not None and assessment_health.observation_key(representative) != key:
            run.seen.add(key)
            run.note_grouped(ex, representative)


def _review_bound(reviewed: int, max_reviews: int, deadline, should_stop) -> str | None:
    """The bound that ends the review before the next capture is taken, or None."""
    if reviewed >= max_reviews:
        return "capture review limit"
    if deadline is not None and time.monotonic() >= deadline:
        return "capture review time budget"
    if should_stop is not None:
        return should_stop() or None
    return None


async def _review_capture(run: _ReviewRun, ex, grouped_before: int) -> None:
    """Review one capture taken from the frontier and fold its findings into the state."""
    from harness import assessment_health
    run.reviewed += 1
    tier = assessment_health.TIER_NAMES[assessment_health.capture_tier(ex)]
    run.tier_counts[tier] += 1
    # Record the captured request template on its endpoint so the graph +
    # coverage replay the real body/query/content-type/object-id, not an empty
    # fabricated shape. Cheap and additive; failure must not sink the review.
    try:
        run.state.record_template(ex.url, ex.method, ex)
    except Exception:  # boundary: template bookkeeping; the review continues
        pass
    key = assessment_health.observation_key(ex)
    unit_key = key
    if run.journal_key is not None and (run.resumed is not None or run.on_review is not None):
        try:
            unit_key = run.journal_key(ex)
        except Exception:  # boundary: journal key bookkeeping; falls back to the plain key
            unit_key = key
    if run.resumed is not None and unit_key in run.resumed:
        findings = list(run.resumed[unit_key].get("findings") or [])
        if run.summary_out is not None:
            run.summary_out["resumed"] = run.summary_out.get("resumed", 0) + 1
        ledger = review_outcome.ledger_of(run.run_context)
        if ledger is not None:
            ledger.note_resumed(key)
    else:
        analyzed = await _analyze_capture(run, ex, key, tier, grouped_before, unit_key)
        if analyzed is None:
            return
        findings = analyzed
    if run.groups is not None and run.group_identical:
        content = assessment_health._group_key(ex)
        if content is not None:
            run.groups.setdefault(content, ex)
    if findings:
        run.state.ingest_findings(ex.url, ex.method, findings)
        run.produced += 1


async def _analyze_capture(run: _ReviewRun, ex, key, tier, grouped_before: int,
                           unit_key) -> list | None:
    """The findings `orch.analyze` gives for one capture; None when the analysis raised."""
    run.in_flight = (key, tier, grouped_before)
    try:
        resp = await run.orch.analyze(ex, _from_discovery=True, run_context=run.run_context)
    except Exception as e:  # boundary: one capture's failure must not sink the rest
        run.in_flight = None
        # Captures grouped under this representative were not actually reviewed:
        # unmark them, so a later review round (a chain round) can still take them.
        for entry in run.grouped[grouped_before:]:
            entry["representative_review"] = "failed"
        for grouped_key in run.grouped_keys[grouped_before:]:
            run.seen.discard(grouped_key)
        if run.errors is not None:
            run.errors.append({"phase": "capture_review", "error": type(e).__name__})
        if run.model_failed is not None:
            run.model_failed.add(key)
        _note_review(run, key, review_outcome.of_analysis(0, [], not_analyzed=f"analysis failed ({type(e).__name__})"))
        log.debug("review_captured_exchanges: analyze failed on %s: %s",
                  getattr(ex, "url", "?"), e)
        return None
    run.in_flight = None
    # A failed stage (none records one since the critique pass was removed)
    # is a failed model call too, so a retry round reviews it again.
    review = review_outcome.of_response(resp)
    _note_review(run, key, review)
    model_failed = (review["status"] != review_outcome.COMPLETE
                    or any(getattr(r, "raw_error", None) for r in resp.agent_reports)
                    or any(getattr(o, "status", None) == "failed"
                           for o in getattr(resp, "stage_outcomes", None) or ()))
    if run.model_failed is not None and model_failed:
        run.model_failed.add(key)
    findings = [f.model_dump() for r in resp.agent_reports for f in r.findings]
    fitted = _prompt_fits(resp)
    if fitted:
        run.elided.append({"capture": ex.url, "method": ex.method, "prompts": fitted})
    if run.on_review is not None and not model_failed:
        # A capture whose review failed is not journaled: a resumed run reviews it again.
        run.on_review(unit_key, {"findings": findings})
    return findings


def _note_review(run: _ReviewRun, key: str, block: dict) -> None:
    ledger = review_outcome.ledger_of(run.run_context)
    if ledger is not None:
        ledger.note(key, block)


def _unwind_in_flight(run: _ReviewRun) -> None:
    """Cancelled mid-analysis (a hard deadline, the engagement ending): the capture in
    flight was not reviewed, nor were the captures grouped under it."""
    if run.in_flight is None:
        return
    key, tier, grouped_before = run.in_flight
    run.seen.discard(key)
    for grouped_key in run.grouped_keys[grouped_before:]:
        run.seen.discard(grouped_key)
    del run.grouped[grouped_before:]
    del run.grouped_keys[grouped_before:]
    run.reviewed -= 1
    run.tier_counts[tier] -= 1


async def universal_header_audit(orch, state, captured, *, max_exchanges: int = 200,
                                 run_context=None) -> int:
    """Universal header audit: run CORS, CSP, and verbose-error validators
    against EVERY captured exchange regardless of agent findings. This closes
    the passive analysis gap where header-level issues (CORS misconfiguration,
    missing CSP/X-Frame-Options, verbose errors) are missed because no LLM
    agent labelled the matching vulnerability class.

    Also scans verbose-error responses for disclosed paths and feeds them
    back into the engagement state for re-discovery.

    Returns the count of exchanges that produced at least one confirmed finding."""
    if not hasattr(orch, 'validator_registry') or orch.validator_registry is None:
        return 0
    _note_captures_unreviewed(state, captured, run_context)
    audit_validators = orch.validator_registry.header_audit_validators()
    if not audit_validators:
        return 0
    if run_context is not None:
        # The audit's active probes spend the owning run's transport.
        audit_validators = orch.validator_registry.bind_run_context(audit_validators, run_context)

    from harness.validators.verbose_error_validator import (
        findings_from_exchange as _ve_findings,
        extract_disclosed_paths,
    )

    produced = 0
    from itertools import islice
    from harness.assessment_health import review_frontier
    audit = _HeaderAudit(validators=audit_validators, registry=_audit_registry(run_context),
                         run_id=getattr(run_context, "run_id", "") or "")
    for cap in islice(review_frontier(captured), max_exchanges):
        try:
            ex = cap if isinstance(cap, HttpExchange) else HttpExchange(**cap)
        except (TypeError, ValueError) as e:   # a malformed capture: not audited, and the run says so
            record_error("universal_header_audit.malformed_capture", e, logger=log,
                         run_id=audit.run_id)
            continue
        # The verbose-error detector is passive (no network); the others may probe.
        # Like them it reports only what is confirmed; its weak hints are analyze()'s.
        exchange_findings = [f for f in _ve_findings(ex) if f.confirmed]
        for v in audit.validators:
            if v.name == "verbose_error_validator":
                continue  # already ran above
            await _audit_with(audit, v, ex, exchange_findings)
        if exchange_findings:
            state.ingest_findings(
                ex.url, ex.method,
                [f.model_dump() for f in exchange_findings])
            produced += 1
        _rediscover_disclosed_paths(state, extract_disclosed_paths(ex))

    if produced:
        log.info("universal_header_audit: %d of %d exchanges produced header/error findings",
                 produced, min(len(captured or []), max_exchanges))
    return produced


def _note_captures_unreviewed(state, captured, run_context) -> None:
    """Every capture starts out unreviewed in the run's handoff, so a run that
    stops before capture review still names them. Bookkeeping only."""
    try:
        from harness import run_handoff
        _handoff = run_handoff.for_run(run_context)
        if _handoff is not None:
            _handoff.attach_state(state)
            _handoff.note_captures(captured, ())
    except Exception:  # boundary: logged at debug
        log.debug("handoff capture bookkeeping failed", exc_info=True)


def _audit_registry(run_context):
    """The run's execution registry, when it can run an audit: it records each
    template/identity the audit checked, so the model-review path does not fetch the
    same headers again (E2)."""
    registry = getattr(run_context, "execution_registry", None)
    if not callable(getattr(registry, "run_audit", None)):
        return None
    return registry


@dataclass(frozen=True)
class _HeaderAudit:
    """One universal_header_audit call: its bound validators, registry and run id."""
    validators: list
    registry: Any
    run_id: str  # this run's telemetry bucket


async def _audit_with(audit: _HeaderAudit, v, ex, exchange_findings: list) -> None:
    """Run one active header-audit validator (CORS, CSP) on `ex` and add each
    confirmed result to `exchange_findings`; an error is recorded, never "no finding"."""
    try:
        for result in await _audit_results(audit, v, ex):
            if result.confirmed:
                exchange_findings.append(_header_finding(v, result))
    except Exception as e:  # boundary: one validator's error is recorded, never "no finding"
        record_error(f"universal_header_audit.{v.get_name()}", e, logger=log,
                     detail=getattr(ex, "url", "?"), run_id=audit.run_id)


async def _audit_results(audit: _HeaderAudit, v, ex) -> list:
    """The validation results of one validator on one exchange."""
    registry = audit.registry
    # One case ref per exchange: a second exchange of the same route
    # template and identity is a "covered by" hit, not another fetch.
    case_ref = "header-audit:" + hashlib.sha256(
        f"{ex.method} {ex.url}".encode("utf-8", errors="replace")).hexdigest()[:12]
    if callable(getattr(v, "audit", None)):
        # A validator that decides each class by its own check (CSP
        # vs framing) audits every class from ONE fetch of the
        # exchange; set iteration order is not a choice of class.
        classes = tuple(getattr(v, "audit_classes", None) or ())
        if registry is None or not classes:
            return list((await v.audit(ex)).values())
        return list((await registry.run_audit(
            v, ex, classes, case_ref=case_ref,
            call=functools.partial(v.audit, ex))).values())
    dummy_finding = Finding(
        vulnerability_class=next(iter(v.finding_classes)),
        severity="medium", confidence=0.5,
        summary=f"Universal header audit: {v.name}",
        evidence="", suggested_test="", basis="derived",
    )
    if registry is None:
        return [await v.validate(dummy_finding, ex)]
    return [await registry.run(
        v, dummy_finding, ex, case_ref=case_ref,
        call=functools.partial(v.validate, dummy_finding, ex))]


def _header_finding(v, result) -> Finding:
    """The confirmed finding for one validator's confirmed result."""
    header_finding = Finding(
        vulnerability_class=result.finding_class,
        severity="medium",
        confidence=result.confidence,
        summary=result.summary,
        evidence=result.evidence,
        suggested_test="",
        basis="derived",
        confirmation_method=v.get_name(),
        header_fingerprint=getattr(result, "header_fingerprint", "") or "",
    )
    evidence.confirm_finding(header_finding, leg=v.get_name())
    return header_finding


def _rediscover_disclosed_paths(state, disclosed) -> None:
    """Feed the paths a verbose error disclosed back into discovery."""
    if disclosed:
        import harness.engagement as _eng
        for p in disclosed:
            state._ep("GET", _eng.normalize_path(p))
