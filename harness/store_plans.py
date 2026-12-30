"""Plans, submissions and dispatch repository of the harness state store.

Test plans, validation submissions, plane and plan dispatch, and the
work-item queue.

Part of the split of harness.store. Callers outside the store import these names from
harness.store, the facade. Other store modules import this module and read its names at
call time (`store_plans.<name>`), so a patch reaches them on the owner; the mutable state lives in
store_state.
"""
from __future__ import annotations
import time
import hashlib
import json
import hmac
import secrets
from collections.abc import Sequence

from harness.models import HttpExchange, TestPlan, ValidationSubmission
from harness import store_findings
from harness import store_schema
from harness import store_team


def _persist_test_plans_for(host: str, url: str, plans: list[TestPlan]) -> list[TestPlan]:
    """Insert each plan unless its id is already stored, and return the plans whose
    stored row is bound to THEIR capture (source_exchange_hash). A plan id ignores
    cache-buster parameters (planner.plan_key_fingerprint), so a second capture of
    one request maps onto the first capture's row; it is not returned, and callers
    must not submit or dispatch it as if the row were its own."""
    if not plans:
        return []
    conn = store_schema._connect()
    try:
        conn.executemany(
            """INSERT OR IGNORE INTO test_plans
               (plan_id, host, url, capability, finding_class, category, execution_plane, status,
                source_exchange_hash, mutation_json, success_signals_json, severity, confidence,
                escalated, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [(p.id, host, url, p.capability, p.finding_class,
              p.category or "", p.execution_plane or "burp", "proposed",
              p.source_exchange_hash, json.dumps(p.mutation, sort_keys=True),
              json.dumps(p.success_signals), p.severity, p.confidence,
              int(p.escalated), time.time()) for p in plans],
        )
        conn.commit()
        ids = sorted({p.id for p in plans})
        stored = dict(conn.execute(
            f"SELECT plan_id, source_exchange_hash FROM test_plans "
            f"WHERE plan_id IN ({','.join('?' * len(ids))})", ids).fetchall())
        return [p for p in plans if stored.get(p.id) == p.source_exchange_hash]
    finally:
        conn.close()


def persist_test_plans(exchange: HttpExchange, plans: list[TestPlan]) -> list[TestPlan]:
    """See _persist_test_plans_for: returns the plans bound to this capture."""
    return _persist_test_plans_for(store_findings.host_of(exchange.url), exchange.url, plans)


def persist_retry_plan(plan: TestPlan) -> None:
    """Persist a single follow-up TestPlan built by active_verification.py.
    Unlike persist_test_plans, there is no original HttpExchange in hand at
    this call site (only the plan itself, built from a stored plan row) --
    host is derived the same way persist_test_plans derives it."""
    _persist_test_plans_for(store_findings.host_of(plan.source_exchange_url), plan.source_exchange_url, [plan])


def get_test_plan(plan_id: str) -> dict | None:
    conn = store_schema._connect()
    try:
        row = conn.execute(
            """SELECT plan_id, host, url, capability, finding_class, status,
                      source_exchange_hash, mutation_json, success_signals_json,
                      category, execution_plane, severity, confidence, escalated
               FROM test_plans WHERE plan_id = ?""", (plan_id,)
        ).fetchone() if not store_team.hides_plan(conn, plan_id) else None
    finally:
        conn.close()
    if not row:
        return None
    return {"plan_id": row[0], "host": row[1], "url": row[2], "capability": row[3],
            "finding_class": row[4], "status": row[5], "source_exchange_hash": row[6],
            "mutation": json.loads(row[7] or "{}"), "success_signals": json.loads(row[8] or "[]"),
            "category": row[9], "execution_plane": row[10], "severity": row[11],
            "confidence": row[12], "escalated": bool(row[13])}


def get_lineage_attempts(category: str, source_exchange_hash: str) -> list[dict]:
    """
    Every plan in the same retry lineage -- same category, same captured
    exchange -- that has an observed result, ordered oldest first, plus
    the plan-level fields (severity/confidence/escalated/mutation) needed
    to reconstruct retry_policy.Attempt objects and to know which payload
    values have already been tried (see payload_library.next_candidate's
    `tried` argument). Plans with no validation_runs row yet (proposed but
    not yet executed by the Burp extension) are excluded on purpose: an
    outstanding plan is not a completed attempt, and counting it would let
    a slow/never-responding execution plane silently exhaust the retry
    budget without ever supplying real evidence.
    """
    conn = store_schema._connect()
    try:
        rows = conn.execute(
            """SELECT tp.mutation_json, tp.severity, tp.confidence, tp.escalated,
                      vr.status, vr.confidence, vr.confirmed
               FROM test_plans tp
               JOIN validation_runs vr ON vr.plan_id = tp.plan_id
               WHERE tp.category = ? AND tp.source_exchange_hash = ?
               ORDER BY vr.created_at ASC""",
            (category, source_exchange_hash),
        ).fetchall()
    finally:
        conn.close()
    return [
        {"mutation": json.loads(r[0] or "{}"), "severity": r[1], "confidence": r[2],
         "escalated": bool(r[3]), "status": r[4], "result_confidence": r[5], "confirmed": bool(r[6])}
        for r in rows
    ]


# sqlmap is a deterministic tool whose entire purpose is to
# independently confirm SQL injection -- excluding it here
# directly contradicts the project's own "known vs rediscover"
# principle (trust deterministic tools over LLM reasoning) for
# the one capability that is MOST deterministic. Verified live:
# sqlmap genuinely confirmed a real SQLi on OWASP Juice Shop's
# login endpoint in this session: excluding it from ever setting
# confirmed=True would have silently discarded that result.
#
# Expanded this session after a real, live audit of every OTHER
# active/Burp-plane capability's actual confirmation rigor (not a
# decision folded into an unrelated bugfix -- this is exactly the
# audit HANDOVER.md's §5i/§6.9 said had to happen before touching
# this list). Each addition below independently replays a real
# request/probe against the real target and compares it against a
# real observed response -- the same deterministic shape as the
# three original entries, not an LLM guess:
# - cors_misconfiguration_detection: already found live, this
#   session, to be exactly this deterministic -- a real Juice Shop
#   run produced 10 genuine CORS confirmations (foreign Origin
#   replayed, ACAO reflection + credentials checked in the real
#   response) that this allowlist was silently discarding.
# - reflection_context_validation (XSS): validators.reflection_context.classify()
#   requires the exact random canary string to survive unescaped in
#   a live replayed response -- a real proof of execution context.
# - open_redirect_validation: requires an exact Location header
#   match to the injected external URL on a live replay.
# - jwt_validation: requires a forged token to be accepted with a
#   materially matching response to the original authenticated
#   request.
# command_injection_validation deliberately NOT added: its
# differential-timing design (command_injection_validator.judge_sleep_timing) is
# already calibrated to a lower confidence ceiling (0.75, vs 0.85+
# elsewhere) specifically because timing evidence is inherently
# noisier than content evidence -- left off pending a live
# false-positive check this pass didn't have time for, not
# forgotten.
_CONFIRMATION_CAPABILITIES = frozenset({
    "cross_identity_compare", "authorization_boundary_compare",
    "sql_injection_validation",
    "cors_misconfiguration_detection",
    "reflection_context_validation",
    "open_redirect_validation",
    "jwt_validation",
})


def capability_can_confirm(capability: str) -> bool:
    """The one confirmation policy: whether a plan's capability may mark a
    vulnerability confirmed. Evidence-only capabilities (header, CSP and recon
    observations) may still be recorded, as status "observed"."""
    return capability in _CONFIRMATION_CAPABILITIES


# The in-process writer's wording for each content refusal code (the
# Burp plane gets the code itself; see persist_plane_submission).
_CONTENT_REFUSAL_MESSAGES = {
    "binding_mismatch": "binding_mismatch",
    "executor_mismatch": "executor does not match the registered capability",
    "capability_cannot_confirm": "this capability may provide evidence but cannot mark the vulnerability confirmed",
    "confirmed_status_invalid": "confirmed result has invalid status",
}


def _submission_content_refusal(row, submission: ValidationSubmission) -> str:
    """Why a submission's content does not fit its plan (row: source_exchange_hash,
    status, capability, execution_plane), as a stable code, or "" when
    it fits."""
    if submission.source_exchange_hash != row[0]:
        return "binding_mismatch"
    # The executor prefix must match the plan's OWN execution plane,
    # not a hardcoded "burp:" -- this previously rejected every
    # legitimate local_tool (sqlmap) submission outright, silently,
    # since no local_tool result could ever satisfy an executor
    # string of the form "burp:<capability>". Caught by a test that
    # tried to persist a real sqlmap-shaped submission and found it
    # rejected for a reason that had nothing to do with the test's
    # actual assertion.
    if submission.executor != f"{row[3]}:{row[2]}":
        return "executor_mismatch"
    if submission.confirmed and not capability_can_confirm(row[2]):
        return "capability_cannot_confirm"
    # The flag must agree with the status, both ways -- a stored
    # status "confirmed" with confirmed=0 read as confirmed in test_plans and as
    # not confirmed in the coverage-by-category report.
    from harness.evidence import status_confirms
    if bool(submission.confirmed) != status_confirms(submission.status):
        return "confirmed_status_invalid"
    return ""


def _record_legs(conn, run_id: int | None, tested: Sequence[dict]) -> None:
    """Keep the inputs of validation run `run_id` (coverage_status.leg_of), if it named any."""
    if tested:
        conn.execute("INSERT INTO validation_run_legs VALUES (?, ?)", (run_id, json.dumps(list(tested))))


def persist_validation_submission(submission: ValidationSubmission, *,
                                  tested: Sequence[dict] = ()) -> tuple[bool, str]:
    """Record an in-process result against its plan. `tested`: the inputs it tested and
    what each control said (coverage_status.leg_of), read by the coverage ledger."""
    conn = store_schema._connect()
    try:
        row = conn.execute(
            "SELECT source_exchange_hash, status, capability, execution_plane FROM test_plans WHERE plan_id = ?",
            (submission.plan_id,)).fetchone()
        if not row:
            return False, "unknown test plan"
        refusal = _submission_content_refusal(row, submission)
        if refusal:
            return False, _CONTENT_REFUSAL_MESSAGES[refusal]
        if row[1] not in _PLANE_DISPATCHABLE_STATUSES and conn.execute(
                "SELECT 1 FROM plane_dispatches WHERE plan_id = ? AND consumed_at IS NOT NULL",
                (submission.plan_id,)).fetchone():
            # A verdict the Burp plane returned under a dispatch nonce is
            # immutable; no in-process writer replaces it.
            return False, "plan already has a plane result"
        # Any other status is stored as given: "observed" is a capability that
        # cannot confirm reporting what it saw (confirmed is False, so the
        # coverage ledger reads it as supported evidence, never confirmed/refuted).
        _record_legs(conn, conn.execute(
            """INSERT INTO validation_runs
               (plan_id, status, confidence, confirmed, summary, evidence, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (submission.plan_id, submission.status, submission.confidence, int(submission.confirmed),
             submission.summary, submission.evidence, time.time()),
        ).lastrowid, tested)
        conn.execute("UPDATE test_plans SET status = ? WHERE plan_id = ?", (submission.status, submission.plan_id))
        conn.commit()
        return True, "accepted"
    finally:
        conn.close()


# The plan statuses the Burp plane may still (re)run. Every other status
# is a verdict, and a verdict is never overwritten: "error" means nothing was
# decided (a failed send, a refused policy), so the plan may be dispatched again.
_PLANE_DISPATCHABLE_STATUSES = frozenset({"proposed", "not_dispatchable", "error"})

# Every refusal code issue_plane_dispatch and persist_plane_submission
# return. The server maps each to its own HTTP status.
PLANE_REFUSAL_REASONS = frozenset({
    "target_policy",
    "unknown_plan", "wrong_execution_plane", "plan_terminal", "not_dispatched",
    "dispatch_nonce_required", "dispatch_nonce_mismatch", "duplicate_submission",
    # POST /test-plans/{id}/observations carries no observation (or another
    # capability's) for the plan; refused before the nonce is checked.
    "observation_mismatch",
    # POST /validation-results carries a verdict for a capability
    # Python judges from observations (plane_observations.accepts_verdict).
    "observations_required",
    *_CONTENT_REFUSAL_MESSAGES,
})


def _nonce_digest(nonce: str) -> str:
    return hashlib.sha256(nonce.encode("utf-8")).hexdigest()


def issue_plane_dispatch(plan_id: str, source_exchange_hash: str,
                         policy: dict) -> tuple[bool, str, str]:
    """Issue the single-use nonce the Burp plane must return with its result.

    Returns (issued, reason, nonce). Only a stored Burp-plane plan whose
    exchange binding matches and that holds no verdict yet is dispatched. A
    new dispatch supersedes an outstanding one, so a result from the earlier
    run no longer matches. Only the nonce's sha256 is stored."""
    conn = store_schema._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT source_exchange_hash, status, execution_plane FROM test_plans WHERE plan_id = ?",
            (plan_id,)).fetchone() if not store_team.hides_plan(conn, plan_id) else None
        reason = ("unknown_plan" if not row
                  else "wrong_execution_plane" if row[2] != "burp"
                  else "binding_mismatch" if source_exchange_hash != row[0]
                  else "plan_terminal" if row[1] not in _PLANE_DISPATCHABLE_STATUSES
                  else "")
        if reason:
            conn.rollback()
            return False, reason, ""
        nonce = secrets.token_urlsafe(32)
        conn.execute("INSERT OR REPLACE INTO plane_dispatches VALUES (?, ?, ?, ?, NULL)",
                     (plan_id, _nonce_digest(nonce), json.dumps(policy, sort_keys=True), time.time()))
        conn.commit()
        return True, "issued", nonce
    finally:
        conn.close()


def plane_dispatch_policy(plan_id: str) -> dict | None:
    """The policy issue_plane_dispatch stored with the plan's latest dispatch,
    or None when the plan was never dispatched (or its stored policy does not
    parse as an object). The plane ran under this policy, so a judge reads it
    rather than the live flags at the time the observation arrives."""
    conn = store_schema._connect()
    try:
        row = conn.execute("SELECT policy_json FROM plane_dispatches WHERE plan_id = ?",
                           (plan_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        return None
    try:
        policy = json.loads(row[0])
    except ValueError:
        return None
    return policy if isinstance(policy, dict) else None


def persist_plane_submission(submission: ValidationSubmission) -> tuple[bool, str]:
    """Record a Burp-plane result under its dispatch nonce.

    The submission must carry the nonce issue_plane_dispatch last issued for
    the plan, unconsumed, and the plan must hold no verdict. Accepting it
    consumes the nonce in the same transaction as the result row, so a replay
    of the same submission is refused. A refused submission consumes nothing.
    The content checks are the same as persist_validation_submission's."""
    nonce = getattr(submission, "dispatch_nonce", "") or ""
    conn = store_schema._connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT source_exchange_hash, status, capability, execution_plane FROM test_plans WHERE plan_id = ?",
            (submission.plan_id,)).fetchone() if not store_team.hides_plan(conn, submission.plan_id) else None
        dispatch = conn.execute(
            "SELECT nonce_sha256, consumed_at FROM plane_dispatches WHERE plan_id = ?",
            (submission.plan_id,)).fetchone() if row else None
        if not row:
            reason = "unknown_plan"
        elif dispatch is None:
            reason = "not_dispatched"
        elif not nonce:
            reason = "dispatch_nonce_required"
        elif not hmac.compare_digest(_nonce_digest(nonce), dispatch[0]):
            reason = "dispatch_nonce_mismatch"
        elif dispatch[1] is not None:
            reason = "duplicate_submission"
        elif row[1] not in _PLANE_DISPATCHABLE_STATUSES:
            reason = "plan_terminal"
        else:
            reason = _submission_content_refusal(row, submission)
        if reason:
            conn.rollback()
            return False, reason
        now = time.time()
        conn.execute("UPDATE plane_dispatches SET consumed_at = ? WHERE plan_id = ?",
                     (now, submission.plan_id))
        conn.execute(
            """INSERT INTO validation_runs
               (plan_id, status, confidence, confirmed, summary, evidence, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (submission.plan_id, submission.status, submission.confidence, int(submission.confirmed),
             submission.summary, submission.evidence, now),
        )
        conn.execute("UPDATE test_plans SET status = ? WHERE plan_id = ?",
                     (submission.status, submission.plan_id))
        conn.commit()
        return True, "accepted"
    finally:
        conn.close()


def record_plan_dispatch(plan_id: str, *, status: str, validator: str, summary: str = "",
                         confidence: float = 0.0, confirmed: bool = False,
                         evidence: str = "", tested: Sequence[dict] = ()) -> tuple[bool, str]:
    """Bind a harness-side validator run to a still-proposed plan (plan_dispatch).

    A planner plan names a capability, not the validator that implements it, so
    its id never matches the validator's own plan and its row stayed `proposed`
    even when that validator ran on the same finding. The result is recorded
    under the same confirmation policy as persist_validation_submission: a
    capability that cannot confirm records `observed`. Only a `proposed` plan is
    bound, so a Burp or earlier result is never overwritten. `tested`: every input the
    validator tested for this plan (coverage_status.leg_of)."""
    conn = store_schema._connect()
    try:
        row = conn.execute("SELECT capability, status FROM test_plans WHERE plan_id = ?",
                           (plan_id,)).fetchone()
        if not row:
            return False, "unknown test plan"
        if row[1] != "proposed":
            return False, "plan already has a result"
        observed = bool(confirmed) and not capability_can_confirm(row[0])
        if confirmed and not observed and status != "confirmed":
            return False, "confirmed result has invalid status"
        out_status = "observed" if observed else status
        note = f"dispatched by the harness via {validator}"
        _record_legs(conn, conn.execute(
            """INSERT INTO validation_runs
               (plan_id, status, confidence, confirmed, summary, evidence, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (plan_id, out_status, confidence, int(bool(confirmed) and not observed),
             f"{note}: {summary}" if summary else note, evidence or "", time.time())).lastrowid, tested)
        conn.execute("UPDATE test_plans SET status = ? WHERE plan_id = ?", (out_status, plan_id))
        conn.execute("INSERT OR REPLACE INTO plan_dispatch_notes VALUES (?, ?, ?)",
                     (plan_id, note, time.time()))
        conn.commit()
        return True, "accepted"
    finally:
        conn.close()


def mark_plan_not_dispatchable(plan_id: str, reason: str) -> bool:
    """Record why the harness could not run a proposed plan itself (no local
    validator, active mode off, validator declined). No validation_runs row is
    written: nothing ran. The Burp plane may still execute the plan later."""
    conn = store_schema._connect()
    try:
        cur = conn.execute(
            "UPDATE test_plans SET status = 'not_dispatchable' "
            "WHERE plan_id = ? AND status = 'proposed'", (plan_id,))
        if cur.rowcount > 0:
            conn.execute("INSERT OR REPLACE INTO plan_dispatch_notes VALUES (?, ?, ?)",
                         (plan_id, reason[:300], time.time()))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def plan_dispatch_notes(host: str) -> list[dict]:
    """Status and dispatch note per plan for a host, for reports and tests."""
    conn = store_schema._connect()
    try:
        rows = conn.execute(
            "SELECT p.plan_id, p.capability, p.finding_class, p.status, COALESCE(n.note, '') "
            "FROM test_plans p LEFT JOIN plan_dispatch_notes n ON n.plan_id = p.plan_id "
            "WHERE p.host = ? ORDER BY p.created_at", (host,)).fetchall()
    finally:
        conn.close()
    return [{"plan_id": r[0], "capability": r[1], "finding_class": r[2], "status": r[3],
             "dispatch_note": r[4]} for r in rows]
