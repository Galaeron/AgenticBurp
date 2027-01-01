"""Proof and evidence-blob repository of the harness state store.

Structured proof records and the content-addressed evidence blob store.

Part of the split of harness.store. Callers outside the store import these names from
harness.store, the facade. Other store modules import this module and read its names at
call time (`store_proofs.<name>`), so a patch reaches them on the owner; the mutable state lives in
store_state.
"""
from __future__ import annotations
import sqlite3
import time
import hashlib
import hmac
import json
from harness import proof_assessment
from harness import store_ddl
from harness import store_ledger
from harness import store_schema
from harness import store_state
from harness import store_writer


def persist_proof_record(proof) -> tuple[bool, str]:
    """Persist one structured proof attempt, append-only.

    Rejects a proof whose case ref is inconsistent -- a forged/unknown case whose
    case_id does not match its own identity-bearing fields. Uses INSERT OR IGNORE
    keyed on the per-attempt proof_id, so re-persisting is idempotent and a later
    weaker attempt never overwrites an earlier stronger proof of the same case
    (best_proof_for_case selects the strongest)."""
    from harness.evidence import ProofRecord  # local import: evidence has no store dependency
    if not isinstance(proof, ProofRecord):
        return False, "not a ProofRecord"
    if not proof.case.consistent:
        return False, "unknown_or_forged_case"
    c = proof.case
    conn = store_schema._connect()
    try:
        conn.execute(
            f"INSERT OR IGNORE INTO proof_records ({store_schema._PROOF_COLUMNS}) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (proof.proof_id, c.run_id, c.case_id, c.principal_id, c.request_template_id,
             c.check_id, c.parameter_location, c.parameter_name, c.workflow_state_id, c.finding_ref,
             proof.validator, proof.validator_version, proof.verdict.value,
             int(proof.executed), int(proof.legacy), proof.baseline_artifact_id,
             proof.attack_artifact_id, json.dumps(list(proof.control_artifact_ids)),
             proof.expected_invariant, proof.observed_result, proof.limitation,
             proof.created_at),
        )
        if proof.policy_fingerprint:
            conn.execute(
                "INSERT OR IGNORE INTO proof_identity (proof_id, policy_fingerprint, identity_version, "
                "created_at) VALUES (?,?,?,?)",
                (proof.proof_id, proof.policy_fingerprint, store_ddl._PROOF_IDENTITY_VERSION, proof.created_at))
        if getattr(proof, "evidence_source", ""):
            conn.execute(
                "INSERT OR IGNORE INTO proof_evidence_source (proof_id, evidence_source, created_at) "
                "VALUES (?,?,?)", (proof.proof_id, proof.evidence_source, proof.created_at))
        assessment = proof.assessment()
        if assessment:
            conn.execute(
                "INSERT OR IGNORE INTO proof_assessment (proof_id, assessment_json, created_at) "
                "VALUES (?,?,?)", (proof.proof_id, json.dumps(assessment, sort_keys=True),
                                   proof.created_at))
        conn.commit()
        return True, "accepted"
    finally:
        conn.close()


def _proof_row_to_dict(row) -> dict:
    """Reconstruct a ProofRecord.to_dict()-shaped dict (nested case) from a row."""
    (proof_id, run_id, case_id, principal_id, request_template_id, check_id,
     parameter_location, parameter_name, workflow_state_id, finding_ref, validator, validator_version,
     verdict, executed, legacy, baseline_artifact_id, attack_artifact_id,
     control_artifact_ids_json, expected_invariant, observed_result, limitation, created_at,
     policy_fingerprint, evidence_source, assessment_json) = row
    return {
        "proof_id": proof_id,
        "case": {"run_id": run_id, "case_id": case_id, "principal_id": principal_id,
                 "request_template_id": request_template_id, "check_id": check_id,
                 "parameter_location": parameter_location, "parameter_name": parameter_name,
                 "workflow_state_id": workflow_state_id, "finding_ref": finding_ref},
        "validator": validator, "validator_version": validator_version, "verdict": verdict,
        "executed": bool(executed), "legacy": bool(legacy),
        "baseline_artifact_id": baseline_artifact_id, "attack_artifact_id": attack_artifact_id,
        "control_artifact_ids": json.loads(control_artifact_ids_json or "[]"),
        "expected_invariant": expected_invariant, "observed_result": observed_result,
        "limitation": limitation, "created_at": created_at,
        "policy_fingerprint": policy_fingerprint or "",
        **({"evidence_source": evidence_source} if evidence_source else {}),
        **_assessment_of(assessment_json),
    }


def _assessment_of(assessment_json: str) -> dict:
    """The stored assessment object; {} for a proof written before the table (or
    an unreadable row, which then reads as an unassessed proof, never a stronger one)."""
    if not assessment_json:
        return {}
    try:
        value = json.loads(assessment_json)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def proofs_for_case(case_id: str) -> list[dict]:
    """All proof attempts for one case, oldest first (append-only history)."""
    conn = store_schema._connect()
    try:
        rows = conn.execute(
            f"SELECT {store_schema._PROOF_SELECT} WHERE p.case_id = ? ORDER BY p.created_at ASC",
            (case_id,)).fetchall()
        return [_proof_row_to_dict(r) for r in rows]
    finally:
        conn.close()


def newest_confirming_proof_at() -> float:
    """When the newest confirming proof of any case was made; 0.0 without one."""
    conn = store_schema._connect()
    try:
        row = conn.execute("SELECT MAX(created_at) FROM proof_records WHERE verdict = 'confirmed'").fetchone()
        return float(row[0] or 0.0)
    finally:
        conn.close()


def best_proof_for_case(case_id: str) -> dict | None:
    """The strongest proof attempt for a case (confirmed > controlled_negative >
    inconclusive/blocked > error; ties break to the most recent). A later weaker
    attempt never displaces an earlier stronger one."""
    from harness.evidence import Verdict
    proofs = proofs_for_case(case_id)
    if not proofs:
        return None
    return max(proofs, key=lambda d: (Verdict(d["verdict"]).rank(), d["created_at"]))


# ---------------------------------------------------------------------------
# Content-addressed evidence blob store. Callers MUST redact a
# blob's bytes (harness.security.redact_secrets_in_url / redact_headers /
# redact_secrets_in_body) BEFORE calling put_evidence_blob -- this store has
# no redaction logic of its own and persists exactly what it is given.
# ---------------------------------------------------------------------------

# The redaction assertion. Callers redact, but nothing checked it. Every blob
# is now re-run through the project's own redactors (harness.evidence_redaction); a
# correctly redacted blob changes nothing. What happens when one would change is
# EVIDENCE_BLOB_UNREDACTED_POLICY:
#   "flag"   -- store the blob as before, count it and log a warning (no values).
#               The DEFAULT: it changes no live behaviour. `verify_evidence_ledger
#               --check-blobs` lists the flagged blobs from the stored data.
#   "refuse" -- raise UnredactedEvidenceError and store nothing. The callers already
#               catch a failed write and mark the evidence degraded.
# "refuse" is the safer end state but is an owner decision: it could degrade evidence
# if a caller's redaction is weaker than this check, which only a live run can show.
# A call can override the policy with `unredacted=`.
EVIDENCE_BLOB_UNREDACTED_POLICY = "flag"


class UnredactedEvidenceError(ValueError):
    """put_evidence_blob refused a blob the redactors would still change."""


def evidence_blob_redaction_status() -> dict:
    """Process-lifetime count of blobs stored under the "flag" policy that the
    redactors would still have changed, plus the policy in force."""
    with store_state._STATS_LOCK:
        flags = store_state._UNREDACTED_BLOB_FLAGS
    return {"policy": EVIDENCE_BLOB_UNREDACTED_POLICY, "unredacted_flags": flags,
            "lifetime": "process"}


def put_evidence_blob(data: bytes, *, unredacted: str | None = None) -> str:
    """Store `data` keyed by its own sha256 hex digest; returns that digest.

    Idempotent: INSERT OR IGNORE means storing the same bytes twice is a
    no-op, never a duplicate row or an overwrite -- the table is content-
    addressed, so the same hash always means the same bytes.

    `data` must already be redacted (see the comment above): a blob the
    redactors would still change is handled per `unredacted` ("flag" or
    "refuse"; default EVIDENCE_BLOB_UNREDACTED_POLICY).
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"evidence blob data must be bytes, got {type(data).__name__}")
    policy = unredacted or EVIDENCE_BLOB_UNREDACTED_POLICY
    if policy not in ("flag", "refuse"):
        raise ValueError(f"unredacted must be 'flag' or 'refuse', got {policy!r}")
    from harness.evidence_redaction import redaction_findings
    try:
        findings = redaction_findings(data)
    except Exception:  # boundary: records check-failed: unverifiable, not clean
        findings = [("check-failed", "")]
    if findings:
        kinds = ", ".join(sorted({kind for kind, _ in findings}))
        if policy == "refuse":
            raise UnredactedEvidenceError(
                f"evidence blob not stored: {len(findings)} unredacted field(s) ({kinds})")
        with store_state._STATS_LOCK:
            store_state._UNREDACTED_BLOB_FLAGS += 1
        import logging
        logging.getLogger("harness.store").warning(
            "evidence blob stored with %d unredacted field(s) (%s); the caller must redact "
            "before put_evidence_blob", len(findings), kinds)
    digest = hashlib.sha256(data).hexdigest()
    # Called from the event loop (the run context records each send's blobs
    # from inside a coroutine), the INSERT is queued on the store writer thread. The
    # digest is known now; every blob reader drains the queue first.
    store_writer.write_or_defer(_insert_evidence_blob, digest, bytes(data), time.time())
    return digest


def _insert_evidence_blob(digest: str, data: bytes, created_at: float) -> None:
    conn = store_schema._connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO evidence_blobs (sha256, data, created_at) VALUES (?, ?, ?)",
            (digest, sqlite3.Binary(data), created_at))
        conn.commit()
    finally:
        conn.close()


def iter_evidence_blobs(db_path=None):
    """`(sha256, bytes)` for every stored blob, read-only, for the ledger verifier."""
    store_writer.drain_deferred_writes()
    conn = store_schema._open_read_only(db_path)
    try:
        for digest, data in conn.execute("SELECT sha256, data FROM evidence_blobs ORDER BY sha256"):
            yield digest, bytes(data)
    except sqlite3.OperationalError:     # a store with no blob table yet has nothing to check
        return
    finally:
        conn.close()


# Evidence read status values (read_evidence_blob). A hash mismatch is an error
# state of its own: the row exists but its bytes are not the evidence the hash
# names, so no reader may serve them. Every byte read goes through
# read_evidence_blob, which re-hashes the row, so no reader (leads, write-ups,
# the app map, exports) can serve a mismatched row.
BLOB_RESOLVED = "resolved"
BLOB_MISSING = "missing"
BLOB_HASH_MISMATCH = "hash_mismatch"


def read_evidence_blob(h: str, *, conn: "sqlite3.Connection | None" = None
                       ) -> "tuple[str, bytes | None]":
    """(status, bytes) for hash `h`, re-verified on every read.

    status is BLOB_RESOLVED (bytes are returned and hash to `h`), BLOB_MISSING
    (no row, or an empty hash) or BLOB_HASH_MISMATCH (a row exists but its bytes
    no longer hash to `h`: corrupted, truncated or rewritten). Bytes are returned
    only when resolved, so a caller cannot serve a mismatched row by mistake.

    `conn`: optional already-open connection to run this lookup on, instead
    of opening (and closing) a fresh one just for this one hash (lets
    a batched report reuse ONE connection across every blob hash it needs to
    resolve). A caller-supplied `conn` is never closed here."""
    if not h:
        return BLOB_MISSING, None
    store_writer.drain_deferred_writes()
    owns_conn = conn is None
    c = conn if conn is not None else store_schema._connect()
    try:
        row = c.execute(
            "SELECT data FROM evidence_blobs WHERE sha256 = ?", (h,)).fetchone()
    finally:
        if owns_conn:
            c.close()
    if row is None:
        return BLOB_MISSING, None
    raw = row[0]
    # A row rewritten as TEXT (e.g. by a SQL concatenation) is hashed as its UTF-8
    # bytes, so it is judged on content like any other row rather than crashing.
    data = raw.encode("utf-8", "surrogateescape") if isinstance(raw, str) else bytes(raw)
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), str(h)):
        return BLOB_HASH_MISMATCH, None
    return BLOB_RESOLVED, data


def get_evidence_blob(h: str, *, conn: "sqlite3.Connection | None" = None) -> bytes | None:
    """The bytes stored under hash `h`, or None if absent OR if they no longer
    hash to `h` (evidence integrity, 2026-11-26: every read re-verifies, so a
    corrupted row is never served; read_evidence_blob tells the two apart).
    `conn`: see read_evidence_blob."""
    return read_evidence_blob(h, conn=conn)[1]


def evidence_blob_resolves(h: str, *, conn: "sqlite3.Connection | None" = None) -> bool:
    """True iff a blob is present for hash `h` AND its bytes still hash to
    `h`. This is the storage-backed check ledger resolvability depends on --
    a present-but-corrupted row (or one that was deleted) resolves False,
    same as a hash that was never stored at all.

    `conn`: optional shared connection, forwarded to read_evidence_blob (see
    its docstring) -- for batched reports. Omitted (the default),
    each call opens its own connection."""
    return read_evidence_blob(h, conn=conn)[0] == BLOB_RESOLVED


def proofs_for_run(run_id: str) -> list[dict]:
    """Read every immutable proof attempt for exact run-level accounting."""
    conn = store_schema._connect()
    try:
        rows = conn.execute(
            f"SELECT {store_schema._PROOF_SELECT} WHERE p.run_id = ? ORDER BY p.created_at ASC",
            (run_id,)).fetchall()
        return [_proof_row_to_dict(row) for row in rows]
    finally:
        conn.close()


def _observation_resolves(proof, case_id, events) -> bool:
    checks = proof_assessment.OBSERVATION_PROOF_CHECKS.get(proof.get('validator'), frozenset())
    for event in events:
        data = event.get('data') or {}
        if (event.get('case_ref') == case_id and event.get('event_type') == 'observation'
                and data.get('artifact_id') == proof['attack_artifact_id'] and data.get('outcome') == 'ok'
                and data.get('proof_shape') == proof_assessment.OBSERVATION_PROOF_SHAPE
                and data.get('check') in checks and data.get('request') and data.get('response')
                and evidence_blob_resolves(data.get('request_blob', ''))
                and evidence_blob_resolves(data.get('response_blob', ''))):
            return True
    return False


def stored_proof_artifacts_resolve(proof):
    """Require exact case-bound successful execution events and intact evidence
    blobs; for an allow-listed decode-only check (proof_assessment.is_observation_proof),
    its one case-bound captured-exchange observation."""
    case = proof.get('case') or {}
    case_id = case.get('case_id')
    if case_id and proof_assessment.is_observation_proof(proof):
        events = store_ledger.ledger_events_for(case_id)
        if case.get('finding_ref') and case['finding_ref'] != case_id:
            events += store_ledger.ledger_events_for(case['finding_ref'])
        return _observation_resolves(proof, case_id, events)
    refs = [proof.get('baseline_artifact_id'), proof.get('attack_artifact_id'),
            *(proof.get('control_artifact_ids') or [])]
    if not case_id or not all(refs) or len(set(refs)) < 3:
        return False
    events = store_ledger.ledger_events_for(case_id)
    if case.get('finding_ref') and case['finding_ref'] != case_id:
        events += store_ledger.ledger_events_for(case['finding_ref'])
    found = set()
    for event in events:
        data = event.get('data') or {}
        if (event.get('case_ref') == case_id and event.get('event_type') == 'execution'
                and data.get('outcome') == 'ok' and data.get('artifact_id') in refs
                and data.get('request') and data.get('response')
                and evidence_blob_resolves(data.get('request_blob', ''))
                and evidence_blob_resolves(data.get('response_blob', ''))):
            found.add(data['artifact_id'])
    return all(ref in found for ref in refs)
