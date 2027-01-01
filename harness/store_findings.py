"""Findings repository of the harness state store.

Finding persistence, reads, suppressions and issue merges (the fingerprint is
store_rows.finding_fingerprint).

Part of the split of harness.store. Callers outside the store import these names from
harness.store, the facade. Other store modules import this module and read its names at
call time (`store_findings.<name>`), so a patch reaches them on the owner; the mutable state lives in
store_state.
"""
from __future__ import annotations
import sqlite3
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from harness.backup_settings import MARK as BACKUP_MARK
from harness.models import HttpExchange, Finding
from harness import store_rows
from harness import store_ddl
from harness import store_layout
from harness import store_schema
from harness import store_team
from harness import team_access


def host_of(url: str) -> str:
    try:
        return urlparse(url).netloc or url
    except Exception:  # boundary: display host only
        return url


def persist_findings(exchange: HttpExchange, agent_name: str, findings: list[Finding],
                      model: str = "", prompt_version: str = "", *, engagement_id: str = "",
                      run_id: str = "") -> None:
    """Store `findings` as sightings of run `run_id` ("" = no run named)."""
    if not findings:
        return
    host = host_of(exchange.url)
    engagement_id = store_rows._engagement_partition(engagement_id)
    # Always record the captured principal. prior_findings_summary filters
    # by it in every partition, so storing "" for the default (host-wide) pile
    # made a site's earlier findings invisible to later analyses by the same
    # identity. The default-pile fingerprint is unchanged (dedupe/suppression).
    captured_principal = store_layout.captured_principal_id(exchange)
    now = time.time()
    # Exact provenance. Prefer the capture driver's own id
    # (trusted transport field, not agent JSON); fall back to a stable content
    # hash of the exchange -- the same hash orchestrator_detect.py already uses
    # at :460/:944, so two exchanges with identical method+url but different
    # bodies/headers still get distinct ids even without an explicit capture_id.
    # exchange_identity is shared with record_observation so the two
    # stay joinable; it returns the same id as before for legacy exchanges.
    exchange_id, _ = store_rows.exchange_identity(exchange)
    conn = store_schema._connect()
    try:
        rows = []
        fingerprints = []
        for f in findings:
            fingerprint = store_rows.finding_fingerprint(
                host, exchange.method, exchange.url, f.vulnerability_class,
                parameter_location=getattr(f, "parameter_location", "") or "",
                parameter_name=getattr(f, "parameter_name", "") or "",
                principal_id=(captured_principal if engagement_id else getattr(f, "principal_id", "") or ""),
                engagement_id=engagement_id,
            )
            fingerprints.append(fingerprint)
            rows.append((host, exchange.url, exchange.method, agent_name, f.vulnerability_class,
                         f.severity, f.confidence, f.summary, f.basis, f.evidence, f.suggested_test,
                         f.owasp_category, f.review_verdict, int(f.confirmed), fingerprint,
                         model, prompt_version, f.finding_id, f.case_id, f.proof_id,
                         int(getattr(f, "oracle_verified", False)),
                         getattr(f, "verification_state", "candidate") or "candidate",
                         getattr(f, "oracle_capsule_id", "") or "", exchange_id, run_id, engagement_id, captured_principal, now))
        conn.executemany(
            """INSERT OR IGNORE INTO findings
               (host, url, method, agent, vulnerability_class, severity,
                confidence, summary, basis, evidence, suggested_test, owasp_category,
                review_verdict, confirmed, fingerprint, model, prompt_version,
                finding_id, case_id, proof_id, oracle_verified, verification_state,
                oracle_capsule_id, exchange_id, run_id, engagement_id, captured_principal_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", rows)
        # Finding dedup: the input each finding names, in its side table (see
        # _FINDING_INPUTS_SCHEMA). Keyed like the findings row, so a deduped
        # re-report is a no-op here too.
        conn.executemany(
            "INSERT OR IGNORE INTO finding_inputs (fingerprint, case_id, parameter_location, "
            "parameter_name, created_at) VALUES (?, ?, ?, ?, ?)",
            [(r[14], r[18] or "", getattr(f, "parameter_location", "") or "",
              getattr(f, "parameter_name", "") or "", now) for r, f in zip(rows, findings)])
        # The severity before a gate lowered it (see _FINDING_SEVERITY_SCHEMA). First report
        # wins, as for the findings row.
        conn.executemany(
            "INSERT OR IGNORE INTO finding_severity (fingerprint, case_id, original_severity, created_at) "
            "SELECT fingerprint, case_id, ?, created_at FROM findings "
            "WHERE fingerprint = ? AND case_id = ? AND created_at = ?",
            [(f.original_severity, r[14], r[18] or "", now) for r, f in zip(rows, findings) if f.original_severity])
        # One observation row per (finding, exchange), regardless of
        # whether the findings INSERT above was a fresh row or an IGNOREd
        # duplicate -- a deduped finding still records this exchange as a
        # distinct sighting. INSERT OR IGNORE on the (fingerprint, run_id,
        # exchange_id) unique index makes this idempotent on retries.
        conn.executemany(
            """INSERT OR IGNORE INTO finding_observations
               (fingerprint, run_id, exchange_id, created_at)
               VALUES (?, ?, ?, ?)""",
            [(fp, run_id, exchange_id, now) for fp in fingerprints],
        )
        conn.commit()
    finally:
        conn.close()


@dataclass(frozen=True)
class _ProofBinding:
    """One bind_confirmation_proof call: the proof, and the route, class, parameter
    and principal a stored row must match to be bound."""
    finding: Finding
    agent_name: str
    accepts_class: Any
    proof_note: str
    check: str
    param: str
    host: str
    route: str
    base: str
    principal: str | None
    engagement_id: str


def _proof_check_class(cls: str) -> str:
    """The class reading the confirmation class gate uses, so a proof binds the rows
    the gate would let it confirm ("potential_idor" beside "idor"). The
    fingerprint keeps legacy_canonicalize; this only picks rows to bind."""
    from harness.categories import finding_class
    return finding_class(cls)


def _proof_binding(exchange: HttpExchange, finding: Finding, agent_name: str, engagement_id: str,
                   principal_bound: bool, accepts_class, proof_note: str) -> _ProofBinding:
    """The binding's match keys, read from the proven exchange and finding."""
    from urllib.parse import urlsplit
    check = _proof_check_class(finding.vulnerability_class)
    param = finding.parameter_name or ""
    host = host_of(exchange.url)
    route = store_rows._normalize_endpoint(exchange.url)
    parts = urlsplit(exchange.url or "")
    base = f"{parts.scheme}://{parts.netloc}{parts.path}"
    principal = store_layout.captured_principal_id(exchange) if principal_bound else None
    return _ProofBinding(finding, agent_name, accepts_class, proof_note, check, param, host, route,
                         base, principal, store_rows._engagement_partition(engagement_id))


def _proof_candidate_rows(conn, exchange: HttpExchange, b: _ProofBinding) -> list:
    """The stored rows on the proof's host, method and route, of its class and
    parameter (and principal, when bound), that its validator speaks for."""
    rows = conn.execute(
        """SELECT f.id, f.vulnerability_class, f.confirmed,
                  COALESCE(fi.parameter_name, ''), f.fingerprint, f.url,
                  COALESCE(f.captured_principal_id, ''), COALESCE(f.review_verdict, ''),
                  f.agent FROM findings f
           LEFT JOIN finding_inputs fi ON fi.fingerprint = f.fingerprint
                                      AND fi.case_id = f.case_id
           WHERE f.host = ? AND f.method = ?
             AND (f.url IN (?, ?) OR substr(f.url, 1, ?) = ?)
             AND f.engagement_id IN (?, '')""",
        (b.host, (exchange.method or "").upper(), exchange.url, b.base, len(b.base) + 1, b.base + "?",
         b.engagement_id)).fetchall()
    same = [r for r in rows if store_rows._normalize_endpoint(r[5]) == b.route
            and _proof_check_class(r[1]) == b.check
            and r[3] in (b.param, "") and (b.principal is None or r[6] == b.principal)]
    if b.accepts_class is not None:
        same = [r for r in same if r[8] == b.agent_name or _proof_accepts(b.accepts_class, r[1])]
    return same


def _proof_accepts(accepts_class, cls: str) -> bool:
    try:
        return bool(accepts_class(cls))
    except Exception:  # boundary: fails closed: the proof binds no rows of that class
        return False


def _bind_proof_rows(conn, same: list, b: _ProofBinding) -> list:
    """Mark the unconfirmed candidate rows confirmed by the proof; returns those bound.
    One row per fingerprint can carry the proof's case (the findings index is
    unique on fingerprint + case_id): the oldest unconfirmed row takes it and a
    same-identity duplicate stays as it was (it groups into the same issue)."""
    finding = b.finding
    bound = []
    for r in sorted({r[0]: r for r in same if not r[2]}.values()):
        notes = []
        if r[7] and r[7] != "validator-confirmed":
            notes.append(f"prior review verdict '{r[7]}' superseded by "
                         f"{b.agent_name} proof {finding.proof_id}")
        if b.proof_note:
            notes.append(b.proof_note)
        old_case = conn.execute("SELECT case_id FROM findings WHERE id = ?", (r[0],)).fetchone()[0]
        try:
            conn.execute(
                """UPDATE findings SET confirmed = 1, proof_id = ?, case_id = ?,
                        review_verdict = 'validator-confirmed',
                        confidence = MAX(confidence, ?),
                        evidence = COALESCE(evidence, '') || ?
                    WHERE id = ? AND confirmed = 0""",
                (finding.proof_id, finding.case_id, float(finding.confidence or 0.0),
                 "".join(" || " + n for n in notes), r[0]))
        except sqlite3.IntegrityError:
            continue
        # The severity it had before a gate lowered it is keyed by the case: it moves along.
        conn.execute("UPDATE OR IGNORE finding_severity SET case_id = ? WHERE fingerprint = ? AND case_id = ?",
                     (finding.case_id, r[4], old_case))
        bound.append(r)
    return bound


def bind_confirmation_proof(exchange: HttpExchange, finding: Finding, agent_name: str, *,
                            engagement_id: str = "", principal_bound: bool = False,
                            accepts_class=None, proof_note: str = "", run_id: str = "") -> int:
    """Bind a persisted confirmation proof to the stored finding(s) it proves.

    The engagement graph loop confirms dict findings in engagement state; the
    findings table (findings API, report) never heard of those proofs (r5:
    sqlmap proved SQLi on POST /rest/user/login, the stored login rows stayed
    unconfirmed). This marks confirmed only the UNCONFIRMED rows on the same
    host, method and route (`_normalize_endpoint`: query values dropped, names
    kept, the endpoint the fingerprint keys on) whose class is the proof's own
    class (categories.finding_class, the reading the confirmation class gate uses)
    and whose recorded parameter is the proven one, or is unnamed. A row of any
    other class or another parameter is never touched. When no row matches and
    none is already confirmed, the proven finding is persisted as its own row.
    `finding` must carry proof_id and case_id; a finding without them binds
    nothing. Returns the number of rows bound/added.

    The coverage drive's proofs were not dispatched for any stored row, so it
    narrows the match (r10: 143 confirmed coverage proofs, AV-EXPOSURE-01 among
    them, were never bound, so the report showed none of them):
    - principal_bound: the proof ran as one principal. Only rows recorded under
      the same captured principal (`captured_principal_id(exchange)`) are bound,
      and a row the proof creates records that principal.
    - accepts_class(vulnerability_class) -> bool: whether the proving validator
      speaks for a row of that class (its own `applies` routing). A broad class
      (info_disclosure, misconfig) covers unrelated claims; a row the validator
      would not have been routed stays as it was, and the proof gets its own row.
      Rows this agent already recorded always count as its own.
    - proof_note: what the proof showed, appended to each bound row's evidence.

    Review precedence: as before, a bound row's verdict becomes
    'validator-confirmed'. That is the PASS1 rule (orchestrator_confirm): a
    deterministic proof outranks a demoting review verdict. The findings table has
    no review_note column, so a superseded verdict is recorded in the row's
    evidence with the proof that superseded it, never dropped silently."""
    if not (finding.confirmed and finding.proof_id and finding.case_id):
        return 0
    b = _proof_binding(exchange, finding, agent_name, engagement_id, principal_bound,
                       accepts_class, proof_note)
    conn = store_schema._connect()
    try:
        same = _proof_candidate_rows(conn, exchange, b)
        now = time.time()
        bound = _bind_proof_rows(conn, same, b)
        if bound:
            # The row's recorded input is keyed by its case; re-key it to the proof's.
            conn.executemany(
                "INSERT OR IGNORE INTO finding_inputs (fingerprint, case_id, parameter_location, "
                "parameter_name, created_at) VALUES (?, ?, ?, ?, ?)",
                sorted({(r[4], finding.case_id, finding.parameter_location or "", b.param, now)
                        for r in bound}))
            conn.commit()
            return len(bound)
        if any(r[2] for r in same):
            return 0
    finally:
        conn.close()
    persist_findings(exchange, agent_name, [finding], engagement_id=b.engagement_id,
                            run_id=run_id)
    return 1


def finding_observations(fingerprints: list[str] | None = None) -> dict[str, list[str]]:
    """fingerprint -> the list of exchange_ids that produced it, read from the finding_observations link table -- NOT from
    findings.exchange_id, which only keeps the first-seen exchange for a
    finding that dedup collapsed (see persist_findings). This is how a
    caller (e.g. testing/blind-target-2/run_blind_eval.py's build_scorecard)
    recovers exact per-exchange provenance even after dedup: a fingerprint
    observed via two different exchanges gets two entries here.

    Rows with an empty exchange_id (persisted before this column existed, on
    a DB migrated from a pre-AR-3 build) are excluded, so a caller can treat
    an empty/missing entry for a fingerprint as "no exchange-level provenance
    available -- fall back to legacy (method, url) attribution."
    With `fingerprints` given, restricts to those; otherwise returns every
    fingerprint with at least one recorded observation.
    """
    conn = store_schema._connect()
    try:
        if fingerprints:
            placeholders = ",".join("?" for _ in fingerprints)
            rows = conn.execute(
                f"SELECT fingerprint, exchange_id FROM finding_observations "
                f"WHERE fingerprint IN ({placeholders}) AND exchange_id != ''",
                list(fingerprints),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT fingerprint, exchange_id FROM finding_observations WHERE exchange_id != ''"
            ).fetchall()
    finally:
        conn.close()
    result: dict[str, list[str]] = {}
    for fp, exid in rows:
        result.setdefault(fp, []).append(exid)
    return result


def finding_run_history(fingerprints: list[str]) -> dict[str, list[dict]]:
    """fingerprint -> its sightings per run, oldest run first: {run_id, first_seen,
    last_seen, exchanges}. A sighting is a run that reported the finding again, never a
    validation attempt or a verdict; run_id '' is a report no run named."""
    result: dict[str, list[dict]] = {}
    conn = store_schema._connect()
    try:
        for start in range(0, len(fingerprints), 500):      # SQLite caps bound values
            chunk = fingerprints[start:start + 500]
            for fp, run_id, first, last, count in conn.execute(
                    "SELECT fingerprint, run_id, MIN(created_at), MAX(created_at), COUNT(*) "
                    f"FROM finding_observations WHERE fingerprint IN ({','.join('?' * len(chunk))}) "
                    "GROUP BY fingerprint, run_id ORDER BY MIN(created_at)", chunk):
                result.setdefault(fp, []).append(
                    {"run_id": run_id, "first_seen": first, "last_seen": last, "exchanges": count})
    finally:
        conn.close()
    return result


def _strip_backticks(text: str) -> str:
    return text.replace("`", "'")


def prior_findings_summary(url: str, exclude_url: str | None = None, limit: int = 8,
                          *, engagement_id: str = "", captured_principal: str | None = None) -> str:
    """
    Compact, prompt-ready summary of what's already been found on this
    host, most recent first. Intentionally small and lossy (a prior, not
    a full record) -- its job is to let an agent notice "this finding is
    more significant given what else is on this host", not to
    reconstruct full history.
    """
    host = host_of(url)
    conn = store_schema._connect()
    try:
        rows = conn.execute(
            """SELECT url, vulnerability_class, severity, confidence, summary
               FROM findings WHERE host = ? AND engagement_id = ?
               AND (? IS NULL OR captured_principal_id = ?) AND url != COALESCE(?, '')
               AND vulnerability_class NOT LIKE 'potential-attack-chain:%'
               ORDER BY created_at DESC LIMIT ?""",
            (host, store_rows._engagement_partition(engagement_id), captured_principal, captured_principal, exclude_url, limit),
        ).fetchall()
    finally:
        conn.close()

    if not rows:
        return ""
    # Found live, during this project's first real (non-substituted)
    # Ollama run: a model wrote a completely ordinary finding summary
    # using Markdown code-formatting for a path -- "The `/api/avatar`
    # endpoint returns potentially sensitive data..." -- which got
    # persisted, then fed back verbatim into every SUBSEQUENT exchange's
    # prompt for the same host via this function. prompt_validator.py's
    # backtick-command-substitution pattern (`` `[^`\n]{1,200}` ``,
    # deliberately broad -- see its own comment) matched the backtick-
    # quoted path, failing prompt validation for every agent on every
    # remaining exchange for that host for the rest of the run. Unlike
    # raw exchange data (genuinely untrusted, and validated for good
    # reason), this text is the harness's OWN prior model output; the
    # only value backticks add here is Markdown styling, which nothing
    # downstream renders anyway. Stripping them breaks the propagation
    # at its source rather than trying to special-case every blocked
    # pattern this text might one day happen to also contain.
    lines = [
        f"- [{sev}, confidence {conf:.2f}] {vclass} at {u}: {_strip_backticks(summary)}"
        for (u, vclass, sev, conf, summary) in rows
    ]
    return "\n".join(lines)


def all_host_findings(url: str, include_suppressed: bool = False, *, engagement_id: str = "",
                      captured_principal: str | None = None,
                      include_chains: bool = False, run_id: str | None = None) -> list[dict]:
    """
    Full (not summarized) finding records for a host, for chain detection
    and report generation.

    `include_chains`: speculative attack-chain hypotheses
    (vulnerability_class "potential-attack-chain:*") are rule-derived
    *relationships* between findings, not independently-detected host
    findings. They must not inflate the per-host finding count the eval
    scores, nor be fed back into agent prompts as "prior findings" (both
    read this function), so they are EXCLUDED by default. The report
    passes include_chains=True to surface them in their own section --
    they are still persisted and recorded, just kept out of the
    host-finding set every other consumer sees.

    `include_suppressed`: if False (the default), findings whose
    fingerprint has been suppressed (see `suppress_finding`) are left out
    entirely. Each returned dict always includes `fingerprint` and
    `suppressed` regardless of this flag, so a caller that DOES want to
    see suppressed findings (e.g. an "show dismissed findings" view) can
    still tell which ones they are -- this flag controls whether they're
    in the list at all, not whether the suppressed status is visible.
    """
    rows = _host_finding_rows(host_of(url), engagement_id, captured_principal, run_id)
    # method + the finding's case coordinates (parameter_location/parameter_name/
    # principal_id, from its linked proof) are surfaced for issue grouping and
    # export -- additive keys; existing consumers read by name and are unaffected.
    results = [_host_finding_record(row, engagement_id) for row in rows]
    _resolve_confirmation_proofs(results)
    if not include_suppressed:
        results = [r for r in results if not r["suppressed"]]
    if not include_chains:
        results = [r for r in results
                   if not r["vulnerability_class"].startswith("potential-attack-chain:")]
    return results


def _host_finding_rows(host: str, engagement_id: str, captured_principal: str | None,
                       run_id: str | None) -> list:
    """The host's stored finding rows in the partition (and principal and run, when
    named), oldest first, with their proof, input and suppression columns."""
    if team_access.hidden(host):
        return []
    conn = store_schema._connect()
    try:
        return conn.execute(
            """SELECT f.url, f.vulnerability_class, f.severity, f.confidence, f.summary,
                      f.evidence, f.suggested_test, f.owasp_category, f.basis, f.confirmed,
                      f.agent, f.fingerprint, f.finding_id, f.case_id, f.proof_id,
                      f.method, f.review_verdict,
                      COALESCE((SELECT parameter_location FROM proof_records WHERE case_id = f.case_id LIMIT 1),
                               fi.parameter_location),
                      COALESCE((SELECT parameter_name FROM proof_records WHERE case_id = f.case_id LIMIT 1),
                               fi.parameter_name),
                      (SELECT principal_id FROM proof_records WHERE case_id = f.case_id LIMIT 1),
                      s.fingerprint IS NOT NULL AS suppressed,
                      f.oracle_verified, f.verification_state, f.oracle_capsule_id,
                      f.exchange_id, f.run_id, f.captured_principal_id,
                      p.validator, p.workflow_state_id, i.policy_fingerprint, es.evidence_source,
                      p.observed_result, sv.original_severity, pa.assessment_json,
                      p.executed = 1 AND p.attack_artifact_id != '', f.model
               FROM findings f
               LEFT JOIN finding_suppressions s ON s.fingerprint = f.fingerprint
               LEFT JOIN proof_records p ON p.proof_id = f.proof_id AND f.proof_id != ''
               LEFT JOIN proof_identity i ON i.proof_id = p.proof_id AND i.identity_version = ?
               LEFT JOIN proof_evidence_source es ON es.proof_id = p.proof_id
               LEFT JOIN proof_assessment pa ON pa.proof_id = p.proof_id
               LEFT JOIN finding_inputs fi ON fi.fingerprint = f.fingerprint AND fi.case_id = f.case_id
               LEFT JOIN finding_severity sv ON sv.fingerprint = f.fingerprint AND sv.case_id = f.case_id
               WHERE f.host = ? AND f.engagement_id = ?
                 AND (? IS NULL OR f.captured_principal_id = ?)
                 AND (? IS NULL OR f.run_id = ?)
               ORDER BY f.created_at ASC""",
            (store_ddl._PROOF_IDENTITY_VERSION, host, store_rows._engagement_partition(engagement_id),
             captured_principal, captured_principal, run_id, run_id),
        ).fetchall()
    finally:
        conn.close()


def _host_finding_record(row, engagement_id: str) -> dict:
    """One _host_finding_rows row as the finding dict the report, API and Burp tab read.
    `engagement_id` is the caller's argument, as given."""
    from harness import finding_lifecycle, security
    (u, vc, sev, conf, s, ev, st, oc, basis, confirmed, agent, fp,
     finding_id, case_id, proof_id, method, rv, ploc, pname, principal, suppressed,
     oracle_verified, vstate, capsule_id, exchange_id, run_id, captured_principal_id,
     validator, workflow_state_id, policy_fingerprint, evidence_source, observed_result,
     original_severity, assessment_json, proof_live, model) = row
    impact = _impact_facts(assessment_json)
    return {
        "url": u, "vulnerability_class": vc, "severity": sev, "confidence": conf, "summary": s,
        # The severity before a gate lowered it, '' when none did (finding_triage's impact).
        "original_severity": original_severity or "",
        "evidence": ev, "suggested_test": st, "owasp_category": oc, "basis": basis,
        "confirmed": bool(confirmed), "agent": agent, "fingerprint": fp,
        "finding_id": finding_id, "case_id": case_id, "proof_id": proof_id,
        "method": method or "", "review_verdict": rv or "",
        # Explicit CONFIRMED/SUSPECTED/LEAD state so the findings API, the
        # report and the Burp tab can show status at a glance rather than a raw
        # confidence number.
        "lifecycle_state": finding_lifecycle.lifecycle_state(bool(confirmed), rv, evidence_source),
        # Why a LEAD is LEAD (refuted / untested / rejected / environment),
        # "" otherwise -- a refuted finding and an untested one are not the same.
        "lead_reason": finding_lifecycle.lead_reason(bool(confirmed), rv, evidence_source),
        "parameter_location": ploc or "", "parameter_name": pname or "",
        # Finding dedup: False only for a row written before finding_inputs existed
        # (no side row, no proof record) -- issues.issue_key then keeps
        # input-bearing classes apart rather than assume no input.
        "input_recorded": ploc is not None or pname is not None,
        "principal_id": principal or "", "suppressed": bool(suppressed),
        "captured_principal_id": captured_principal_id or "",
        # P0.2-API: the oracle's verdict (item #1/#2) must be readable from the
        # SAME dict the report/API/Burp panel all consume -- previously this
        # query never selected these columns, so `oracle_verified` was always
        # absent here and `derive_verification_state()` silently defaulted
        # every finding to "candidate" regardless of what was persisted.
        "oracle_verified": bool(oracle_verified), "verification_state": vstate or "candidate",
        "oracle_capsule_id": capsule_id or "",
        # Exact finding->exchange/run provenance. Additive
        # keys; '' for legacy rows persisted before this column existed.
        "exchange_id": exchange_id or "", "run_id": run_id or "", "engagement_id": engagement_id,
        # The linked proof's mechanism, workflow state and persisted policy
        # fingerprint, so issues.issue_key can group a route-independent
        # mechanism from the store alone. '' when unlinked or never fingerprinted.
        "validator": validator or "", "workflow_state_id": workflow_state_id or "",
        "policy_fingerprint": policy_fingerprint or "",
        # Whether the linked proof names an attack exchange the harness executed.
        "proof_live": bool(proof_live),
        # The linked proof's evidence source ("tool_reported"), only when it has one.
        **({"evidence_source": evidence_source} if evidence_source else {}),
        # Which model answered for the finding, only when a backup model did.
        **({"model": model} if BACKUP_MARK in (model or "") else {}),
        # What the linked proof observed (secret shapes masked), so issues.header_policy
        # can key a header-policy row on the policy its proof recorded. '' when unlinked.
        "proof_observed_result": security.sanitize_text(observed_result or ""),
        # Owner answer 2026-12-02 (q42): the linked proof's structured impact facts
        # (report-time CVSS reads them before the wording), only when it recorded some.
        **({"proof_impact_facts": impact} if impact is not None else {})}


def _impact_facts(assessment_json: str | None) -> dict | None:
    """The linked proof's structured impact facts (ProofRecord.impact_facts, stored in
    its proof_assessment object); None when it recorded none or the row does not parse."""
    import json
    try:
        value = json.loads(assessment_json) if assessment_json else None
    except ValueError:
        return None
    facts = value.get("impact_facts") if isinstance(value, dict) else None
    return dict(facts) if isinstance(facts, dict) else None


def _resolve_confirmation_proofs(results: list[dict]) -> None:
    """A stored confirmation that names a proof counts only while that exact
    proof -- same proof_id AND case_id, verdict confirmed -- is still on record.
    A missing, unresolvable or re-pointed proof is reported as proof unavailable,
    never as confirmed, on every surface that reads this function (findings API,
    Markdown report, issue/SARIF export). Rows with no proof pointer at all keep
    their legacy meaning (proof_status "none").

    An oracle verdict is only stamped onto a confirmed finding, so it falls
    with the proof. A demoted row also loses oracle_verified/verification_state,
    which the report's VERIFIED badge and the lead quarantine read."""
    for r in results:
        r["proof_status"] = "none"
    pointed = [r for r in results
               if (r["confirmed"] or r["oracle_verified"] or r["verification_state"] == "verified")
               and (r["proof_id"] or r["case_id"])]
    if not pointed:
        return
    ids = sorted({r["proof_id"] for r in pointed if r["proof_id"]})
    resolved: set[tuple[str, str]] = set()
    if ids:
        conn = store_schema._connect()
        try:
            marks = ",".join("?" for _ in ids)
            resolved = {(pid, cid) for pid, cid in conn.execute(
                f"SELECT proof_id, case_id FROM proof_records "
                f"WHERE proof_id IN ({marks}) AND verdict = 'confirmed'", ids).fetchall()}
        finally:
            conn.close()
    from harness import finding_lifecycle
    for r in pointed:
        if (r["proof_id"], r["case_id"]) in resolved:
            r["proof_status"] = "resolved"
        else:
            r["proof_status"] = "unavailable"
            r["confirmed"] = False
            r["lifecycle_state"] = finding_lifecycle.lifecycle_state(False, r["review_verdict"])
            r["lead_reason"] = finding_lifecycle.lead_reason(False, r["review_verdict"])
            r["oracle_verified"] = False
            r["verification_state"] = "candidate"


def suppress_finding(fingerprint: str, reason: str = "") -> None:
    """
    Marks a finding fingerprint as suppressed (a false positive, or
    otherwise not worth re-surfacing) so a future scan of the same host
    doesn't make the analyst re-triage it from scratch. This is the
    workflow gap named in this project's own milestones list: without
    it, re-running the harness against a target re-surfaces every
    previously-dismissed finding with no memory of the dismissal --
    undercutting the tool's whole point of not making the analyst
    re-verify things it's already told them about.

    Idempotent: suppressing an already-suppressed fingerprint just
    updates the reason/timestamp, via INSERT OR REPLACE, rather than
    erroring on the primary key collision.

    Known limitation, stated plainly rather than silently accepted:
    `fingerprint` (computed in `persist_findings`) includes the agent's
    free-text `summary`, not just host/method/url/category. If a re-run
    produces a differently-worded summary for the exact same underlying
    issue, its fingerprint won't match a previously-suppressed one, and
    it will resurface. This suppression feature is built on the
    fingerprint scheme that already existed for same-run deduplication,
    not a new, more stable cross-run identity scheme -- reworking
    fingerprint computation to be summary-independent would be a more
    invasive change to `persist_findings`'s existing behavior and is a
    separate, deliberately-not-bundled decision for a future session.
    """
    conn = store_schema._connect()
    try:
        if store_team.hides_fingerprint(conn, fingerprint):
            raise LookupError("no such finding")
        conn.execute(
            "INSERT OR REPLACE INTO finding_suppressions (fingerprint, reason, suppressed_at) VALUES (?, ?, ?)",
            (fingerprint, reason, time.time()),
        )
        conn.commit()
    finally:
        conn.close()


def unsuppress_finding(fingerprint: str) -> bool:
    """Removes a suppression. Returns True if a row was actually removed."""
    conn = store_schema._connect()
    try:
        if store_team.hides_fingerprint(conn, fingerprint):
            return False
        cur = conn.execute("DELETE FROM finding_suppressions WHERE fingerprint = ?", (fingerprint,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def is_suppressed(fingerprint: str) -> bool:
    conn = store_schema._connect()
    try:
        row = conn.execute(
            "SELECT 1 FROM finding_suppressions WHERE fingerprint = ?", (fingerprint,)
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def list_suppressions() -> list[dict]:
    """All active suppressions, most recently suppressed first."""
    conn = store_schema._connect()
    try:
        rows = conn.execute(
            "SELECT fingerprint, reason, suppressed_at FROM finding_suppressions ORDER BY suppressed_at DESC"
        ).fetchall()
        rows = [row for row in rows if not store_team.hides_fingerprint(conn, row[0])]
    finally:
        conn.close()
    return [{"fingerprint": fp, "reason": reason, "suppressed_at": ts} for (fp, reason, ts) in rows]


def record_issue_merge(host: str, source_id: str, target_id: str) -> None:
    """Operator override (P1.8): fold issue `source_id` into `target_id` for
    `host`. Idempotent (INSERT OR REPLACE), like suppress_finding. Reversible
    by remove_issue_merge -- this is a separate override table, never a
    mutation of the underlying findings or the deterministic issue_key
    grouping, so removing the row exactly restores the automatic split."""
    if source_id == target_id:
        raise ValueError("cannot merge an issue into itself")
    conn = store_schema._connect()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO issue_merges (host, source_id, target_id, created_at) "
            "VALUES (?, ?, ?, ?)",
            (host, source_id, target_id, time.time()),
        )
        conn.commit()
    finally:
        conn.close()


def remove_issue_merge(host: str, source_id: str) -> bool:
    """Reverses a prior record_issue_merge. Returns True if a row was removed."""
    conn = store_schema._connect()
    try:
        cur = conn.execute(
            "DELETE FROM issue_merges WHERE host = ? AND source_id = ?", (host, source_id))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def all_issue_merges(host: str) -> dict[str, str]:
    """{source_id: target_id} for every active merge override on `host`."""
    if team_access.hidden(host):
        return {}
    conn = store_schema._connect()
    try:
        rows = conn.execute(
            "SELECT source_id, target_id FROM issue_merges WHERE host = ?", (host,)
        ).fetchall()
    finally:
        conn.close()
    return {source_id: target_id for (source_id, target_id) in rows}
