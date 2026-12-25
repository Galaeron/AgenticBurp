"""DDL of the harness state store: every CREATE string and its version constant.

The numbered migrations in store_migrations run these strings; repositories read the
version constants they key rows on. Plain data: no connection, no store module.

Part of the split of harness.store. Callers outside the store import these names from
harness.store, the facade. Other store modules import this module and read its names at
call time (`store_ddl.<name>`).
"""
from __future__ import annotations


_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    url TEXT NOT NULL,
    method TEXT NOT NULL,
    agent TEXT NOT NULL,
    vulnerability_class TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    summary TEXT NOT NULL,
    basis TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    suggested_test TEXT NOT NULL DEFAULT '',
    owasp_category TEXT,
    review_verdict TEXT,
    confirmed INTEGER NOT NULL DEFAULT 0,
    fingerprint TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    finding_id TEXT NOT NULL DEFAULT '',
    case_id TEXT NOT NULL DEFAULT '',
    proof_id TEXT NOT NULL DEFAULT '',
    oracle_verified INTEGER NOT NULL DEFAULT 0,
    verification_state TEXT NOT NULL DEFAULT 'candidate',
    oracle_capsule_id TEXT NOT NULL DEFAULT '',
    exchange_id TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL DEFAULT '',
    engagement_id TEXT NOT NULL DEFAULT '',
    captured_principal_id TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(host);
"""


_PLAN_SCHEMA = """
CREATE TABLE IF NOT EXISTS test_plans (
    plan_id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    url TEXT NOT NULL,
    capability TEXT NOT NULL,
    finding_class TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    execution_plane TEXT NOT NULL DEFAULT 'burp',
    status TEXT NOT NULL DEFAULT 'proposed',
    source_exchange_hash TEXT NOT NULL DEFAULT '',
    mutation_json TEXT NOT NULL DEFAULT '{}',
    success_signals_json TEXT NOT NULL DEFAULT '[]',
    severity TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0.0,
    escalated INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS validation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence REAL NOT NULL,
    confirmed INTEGER NOT NULL,
    summary TEXT NOT NULL,
    evidence TEXT NOT NULL,
    created_at REAL NOT NULL,
    FOREIGN KEY(plan_id) REFERENCES test_plans(plan_id)
);
CREATE INDEX IF NOT EXISTS idx_validation_runs_plan ON validation_runs(plan_id);
"""

_CHAIN_SCHEMA = """
CREATE TABLE IF NOT EXISTS chains_detected (
    host TEXT NOT NULL,
    chain_signature TEXT NOT NULL,
    detected_at REAL NOT NULL,
    PRIMARY KEY (host, chain_signature)
);
"""

_COVERAGE_SCHEMA = """
CREATE TABLE IF NOT EXISTS coverage_overrides (
    host TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    PRIMARY KEY (host, category)
);
"""

_IDENTITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    notes TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    host TEXT NOT NULL,
    exchange_hash TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    FOREIGN KEY(identity_id) REFERENCES identities(id)
);
CREATE INDEX IF NOT EXISTS idx_sessions_identity ON sessions(identity_id);
CREATE INDEX IF NOT EXISTS idx_sessions_host ON sessions(host);
"""

# Case-bound structured proof records. Additive -- a new table, so a
# database created by an earlier build gets it via CREATE TABLE IF NOT EXISTS on
# the next _connect() (legacy rows in other tables are untouched and stay readable).
# Append-only: proof_id is unique per attempt, so a later re-run never overwrites an
# earlier confirmed proof of the same case (best_proof_for_case picks the strongest).
_EVIDENCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS proof_records (
    proof_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    principal_id TEXT NOT NULL DEFAULT '',
    request_template_id TEXT NOT NULL DEFAULT '',
    check_id TEXT NOT NULL DEFAULT '',
    parameter_location TEXT NOT NULL DEFAULT '',
    parameter_name TEXT NOT NULL DEFAULT '',
    workflow_state_id TEXT NOT NULL DEFAULT '',
    finding_ref TEXT NOT NULL DEFAULT '',
    validator TEXT NOT NULL DEFAULT '',
    validator_version TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL DEFAULT 'inconclusive',
    executed INTEGER NOT NULL DEFAULT 0,
    legacy INTEGER NOT NULL DEFAULT 0,
    baseline_artifact_id TEXT NOT NULL DEFAULT '',
    attack_artifact_id TEXT NOT NULL DEFAULT '',
    control_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
    expected_invariant TEXT NOT NULL DEFAULT '',
    observed_result TEXT NOT NULL DEFAULT '',
    limitation TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proof_case ON proof_records(case_id);
CREATE INDEX IF NOT EXISTS idx_proof_run ON proof_records(run_id);
"""

# The policy fingerprint a proof was decided under (ProofRecord.
# policy_fingerprint), so proofs read back from the store group exactly as in-run
# proofs do. Versioned additive migration: a NEW side table keyed on proof_id plus
# the 'proof-identity-schema' marker in state_metadata. proof_records itself is not
# altered and PRAGMA user_version stays the finding-fingerprint re-key's, so the
# legacy schema is unchanged (test_observation_migration). Nothing is backfilled:
# a proof without a row here (written before this table, or by a validator with no
# policy) reads as policy "" -- unknown, which never merges routes. A row of
# another identity_version also reads as "". Rollback: DROP TABLE proof_identity
# and delete the marker; the previous build never reads either.
_PROOF_IDENTITY_VERSION = 1
_PROOF_IDENTITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS proof_identity (
    proof_id TEXT PRIMARY KEY,
    policy_fingerprint TEXT NOT NULL,
    identity_version INTEGER NOT NULL,
    created_at REAL NOT NULL
);
"""

# ProofRecord.evidence_source ("tool_reported": an external tool's detection the
# harness did not reproduce), so a stored proof is accounted like the in-run one.
# Additive side table keyed on proof_id, in proof_identity's pattern: proof_records
# is not altered, nothing is backfilled, and a proof without a row reads as "" (the
# validator's own exchanges). Rollback: DROP TABLE proof_evidence_source; the
# previous build never reads it.
_PROOF_EVIDENCE_SOURCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS proof_evidence_source (
    proof_id TEXT PRIMARY KEY,
    evidence_source TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""

# ProofRecord's assessment (counterevidence, confidence_rationale, measured impact,
# proven_by; harness.proof_assessment), as one JSON object per proof. Additive side
# table keyed on proof_id (migration 4): proof_records is not altered, nothing is
# backfilled, and a proof without a row reads back with the defaults, i.e. exactly
# as it was written. Rollback: DROP TABLE proof_assessment.
_PROOF_ASSESSMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS proof_assessment (
    proof_id TEXT PRIMARY KEY,
    assessment_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""

# Persistence of the operator's per-target declarations (protected_paths and
# authz.owners-shaped entries), saved only by an explicit save and read only when a
# request opts in (server: PUT /engagement/{host}/declarations, investigate's
# use_saved_declarations). Paths and identity labels only -- entries are validated
# against the declaration grammars before they are written, so no header, cookie,
# token or body can be stored. Versioned additive migration (side-table pattern): a
# NEW side table plus the 'engagement-declarations-schema' marker in state_metadata;
# no legacy table is altered and PRAGMA user_version stays the fingerprint re-key's.
# Keyed on (lower-cased host, effective port), so two services on one host never
# share declarations. A row of another declarations_version reads as nothing saved.
# Rollback: DROP TABLE engagement_declarations and delete the marker; the previous
# build never reads either.
_DECLARATIONS_VERSION = 1
_DECLARATIONS_SCHEMA = """
CREATE TABLE IF NOT EXISTS engagement_declarations (
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    protected_paths_json TEXT NOT NULL DEFAULT '[]',
    owners_json TEXT NOT NULL DEFAULT '[]',
    declarations_version INTEGER NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (host, port)
);
"""

# Finding dedup (2026-11-03): the input a finding names (parameter_location/
# parameter_name), so a finding with no proof record still reports it -- the
# fingerprint always hashed it, but nothing read it back. Versioned additive
# migration (side-table pattern): a NEW side table keyed on the findings row's
# unique key (fingerprint, case_id) plus the 'finding-inputs-schema' marker in
# state_metadata; findings itself is not altered. Nothing is backfilled: a finding
# with no row here and no proof record was written before this table and reads as
# input_recorded=False ("unknown", never "no input"). '' in both columns is a
# finding that named no input. Rollback: DROP TABLE finding_inputs and delete the
# marker; the previous build never reads either.
_FINDING_INPUTS_VERSION = 1
_FINDING_INPUTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_inputs (
    fingerprint TEXT NOT NULL,
    case_id TEXT NOT NULL,
    parameter_location TEXT NOT NULL,
    parameter_name TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (fingerprint, case_id)
);
"""

# The severity a finding had before a confirmation or noise gate lowered it: one row
# per findings row that was lowered. Additive side table (migration 5); findings is
# not altered. Rollback: DROP TABLE finding_severity.
_VALIDATION_LEGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS validation_run_legs (
    run_id INTEGER PRIMARY KEY,
    legs_json TEXT NOT NULL
);
"""

_FINDING_SEVERITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_severity (
    fingerprint TEXT NOT NULL,
    case_id TEXT NOT NULL,
    original_severity TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (fingerprint, case_id)
);
"""

# Plan dispatch (2026-11-03): why the harness bound, ran or could not run a
# planner plan (plan_dispatch). Versioned additive side table keyed on
# test_plans.plan_id plus the 'plan-dispatch-schema' marker; test_plans itself is
# not altered. Rollback: DROP TABLE plan_dispatch_notes and delete the marker; the
# previous build never reads either.
_PLAN_DISPATCH_VERSION = 1
_PLAN_DISPATCH_SCHEMA = """
CREATE TABLE IF NOT EXISTS plan_dispatch_notes (
    plan_id TEXT PRIMARY KEY,
    note TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""

# The Burp plane's single-use dispatch nonce. One row per
# plan holds the sha256 of the nonce POST /test-plans/{id}/dispatch last issued
# (never the nonce itself), the policy handed to the plane, and when a
# /validation-results submission consumed it. Versioned additive side table
# keyed on test_plans.plan_id plus the 'plane-dispatch-schema' marker. Rollback:
# DROP TABLE plane_dispatches and delete the marker; the previous build never
# reads either, and its /validation-results ignores the extra nonce field.
_PLANE_DISPATCH_VERSION = 1
_PLANE_DISPATCH_SCHEMA = """
CREATE TABLE IF NOT EXISTS plane_dispatches (
    plan_id TEXT PRIMARY KEY,
    nonce_sha256 TEXT NOT NULL,
    policy_json TEXT NOT NULL,
    issued_at REAL NOT NULL,
    consumed_at REAL
);
"""

# The durable stream for harness.evidence_ledger.EvidenceLedger. Append-only
# (event_id is the primary key and every write is INSERT OR IGNORE -- a caller
# re-persisting the same event, e.g. after a retry, is a no-op, never an overwrite)
# so the audit trail behind reconstruct()/reproduction_recipe() survives a process
# restart, independent of the in-memory singleton. Purely additive: nothing else
# reads or writes this table, so it cannot change any verdict/severity/scope logic.
_LEDGER_SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    finding_ref TEXT NOT NULL,
    case_ref TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    engagement_id TEXT NOT NULL DEFAULT '',
    captured_principal_id TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_finding_ref ON ledger_events(finding_ref);
"""
# Tamper evidence for ledger_events. One ledger_chain row per
# chained event (keyed on ledger_events.event_id) holds `seq` (a store-wide,
# increasing append number), `prev_hash` (the `row_hash` of the previous chained
# event of the SAME finding_ref; '' for the first) and `row_hash` (sha256 over the
# event's canonical content and prev_hash -- see store_ledger.ledger_row_hash).
# The chain is per finding_ref, not store-wide, because the wipe paths delete a
# finding_ref's events as a whole: a store-wide chain would break at every
# legitimate wipe. Events written before this change have no ledger_chain row and
# read as "unchained legacy". Versioned additive side table plus the
# 'ledger-chain-schema' marker; ledger_events itself is unchanged. Rollback: DROP
# TABLE ledger_chain and delete the marker; the previous build never reads either.
_LEDGER_CHAIN_VERSION = 1
_LEDGER_CHAIN_SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger_chain (
    event_id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_chain_seq ON ledger_chain(seq);
"""

# Content-addressed, ALREADY-REDACTED request/response evidence blobs.
# This is a NEW persistence sink for exchange bodies/headers (today only a URL and
# an "HTTP {status}" string are ever stored) -- callers (run_context._artifact) MUST
# redact with harness.security before calling put_evidence_blob; this table stores
# bytes verbatim and does not know how to redact. Keyed by sha256(data) so writing
# the same bytes twice is a no-op (INSERT OR IGNORE) and a hash IS the durable proof
# of content identity: evidence_blob_resolves() recomputes the hash of whatever is on
# disk and compares, so a corrupted/truncated row is honestly reported as unresolved
# rather than silently served. Purely additive and read-only from every verdict/
# severity/scope decision's perspective -- only the resolvability assessment
# (evidence_ledger._assess_completeness) and report/API display consult it.
_EVIDENCE_BLOB_SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_blobs (
    sha256 TEXT PRIMARY KEY,
    data BLOB NOT NULL,
    created_at REAL NOT NULL
);
"""

# Observed object-ownership facts (who owns / can reach an object), with
# provenance. Additive; unknown ownership is simply absent (never guessed). The
# principal metadata (tenant/permissions/trust) is added to the existing identities
# table via migration in _connect() -- reusing that storage, not a second registry.
_PRINCIPAL_SCHEMA = """
CREATE TABLE IF NOT EXISTS ownership_facts (
    object_ref TEXT PRIMARY KEY,
    owner_principal_id TEXT NOT NULL DEFAULT '',
    tenant TEXT,
    shared_with_json TEXT NOT NULL DEFAULT '[]',
    public INTEGER NOT NULL DEFAULT 0,
    provenance TEXT NOT NULL DEFAULT '',
    observed_at REAL NOT NULL
);
"""

# P1.8: operator-declared, REVERSIBLE issue-merge overrides (issues.py's
# automatic grouping stays untouched; this is a separate, removable layer on
# top of it). Keyed by (host, source_id) so unmerging is just DELETEing the
# row -- group_findings_into_issues()'s output is recomputed from the
# underlying findings every time, so removing the override row restores the
# original split exactly, with no destructive mutation ever applied to a
# finding or an Issue.
_ISSUE_MERGE_SCHEMA = """
CREATE TABLE IF NOT EXISTS issue_merges (
    host TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (host, source_id)
);
"""

# Supplied observations, retained whether or not they produced a finding,
# so a later analysis of the same endpoint can compare against them. Immutable
# capture facts live in exchange_observations (only the deletion tombstone ever
# updates a row); correctable analyst attribution is an append-only revision
# stream in observation_attributions (the highest revision is current). Scope is
# (host, engagement_id): '' is the site's shared pile, a nonempty id a named
# pile. exchange_id is the same value persist_findings records, so
# finding_observations remains the finding<->exchange link. Additive: an older
# database gains both empty tables on its next _connect(); nothing is backfilled
# from findings, because a finding summary is not a captured observation.
_OBSERVATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS exchange_observations (
    observation_id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    engagement_id TEXT NOT NULL DEFAULT '',
    exchange_id TEXT NOT NULL,
    id_source TEXT NOT NULL,
    content_digest TEXT NOT NULL,
    captured_principal_id TEXT NOT NULL,
    method TEXT NOT NULL,
    url_redacted TEXT NOT NULL DEFAULT '',
    normalized_endpoint TEXT NOT NULL,
    captured_at REAL,
    ingested_at REAL NOT NULL,
    capture_source TEXT NOT NULL DEFAULT 'unknown',
    completeness TEXT NOT NULL DEFAULT 'unknown',
    state_version TEXT,
    facts_json TEXT NOT NULL DEFAULT '{}',
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    evidence_truncated INTEGER NOT NULL DEFAULT 0,
    first_run_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    deleted_at REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_exchange_observations_scope
    ON exchange_observations(host, engagement_id, exchange_id);
CREATE INDEX IF NOT EXISTS idx_exchange_observations_endpoint
    ON exchange_observations(host, engagement_id, normalized_endpoint);
CREATE TABLE IF NOT EXISTS observation_attributions (
    observation_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    engagement_id TEXT NOT NULL DEFAULT '',
    principal_ref TEXT,
    role TEXT,
    tenant TEXT,
    session_ref TEXT,
    source TEXT NOT NULL DEFAULT 'unknown',
    reason TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    PRIMARY KEY (observation_id, revision)
);
"""
