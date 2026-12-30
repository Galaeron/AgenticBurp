"""harness.store: the SQLite state store, as a facade over its repository modules.

Callers outside the store keep importing from here: every store name (functions, classes,
constants and the state) is bound on this module. The code lives in fifteen modules:

    store_state         the mutable process state (database path, selection, locks, stats)
    store_ddl           the DDL strings and their version constants
    store_rows          row keys (partition, finding fingerprint, exchange identity) and the
                        engagement-snapshot row codec; nothing in it connects
    store_schema        connection and the event-loop guard
    store_migrations    the numbered schema migrations and their runner (schema_version)
    store_writer        the write-behind queue for evidence written from the event loop
    store_layout        engagement store selection; engagement/principal context
    store_findings      findings, suppressions, issue merges
    store_observations  exchange observations
    store_plans         test plans, submissions, plane/plan dispatch
    store_proofs        proof records and the content-addressed evidence blobs
    store_team          whose host an id leads to, for an account that sees some clients only
    store_ledger        ledger_events plus the ledger_chain side table
    store_engagement    engagement snapshots, knowledge, coverage, identities, saved declarations
    store_maintenance   blob retention, the host wipe, engagement close and retention

The contract (harness.test_store_facade checks it):
- Each repository imports the module that owns a name and reads it there at call time
  (`store_schema._connect()`, `store_state._DB_PATH`), never through this facade. A patch
  that must reach a repository's internal call goes on the owner
  (`patch.object(store_schema, "_db_identity")`); a patch here reaches callers outside the store.
- The state lives in store_state. This module shows it: an assignment or patch here
  (`store._DB_PATH = path`) is forwarded to store_state, and store_state copies every
  rebinding back here, so both read the same value.
"""
from __future__ import annotations
import os
import sys
import types
from typing import TYPE_CHECKING

from harness import store_state as _state
if TYPE_CHECKING:   # bound at run time by _state.add_mirror below
    from harness.store_state import (
        _DB_PATH, _ACTIVE_ENGAGEMENT, _ACTIVE_STORE_PATH, _LEGACY_DB_PATH, _HELD_STORE_LOCK, _INITIALISED,
        _INIT_LOCK, _STATS_LOCK, _CONNECT_STATS, _SAVE_ENGAGEMENT_STATS, _ENGAGEMENT_WRITE, _LOOP_GUARD,
        _LOOP_GUARD_HITS, _WRITE_BEHIND, _WRITE_BEHIND_LOCK, _DB_OVERRIDE, _DEFERRED_WRITE_STATS, _DEFERRED_PENDING,
        _KEPT_CONNECTION, _LOOP_WAITERS, _UNREDACTED_BLOB_FLAGS,
    )
from harness.store_ddl import (
    _SCHEMA, _PLAN_SCHEMA, _CHAIN_SCHEMA, _COVERAGE_SCHEMA, _IDENTITY_SCHEMA, _EVIDENCE_SCHEMA,
    _PROOF_IDENTITY_VERSION, _PROOF_IDENTITY_SCHEMA, _PROOF_EVIDENCE_SOURCE_SCHEMA, _PROOF_ASSESSMENT_SCHEMA,
    _DECLARATIONS_VERSION, _DECLARATIONS_SCHEMA, _FINDING_INPUTS_VERSION, _FINDING_INPUTS_SCHEMA, _FINDING_SEVERITY_SCHEMA, _VALIDATION_LEGS_SCHEMA,
    _PLAN_DISPATCH_VERSION, _PLAN_DISPATCH_SCHEMA, _PLANE_DISPATCH_VERSION, _PLANE_DISPATCH_SCHEMA,
    _LEDGER_SCHEMA, _LEDGER_CHAIN_VERSION, _LEDGER_CHAIN_SCHEMA, _EVIDENCE_BLOB_SCHEMA, _PRINCIPAL_SCHEMA,
    _ISSUE_MERGE_SCHEMA, _OBSERVATION_SCHEMA,
)
from harness.store_rows import (
    _engagement_partition, _FINGERPRINT_ALGO_VERSION, _normalize_endpoint, finding_fingerprint,
    _CAPTURE_FIELD_DEFAULTS, _supplied_capture_fields, exchange_identity, _SPLIT_KEYS, _engagement_rows,
    _read_engagement_parts, _write_engagement_parts,
)
from harness.store_schema import (
    _CONNECT_MAX_ATTEMPTS, _CONNECT_RETRY_BASE_SLEEP, _db_identity, timing_snapshot, _connect,
    _KeptConnection, _kept_connection, close_kept_connection, _keep,
    _connect_counted, _initialise_connection, StoreCallOnEventLoop, _check_loop_guard, _PROOF_COLUMNS,
    _PROOF_SELECT, _open_read_only,
)
from harness.store_writer import (
    _WRITER_THREAD_NAME, on_event_loop, _db_path, running_deferred, _finished, _writer, _run_deferred, defer_write, _hold_loop_open,
    _loop_waiter, drain_deferred_writes, write_or_defer, _drain_before_switch,
)
from harness.store_migrations import (
    StoreSchemaTooNew, _VERSION_TABLE, _run_script, _m1_baseline, _ENGAGEMENT_PARTS_SCHEMA,
    _m2_engagement_parts, _m3_drop_work_items, _m4_proof_assessment, _m5_finding_severity, _m6_validation_run_legs, _MIGRATIONS, LATEST_SCHEMA_VERSION, _CREATE_TABLE, _INLINE_TABLES,
    expected_tables, schema_version, _refuse_newer, _missing_tables, migrate,
)
from harness.store_layout import (
    ENGAGEMENT_ENV_VAR, _ENGAGEMENTS_DIRNAME, _EXPORTS_DIRNAME, _ENGAGEMENT_DB_NAME, _ENGAGEMENT_MANIFEST,
    _ENGAGEMENT_LOCK, _CLOSING_PREFIX, _STORE_LAYOUT_VERSION, EngagementStoreActive, _named_engagement_id,
    engagement_store_key, active_engagement, legacy_store_path, engagements_root, engagement_store_dir,
    engagement_store_path, _manifest_engagement, _claim_engagement_dir, _hold_store_lock, _release_store_lock,
    interrupted_closes, select_engagement_store, captured_principal_id,
)
from harness.store_findings import (
    host_of, persist_findings, bind_confirmation_proof, finding_observations, finding_run_history, _strip_backticks,
    prior_findings_summary, all_host_findings, _resolve_confirmation_proofs, suppress_finding,
    unsuppress_finding, is_suppressed, list_suppressions, record_issue_merge, remove_issue_merge,
    all_issue_merges, _ProofBinding, _proof_check_class, _proof_binding, _proof_candidate_rows,
    _proof_accepts, _bind_proof_rows, _host_finding_rows, _host_finding_record, _impact_facts,
)
from harness.store_observations import (
    _OBSERVATION_FACTS_MAX_BYTES, _OBSERVATION_EVIDENCE_MAX_BYTES, _OBSERVATION_KEYS_MAX,
    _OBSERVATION_LABEL_MAX, _ATTRIBUTION_FIELDS, _UNSAFE_STRUCTURAL, _UNSAFE_ATTRIBUTION, _CREDENTIAL_SHAPED,
    ObservationRevisionConflict, ObservationDeleted, _observation_host, _observation_endpoint,
    _observation_id, _structural_label, _store_key, _observation_digest, _observation_facts,
    _observation_evidence, clean_observation_attribution, _unknown_attribution, _current_attributions,
    record_observation, _attribution_join, select_observations, observation_context_block,
    _blob_still_referenced, correct_observation_attribution, delete_observation, resolve_observation_refs,
    get_observation,
)
from harness.store_plans import (
    _persist_test_plans_for, persist_test_plans, persist_retry_plan, get_test_plan,
    get_lineage_attempts, _CONFIRMATION_CAPABILITIES, capability_can_confirm,
    _CONTENT_REFUSAL_MESSAGES, _submission_content_refusal, _record_legs, persist_validation_submission,
    _PLANE_DISPATCHABLE_STATUSES, PLANE_REFUSAL_REASONS, _nonce_digest, issue_plane_dispatch,
    persist_plane_submission, plane_dispatch_policy, record_plan_dispatch, mark_plan_not_dispatchable, plan_dispatch_notes,
)
from harness.store_proofs import (
    persist_proof_record, _proof_row_to_dict, _assessment_of, proofs_for_case, newest_confirming_proof_at, best_proof_for_case,
    EVIDENCE_BLOB_UNREDACTED_POLICY, UnredactedEvidenceError, evidence_blob_redaction_status, _insert_evidence_blob,
    put_evidence_blob, iter_evidence_blobs, get_evidence_blob, evidence_blob_resolves,
    proofs_for_run, stored_proof_artifacts_resolve, _observation_resolves,
    BLOB_RESOLVED, BLOB_MISSING, BLOB_HASH_MISMATCH, read_evidence_blob,
)
from harness.store_team import (
    _HOST_TABLES, _REFERENCE_HOSTS, _all_hidden, fingerprint_hosts, hides_evidence, hides_fingerprint, hides_plan,
    hides_reference, host_is_known,
)
from harness.store_ledger import (
    _CHAIN_HEAD, persist_ledger_event, ledger_row_hash, LEDGER_CHAIN_VERSION, _LEDGER_CHAIN_COLUMNS, _LEDGER_CHAIN_LINK,
    iter_ledger_chain_rows,
    ledger_events_for, ledger_events_for_many,
)
from harness.store_engagement import (
    EngagementRevisionConflict, _read_engagement, _write_engagement, save_engagement, load_engagement,
    mutate_engagement, save_knowledge_note, list_knowledge_notes, is_chain_already_detected,
    mark_chain_detected, _NO_ACTIVE_VALIDATOR, set_coverage_override, clear_coverage_override,
    coverage_report, save_identity, list_identities, get_identity, save_session, sessions_for_host,
    save_ownership_fact, _ownership_row_to_dict, get_ownership_fact, ownership_facts_all,
    set_identity_principal_meta, get_identity_principal_meta, save_engagement_declarations,
    load_engagement_declarations,
)
from harness.store_maintenance import (
    purge_evidence_blobs_older_than, apply_retention_policy, apply_retention_from_config,
    _URL_IN_TEXT, _event_host, _LedgerIndex, _blob_host, wipe_engagement, list_engagement_stores, close_engagement,
    engagement_retention_days, expired_engagement_stores, apply_engagement_retention,
    _in_list, _delete_in, _WipeTargets, _wipe_evidence, _wipe_proofs, _wipe_plans, _wipe_host_rows,
)



class _StoreModule(types.ModuleType):
    """Assigning a state name here (`store._DB_PATH = path`, patch.object) rebinds it in
    store_state, which runs its switch hooks and copies the value back onto this module."""

    def __setattr__(self, name, value):
        if name in _state.STATE_NAMES:
            setattr(_state, name, value)
        else:
            super().__setattr__(name, value)


_state.add_mirror(globals())
sys.modules[__name__].__class__ = _StoreModule

# A store named in the environment is selected at import. If that fails, Python drops
# this module from sys.modules but the repositories stay loaded, with store_state holding
# whatever the failed selection left; forget them too, so a retried import starts afresh.
try:
    if os.environ.get(ENGAGEMENT_ENV_VAR):
        try:
            select_engagement_store(os.environ[ENGAGEMENT_ENV_VAR])
        except ValueError as exc:
            raise ValueError(f"{ENGAGEMENT_ENV_VAR}: {exc}") from None
except BaseException:
    for _repository in [name for name in sys.modules if name.startswith("harness.store_")]:
        del sys.modules[_repository]
        sys.modules["harness"].__dict__.pop(_repository.rpartition(".")[2], None)
    raise
