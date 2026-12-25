"""Numbered schema migrations of the harness state store.

One mechanism replaces the ad hoc "add the column if it is missing" steps that
ran on every connection setup. The `schema_version` table holds one row per
applied migration (version, name, applied_at); the database's version is the
highest row. On connection setup (store_schema._initialise_connection, once per
file per process) `migrate` applies every migration above that version, in
order, each in its own BEGIN IMMEDIATE transaction that also records its row:
a migration is applied once, wholly or not at all, and a concurrent process
waits for the write lock and then finds it applied.

Rules for a new migration: append it to _MIGRATIONS with the next number; never
renumber, reorder or edit a released one; make it idempotent (repair re-runs
them, see below); no PRAGMA journal_mode and no executescript inside one (both
end the transaction) -- use _run_script.

- A database created before versioning (no schema_version rows) is version 0:
  migration 1 is the whole pre-versioning setup, every step of which was already
  guarded, so it brings any earlier build's database to the baseline.
- A database whose version is newer than this build knows is refused
  (StoreSchemaTooNew): an older build must not write a schema it does not know.
- Repair: a database at the latest version that lacks one of the current tables
  (dropped by hand or by a test) re-runs the idempotent migrations, recording
  nothing, so the store heals as it did before versioning.

PRAGMA user_version stays the finding-fingerprint algorithm version (re-keyed
in migration 1).

Part of the split of harness.store. Callers outside the store import these names from
harness.store, the facade. Other store modules import this module and read its names at
call time (`store_migrations.<name>`), so a patch reaches them on the owner; the mutable state lives in
store_state.
"""
from __future__ import annotations
import json
import re
import secrets
import sqlite3
import time
from harness import store_rows
from harness import store_ddl


class StoreSchemaTooNew(RuntimeError):
    """The database was migrated by a newer build than this one."""


_VERSION_TABLE = """
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at REAL NOT NULL
)
"""


def _run_script(conn: sqlite3.Connection, script: str) -> None:
    """Run a multi-statement DDL script inside the current transaction.
    (sqlite3's executescript would COMMIT first, breaking the migration's atomicity.)"""
    statement = ""
    for line in script.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            conn.execute(statement)
            statement = ""
    if statement.strip():
        conn.execute(statement)


def _m1_baseline(conn: sqlite3.Connection) -> None:
    """Every table, column and marker of the last pre-versioning build (the steps
    _initialise_connection used to run on each setup), minus the
    work_items (migration 3). Each step is guarded, so it is safe on a database
    from any earlier build and on an empty one."""
    _run_script(conn, store_ddl._SCHEMA)
    _run_script(conn, store_ddl._PLAN_SCHEMA)
    _run_script(conn, store_ddl._CHAIN_SCHEMA)
    _run_script(conn, store_ddl._COVERAGE_SCHEMA)
    _run_script(conn, store_ddl._IDENTITY_SCHEMA)
    _run_script(conn, store_ddl._EVIDENCE_SCHEMA)
    _run_script(conn, store_ddl._PROOF_IDENTITY_SCHEMA)
    _run_script(conn, store_ddl._PROOF_EVIDENCE_SOURCE_SCHEMA)
    _run_script(conn, store_ddl._DECLARATIONS_SCHEMA)
    _run_script(conn, store_ddl._FINDING_INPUTS_SCHEMA)
    _run_script(conn, store_ddl._PLAN_DISPATCH_SCHEMA)
    _run_script(conn, store_ddl._PLANE_DISPATCH_SCHEMA)
    _run_script(conn, store_ddl._PRINCIPAL_SCHEMA)
    _run_script(conn, store_ddl._ISSUE_MERGE_SCHEMA)
    _run_script(conn, store_ddl._LEDGER_SCHEMA)
    _run_script(conn, store_ddl._LEDGER_CHAIN_SCHEMA)
    _run_script(conn, store_ddl._EVIDENCE_BLOB_SCHEMA)
    _run_script(conn, store_ddl._OBSERVATION_SCHEMA)
    conn.execute("CREATE TABLE IF NOT EXISTS state_metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute("INSERT OR IGNORE INTO state_metadata VALUES ('principal-hmac-v1', ?)", (secrets.token_hex(32),))
    # Schema marker. PRAGMA user_version is reserved for the fingerprint
    # re-key below; bumping it here would make a future re-key skip.
    conn.execute("INSERT OR IGNORE INTO state_metadata VALUES ('observation-schema', '1')")
    conn.execute("INSERT OR IGNORE INTO state_metadata VALUES ('proof-identity-schema', ?)",
                 (str(store_ddl._PROOF_IDENTITY_VERSION),))
    conn.execute("INSERT OR IGNORE INTO state_metadata VALUES ('engagement-declarations-schema', ?)",
                 (str(store_ddl._DECLARATIONS_VERSION),))
    conn.execute("INSERT OR IGNORE INTO state_metadata VALUES ('finding-inputs-schema', ?)",
                 (str(store_ddl._FINDING_INPUTS_VERSION),))
    conn.execute("INSERT OR IGNORE INTO state_metadata VALUES ('plan-dispatch-schema', ?)",
                 (str(store_ddl._PLAN_DISPATCH_VERSION),))
    conn.execute("INSERT OR IGNORE INTO state_metadata VALUES ('plane-dispatch-schema', ?)",
                 (str(store_ddl._PLANE_DISPATCH_VERSION),))
    conn.execute("INSERT OR IGNORE INTO state_metadata VALUES ('ledger-chain-schema', ?)",
                 (str(store_ddl._LEDGER_CHAIN_VERSION),))
    ledger_cols ={row[1] for row in conn.execute("PRAGMA table_info(ledger_events)")}
    if "engagement_id" not in ledger_cols:
        try:
            conn.execute("ALTER TABLE ledger_events ADD COLUMN engagement_id TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise
    if "captured_principal_id" not in ledger_cols:
        try:
            conn.execute("ALTER TABLE ledger_events ADD COLUMN captured_principal_id TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise
    # Lightweight migration for databases created by earlier builds.
    plan_cols = {row[1] for row in conn.execute("PRAGMA table_info(test_plans)")}
    for col, ddl in [
        ("source_exchange_hash", "ALTER TABLE test_plans ADD COLUMN source_exchange_hash TEXT NOT NULL DEFAULT ''"),
        ("mutation_json", "ALTER TABLE test_plans ADD COLUMN mutation_json TEXT NOT NULL DEFAULT '{}'"),
        ("success_signals_json", "ALTER TABLE test_plans ADD COLUMN success_signals_json TEXT NOT NULL DEFAULT '[]'"),
        ("category", "ALTER TABLE test_plans ADD COLUMN category TEXT NOT NULL DEFAULT ''"),
        ("execution_plane", "ALTER TABLE test_plans ADD COLUMN execution_plane TEXT NOT NULL DEFAULT 'burp'"),
        ("severity", "ALTER TABLE test_plans ADD COLUMN severity TEXT NOT NULL DEFAULT ''"),
        ("confidence", "ALTER TABLE test_plans ADD COLUMN confidence REAL NOT NULL DEFAULT 0.0"),
        ("escalated", "ALTER TABLE test_plans ADD COLUMN escalated INTEGER NOT NULL DEFAULT 0"),
    ]:
        if col not in plan_cols:
            conn.execute(ddl)

    proof_cols = {row[1] for row in conn.execute("PRAGMA table_info(proof_records)")}
    if "finding_ref" not in proof_cols:
        conn.execute("ALTER TABLE proof_records ADD COLUMN finding_ref TEXT NOT NULL DEFAULT ''")

    cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
    if "confirmed" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN confirmed INTEGER NOT NULL DEFAULT 0")
    if "fingerprint" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''")
        rows = conn.execute("SELECT id, host, method, url, vulnerability_class FROM findings WHERE fingerprint = ''").fetchall()
        for row in rows:
            fid = store_rows.finding_fingerprint(row[1], row[2], row[3], row[4])
            conn.execute("UPDATE findings SET fingerprint = ? WHERE id = ?", (fid, row[0]))
    if "model" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN model TEXT NOT NULL DEFAULT ''")
    if "prompt_version" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN prompt_version TEXT NOT NULL DEFAULT ''")
    if "evidence" not in cols:
        # Added for report generation: a submission-ready report needs the
        # "why we believe this" detail, not just the one-line summary that
        # was the only thing persisted before. Existing rows get an empty
        # string, same fallback pattern as the other migrated columns above.
        conn.execute("ALTER TABLE findings ADD COLUMN evidence TEXT NOT NULL DEFAULT ''")
    if "suggested_test" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN suggested_test TEXT NOT NULL DEFAULT ''")
    if "owasp_category" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN owasp_category TEXT")
    for col in ("finding_id", "case_id", "proof_id"):
        if col not in cols:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
    if "engagement_id" not in cols:
        try:
            conn.execute("ALTER TABLE findings ADD COLUMN engagement_id TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise
    if "captured_principal_id" not in cols:
        try:
            conn.execute("ALTER TABLE findings ADD COLUMN captured_principal_id TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise
    # Oracle-verification axis (precision items #1/#2): the stricter verified/candidate
    # state and the id of the proof capsule that earned it. Additive, defaults keep
    # every legacy row a "candidate" (no oracle ever ran on it).
    if "oracle_verified" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN oracle_verified INTEGER NOT NULL DEFAULT 0")
    if "verification_state" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN verification_state TEXT NOT NULL DEFAULT 'candidate'")
    if "oracle_capsule_id" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN oracle_capsule_id TEXT NOT NULL DEFAULT ''")
    # Exact finding->exchange provenance, additive. `exchange_id`
    # is the capture-driver-supplied HttpExchange.capture_id (or, when absent, a
    # stable content hash -- see persist_findings) and `run_id` the run that
    # produced the finding (from telemetry's ambient current-run binding). Neither
    # column feeds finding_fingerprint or the unique dedup index below -- they are
    # provenance metadata only. Legacy rows default to '' and stay valid/readable.
    if "exchange_id" not in cols:
        try:
            conn.execute("ALTER TABLE findings ADD COLUMN exchange_id TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise
    if "run_id" not in cols:
        try:
            conn.execute("ALTER TABLE findings ADD COLUMN run_id TEXT NOT NULL DEFAULT ''")
        except sqlite3.OperationalError as exc:
            if "duplicate column name" not in str(exc):
                raise
    # Dedup on (fingerprint, case_id), not fingerprint alone, so a
    # patched-fixture RETEST -- same coordinates, a NEW case identity -- is retained
    # as its own row (append-only retest history) instead of being IGNORE'd. Legacy
    # findings (empty case_id) still dedup by fingerprint. Suppression is unchanged:
    # it keys on `fingerprint` alone, so suppressing a finding still suppresses every
    # case-variant that shares its coordinates across runs. The old fingerprint-only
    # unique index is dropped first so the composite key takes effect on old DBs.
    conn.execute("DROP INDEX IF EXISTS idx_findings_fingerprint")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_fingerprint_case "
                 "ON findings(fingerprint, case_id)")

    # re-fingerprint rows written by the old summary-based formula so they
    # dedup consistently with new writes. Guarded by PRAGMA user_version so it
    # runs once per DB, and after the unique index exists. UPDATE OR IGNORE: if a
    # recomputed (fingerprint, case_id) would collide with an existing row, skip
    # it (it keeps its old fingerprint) rather than erroring on the unique index.
    # Old rows are re-keyed structurally (host/method/endpoint/class); parameter
    # and identity coordinates live in proof_records, not the findings table, so
    # migrated rows use the coordinate-free structure -- enough to drop the
    # summary volatility this migration exists to remove.
    if conn.execute("PRAGMA user_version").fetchone()[0] < store_rows._FINGERPRINT_ALGO_VERSION:
        for row in conn.execute(
            "SELECT id, host, method, url, vulnerability_class, engagement_id, captured_principal_id FROM findings"
        ).fetchall():
            new_fp = store_rows.finding_fingerprint(row[1], row[2], row[3], row[4], engagement_id=row[5],
                                         principal_id=row[6] if row[5] else "")
            conn.execute("UPDATE OR IGNORE findings SET fingerprint = ? WHERE id = ?",
                         (new_fp, row[0]))
        conn.execute(f"PRAGMA user_version = {store_rows._FINGERPRINT_ALGO_VERSION}")

    # Additive principal metadata on the existing identities table (reuse the
    # store, don't fork a second identity registry). Old rows default to unknown
    # tenant / no declared permissions / trust=1.
    ident_cols = {row[1] for row in conn.execute("PRAGMA table_info(identities)")}
    for col, ddl in [
        ("tenant", "ALTER TABLE identities ADD COLUMN tenant TEXT"),
        ("permissions_json", "ALTER TABLE identities ADD COLUMN permissions_json TEXT NOT NULL DEFAULT '[]'"),
        ("trust", "ALTER TABLE identities ADD COLUMN trust INTEGER NOT NULL DEFAULT 1"),
    ]:
        if col not in ident_cols:
            # Concurrent _connect() callers can all see `col` missing before any of
            # them commits the ALTER (check-then-act race, not a single-writer
            # invariant here). Swallow only the "already added it" outcome so a
            # loser of the race doesn't raise; any other OperationalError is real.
            try:
                conn.execute(ddl)
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc):
                    raise

    # Cross-run finding suppression -- see suppress_finding()'s docstring
    # for the workflow this exists for. Keyed on the same `fingerprint`
    # persist_findings() already computes, not a new identity scheme.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS finding_suppressions (
            fingerprint TEXT PRIMARY KEY,
            reason TEXT NOT NULL DEFAULT '',
            suppressed_at REAL NOT NULL
        )
    """)
    # Engagement state (engagement.py) -- the per-host shared surface/identity
    # model, persisted as a JSON snapshot so the fused worklist survives across
    # requests and restarts. One row per host; the whole state is rewritten on
    # save (it's small: endpoint metadata, not bodies).
    conn.execute("""
        CREATE TABLE IF NOT EXISTS engagement_state (
            host TEXT PRIMARY KEY,
            state_json TEXT NOT NULL,
            updated_at REAL NOT NULL
        )
    """)
    # Explicit engagement ownership; legacy host-only rows remain readable
    # only in the empty-id compatibility partition.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scoped_engagement_state (
            engagement_id TEXT NOT NULL,
            host TEXT NOT NULL,
            revision INTEGER NOT NULL,
            state_json TEXT NOT NULL,
            updated_at REAL NOT NULL,
            PRIMARY KEY (engagement_id, host)
        )
    """)
    # Retrievable knowledge notes (knowledge.py's Memory Retriever) -- tester-
    # authored methodology writeups and auto-remembered confirmed findings,
    # merged with the built-in corpus at decision time. `source` distinguishes
    # them (manual | finding); `fingerprint` de-dupes. `engagement_id` (P2.3):
    # '' means globally shared (every legacy row, and every note saved without
    # an explicit scope -- unchanged prior behaviour); a non-empty value is a
    # PRIVATE note visible only when that same engagement_id is queried --
    # never to a different engagement (see list_knowledge_notes).
    conn.execute("""
        CREATE TABLE IF NOT EXISTS knowledge_notes (
            fingerprint TEXT PRIMARY KEY,
            tags_json TEXT NOT NULL DEFAULT '[]',
            note TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'manual',
            created_at REAL NOT NULL,
            engagement_id TEXT NOT NULL DEFAULT ''
        )
    """)
    knowledge_cols = {row[1] for row in conn.execute("PRAGMA table_info(knowledge_notes)")}
    if "engagement_id" not in knowledge_cols:
        conn.execute("ALTER TABLE knowledge_notes ADD COLUMN engagement_id TEXT NOT NULL DEFAULT ''")

    # Finding -> exchange provenance link table. One row per
    # (finding, exchange) OBSERVATION -- so a finding that is deduped by the
    # findings table's (fingerprint, case_id) unique index (INSERT OR IGNORE)
    # still records every distinct exchange that produced it, not just the
    # first-seen one. Scored/read by exchange-first attribution (see
    # testing/blind-target-2/run_blind_eval.py's build_scorecard); never used
    # for dedup itself.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS finding_observations (
            fingerprint TEXT NOT NULL,
            run_id TEXT NOT NULL DEFAULT '',
            exchange_id TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL
        )
    """)
    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_finding_observations_unique
        ON finding_observations(fingerprint, run_id, exchange_id)
    """)


# An engagement snapshot is stored as parts, so a save writes only the
# parts that changed. One row per top-level key of the snapshot; a key named in
# store_rows._SPLIT_KEYS whose value is a dict (the endpoints map, ~97% of a real snapshot)
# gets a header row (item '', split=1) plus one row per entry (item '/<key>').
# `ord` keeps the dict order of keys and entries. scoped_engagement_state keeps
# the revision; its state_json is '' for a snapshot stored as parts (non-empty
# only for a legacy whole-JSON row, still read as before).
_ENGAGEMENT_PARTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS engagement_parts (
    engagement_id TEXT NOT NULL,
    host TEXT NOT NULL,
    part TEXT NOT NULL,
    item TEXT NOT NULL,
    ord INTEGER NOT NULL,
    split INTEGER NOT NULL DEFAULT 0,
    value_json TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host, part, item)
)
"""


def _m2_engagement_parts(conn: sqlite3.Connection) -> None:
    """Create engagement_parts and move every whole-JSON snapshot into it."""
    _run_script(conn, _ENGAGEMENT_PARTS_SCHEMA)
    rows = conn.execute("SELECT engagement_id, host, state_json FROM scoped_engagement_state "
                        "WHERE state_json != ''").fetchall()
    for engagement_id, host, state_json in rows:
        state = json.loads(state_json)
        if not isinstance(state, dict):
            continue          # left as is: _read_engagement reports it as invalid, as before
        store_rows._write_engagement_parts(conn, host, engagement_id, state)
        conn.execute("UPDATE scoped_engagement_state SET state_json = '' "
                     "WHERE engagement_id = ? AND host = ?", (engagement_id, host))


def _m3_drop_work_items(conn: sqlite3.Connection) -> None:
    """The work_items queue: harness.work_queue, its only caller, is gone
    and nothing reads the table (Python, Java or tests)."""
    conn.execute("DROP INDEX IF EXISTS idx_work_items_lease")
    conn.execute("DROP TABLE IF EXISTS work_items")


def _m4_proof_assessment(conn: sqlite3.Connection) -> None:
    """The proof_assessment side table (ProofRecord's harness-derived assessment).
    Additive: an earlier proof has no row and reads back unchanged."""
    _run_script(conn, store_ddl._PROOF_ASSESSMENT_SCHEMA)


def _m5_finding_severity(conn: sqlite3.Connection) -> None:
    """The finding_severity side table. Additive: an earlier finding has no row and
    reads as never lowered."""
    _run_script(conn, store_ddl._FINDING_SEVERITY_SCHEMA)


def _m6_validation_run_legs(conn: sqlite3.Connection) -> None:
    """validation_runs.tested_json: which inputs a run tested and what each control said
    (coverage_status.leg_of). An earlier row reads as one leg with no recorded control."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(validation_runs)")}
    if "tested_json" not in columns:
        conn.execute("ALTER TABLE validation_runs ADD COLUMN tested_json TEXT NOT NULL DEFAULT '[]'")


# (number, name, function): the function is looked up on the facade by name when
# it runs, so a patch on harness.store reaches it.
_MIGRATIONS = (
    (1, "baseline: the pre-versioning schema", "_m1_baseline"),
    (2, "engagement snapshots stored as parts", "_m2_engagement_parts"),
    (3, "drop the unused work_items queue", "_m3_drop_work_items"),
    (4, "proof assessment side table", "_m4_proof_assessment"),
    (5, "findings keep the severity before a downgrade", "_m5_finding_severity"),
    (6, "validation runs keep the inputs they tested", "_m6_validation_run_legs"),
)
LATEST_SCHEMA_VERSION = _MIGRATIONS[-1][0]
_CREATE_TABLE = re.compile(r"CREATE TABLE IF NOT EXISTS\s+(\w+)", re.I)


# Tables migration 1 creates inline rather than from a *_SCHEMA string.
_INLINE_TABLES = frozenset({"state_metadata", "finding_suppressions", "engagement_state",
                            "scoped_engagement_state", "knowledge_notes", "finding_observations"})


def expected_tables() -> set[str]:
    """Every table the current migrations create (the repair check)."""
    names = set(_INLINE_TABLES)
    for module in (vars(store_ddl), globals()):
        for name, value in module.items():
            if name.endswith("_SCHEMA") and isinstance(value, str):
                names |= set(_CREATE_TABLE.findall(value))
    return names


def schema_version(conn: sqlite3.Connection) -> int:
    """The database's migration version (0: never migrated, or no version table)."""
    try:
        row = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()
    except sqlite3.OperationalError:
        return 0
    return int(row[0] or 0)


def _refuse_newer(version: int) -> None:
    if version > LATEST_SCHEMA_VERSION:
        raise StoreSchemaTooNew(
            f"store schema version {version} is newer than this build's "
            f"{LATEST_SCHEMA_VERSION}: upgrade the harness, do not open it with this build")


def _missing_tables(conn: sqlite3.Connection) -> set[str]:
    present = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    return expected_tables() - present


def migrate(conn: sqlite3.Connection) -> int:
    """Bring the database `conn` is open on to LATEST_SCHEMA_VERSION; returns it."""
    version = schema_version(conn)
    _refuse_newer(version)
    if version == LATEST_SCHEMA_VERSION and not _missing_tables(conn):
        return version
    repair = version == LATEST_SCHEMA_VERSION
    for number, name, function in _MIGRATIONS:
        conn.execute("BEGIN IMMEDIATE")
        try:
            _run_script(conn, _VERSION_TABLE)
            version = schema_version(conn)        # another process may have moved it
            _refuse_newer(version)
            if number <= version and not repair:
                conn.rollback()
                continue
            globals()[function](conn)
            if number > version:
                conn.execute("INSERT INTO schema_version (version, name, applied_at) VALUES (?, ?, ?)",
                             (number, name, time.time()))
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
    return schema_version(conn)
