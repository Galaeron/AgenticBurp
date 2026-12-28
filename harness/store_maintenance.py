"""Retention, wipe and engagement-close paths of the harness state store.

Evidence-blob retention, the host-scoped wipe, and listing, closing and
expiring per-engagement stores.

Part of the split of harness.store. Callers outside the store import these names from
harness.store, the facade. Other store modules import this module and read its names at
call time (`store_maintenance.<name>`), so a patch reaches them on the owner; the mutable state lives in
store_state.
"""
from __future__ import annotations
import sqlite3
import time
import json
import os
import re
import secrets
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from harness import store_findings
from harness import store_layout
from harness import store_schema
from harness import store_state
from harness import store_writer


# ---------------------------------------------------------------------------
# Retention/expiry for evidence_blobs. Config-gated, OFF by default
# (evidence_retention_days=0 => keep forever). Purging is safe because evidence_blob_resolves()
# (store_proofs) already reports a deleted (or corrupted) blob as unresolved, and
# blobs are read-only w.r.t. every verdict/severity/scope decision (see the
# _EVIDENCE_BLOB_SCHEMA comment). No scheduler or endpoint calls these
# automatically; they are explicit maintenance seams.
# ---------------------------------------------------------------------------

def purge_evidence_blobs_older_than(max_age_seconds: float, *, now: float | None = None) -> int:
    """Delete evidence blobs whose created_at is older than `max_age_seconds`
    before `now` (defaults to time.time()). Returns the number of rows deleted.
    A max_age_seconds <= 0 is a no-op returning 0 (retention disabled)."""
    store_writer.drain_deferred_writes()
    if max_age_seconds <= 0:
        return 0
    cutoff = (now if now is not None else time.time()) - max_age_seconds
    conn = store_schema._connect()
    try:
        cur = conn.execute("DELETE FROM evidence_blobs WHERE created_at < ?", (cutoff,))
        conn.commit()
    finally:
        conn.close()
    return cur.rowcount


def apply_retention_policy(retention_days: float, *, now: float | None = None) -> int:
    """Explicit maintenance seam: purge evidence blobs older than
    `retention_days`. retention_days <= 0 (the shipped default) => disabled,
    no-op returning 0. Returns rows deleted. No scheduler or endpoint calls
    it."""
    if retention_days <= 0:
        return 0
    return purge_evidence_blobs_older_than(retention_days * 86400.0, now=now)


def apply_retention_from_config(cfg, *, now: float | None = None) -> int:
    """Read store.evidence_retention_days (config.yaml: 0 = disabled) from typed
    settings, a LoadedConfig or a config dict and apply it. The shipped 0 makes
    it a no-op. A dict is parsed strictly (a misspelt or wrong-typed key raises
    ConfigError)."""
    from harness import config_model
    days = float(config_model.settings_from(cfg).store.evidence_retention_days)
    return apply_retention_policy(days, now=now)


# ---------------------------------------------------------------------------
# The explicit "wipe engagement" action -- host-scoped deletion of a host's
# persisted evidence. Nothing invokes it automatically: its only caller is the
# opt-in, auth-gated DELETE /engagement/{host}/evidence route
# (server_routes_data, off unless server.enable_wipe_endpoint is set).
#
# Table inventory (every CREATE TABLE in store_schema was checked; each is
# either touched below via a column CONFIRMED to exist on it, or deliberately
# left out and documented here rather than guessed at):
#
#   Touched, by confirmed column:
#     findings              -- host
#     test_plans             -- host
#     chains_detected        -- host
#     coverage_overrides     -- host
#     sessions               -- host
#     issue_merges           -- host
#     engagement_state       -- host (also scoped_engagement_state and its
#                                engagement_parts)
#     finding_suppressions   -- fingerprint (structurally host-scoped: `host`
#                                is the first component hashed into
#                                finding_fingerprint(), so two different
#                                hosts never share a fingerprint)
#     finding_observations   -- fingerprint (the SAME fingerprint persist_
#                                findings() computes and writes there)
#     exchange_observations  -- host (every pile on that host); its
#                                evidence_sha256 joins the blob guard below
#     observation_attributions -- observation_id of those observations
#     proof_records          -- case_id / finding_ref / proof_id (all three
#                                are real columns on this table; a row
#                                matching any of them belongs to one of the
#                                target host's findings)
#     proof_identity         -- proof_id no longer in proof_records
#     finding_inputs         -- fingerprint (finding dedup; same fingerprints
#                                as finding_observations)
#     finding_severity       -- fingerprint, like finding_inputs
#     engagement_declarations -- host, or host:port (saved declarations)
#     ledger_events          -- finding_ref (sizes case_ids UNION finding_ids
#                                of the target host's findings -- see the
#                                blob-guard comment below for why)
#     ledger_chain           -- event_id of those ledger_events,
#                                deleted just before them
#                                Also the events of cases with no stored finding:
#                                _case_owners reads the host off what they sent
#     ownership_facts        -- the origin inside object_ref (`|app:<origin>|`)
#     evidence_blobs         -- sha256, but ONLY the `candidate -
#                                other_referenced` subset (see below); this
#                                table has no host column at all -- it is
#                                content-addressed, so a column-based filter
#                                would be actively wrong here.
#
#     plane_dispatches / plan_dispatch_notes -- plan_id into test_plans.host,
#                          deleted the same way as validation_runs below; the
#                          plane's "plan:<plan_id>" ledger events (and their
#                          ledger_chain rows) go with them
#
#     validation_runs  -- no host column of its own; scoped via `plan_id` FK
#                          into test_plans.host and wiped with the correlated
#                          subquery `plan_id IN (SELECT plan_id FROM test_plans
#                          WHERE host=?)` BEFORE the test_plans delete (there is
#                          no ON DELETE CASCADE and _connect() leaves PRAGMA
#                          foreign_keys off, so this explicit delete is required
#                          to avoid orphaned rows).
#
#   Deliberately LEFT OUT (no confirmed host/finding_ref/case_id/fingerprint
#   column on the table itself -- a documented follow-on, not a guess):
#     identities       -- no host column; identities are not engagement-
#                          scoped in this schema (an identity/session label
#                          can outlive any one engagement).
#     knowledge_notes  -- its `fingerprint` is a DIFFERENT identity space
#                          (sha256 of tags+note+engagement_id, computed in
#                          save_knowledge_note -- see that function) than
#                          findings.fingerprint, so it cannot be joined to a
#                          host via that column; notes are also explicitly
#                          engagement_id-scoped (private) or globally shared
#                          (engagement_id==''), a different scoping axis than
#                          `host` entirely.
#
# THE LOAD-BEARING CORRECTNESS RULE: evidence_blobs is content-addressed
# (sha256(bytes) is the primary key), so the SAME bytes referenced by two
# different hosts is ONE shared row. Blanket-deleting every blob hash the
# target host's ledger_events reference would silently destroy evidence a
# DIFFERENT, unrelated host still needs. So we compute, from a single
# connection/transaction and BEFORE any DELETE below:
#   candidate        = blob hashes the TARGET host's ledger events and
#                       observations reference, and request blobs that no
#                       remaining event names but whose URL is on the host
#   other_referenced = blob hashes ANY OTHER event or observation references,
#                       read before this call deletes anything -- so it can
#                       never be corrupted mid-wipe by our own deletes.
# and only ever delete `candidate - other_referenced`. A blob shared by two
# hosts therefore survives exactly as long as at least one host still
# references it.
# ---------------------------------------------------------------------------

_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>]+", re.I)


def _event_host(summary: str, data: dict) -> str:
    """The host an event's request went to or was about; "" when it names none."""
    for value in (data.get("destination"), data.get("request"), data.get("url"), summary):
        found = _URL_IN_TEXT.search(value) if isinstance(value, str) else None
        if found:
            return store_findings.host_of(found.group())
    return str(data.get("host") or "")


class _LedgerIndex:
    """Every ledger reference with the hosts it is about and the blobs it names, in one read."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.blobs: dict[str, set[str]] = {}        # finding_ref -> blob hashes
        self.artifacts: dict[str, set[str]] = {}    # finding_ref -> artifact ids
        self.cases: dict[str, set[str]] = {}        # finding_ref -> the case refs beside it
        self.first_host: dict[str, str] = {}
        for ref, case_ref, summary, data_json in conn.execute(
                "SELECT finding_ref, case_ref, summary, data_json FROM ledger_events ORDER BY created_at"):
            try:
                data = json.loads(data_json or "{}")
            except (json.JSONDecodeError, TypeError):
                data = {}
            data = data if isinstance(data, dict) else {}
            self.blobs.setdefault(ref, set()).update(
                h for h in (data.get("request_blob"), data.get("response_blob")) if h)
            self.artifacts.setdefault(ref, set()).update({data["artifact_id"]} if data.get("artifact_id") else ())
            self.cases.setdefault(ref, set()).update({case_ref} if case_ref else ())
            host = _event_host(summary or "", data)
            if host:
                self.first_host.setdefault(ref, host)

    def refs_of(self, host: str, known: set[str], others: set[str]) -> set[str]:
        """The refs that belong to `host`: `known` (its findings' ids), those whose first
        request went to it, and those tied to either by a case. Never one of `others`
        (another host's finding ids): a case belongs to one host, and what a redirect
        reached stays with the case that followed it."""
        mine = known | {ref for ref, first in self.first_host.items() if first == host and ref not in others}
        while True:
            tied = set().union(*(self.cases.get(ref, set()) for ref in mine)) if mine else set()
            grown = mine | {ref for ref, cases in self.cases.items()
                            if ref in tied or (cases & mine and ref not in self.first_host)}
            grown = {ref for ref in grown | tied if ref in known or (
                ref not in others and self.first_host.get(ref, host) == host)}
            if grown == mine:
                return mine
            mine = grown


def _in_list(values: set[str]) -> str:
    """The `?,?,...` placeholder list for one IN clause over `values`."""
    return ",".join("?" for _ in values)


def _delete_in(conn: sqlite3.Connection, sql: str, values: set[str]) -> int:
    """Run `sql` (its `{}` is the IN list) over `values`, in chunks SQLite's bound-value
    limit admits; 0 without SQL when the set is empty."""
    ordered = sorted(values)
    return sum(conn.execute(sql.format(_in_list(set(chunk))), chunk).rowcount
               for chunk in (ordered[i:i + 500] for i in range(0, len(ordered), 500)))


def _blob_host(data: bytes) -> str:
    """The host of a stored request record; "" for a response or anything else."""
    try:
        record = json.loads(bytes(data))
    except ValueError:
        return ""
    url = record.get("url") if isinstance(record, dict) else None
    return store_findings.host_of(url) if isinstance(url, str) and url else ""


class _WipeTargets:
    """The target host's identity sets and the evidence blobs only it references, all read
    before any delete (see the blob-guard comment above)."""

    def __init__(self, conn: sqlite3.Connection, host: str, run_ids: set[str]) -> None:
        # (a) The target host's identity sets, read from `findings` -- the
        # only table where `host` is a directly-owned column tying every
        # other identity (case_id/finding_id/fingerprint/proof_id) back to
        # one engagement.
        target_rows = conn.execute(
            "SELECT case_id, finding_id, fingerprint, proof_id FROM findings WHERE host = ?",
            (host,),
        ).fetchall()
        self.case_ids = {r[0] for r in target_rows if r[0]}
        self.finding_ids = {r[1] for r in target_rows if r[1]}
        self.fingerprints = {r[2] for r in target_rows if r[2]}
        self.proof_ids = {r[3] for r in target_rows if r[3]}
        self.refs = self.case_ids | self.finding_ids

        # (b) Snapshot every OTHER host's identity space now, before any
        # delete below -- so the blob-sharing guard can never be corrupted
        # mid-wipe by our own deletes of the target host's rows.
        other_rows = conn.execute(
            "SELECT case_id, finding_id FROM findings WHERE host != ?", (host,)
        ).fetchall()
        other_refs = {r[0] for r in other_rows if r[0]} | {r[1] for r in other_rows if r[1]}

        ledger = _LedgerIndex(conn)
        # What a run on this host alone recorded about itself, and the cases it proved on.
        self.refs |= {ref for run_id in run_ids for ref in (run_id, f"unsafe-agent:{run_id}")} - other_refs
        for case_id, finding_ref, run_id in conn.execute("SELECT case_id, finding_ref, run_id FROM proof_records"):
            if run_id in run_ids and not {case_id, finding_ref} & other_refs:
                self.refs |= {ref for ref in (case_id, finding_ref) if ref}
        # Cases a run tried that left no finding are evidence of the host all the same.
        self.refs = ledger.refs_of(host, self.refs, other_refs)
        self.artifact_ids = {a for ref in self.refs for a in ledger.artifacts.get(ref, ())}
        candidate = {h for ref in self.refs for h in ledger.blobs.get(ref, ())}
        other_referenced = {h for ref, hashes in ledger.blobs.items() if ref not in self.refs for h in hashes}
        # Observation evidence follows the same shared-blob rule -- the
        # target host's observation blobs are candidates, and any blob another
        # host's observation names is protected.
        target_observations = conn.execute(
            "SELECT observation_id, evidence_sha256 FROM exchange_observations WHERE host = ?",
            (host,)).fetchall()
        self.observation_ids = {r[0] for r in target_observations}
        candidate |= {r[1] for r in target_observations if r[1]}
        other_referenced |= {r[0] for r in conn.execute(
            "SELECT evidence_sha256 FROM exchange_observations WHERE host != ? AND evidence_sha256 != ''",
            (host,))}
        for sha, data in conn.execute("SELECT sha256, data FROM evidence_blobs"):
            if sha not in candidate and sha not in other_referenced and _blob_host(data) == host:
                candidate.add(sha)
        self.blobs_to_delete = candidate - other_referenced


def _wipe_evidence(conn: sqlite3.Connection, host: str, t: _WipeTargets, counts: dict[str, int]) -> None:
    """Observations, the target-only evidence blobs and the findings' ledger events."""
    counts["observation_attributions"] = _delete_in(
        conn, "DELETE FROM observation_attributions WHERE observation_id IN ({})", t.observation_ids)
    counts["exchange_observations"] = conn.execute(
        "DELETE FROM exchange_observations WHERE host = ?", (host,)).rowcount
    # (c) evidence_blobs -- ONLY the target-only subset computed above.
    counts["evidence_blobs"] = _delete_in(
        conn, "DELETE FROM evidence_blobs WHERE sha256 IN ({})", t.blobs_to_delete)
    # (d) ledger_events -- finding_ref IN (case_ids UNION finding_ids).
    # Their ledger_chain rows go first (the subquery needs the events).
    counts["ledger_chain"] = _delete_in(
        conn, "DELETE FROM ledger_chain WHERE event_id IN (SELECT event_id FROM ledger_events "
              "WHERE finding_ref IN ({}))", t.refs)
    counts["ledger_events"] = _delete_in(
        conn, "DELETE FROM ledger_events WHERE finding_ref IN ({})", t.refs)


def _wipe_proofs(conn: sqlite3.Connection, t: _WipeTargets, counts: dict[str, int]) -> None:
    """(e) proof_records -- case_id, finding_ref, and proof_id are all
    real, confirmed columns on this table; a row matching any of them
    belongs to one of the target host's findings."""
    counts["proof_records"] = sum(
        _delete_in(conn, f"DELETE FROM proof_records WHERE {column} IN ({{}})", values)
        for column, values in (("case_id", t.refs), ("finding_ref", t.refs), ("proof_id", t.proof_ids),
                               ("attack_artifact_id", t.artifact_ids), ("baseline_artifact_id", t.artifact_ids)))
    # A proof's persisted fingerprint goes with the proof.
    counts["proof_identity"] = conn.execute(
        "DELETE FROM proof_identity WHERE proof_id NOT IN (SELECT proof_id FROM proof_records)"
    ).rowcount
    conn.execute("DELETE FROM proof_evidence_source "
                 "WHERE proof_id NOT IN (SELECT proof_id FROM proof_records)")
    conn.execute("DELETE FROM proof_assessment "
                 "WHERE proof_id NOT IN (SELECT proof_id FROM proof_records)")
    # (f) finding_observations -- fingerprint IN fingerprints.
    counts["finding_observations"] = _delete_in(
        conn, "DELETE FROM finding_observations WHERE fingerprint IN ({})", t.fingerprints)
    # Finding dedup: the inputs the target host's findings named.
    counts["finding_inputs"] = _delete_in(
        conn, "DELETE FROM finding_inputs WHERE fingerprint IN ({})", t.fingerprints)
    _delete_in(conn, "DELETE FROM finding_severity WHERE fingerprint IN ({})", t.fingerprints)


def _wipe_plans(conn: sqlite3.Connection, host: str, counts: dict[str, int]) -> None:
    """(g) The host's test plans and the rows keyed on their plan_id.
    validation_runs has no host column and no ON DELETE CASCADE (and
    _connect() does not enable PRAGMA foreign_keys), so it must be wiped
    via its plan_id FK into test_plans BEFORE test_plans is deleted --
    otherwise the subquery finds no plan_ids and the rows orphan. The
    correlated subquery makes an unknown/empty host a clean 0-row no-op."""
    conn.execute("DELETE FROM validation_run_legs WHERE run_id IN (SELECT vr.id FROM validation_runs vr "
                 "JOIN test_plans tp ON tp.plan_id = vr.plan_id WHERE tp.host = ?)", (host,))
    counts["validation_runs"] = conn.execute(
        "DELETE FROM validation_runs WHERE plan_id IN "
        "(SELECT plan_id FROM test_plans WHERE host = ?)",
        (host,),
    ).rowcount
    conn.execute("DELETE FROM plan_dispatch_notes WHERE plan_id IN "
                 "(SELECT plan_id FROM test_plans WHERE host = ?)", (host,))
    # The plane's dispatch nonces, and the dispatch/submission/refusal
    # ledger events the server keys on "plan:<plan_id>".
    conn.execute("DELETE FROM plane_dispatches WHERE plan_id IN "
                 "(SELECT plan_id FROM test_plans WHERE host = ?)", (host,))
    counts["ledger_chain"] += conn.execute(
        "DELETE FROM ledger_chain WHERE event_id IN (SELECT event_id FROM ledger_events "
        "WHERE finding_ref IN (SELECT 'plan:' || plan_id FROM test_plans WHERE host = ?))",
        (host,)).rowcount
    counts["ledger_events"] += conn.execute(
        "DELETE FROM ledger_events WHERE finding_ref IN "
        "(SELECT 'plan:' || plan_id FROM test_plans WHERE host = ?)", (host,)).rowcount
    counts["test_plans"] = conn.execute("DELETE FROM test_plans WHERE host = ?", (host,)).rowcount


def _wipe_host_rows(conn: sqlite3.Connection, host: str, t: _WipeTargets, counts: dict[str, int]) -> None:
    """Every other host/fingerprint-scoped table, then the findings and engagement state."""
    for table in ("chains_detected", "coverage_overrides", "sessions", "issue_merges"):
        counts[table] = conn.execute(f"DELETE FROM {table} WHERE host = ?", (host,)).rowcount
    counts["finding_suppressions"] = _delete_in(
        conn, "DELETE FROM finding_suppressions WHERE fingerprint IN ({})", t.fingerprints)
    # (h) findings itself -- last, since (a) above already captured
    # every identity this call needs from it.
    counts["findings"] = conn.execute("DELETE FROM findings WHERE host = ?", (host,)).rowcount
    # Who owns which object of the host: object_ref holds the origin it was seen on.
    owned = {ref for (ref,) in conn.execute("SELECT object_ref FROM ownership_facts")
             if (app := re.search(r"\|app:([^|]+)\|", ref or "")) and store_findings.host_of(app[1]) == host}
    counts["ownership_facts"] = _delete_in(
        conn, "DELETE FROM ownership_facts WHERE object_ref IN ({})", owned)
    # (i) engagement_state.
    for table in ("engagement_state", "scoped_engagement_state", "engagement_parts"):
        counts[table] = conn.execute(f"DELETE FROM {table} WHERE host = ?", (host,)).rowcount
    # The operator's saved declarations for this host (any port when the
    # caller names the bare host, one port when it names host:port).
    counts["engagement_declarations"] = conn.execute(
        "DELETE FROM engagement_declarations WHERE host = lower(?) OR host || ':' || port = lower(?)",
        (host, host)).rowcount
    # The operator's access-matrix answers for this host, every
    # engagement (the bare host covers every port, host:port only that one).
    # The table is created on first save, so a store without it has none.
    try:
        counts["access_matrix_answers"] = conn.execute(
            "DELETE FROM access_matrix_answers WHERE host = lower(?) "
            "OR substr(host, 1, length(?) + 1) = lower(?) || ':'", (host, host, host)).rowcount
    except sqlite3.OperationalError:
        counts["access_matrix_answers"] = 0


def wipe_engagement(host: str, run_ids: Iterable[str] = ()) -> dict:
    """Explicit, callable-only "wipe engagement" action: permanently delete
    every row this store persisted for `host`, across every table where a
    CONFIRMED column ties a row back to it (see the table inventory in the
    module comment directly above this function). Nothing auto-invokes this;
    DELETE /engagement/{host}/evidence calls it, and host_wipe removes the host's
    files and cached analyses beside it.

    `run_ids`: runs known to have targeted only this host; what they recorded goes too,
    also where a row names no host.

    Returns {table_name: rows_deleted} for every table this function knows
    how to scope to a host -- including 0 for ones with nothing to delete,
    so a caller can always tell "ran and found nothing" from "didn't run".
    An unknown/empty host is a clean no-op: every count is 0 and nothing is
    deleted (every IN-clause below is guarded against an empty set, so an
    empty identity set skips the DELETE entirely rather than issuing SQL
    `IN ()`, which SQLite would accept anyway but which is not what an empty
    set should mean here).

    All deletes run inside ONE connection/transaction (a single commit at
    the end), so a shared evidence blob can never be dropped mid-wipe while
    another host still references it -- see the blob-guard comment above.
    """
    store_writer.drain_deferred_writes()
    conn = store_schema._connect()
    try:
        targets = _WipeTargets(conn, host, set(run_ids))
        counts: dict[str, int] = {}
        _wipe_evidence(conn, host, targets, counts)
        _wipe_proofs(conn, targets, counts)
        _wipe_plans(conn, host, counts)
        _wipe_host_rows(conn, host, targets, counts)
        conn.commit()
        return counts
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# List, close and expire engagement stores (layout in store_layout).
# Close is the one destructive path: it always exports first, and
# data_maintenance.close_engagement_store does the file work.
# ---------------------------------------------------------------------------

def list_engagement_stores() -> list[dict]:
    """Every engagement store under engagements_root() whose manifest names the
    engagement its directory is keyed by. Reads metadata only, never rows."""
    root = store_layout.engagements_root()
    if not root.is_dir():
        return []
    stores = []
    active = store_layout.active_engagement()
    for directory in sorted(root.iterdir()):
        if directory.name.startswith(".") or directory.is_symlink() or not directory.is_dir():
            continue
        engagement_id = store_layout._manifest_engagement(directory)
        try:
            if engagement_id is None or store_layout.engagement_store_key(engagement_id) != directory.name:
                continue
        except ValueError:
            continue
        mtimes = []
        recordings = directory / "llm-recordings"   # data_maintenance._RECORDINGS_DIRNAME
        try:
            entries = list(directory.iterdir()) + (
                list(recordings.iterdir()) if recordings.is_dir() and not recordings.is_symlink() else [])
        except OSError:   # removed by a concurrent close
            entries = []
        for entry in entries:
            try:
                if entry.is_file():
                    mtimes.append(entry.stat().st_mtime)
            except OSError:   # removed by a concurrent close
                continue
        stores.append({"engagement_id": engagement_id, "key": directory.name, "path": str(directory),
                       "active": engagement_id == active, "last_write": max(mtimes, default=0.0)})
    return stores


def close_engagement(engagement_id: str, *, export_root: Path | str | None = None,
                     now: float | None = None) -> dict:
    """Close one engagement: export, then remove, its own store and the rows the
    legacy single store attributes to it (engagement_id column). Other
    engagements' stores, unattributed legacy rows and evidence blobs another
    engagement still references are untouched.

    Refuses the engagement this process is storing into (EngagementStoreActive)
    and raises LookupError when nothing is stored for it. The export goes to a
    new directory under `export_root` (default: engagement_exports/ beside the
    legacy store) and is complete before anything is removed. Removal deletes
    files and rows; it is not secure erasure (the disk must be encrypted)."""
    store_writer.drain_deferred_writes()
    from harness import data_maintenance
    engagement_id = store_layout._named_engagement_id(engagement_id)
    if store_layout.active_engagement() == engagement_id:
        raise store_layout.EngagementStoreActive("this process is storing into that engagement; select another "
                                    "engagement (or none) before closing it")
    legacy = store_layout.legacy_store_path()
    directory = store_layout.engagement_store_dir(engagement_id)
    leftovers = store_layout.interrupted_closes(engagement_id)
    if leftovers:
        # Recover an interrupted close: put the set-aside store back, then close it.
        if len(leftovers) > 1 or directory.exists() or store_layout._manifest_engagement(leftovers[0]) != engagement_id:
            raise ValueError("an interrupted close left data aside that needs manual review")
        os.rename(leftovers[0], directory)
    store_dir = None
    if directory.exists() or directory.is_symlink():
        if directory.is_symlink() or not directory.is_dir() or store_layout._manifest_engagement(directory) != engagement_id:
            raise ValueError("engagement store directory does not belong to this engagement")
        store_dir = directory
    legacy_db = legacy if data_maintenance.context_row_count(legacy, engagement_id) else None
    if store_dir is None and legacy_db is None:
        raise LookupError("nothing is stored for this engagement")
    root = Path(export_root) if export_root is not None else legacy.parent / store_layout._EXPORTS_DIRNAME
    if root.resolve().is_relative_to(store_layout.engagements_root().resolve()):
        raise ValueError("the export directory must not be inside the engagement stores")
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now if now is not None else time.time()))
    export_dir = root / f"{store_layout.engagement_store_key(engagement_id)}-{stamp}-{secrets.token_hex(3)}"
    recorder = sys.modules.get("harness.llm_recorder")
    if recorder is not None and store_dir is not None:
        # Model-call recordings live in the store directory (llm-recordings/):
        # this process's recorder writes out and closes its files there first.
        recorder.release_engagement_directory(store_dir)
    try:
        receipt = data_maintenance.close_engagement_store(
            engagement_id, store_dir=store_dir, legacy_db=legacy_db, export_dir=export_dir)
    except data_maintenance.StoreInUse:
        raise store_layout.EngagementStoreActive("another process is storing into that engagement; stop it "
                                    "(or select another engagement there) before closing") from None
    for path in list(store_state._INITIALISED):
        if store_dir is not None and Path(path).parent == Path(os.path.abspath(store_dir)):
            with store_state._INIT_LOCK:
                store_state._INITIALISED.pop(path, None)
    return receipt


def engagement_retention_days(cfg) -> float:
    """store.engagement_retention_days from typed settings, a LoadedConfig or a
    config dict: 0 (the shipped value) means engagement stores never expire."""
    from harness import config_model
    raw = config_model.settings_from(cfg).store.engagement_retention_days
    if not 0 <= raw < float("inf"):
        raise ValueError("store.engagement_retention_days must be a finite number >= 0")
    return float(raw)


def expired_engagement_stores(retention_days: float, *, now: float | None = None) -> list[dict]:
    """Engagement stores not written for `retention_days` days, excluding the one
    this process stores into. retention_days <= 0 means none ever expire."""
    if retention_days <= 0:
        return []
    cutoff = (now if now is not None else time.time()) - retention_days * 86400.0
    return [entry for entry in list_engagement_stores()
            if not entry["active"] and entry["last_write"] < cutoff]


def apply_engagement_retention(retention_days: float, *, apply: bool = False,
                               export_root: Path | str | None = None,
                               now: float | None = None) -> dict:
    """The optional retention TTL. Lists expired engagement stores; only with
    apply=True does it close each one (export first, as close_engagement)."""
    expired = expired_engagement_stores(retention_days, now=now)
    result: dict[str, Any] = {"retention_days": retention_days, "applied": bool(apply),
              "expired": [entry["engagement_id"] for entry in expired], "closed": []}
    if apply:
        result["failed"] = []
        for entry in expired:
            # One store that cannot close (in use, a locked file) must not hide
            # the receipts of the stores already closed.
            try:
                result["closed"].append(close_engagement(entry["engagement_id"], export_root=export_root,
                                                         now=now))
            except (LookupError, ValueError, OSError, sqlite3.Error) as exc:
                result["failed"].append({"engagement_id": entry["engagement_id"],
                                         "error_type": type(exc).__name__})
    return result
