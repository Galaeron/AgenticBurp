"""Which hosts a stored object belongs to, for an account that sees some clients only.

The repositories ask here before they answer by an id that does not name its host: a
finding's fingerprint, a ledger reference, a test plan. An object that leads to no host, or
to any host the account may not see, is hidden. Part of the split of harness.store.
"""
from __future__ import annotations

from harness import store_schema, store_writer, team_access

_HOST_TABLES = ("findings", "test_plans", "sessions", "exchange_observations", "scoped_engagement_state")
_REFERENCE_HOSTS = """
    SELECT host FROM findings WHERE finding_id = :ref OR case_id = :ref OR fingerprint = :ref OR proof_id = :ref
    UNION SELECT host FROM test_plans WHERE plan_id = :ref"""


def _all_hidden(conn, sql: str, ref: str) -> bool:
    hosts = [row[0] for row in conn.execute(sql, {"ref": ref})] if ref else []
    return not hosts or any(team_access.hidden(host) for host in hosts)


def hides_reference(ref: str) -> bool:
    """Whether a finding, case, proof or plan id is another client's, or nobody's."""
    if team_access.limited() is None:
        return False
    conn = store_schema._connect()
    try:
        return _all_hidden(conn, _REFERENCE_HOSTS, ref)
    finally:
        conn.close()


def hides_fingerprint(conn, fingerprint: str) -> bool:
    """Whether a finding fingerprint is another client's, or nobody's."""
    return team_access.limited() is not None and _all_hidden(
        conn, "SELECT DISTINCT host FROM findings WHERE fingerprint = :ref", fingerprint)


def hides_plan(conn, plan_id: str) -> bool:
    return team_access.limited() is not None and _all_hidden(
        conn, "SELECT host FROM test_plans WHERE plan_id = :ref", plan_id)


def hides_evidence(digest: str) -> bool:
    """Whether every stored answer with this digest is another client's evidence, or nobody's."""
    if team_access.limited() is None:
        return False
    store_writer.drain_deferred_writes()
    conn = store_schema._connect()
    try:
        refs = [row[0] for row in conn.execute(
            "SELECT DISTINCT finding_ref FROM ledger_events WHERE json_extract(data_json, '$.response_blob') = ?", (digest,))]
        return all(_all_hidden(conn, _REFERENCE_HOSTS, ref) for ref in refs)
    finally:
        conn.close()


def fingerprint_hosts(fingerprint: str) -> list[str]:
    """The hosts that have a finding with this fingerprint."""
    conn = store_schema._connect()
    try:
        return [row[0] for row in conn.execute("SELECT DISTINCT host FROM findings WHERE fingerprint = ? ORDER BY host", (fingerprint,))]
    finally:
        conn.close()


def host_is_known(key: str) -> bool:
    """Whether anything is stored for the host `key` (team_access.host_key), on any port."""
    conn = store_schema._connect()
    try:
        return any(team_access.host_key(row[0]) == key for table in _HOST_TABLES
                   for row in conn.execute(f"SELECT DISTINCT host FROM {table}"))
    finally:
        conn.close()
