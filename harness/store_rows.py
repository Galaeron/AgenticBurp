"""Row keys and row codecs of the harness state store: nothing here opens a connection.

The engagement partition key, the structural finding fingerprint, the exchange
identity shared by findings and observations, and the engagement-snapshot row codec
(one row per part, an open connection passed in). The migrations in store_migrations
re-key and convert rows with these, so they sit below every module that connects.

Part of the split of harness.store. Callers outside the store import these names from
harness.store, the facade. Other store modules import this module and read its names at
call time (`store_rows.<name>`), so a patch reaches them on the owner.
"""
from __future__ import annotations
import hashlib
import json


def _engagement_partition(engagement_id: str) -> str:
    if not isinstance(engagement_id, str) or len(engagement_id) > 128:
        raise ValueError("engagement_id must be a string of at most 128 characters")
    return engagement_id


# Bump when finding_fingerprint's formula changes, so _connect re-fingerprints
# existing rows once (guarded by PRAGMA user_version).
_FINGERPRINT_ALGO_VERSION = 3


def _normalize_endpoint(url: str) -> str:
    """Endpoint identity with volatile query VALUES stripped but structure kept:
    scheme://netloc/path plus the sorted set of query PARAM NAMES. So ?id=1 and
    ?id=2 collapse to the same endpoint, while ?a= and ?b= stay distinct."""
    from urllib.parse import urlsplit, parse_qsl
    parts = urlsplit(url or "")
    names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    query = ("?" + ",".join(names)) if names else ""
    return f"{parts.scheme}://{parts.netloc}{parts.path}{query}"


def finding_fingerprint(host: str, method: str, url: str, vulnerability_class: str,
                        *, parameter_location: str = "", parameter_name: str = "",
                        principal_id: str = "", engagement_id: str = "") -> str:
    """Stable STRUCTURAL identity for a finding.

    Keyed on canonical vulnerability class + host + normalized endpoint +
    parameter/object + identity context -- deliberately NOT the LLM-written
    summary. The old formula hashed `summary`, so re-running with differently
    worded prose for the same underlying issue produced a different
    fingerprint, defeating suppression and duplicating findings. Two runs that
    word the same issue differently now hash identically.
    """
    # legacy_canonicalize, not canonicalize: suppressions and observations key on this
    # hash, so the finding-dedup class readings (2026-11-03) live in issues.issue_key.
    from harness.categories import legacy_canonicalize
    check = legacy_canonicalize(vulnerability_class) or (vulnerability_class or "").lower()
    fingerprint = hashlib.sha256("\x1f".join([
        host or "",
        (method or "").upper(),
        _normalize_endpoint(url),
        check,
        (parameter_location or "").lower(),
        # parameter_name is a case-sensitive input identity (e.g. `userId`
        # vs `userid` are distinct fields on many APIs) -- do not fold its case,
        # unlike parameter_location which is a fixed, case-irrelevant enum.
        parameter_name or "",
        principal_id or "",
    ]).encode("utf-8")).hexdigest()
    if engagement_id:
        return hashlib.sha256(json.dumps([_engagement_partition(engagement_id), fingerprint]).encode()).hexdigest()
    return fingerprint


_CAPTURE_FIELD_DEFAULTS = {"captured_at": None, "capture_source": "",
                           "completeness": "unknown", "state_version": None}


def _supplied_capture_fields(exchange) -> dict:
    """The optional capture fields the client actually supplied (absent = unknown)."""
    return {name: getattr(exchange, name, default)
            for name, default in _CAPTURE_FIELD_DEFAULTS.items()
            if getattr(exchange, name, default) != default}


def exchange_identity(exchange) -> tuple[str, str]:
    """(exchange_id, source) shared by finding provenance and observations.

    The capture driver's own id wins ("client"). Otherwise the id is the content
    hash persist_findings has always used ("content"). Supplied optional capture
    fields join that hash only when present, so a legacy exchange keeps its old
    id, and the same body captured at two different times stays two captures.
    """
    capture_id = getattr(exchange, "capture_id", "") or ""
    if capture_id:
        return capture_id, "client"
    from harness import cache as _cache
    content = _cache.ExchangeCache.compute_exchange_hash(exchange)
    supplied = _supplied_capture_fields(exchange)
    if supplied:
        content = hashlib.sha256(json.dumps([content, supplied], sort_keys=True).encode()).hexdigest()
    return content[:16], "content"


# Snapshot keys whose dict value is stored one row per entry (see
# store_migrations._ENGAGEMENT_PARTS_SCHEMA). The endpoints map is nearly all of a
# real snapshot (101.7 of 104.4 KB, 150 endpoints); one passive exchange changes one
# or two endpoints, so a save rewrites those rows, not the whole map.
_SPLIT_KEYS = frozenset({"endpoints"})


def _engagement_rows(state: dict) -> dict:
    """{(part, item): (ord, split, value_json)} for one snapshot."""
    rows = {}
    for position, (key, value) in enumerate(state.items()):
        if key in _SPLIT_KEYS and isinstance(value, dict):
            rows[(key, "")] = (position, 1, "{}")
            for index, (entry, entry_value) in enumerate(value.items()):
                rows[(key, "/" + entry)] = (index, 0, json.dumps(entry_value))
        else:
            rows[(key, "")] = (position, 0, json.dumps(value))
    return rows


def _read_engagement_parts(conn, host: str, engagement_id: str) -> dict:
    """Reassemble a snapshot stored as parts, keys and entries in their saved order."""
    state, split = {}, {}
    for part, item, _, is_split, value_json in conn.execute(
            "SELECT part, item, ord, split, value_json FROM engagement_parts "
            "WHERE engagement_id = ? AND host = ? ORDER BY item != '', ord",
            (engagement_id, host)):
        if not item:
            state[part] = {} if is_split else json.loads(value_json)
            if is_split:
                split[part] = state[part]
        elif part in split:
            split[part][item[1:]] = json.loads(value_json)
    return state


def _write_engagement_parts(conn, host: str, engagement_id: str, state: dict) -> int:
    """Store `state` as parts, writing only rows that changed; returns bytes written."""
    stored = {(part, item): (ord_, is_split, value_json) for part, item, ord_, is_split, value_json in conn.execute(
        "SELECT part, item, ord, split, value_json FROM engagement_parts WHERE engagement_id = ? AND host = ?",
        (engagement_id, host))}
    wanted = _engagement_rows(state)
    changed = [(engagement_id, host, part, item, *row) for (part, item), row in wanted.items()
               if stored.get((part, item)) != row]
    gone = [(engagement_id, host, part, item) for (part, item) in stored if (part, item) not in wanted]
    if changed:
        conn.executemany(
            "INSERT INTO engagement_parts (engagement_id, host, part, item, ord, split, value_json) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(engagement_id, host, part, item) DO UPDATE SET "
            "ord = excluded.ord, split = excluded.split, value_json = excluded.value_json", changed)
    if gone:
        conn.executemany("DELETE FROM engagement_parts WHERE engagement_id = ? AND host = ? "
                         "AND part = ? AND item = ?", gone)
    # ensure_ascii JSON: one byte per char. Keys count too: they are written with the row.
    return sum(len(row[2]) + len(row[3]) + len(row[6]) for row in changed)
