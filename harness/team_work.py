"""Shared work on issues and findings: who judged, commented, assigned or changed what, and when.

Each object (an issue of a host, a dismissed finding, a merge) has a version that every change
raises by one. A change names the version its author saw; when somebody else was faster it is
refused with what is there now (Conflict), so two judgements at the same moment never overwrite
one another in silence. The history keeps every change with its author's account id: a name used
again by another account is told apart.

A judgement is a person's word beside the proof. It changes no evidence state, severity or
report section, confirms nothing, and never goes into a prompt. Kept in the operator's private
file (harness.team_db); a wipe of the host removes it.
"""
from __future__ import annotations

import json
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager

from harness import security, team_access, team_db

VERDICTS = ("open", "agreed", "false_positive", "accepted_risk", "fixed")
MOST_TEXT = 2000
_SCHEMA = """
CREATE TABLE IF NOT EXISTS work (
    kind TEXT NOT NULL,
    host TEXT NOT NULL,
    object TEXT NOT NULL,
    version INTEGER NOT NULL,
    state_json TEXT NOT NULL,
    PRIMARY KEY (kind, host, object)
);
CREATE TABLE IF NOT EXISTS work_history (
    kind TEXT NOT NULL,
    host TEXT NOT NULL,
    object TEXT NOT NULL,
    version INTEGER NOT NULL,
    at REAL NOT NULL,
    account_id TEXT NOT NULL,
    name TEXT NOT NULL,
    action TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (kind, host, object, version)
);
"""


class Conflict(Exception):
    """Somebody else changed the object since; `now` is what it is."""

    def __init__(self, now: dict):
        super().__init__("somebody changed this in the meantime")
        self.now = now


def _connect():
    conn = team_db.connect()
    conn.executescript(_SCHEMA)
    return conn


def _state(conn, key: tuple[str, str, str]) -> dict:
    row = conn.execute("SELECT version, state_json FROM work WHERE kind = ? AND host = ? AND object = ?", key).fetchone()
    return {"version": row[0], **json.loads(row[1])} if row else {"version": 0}


@contextmanager
def changing(kind: str, host: str, thing: str, action: str, value: str, *, expected: int | None,
             state: dict | None = None) -> Iterator[int]:
    """One change of an object by whoever asks: yields its new version. What is done inside
    happens together with it: an error there leaves the object as it was.

    `expected` is the version the author saw. None is taken for a first change only."""
    by = team_access.current()
    key = (kind, host.lower(), thing)
    with closing(_connect()) as conn:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            now = _state(conn, key)
            if now["version"] != (expected or 0):
                raise Conflict({**now, "last": next(iter(_history(conn, key, 1)), None)})
            version = now.pop("version") + 1
            conn.execute("INSERT OR REPLACE INTO work VALUES (?,?,?,?,?)", (*key, version, json.dumps({**now, **(state or {})})))
            conn.execute("INSERT INTO work_history VALUES (?,?,?,?,?,?,?,?,?)", (
                *key, version, time.time(), by.account_id if by else "", by.name if by else "", action, value))
            yield version
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise


def _history(conn, key: tuple[str, str, str], most: int = 200) -> list[dict]:
    rows = conn.execute("SELECT version, at, account_id, name, action, value FROM work_history WHERE kind = ? AND host = ? "
                        "AND object = ? ORDER BY version DESC LIMIT ?", (*key, most))
    return [{"version": v, "at": at, "account": account, "name": name, "action": action, "value": value}
            for v, at, account, name, action, value in rows]


def clean_text(text: str) -> str:
    """A comment or reason as it is kept: printable, redacted, MOST_TEXT characters at most."""
    kept = "".join(c if c.isprintable() or c == "\n" else " " for c in text).strip()
    if not kept or len(kept) > MOST_TEXT:
        raise ValueError(f"a text has 1 to {MOST_TEXT} characters")
    return security.sanitize_text(kept)


def of_host(host: str, kind: str = "issue") -> dict[str, dict]:
    """{object: its state} of a host's changed objects."""
    if team_access.hidden(host) or not team_db.db_path().exists():
        return {}
    with closing(_connect()) as conn:
        rows = conn.execute("SELECT object, version, state_json FROM work WHERE kind = ? AND host = ?", (kind, host.lower())).fetchall()
    return {thing: {"version": version, **json.loads(state)} for thing, version, state in rows}


def of_object(host: str, thing: str, kind: str = "issue") -> dict:
    """One object's state and history, newest change first; version 0 when nobody changed it."""
    if team_access.hidden(host):
        return {"version": 0, "history": []}
    key = (kind, host.lower(), thing)
    with closing(_connect()) as conn:
        return {**_state(conn, key), "history": _history(conn, key)}


def wiped(host: str) -> dict[str, int]:
    """forget(), as the host wipe counts it; {} when there was nothing."""
    gone = forget(host)
    return {"team_work": gone} if gone else {}


def forget(host: str) -> int:
    """Remove a host's shared work (the host wipe); how many objects it had."""
    if not team_db.db_path().exists():
        return 0
    with closing(_connect()) as conn, conn:
        conn.execute("DELETE FROM work_history WHERE host = ?", (host.lower(),))
        return conn.execute("DELETE FROM work WHERE host = ?", (host.lower(),)).rowcount
