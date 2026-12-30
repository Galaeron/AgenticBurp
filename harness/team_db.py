"""harness_team.db: the operator's private file for a team, beside the state store.

It holds the accounts and host assignments (harness.team_accounts) and the saved run
profiles (harness.team_profiles). Made private before anything is in it (0600; on Windows a
DACL for the user alone) and refused when it is a link or open to others.
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from harness import store

DB_NAME = "harness_team.db"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    clients TEXT NOT NULL,
    token_sha256 TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    revoked_at REAL,
    tool INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_live_name ON accounts(name) WHERE revoked_at IS NULL;
CREATE TABLE IF NOT EXISTS host_clients (
    host TEXT PRIMARY KEY,
    client TEXT NOT NULL,
    assigned_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS run_profiles (
    name TEXT PRIMARY KEY,
    body_json TEXT NOT NULL,
    saved_at REAL NOT NULL
);
"""


def db_path() -> Path:
    return Path(store.legacy_store_path()).with_name(DB_NAME)


def _check_private(path: Path) -> None:
    """PermissionError when somebody other than the operator could read or replace the file."""
    if path.is_symlink():
        raise PermissionError(f"{path.name} is a link; it is not read through one")
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise PermissionError(f"{path.name} is open to other users of this machine; chmod 600 it")


def connect() -> sqlite3.Connection:
    path = db_path()
    if not path.exists() and not path.is_symlink():
        from harness import security
        path.parent.mkdir(parents=True, exist_ok=True)
        security.write_private_credential_file(path, "")
    _check_private(path)
    conn = sqlite3.connect(path, timeout=10)
    try:
        conn.executescript(_SCHEMA)
    except sqlite3.Error:
        conn.close()
        raise
    return conn
