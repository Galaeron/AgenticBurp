"""How often a password was tried for an account: one count for the whole installation, for good.

validators.password_checks counts here before it sends. The count and its limit live in one immediate
transaction, so two runs at once, a crash or a restart give no account more than MOST_TRIES. MOST_TRIES
is a constant: a caller may ask for less, never for more.

The count has a file of its own beside the harness's legacy store, whichever engagement store is selected: the
engagement terms name no engagement, so nothing starts a new count, and neither a host wipe nor the close of an
engagement ends one. An account is counted by its host and names, whatever address of the host the login has;
the spellings of a host or an address are one (scope_lock.login_address), and what was counted under another
spelling is added. A row holds keyed hashes, no name; the key is a file beside it. When one of the two files is missing or does
not fit the other, nothing may be tried (CountLost).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from harness import scope_lock, store
from harness.listed_accounts import account_name

MOST_TRIES = 5
# Accounts with a sign of a lockout that end the check for their login page.
ENDS_A_PAGE = 2
_FILE, _KEY_FILE = "password_tries.db", ".password_tries_key"
_WAIT_SECONDS = 30.0
_TABLES = ("CREATE TABLE IF NOT EXISTS password_tries (subject TEXT PRIMARY KEY, page TEXT NOT NULL, account TEXT NOT NULL, tries INTEGER NOT NULL, "
           "ended TEXT NOT NULL, updated_at REAL NOT NULL)",
           "CREATE TABLE IF NOT EXISTS password_tries_key (one INTEGER PRIMARY KEY CHECK (one = 1), proof TEXT NOT NULL)")


class CountLost(Exception):
    """The tries of this installation cannot be told, so none may be made."""


@dataclass(frozen=True)
class PasswordTries:
    """What is known about an account at a login."""
    used: int
    page_used: int
    ended: str = ""         # why nothing more is sent for this account or this login


def _files() -> tuple[Path, Path]:
    folder = store.legacy_store_path().parent
    return folder / _FILE, folder / _KEY_FILE


def _proof(key: bytes) -> str:
    return hmac.new(key, b"password_tries", hashlib.sha256).hexdigest()


def _key(conn: sqlite3.Connection, path: Path) -> bytes:
    """The installation's key, made with the first count. Inside the write transaction."""
    row = conn.execute("SELECT proof FROM password_tries_key").fetchone()
    if row is None:
        key = secrets.token_bytes(32)
        try:
            handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        except FileExistsError:
            raise CountLost(f"the count of tries ({_FILE}) is gone, its key ({_KEY_FILE}) is not") from None
        with os.fdopen(handle, "wb") as file:
            file.write(key)
        conn.execute("INSERT INTO password_tries_key (one, proof) VALUES (1, ?)", (_proof(key),))
        return key
    try:
        key = path.read_bytes()
    except OSError:
        key = b""
    if not hmac.compare_digest(_proof(key), row[0]):
        raise CountLost(f"the key of the count of tries ({_KEY_FILE}) is missing or another one")
    return key


class _Count:
    """The rows of one account at one login, inside one write transaction."""

    def __init__(self, conn: sqlite3.Connection, key: bytes, login: str, names: Sequence[str]):
        parts = urlsplit(login)
        origin, path = scope_lock.login_address(login)
        shared, raw = urlsplit(origin), (parts.hostname or "").rstrip(".").lower()
        host, port = shared.hostname or raw, str(shared.port or "")
        # The one form first: it is written. The others are read, for what was counted under them.
        hosts = dict.fromkeys((host, raw, *(scope_lock.LOOPBACK_NAMES if host in scope_lock.LOOPBACK_NAMES else ())))
        ports = (port,) if port else ("", "80", "443")

        def subject(*what: str) -> str:
            return hmac.new(key, "\0".join(what).encode("utf-8"), hashlib.sha256).hexdigest()
        self.conn = conn
        self.pages = list(dict.fromkeys(subject("page", h, p, at) for at in (path, parts.path.rstrip("/") or "/")
                                        for h in hosts for p in ports))
        self.page = self.pages[0]
        wanted = list(dict.fromkeys(account_name(n) for n in names if n.strip()))
        self.spellings = [[subject("account", h, name) for name in wanted] for h in hosts]
        self.accounts = self.spellings[0]

    def _row(self, subject: str) -> tuple[int, str]:
        return self.conn.execute("SELECT tries, ended FROM password_tries WHERE subject = ?", (subject,)).fetchone() or (0, "")

    def known(self) -> PasswordTries:
        rows, pages = [[self._row(a) for a in one] for one in self.spellings], [self._row(p) for p in self.pages]
        others = self.conn.execute(f"SELECT COUNT(DISTINCT account) FROM password_tries WHERE page IN ({','.join('?' * len(self.pages))}) "
                                   "AND ended != ''", self.pages).fetchone()[0]
        ended = next((e for one in (*rows, pages) for _, e in one if e), "")
        if not ended and others >= ENDS_A_PAGE:
            ended = f"{others} accounts of this login showed a sign of a lockout"
        # Two names of one account share the higher count.
        return PasswordTries(sum(max((t for t, _ in one), default=0) for one in rows), sum(t for t, _ in pages), ended)

    def _put(self, subject: str, page: str, tries: int, ended: str, now: float) -> None:
        self.conn.execute(
            "INSERT INTO password_tries (subject, page, account, tries, ended, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(subject) "
            "DO UPDATE SET page = excluded.page, account = excluded.account, tries = MAX(tries, excluded.tries), updated_at = excluded.updated_at, "
            "ended = CASE WHEN ended = '' THEN excluded.ended ELSE ended END", (subject, page, self.accounts[0] if page else "", tries, ended, now))

    def add(self) -> None:
        now, used = time.time(), max((self._row(a)[0] for a in self.accounts), default=0)
        for account in self.accounts:
            self._put(account, self.page, used + 1, "", now)
        self._put(self.page, "", self._row(self.page)[0] + 1, "", now)

    def end(self, reason: str) -> None:
        """For the account; without a name, for the login."""
        now = time.time()
        for account in self.accounts:
            self._put(account, self.page, 0, reason, now)
        if not self.accounts:
            self._put(self.page, "", 0, reason, now)


@contextmanager
def _counting(login: str, names: Sequence[str]) -> Iterator[_Count]:
    store._check_loop_guard()
    path, key_path = _files()
    conn = sqlite3.connect(path, timeout=_WAIT_SECONDS, isolation_level=None)
    try:
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("BEGIN IMMEDIATE")
        try:
            for table in _TABLES:
                conn.execute(table)
            yield _Count(conn, _key(conn, key_path), login, names)
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
    finally:
        conn.close()


def known(login: str, names: Sequence[str]) -> PasswordTries:
    with _counting(login, names) as count:
        return count.known()


def reserve(login: str, names: Sequence[str], *, account_limit: int = MOST_TRIES, page_limit: int = 10) -> str:
    """Count one try, before it is sent. "" when it may be sent, else why not (nothing is counted then)."""
    if not any(n.strip() for n in names):
        return "no account is named"
    with _counting(login, names) as count:
        now, limit = count.known(), min(account_limit, MOST_TRIES)
        if now.ended:
            return now.ended
        if now.used >= limit:
            return f"its {limit} tries of this installation, for good, are used up"
        if now.page_used >= page_limit:
            return f"the {page_limit} tries for this login of this installation, for good, are used up"
        count.add()
        return ""


def end(login: str, names: Sequence[str], reason: str) -> None:
    """A sign of a lockout: no more tries for this account; without a name, for this login."""
    with _counting(login, names) as count:
        count.end(reason)


__all__ = ["ENDS_A_PAGE", "MOST_TRIES", "CountLost", "PasswordTries", "account_name", "end", "known", "reserve"]
