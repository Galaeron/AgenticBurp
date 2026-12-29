"""How often a password was tried for an account: one count for the whole installation, for good.

validators.password_checks counts here before it sends. The count and its limit live in one immediate
transaction, so two runs at once, a crash or a restart give no account more than MOST_TRIES. MOST_TRIES
is a constant: a caller may ask for less, never for more.

The count has a file of its own beside the harness's legacy store, whichever engagement store is selected: the
engagement terms name no engagement, so nothing starts a new count, and neither a host wipe nor the close of an
engagement ends one. An account is counted by its host and names, whatever address of the host the login has. A
row holds keyed hashes, no name; the key is a file beside it. When one of the two files is missing or does
not fit the other, nothing may be tried (CountLost).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
import unicodedata
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from harness import store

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


def account_name(name: str) -> str:
    """One form for the spellings most logins take as the same account."""
    return unicodedata.normalize("NFKC", name).strip().casefold()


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
        host = (parts.hostname or "").rstrip(".").lower()

        def subject(*what: str) -> str:
            return hmac.new(key, "\0".join(what).encode("utf-8"), hashlib.sha256).hexdigest()
        self.conn = conn
        self.page = subject("page", host, str(parts.port or ""), parts.path.rstrip("/") or "/")
        self.accounts = list(dict.fromkeys(subject("account", host, account_name(n)) for n in names if n.strip()))

    def _row(self, subject: str) -> tuple[int, str]:
        return self.conn.execute("SELECT tries, ended FROM password_tries WHERE subject = ?", (subject,)).fetchone() or (0, "")

    def known(self) -> PasswordTries:
        rows, (page_used, page_ended) = [self._row(a) for a in self.accounts], self._row(self.page)
        others = self.conn.execute("SELECT COUNT(DISTINCT account) FROM password_tries WHERE page = ? AND ended != ''", (self.page,)).fetchone()[0]
        ended = next((e for _, e in rows if e), "") or page_ended
        if not ended and others >= ENDS_A_PAGE:
            ended = f"{others} accounts of this login showed a sign of a lockout"
        # Two names of one account share the higher count.
        return PasswordTries(max((t for t, _ in rows), default=0), page_used, ended)

    def _put(self, subject: str, page: str, tries: int, ended: str, now: float) -> None:
        self.conn.execute(
            "INSERT INTO password_tries (subject, page, account, tries, ended, updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(subject) "
            "DO UPDATE SET page = excluded.page, account = excluded.account, tries = MAX(tries, excluded.tries), updated_at = excluded.updated_at, "
            "ended = CASE WHEN ended = '' THEN excluded.ended ELSE ended END", (subject, page, self.accounts[0] if page else "", tries, ended, now))

    def add(self) -> None:
        known, now = self.known(), time.time()
        for account in self.accounts:
            self._put(account, self.page, known.used + 1, "", now)
        self._put(self.page, "", known.page_used + 1, "", now)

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
            return f"its {limit} tries in this engagement are used up"
        if now.page_used >= page_limit:
            return f"the {page_limit} tries for this login in this engagement are used up"
        count.add()
        return ""


def end(login: str, names: Sequence[str], reason: str) -> None:
    """A sign of a lockout: no more tries for this account; without a name, for this login."""
    with _counting(login, names) as count:
        count.end(reason)


__all__ = ["ENDS_A_PAGE", "MOST_TRIES", "CountLost", "PasswordTries", "account_name", "end", "known", "reserve"]
