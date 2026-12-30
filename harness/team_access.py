"""Who is asking: the account behind the request in progress, and what it may see.

The server binds an Access for the length of one request (harness.server_team). The store,
the job store and the routes ask it where they read (`hidden(host)`), so data of a client
the account does not have reads as data that does not exist. With no account bound (the
team switch is off, a command, a run at work) nothing is hidden.

A host belongs to one client at most (harness.team_accounts, `assign`). A host without a
client, and any text that is no plain host, is visible to an owner only.

A run or an analysis outlives or exceeds the request that started it and works for the
harness, not for the account: it runs inside as_harness(), or calls leave() first.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any

from harness import scope_lock

READER, TESTER, OWNER = "reader", "tester", "owner"
ROLES = (READER, TESTER, OWNER)   # least first

_HOST = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9_](?:[a-z0-9_.-]{0,252}))(?::[0-9]{1,5})?")
_SCHEME = re.compile(r"(?:https?|wss?)://", re.IGNORECASE)


def host_key(value: object) -> str:
    """The name a host is assigned by: lower case, without scheme, port, path and final dot.
    localhost, 127.0.0.1 and ::1 are one machine and one name. "" for text that is no plain host
    (a user part, a backslash, an escape, a space)."""
    text = str(value or "")
    scheme = _SCHEME.match(text)
    if scheme:
        text = re.split(r"[/?#]", text[scheme.end():], maxsplit=1)[0]
    text = text.lower()
    if text.count(":") > 1 and not text.startswith("["):
        text = f"[{text}]"   # a bare IPv6 address
    found = _HOST.fullmatch(text)
    if not found:
        return ""
    name = found.group(1).rstrip(".")
    return scope_lock.login_host(name.strip("[]")) if name.strip("[]") in scope_lock.LOOPBACK_NAMES else name


def check_settings(typed: Any) -> None:
    """ValueError when team.enabled is set on a server that listens beyond this machine."""
    if typed.team.enabled and typed.server.host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("team.enabled needs server.host on 127.0.0.1: a team reaches the server through an "
                         "SSH tunnel or its own reverse proxy with TLS (docs/TEAM.md)")


@dataclass(frozen=True)
class Access:
    """One request's account. `hosts` is host_key -> client, as it was when the request began."""
    account_id: str
    name: str
    role: str
    clients: frozenset[str] = frozenset()
    hosts: Mapping[str, str] = field(default_factory=dict)
    tool: bool = False      # a program's account (server_team_table.TOOL_ROUTES)
    about: dict[str, object] = field(default_factory=dict, compare=False)   # what the request is about, for the audit log

    def sees(self, host: object) -> bool:
        if self.role == OWNER:
            return True
        return self.hosts.get(host_key(host), "") in (self.clients - {""})

    def at_least(self, role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(role)


_CURRENT: ContextVar[Access | None] = ContextVar("harness_team_access", default=None)


def current() -> Access | None:
    """The account of the request in progress; None outside one."""
    return _CURRENT.get()


def limited() -> Access | None:
    """The account in progress when it does not see everything (reader, tester)."""
    access = _CURRENT.get()
    return access if access is not None and access.role != OWNER else None


def hidden(host: object) -> bool:
    """Whether data of `host` must read as absent for whoever is asking."""
    access = _CURRENT.get()
    return access is not None and not access.sees(host)


def note(**about: object) -> None:
    """Name what the request in progress is about, for the audit log (ids and hosts only)."""
    access = _CURRENT.get()
    if access is not None:
        access.about.update(about)


def bind(access: Access) -> Token:
    return _CURRENT.set(access)


def unbind(token: Token) -> None:
    _CURRENT.reset(token)


# The client the run or analysis in progress is for: None while team.enabled is off (nothing
# changes), "" for a host without a client. Tasks and worker threads of the run inherit it.
_WORK: ContextVar[str | None] = ContextVar("harness_team_work_client", default=None)
_CLIENT_NOTES = "client:"


def work_for(client: str | None) -> None:
    """Say, in the task that does the work, which client it is for."""
    _WORK.set(client)


def notes_scope() -> str:
    """The partition of the knowledge notes this work reads and writes instead of the one all
    sites share; "" for the shared one."""
    client = _WORK.get()
    return client_notes(client) if client else ""


def client_notes(client: str) -> str:
    return _CLIENT_NOTES + client


def is_client_notes(partition: str) -> bool:
    return partition.startswith(_CLIENT_NOTES)


def leave() -> None:
    """From here on this task works for the harness (first line of a background task)."""
    _CURRENT.set(None)


@contextmanager
def working_for(client: str | None) -> Iterator[None]:
    token = _WORK.set(client)
    try:
        yield
    finally:
        _WORK.reset(token)


@contextmanager
def as_harness() -> Iterator[None]:
    token = _CURRENT.set(None)
    try:
        yield
    finally:
        _CURRENT.reset(token)
