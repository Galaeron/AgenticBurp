"""The team's accounts and which client each host belongs to; the operator's command.

    python -m harness.team_accounts add NAME --role reader --client acme-2027 --expires 2027-03-31
    python -m harness.team_accounts add helper --tool --client acme-2027 --expires 2027-03-31    for a program
    python -m harness.team_accounts list
    python -m harness.team_accounts renew NAME --expires 2027-06-30     a new token; the old one stops
    python -m harness.team_accounts revoke NAME
    python -m harness.team_accounts assign HOST CLIENT                  its stored data becomes visible
    python -m harness.team_accounts unassign HOST
    python -m harness.team_accounts hosts

The token is printed once, by add and renew. Kept is its SHA-256 alone (the token is 256
random bits), in harness_team.db beside the state store, readable by the operator only. The
running server reads the file on every request, so a change counts from the next one. No
route changes accounts or assignments: only this command does.

An account is its random id, not its name: a name used again is a new account, and nothing
that belonged to the old one passes to it. A revoked account's row stays, for the record.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import secrets
import sqlite3
import sys
from contextlib import closing
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone

from harness import client_name, team_access, team_audit
from harness.team_db import connect, db_path

TOKEN_PREFIX = "avt_"
MAX_DAYS = 366
_NAME = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,38}[a-z0-9])?")


class TeamError(ValueError):
    """A refused account or assignment change, in words for the operator."""


@dataclass(frozen=True)
class Account:
    account_id: str
    name: str
    role: str
    clients: frozenset[str]
    created_at: float
    expires_at: float
    revoked_at: float | None
    tool: bool = False       # for a program (harness.mcp_server, harness.change_check), not a person

    def state(self, now: float | None = None) -> str:
        if self.revoked_at is not None:
            return "revoked"
        return "active" if (_now() if now is None else now) < self.expires_at else "expired"


def _now() -> float:
    return datetime.now(timezone.utc).timestamp()


_COLUMNS = "account_id, name, role, clients, created_at, expires_at, revoked_at, tool"


def _account(row: tuple) -> Account:
    return Account(row[0], row[1], row[2], frozenset(c for c in row[3].split(",") if c), row[4], row[5], row[6], bool(row[7]))


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


# --- what the server asks on every request --------------------------------------------

def access_for(token: str) -> team_access.Access | None:
    """The access a token gives now; None for an unknown, revoked or expired one. Every
    stored digest is compared, in constant time each. Raises when the file cannot be
    trusted or read: the caller then refuses."""
    if not token.startswith(TOKEN_PREFIX) or not db_path().exists():
        return None
    wanted = _digest(token)
    found = None
    with closing(connect()) as conn:
        for row in conn.execute(f"SELECT {_COLUMNS}, token_sha256 FROM accounts"):
            if secrets.compare_digest(row[8], wanted):
                found = _account(row)
        if found is None or found.state() != "active" or found.role not in team_access.ROLES:
            return None
        hosts = dict(conn.execute("SELECT host, client FROM host_clients"))
    return team_access.Access(found.account_id, found.name, found.role, found.clients, hosts, found.tool)


def client_of(host: object) -> str:
    """The client a host is assigned to, "" for none."""
    if not db_path().exists():
        return ""
    with closing(connect()) as conn:
        row = conn.execute("SELECT client FROM host_clients WHERE host = ?",
                           (team_access.host_key(host),)).fetchone()
    return row[0] if row else ""


# --- changes, by the operator's command -------------------------------------------------

def _clean_name(name: str) -> str:
    if not _NAME.fullmatch(name or ""):
        raise TeamError("a name takes lower-case letters, digits and inner . _ -, 40 at most")
    return name


def _clean_clients(role: str, clients: list[str]) -> str:
    if role not in team_access.ROLES:
        raise TeamError(f"role is one of {', '.join(team_access.ROLES)}")
    if role == team_access.OWNER:
        if clients:
            raise TeamError("an owner sees every client; leave --client out")
        return ""
    try:
        cleaned = sorted({client_name.client_id(c) for c in clients} - {""})
    except ValueError as e:
        raise TeamError(str(e)) from None
    if not cleaned:
        raise TeamError(f"a {role} needs at least one --client")
    return ",".join(cleaned)


def _expiry(day: str) -> float:
    """The end of `day` (UTC) as a timestamp."""
    try:
        end = datetime.combine(date.fromisoformat(day) + timedelta(days=1), time(), timezone.utc).timestamp()
    except (ValueError, OverflowError):
        raise TeamError("--expires is a date such as 2027-03-31") from None
    if not 0 < end - _now() <= (MAX_DAYS + 1) * 86400:
        raise TeamError(f"--expires is today or later, {MAX_DAYS} days ahead at most")
    return end


def _log(action: str, **about: object) -> None:
    """The change in the audit log, before it is committed: one that cannot be written is not made."""
    by = team_access.current()
    team_audit.change(name=by.name if by else "operator", account=by.account_id if by else "", role=by.role if by else team_access.OWNER,
                      action=f"accounts {action}", about=about, outcome="done")


def _logged(account: Account, action: str) -> Account:
    _log(action, name=account.name, account=account.account_id, role=account.role, client="_".join(sorted(account.clients)))
    return account


def _live(conn: sqlite3.Connection, name: str) -> Account:
    row = conn.execute(f"SELECT {_COLUMNS} FROM accounts WHERE name = ? AND revoked_at IS NULL",
                       (_clean_name(name),)).fetchone()
    if row is None:
        raise TeamError(f"no account named {name}")
    return _account(row)


def add(name: str, role: str, clients: list[str], expires: str, *, tool: bool = False) -> tuple[Account, str]:
    """A new account and its token, which is kept nowhere. `tool`: for a program, which gets
    the few routes of server_team_table.TOOL_ROUTES and is never an owner."""
    if tool and role == team_access.OWNER:
        raise TeamError("a program is a reader or a tester, never an owner")
    listed, end = _clean_clients(role, clients), _expiry(expires)
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    with closing(connect()) as conn, conn:
        try:
            conn.execute("INSERT INTO accounts VALUES (?,?,?,?,?,?,?,NULL,?)",
                         (secrets.token_hex(8), _clean_name(name), role, listed, _digest(token), _now(), end, int(tool)))
        except sqlite3.IntegrityError:
            raise TeamError(f"{name} has an account; revoke it first, or renew it") from None
        return _logged(_live(conn, name), "add"), token


def renew(name: str, expires: str) -> tuple[Account, str]:
    """A new token and date for an account; its old token stops."""
    end, token = _expiry(expires), TOKEN_PREFIX + secrets.token_urlsafe(32)
    with closing(connect()) as conn, conn:
        account = _live(conn, name)
        conn.execute("UPDATE accounts SET token_sha256 = ?, expires_at = ? WHERE account_id = ?",
                     (_digest(token), end, account.account_id))
        return _logged(_live(conn, name), "renew"), token


def revoke(name: str) -> Account:
    with closing(connect()) as conn, conn:
        account = _live(conn, name)
        conn.execute("UPDATE accounts SET revoked_at = ? WHERE account_id = ?", (_now(), account.account_id))
        return _logged(account, "revoke")


def accounts() -> list[Account]:
    if not db_path().exists():
        return []
    with closing(connect()) as conn:
        return [_account(r) for r in conn.execute(f"SELECT {_COLUMNS} FROM accounts ORDER BY created_at")]


def assign(host: str, client: str, *, only_new: bool = False) -> str:
    """Give `host` to `client`; the client it belongs to afterwards. `only_new` leaves a
    host that has a client as it is (the server, at the start of a run)."""
    key = team_access.host_key(host)
    if not key:
        raise TeamError("a host is a plain name or address, without a path or user name")
    try:
        cleaned = client_name.client_id(client)
    except ValueError as e:
        raise TeamError(str(e)) from None
    if not cleaned:
        raise TeamError("name the client the host belongs to")
    verb = "INSERT OR IGNORE" if only_new else "INSERT OR REPLACE"
    with closing(connect()) as conn, conn:
        changed = conn.execute(f"{verb} INTO host_clients VALUES (?,?,?)", (key, cleaned, _now())).rowcount
        if changed > 0:
            _log("assign", host=key, client=cleaned)
        return conn.execute("SELECT client FROM host_clients WHERE host = ?", (key,)).fetchone()[0]


def unassign(host: str) -> bool:
    with closing(connect()) as conn, conn:
        gone = conn.execute("DELETE FROM host_clients WHERE host = ?", (team_access.host_key(host),)).rowcount > 0
        if gone:
            _log("unassign", host=team_access.host_key(host))
        return gone


def hosts() -> list[tuple[str, str]]:
    if not db_path().exists():
        return []
    with closing(connect()) as conn:
        return [(r[0], r[1]) for r in conn.execute("SELECT host, client FROM host_clients ORDER BY client, host")]


# --- the command ------------------------------------------------------------------------

def _day(stamp: float) -> str:
    return datetime.fromtimestamp(stamp - 1, timezone.utc).date().isoformat()


def _line(account: Account) -> str:
    sees = ", ".join(sorted(account.clients)) or "every client"
    kind = f"{account.role} (tool)" if account.tool else account.role
    return f"{account.name}  {kind}  {sees}  until {_day(account.expires_at)}  {account.state()}  {account.account_id}"


def _print_token(account: Account, token: str) -> None:
    print(_line(account))
    print(f"Token, shown this once: {token}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m harness.team_accounts",
                                     description="Accounts for a team, and which client a host belongs to.")
    commands = parser.add_subparsers(dest="command", required=True)
    new = commands.add_parser("add", help="Make an account and print its token once")
    new.add_argument("name")
    new.add_argument("--role", choices=team_access.ROLES, help="needed for a person; a tool is a reader unless you say tester")
    new.add_argument("--tool", action="store_true", help="for a program: the MCP server or the check of a code change")
    new.add_argument("--client", action="append", default=[], help="a client it may see; repeat for more")
    again = commands.add_parser("renew", help="A new token and date; the old token stops")
    again.add_argument("name")
    for command in (new, again):
        command.add_argument("--expires", required=True, metavar="YYYY-MM-DD")
    commands.add_parser("revoke", help="Stop an account now").add_argument("name")
    commands.add_parser("list", help="The accounts, revoked ones too")
    give = commands.add_parser("assign", help="Say which client a host and all its stored data belong to")
    give.add_argument("host")
    give.add_argument("client")
    commands.add_parser("unassign", help="Take a host from its client").add_argument("host")
    commands.add_parser("hosts", help="The hosts that have a client")
    return parser


def _run(args: argparse.Namespace) -> None:
    if args.command == "add":
        role = args.role or (team_access.READER if args.tool else "")
        _print_token(*add(args.name, role, args.client, args.expires, tool=args.tool))
    elif args.command == "renew":
        _print_token(*renew(args.name, args.expires))
    elif args.command == "revoke":
        print(f"revoked {revoke(args.name).name}")
    elif args.command == "list":
        print("\n".join(map(_line, accounts())) or "no accounts")
    elif args.command == "assign":
        print(f"{team_access.host_key(args.host)} belongs to {assign(args.host, args.client)}")
    elif args.command == "unassign":
        print("unassigned" if unassign(args.host) else "it had no client")
    else:
        print("\n".join(f"{host}  {client}" for host, client in hosts()) or "no hosts")


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        _run(args)
    except (TeamError, OSError, sqlite3.Error) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
