"""Run profiles: runs the operator described once, for others to start by name.

    python -m harness.team_profiles save shop-ci shop-ci.json
    python -m harness.team_profiles list
    python -m harness.team_profiles show shop-ci          header values are not shown
    python -m harness.team_profiles delete shop-ci

The file is the body of POST /engagement/{host}/investigate as JSON: base_url, roles and
limits. A tester or a tool names the profile and nothing else (harness.server_routes_automation),
so its target, logins and limits are the ones saved here. It never holds unsafe mode, a run to
resume or captures. Saving it allows nothing by itself: the scope, the terms, the switches and
the gate are asked at each start. Kept in the operator's private file (harness.team_db).
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from harness import team_access, team_db

FIELDS = frozenset({"base_url", "roles", "max_nodes", "step_budget", "max_chain_rounds", "active_discovery",
                    "discovery_max_probes", "discovery_max_endpoints", "protected_paths", "owners",
                    "use_saved_declarations"})
_NAME = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,38}[a-z0-9])?")
_MAX_BYTES = 200_000


class ProfileError(ValueError):
    """A profile that cannot be saved or found, in words for the operator."""


def clean(name: str, body: Any) -> dict:
    """The profile as it may be saved; ProfileError says what is wrong."""
    if not _NAME.fullmatch(name or ""):
        raise ProfileError("a name takes lower-case letters, digits and inner . _ -, 40 at most")
    if not isinstance(body, dict):
        raise ProfileError("the file holds one JSON object")
    if unknown := sorted(set(map(str, body)) - FIELDS):
        raise ProfileError(f"not part of a profile: {', '.join(unknown)[:200]}")
    address = body.get("base_url")
    if not isinstance(address, str) or urlsplit(address).scheme not in ("http", "https") \
            or not team_access.host_key(address):
        raise ProfileError("base_url is the target's http or https address, without a user name")
    return body


def save(name: str, body: Any) -> None:
    text = json.dumps(clean(name, body))
    if len(text) > _MAX_BYTES:
        raise ProfileError(f"a profile takes {_MAX_BYTES} bytes at most")
    with closing(team_db.connect()) as conn, conn:
        conn.execute("INSERT OR REPLACE INTO run_profiles VALUES (?,?,?)", (name, text, time.time()))


def load(name: str) -> dict | None:
    """The profile, or None when there is none or its host is hidden from whoever asks."""
    if not team_db.db_path().exists():
        return None
    with closing(team_db.connect()) as conn:
        row = conn.execute("SELECT body_json FROM run_profiles WHERE name = ?", (name,)).fetchone()
    body = json.loads(row[0]) if row else None
    return None if body is None or team_access.hidden(body["base_url"]) else body


def names() -> list[dict]:
    """[{name, base_url}] of the profiles whoever asks may see."""
    if not team_db.db_path().exists():
        return []
    with closing(team_db.connect()) as conn:
        rows = conn.execute("SELECT name, body_json FROM run_profiles ORDER BY name").fetchall()
    found = [{"name": name, "base_url": json.loads(text)["base_url"]} for name, text in rows]
    return [row for row in found if not team_access.hidden(row["base_url"])]


def delete(name: str) -> bool:
    with closing(team_db.connect()) as conn, conn:
        return conn.execute("DELETE FROM run_profiles WHERE name = ?", (name,)).rowcount > 0


def shown(body: dict) -> dict:
    """The profile for the screen: which headers a login has, not their values."""
    roles = [{**role, **({"headers": {k: "(not shown)" for k in role.get("headers") or {}}} if "headers" in role else {})}
             for role in body.get("roles") or [] if isinstance(role, dict)]
    return {**body, **({"roles": roles} if "roles" in body else {})}


def _run(args: argparse.Namespace) -> None:
    if args.command == "save":
        try:
            body = json.loads(Path(args.file).read_text(encoding="utf-8"))
        except ValueError:
            raise ProfileError("the file is no JSON") from None
        save(args.name, body)
        print(f"saved {args.name}: {body['base_url']}")
    elif args.command == "list":
        print("\n".join(f"{row['name']}  {row['base_url']}" for row in names()) or "no profiles")
    elif args.command == "show":
        body = load(args.name)
        if body is None:
            raise ProfileError(f"no profile named {args.name}")
        print(json.dumps(shown(body), indent=1))
    elif not delete(args.name):
        raise ProfileError(f"no profile named {args.name}")
    else:
        print(f"deleted {args.name}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.team_profiles",
                                     description="Runs described once, for a tester or a tool to start by name.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    for command in ("save", "show", "delete"):
        one = commands.add_parser(command)
        one.add_argument("name")
        if command == "save":
            one.add_argument("file")
    args = parser.parse_args(argv)
    try:
        _run(args)
    except (ProfileError, OSError, sqlite3.Error) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
