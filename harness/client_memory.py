"""What earlier runs learned about one client's application (`engagement.client`, empty = none).

One file per client, `<engagement.knowledge.memory_dir>/<client>.json`. The path is made of a
checked identifier (client_name.client_id) and nothing else, a client's file is the only one ever
opened, and the file names its client inside: another client's file put in its place is
refused, neither read nor overwritten. The client comes from the configuration alone.

Kept, per host (a digest, not its name): the form of each address, the role words that reach
it, the products its answers name, and what was judged on which day with which version of the
check. Never a body, a value, a secret or an account name: `address_form` replaces every
segment that may be somebody's, a role that is no common role word is kept as "other".

What is read back is a hint for the agents and the questions of a later run
(fact_graph, threat_questions). It confirms nothing, skips nothing and sends nothing:
a finding is proven anew.

    python -m harness.client_memory show <client>
    python -m harness.client_memory delete <client>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import threading
import time
from pathlib import Path
from typing import Any

from harness import pattern_memory
from harness.client_name import client_id
from harness.engagement import normalize_path
from harness.run_changes import atomic_write

log = logging.getLogger("harness.client_memory")

SCHEMA = 1
DEFAULT_DIR = Path(__file__).parent / "client-memory"
_ROLES = frozenset({"anonymous", "user", "member", "customer", "guest", "admin", "administrator", "manager", "owner",
                    "staff", "support", "moderator", "editor", "author", "viewer", "auditor", "operator", "service",
                    "seller", "buyer", "tenant", "employee", "partner", "derived"})
# The segment after one of these names somebody, unless it is one of the ordinary words below.
_PEOPLE = re.compile(r"^(users?|u|members?|profiles?|accounts?|people|persons?|customers?|clients?|authors?|owners?"
                     r"|employees?|contacts?|teams?|orgs?|organi[sz]ations?|tenants?|companies|company|projects?|by)$")
_ORDINARY = frozenset({"me", "self", "current", "search", "list", "login", "logout", "register", "settings",
                       "password", "export", "import", "count", "new", "create", "update", "delete", "profile",
                       "admin", "roles", "orders", "invite", "{id}", ""})
_PRODUCT = re.compile(r"[A-Za-z][A-Za-z0-9 ._+-]{0,30}?(?:/[0-9][0-9A-Za-z._-]{0,20})?")
_CHECK = re.compile(r"[A-Za-z][A-Za-z0-9 _-]{0,60}")
_MAX_ENDPOINTS, _MAX_JUDGED, _MAX_PRODUCTS = 2000, 40, 30
_lock = threading.Lock()


class MemoryRefused(RuntimeError):
    """The client's memory cannot be used; the message says why. Nothing was read or changed."""


def path_of(client: str, folder: Path | str = "") -> Path:
    name = client_id(client)
    if not name:
        raise ValueError("no client is named")
    return Path(folder or DEFAULT_DIR) / f"{name}.json"


def host_digest(client: str, url: str) -> str:
    return hashlib.sha256(f"{client}\n{pattern_memory.host_key(url)}".encode()).hexdigest()[:16]


def address_form(path: str, names: frozenset[str] = frozenset()) -> str:
    """`path` without anything that may be somebody's: ids, tokens, `names` (the run's own
    accounts), and what follows a segment such as /users/."""
    out, before = [], ""
    for segment in pattern_memory._sanitize_path(normalize_path(path or "/")).split("/"):
        low = segment.lower()
        if low in names or (_PEOPLE.match(before) and low not in _ORDINARY):
            segment = "{id}"
        out.append(segment)
        before = low
    return "/".join(out)


# -- the file --------------------------------------------------------------------

def _empty(client: str) -> dict[str, Any]:
    return {"schema": SCHEMA, "client": client, "hosts": {}}


def load(client: str, folder: Path | str = "") -> dict[str, Any]:
    """The client's memory, empty when there is none; MemoryRefused when the file is not its own."""
    path = path_of(client, folder)
    if path.is_symlink():
        raise MemoryRefused(f"the memory of client {client} is a link to another file; it is not read")
    if not path.exists():
        return _empty(client)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise MemoryRefused(f"the memory of client {client} cannot be read ({type(e).__name__})") from None
    if not isinstance(doc, dict) or doc.get("client") != client:
        raise MemoryRefused(f"the file in the place of client {client}'s memory belongs to another client; "
                            "it is neither used nor changed")
    if doc.get("schema") != SCHEMA or not isinstance(doc.get("hosts"), dict):
        raise MemoryRefused(f"the memory of client {client} has another format")
    return doc


def delete(client: str, folder: Path | str = "") -> bool:
    """Remove the client's memory; False when there is none. Another client's file stays."""
    with _lock:
        path = path_of(client, folder)
        if not path.exists() and not path.is_symlink():
            return False
        load(client, folder)
        path.unlink()
        return True


# -- a run -----------------------------------------------------------------------

def _names_of(roles: Any) -> frozenset[str]:
    names = {str(n).lower() for r in roles or [] for n in (getattr(r, "name", None), getattr(r, "tenant", None)) if n}
    names |= {n.partition("@")[0] for n in names}
    return frozenset(names | {r for s in roles or [] if (r := str(getattr(s, "role", "") or "").lower()) not in _ROLES} - {""})


def products_in(captures: Any) -> list[str]:
    """The products the captured answers name in Server and X-Powered-By."""
    found: dict[str, None] = {}
    for capture in captures or []:
        headers = capture.get("response_headers") if isinstance(capture, dict) else getattr(capture, "response_headers", None)
        for name, value in (headers or {}).items():
            if str(name).lower() in ("server", "x-powered-by") and _PRODUCT.fullmatch(first := str(value).split(" (")[0].split(",")[0].strip()):
                found[first] = None
    return list(found)[:_MAX_PRODUCTS]


def judged_in(coverage: Any, versions: dict[str, str] | None) -> list[tuple[str, str, str, str]]:
    """(endpoint, check, verdict, version) of every cell the run's coverage settled."""
    from harness.coverage_model import CHECK_CATALOG
    checks = {c.id: c.confirmation for c in CHECK_CATALOG}
    cells = ((coverage or {}).get("phase_ledger") or {}).get("cells") or []
    return [(str(c["endpoint"]), str(c["check"]), str(c["observation_status"]),
             (versions or {}).get(checks.get(c["check"], ""), "")) for c in cells
            if c.get("conclusive") and c.get("sent") and c.get("check") in checks]


def remember(client: str, base_url: str, state: Any, *, roles: Any, captures: Any = (), coverage: Any = None,
             versions: dict[str, str] | None = None, folder: Path | str = "", now: float | None = None) -> int:
    """Add what this run learned to the client's memory; the number of endpoints kept."""
    today, names = pattern_memory._today(time.time() if now is None else now), _names_of(roles)
    fresh: dict[str, dict[str, Any]] = {}

    def entry(endpoint: str) -> dict[str, Any]:
        method, _, path = endpoint.partition(" ")
        method = method if re.fullmatch(r"[A-Z]{3,10}", method) else "GET"
        return fresh.setdefault(f"{method} {address_form(path, names)}", {"roles": set(), "judged": {}})

    for ep in state.endpoints.values():
        entry(f"{ep.method.upper()} {ep.path}")["roles"].update(
            r if (r := str(role).lower()) in _ROLES else "other" for role in ep.reachable_roles or [])
    for endpoint, check, verdict, version in judged_in(coverage, versions):
        entry(endpoint)["judged"][check] = {"check": check, "verdict": verdict, "version": version[:40], "on": today}
    with _lock:
        doc = load(client, folder)
        host = doc["hosts"].setdefault(host_digest(client, base_url), {"endpoints": {}, "technologies": []})
        for name, new in fresh.items():
            old = host["endpoints"].pop(name, {"roles": [], "judged": []})
            judged = {**{j["check"]: j for j in old["judged"]}, **new["judged"]}
            host["endpoints"][name] = {"roles": sorted({*old["roles"], *new["roles"]}), "last_seen": today,
                                       "judged": sorted(judged.values(), key=lambda j: (j["on"], j["check"]))[-_MAX_JUDGED:]}
        for name in list(host["endpoints"])[:-_MAX_ENDPOINTS]:
            del host["endpoints"][name]
        host["technologies"] = list(dict.fromkeys([*products_in(captures), *host["technologies"]]))[:_MAX_PRODUCTS]
        atomic_write(path_of(client, folder), doc)
    return len(fresh)


def hints(client: str, base_url: str, *, versions: dict[str, str] | None = None,
          folder: Path | str = "") -> dict[str, Any]:
    """What earlier runs noted on the host of `base_url`: {"endpoints", "technologies"}, each
    field read again by the rules it was written by. A judgement of another version of its
    check is marked `stale`."""
    from harness.coverage_model import CHECK_CATALOG
    checks = {c.id: c.confirmation for c in CHECK_CATALOG}
    host = load(client, folder)["hosts"].get(host_digest(client, base_url))
    if not isinstance(host, dict):
        return {}
    endpoints = {}
    for name, kept in (host.get("endpoints") or {}).items():
        method, _, path = str(name).partition(" ")
        if not re.fullmatch(r"[A-Z]{3,10}", method) or address_form(path) != path:
            continue
        judged = [{"check": j["check"], "verdict": j["verdict"], "on": j["on"],
                   "stale": versions is not None and str(j.get("version") or "") != versions.get(checks[j["check"]], "")}
                  for j in kept.get("judged") or [] if isinstance(j, dict) and j.get("check") in checks
                  and _CHECK.fullmatch(str(j.get("verdict"))) and re.fullmatch(r"\d{4}-\d\d-\d\d", str(j.get("on")))]
        endpoints[name] = {"roles": [r for r in kept.get("roles") or [] if r in _ROLES], "judged": judged}
    return {"endpoints": endpoints,
            "technologies": [t for t in host.get("technologies") or [] if _PRODUCT.fullmatch(str(t))][:_MAX_PRODUCTS]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.client_memory",
                                     description="Show or delete what the harness remembers of one client.")
    parser.add_argument("action", choices=("show", "delete"))
    parser.add_argument("client")
    parser.add_argument("--dir", default="", help="the folder, when engagement.knowledge.memory_dir is not used")
    args = parser.parse_args(argv)
    try:
        client = client_id(args.client)
        folder = args.dir
        if not folder:
            from harness.config_model import load_config
            folder = load_config().typed.engagement.knowledge.memory_dir
        if args.action == "delete":
            print(f"deleted the memory of {client}" if delete(client, folder) else f"no memory of {client}")
        elif path_of(client, folder).exists():
            print(json.dumps(load(client, folder), indent=2, sort_keys=True))
        else:
            print(f"no memory of {client}")
    except (ValueError, MemoryRefused) as e:
        print(f"refused: {e}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
