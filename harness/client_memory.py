"""What earlier runs learned about one client's application (`engagement.client`, empty = none).

One file per client, `<engagement.knowledge.memory_dir>/<client>.json`. The path is made of a
checked identifier (client_name.client_id) and nothing else, a client's file is the only one ever
opened, and the file names its client inside: another client's file put in its place is
refused, neither read nor overwritten. The client comes from the configuration alone.

Kept, per host (a digest, not its name): the form of each address, the role words that reach
it, the known products its answers name, and what was judged on which day with which version of the
check. Never a body, a value, a secret or an account name: `address_form` keeps known
route words only, a role that is no common role word is kept as "other". Only the owner can
read the file.

What is read back is a hint for the agents and the questions of a later run
(fact_graph, threat_questions). It confirms nothing, skips nothing and sends nothing:
a finding is proven anew.

    python -m harness.client_memory show <client>
    python -m harness.client_memory delete <client>
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import json
import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

from harness import pattern_memory, security
from harness.client_name import client_id

log = logging.getLogger("harness.client_memory")

SCHEMA = 1
DEFAULT_DIR = Path(__file__).parent / "client-memory"
_ROLES = frozenset({"anonymous", "user", "member", "customer", "guest", "admin", "administrator", "manager", "owner",
                    "staff", "support", "moderator", "editor", "author", "viewer", "auditor", "operator", "service",
                    "seller", "buyer", "tenant", "employee", "partner", "derived"})
_VERSION = re.compile(r"v\d{1,2}(?:\.\d{1,2})?")
# Route words beyond the discovery's own lists (api_surface_data). Anything else may be a name.
_MORE_WORDS = frozenset("""api rest graphql rpc web app apps mobile public private internal external static assets
user users me self current member members customer customers client clients patient patients student students doctor
doctors employee employees contact contacts team teams project projects org orgs organization organizations tenant
tenants company companies shop shops store stores product products category categories item items order orders cart
carts basket baskets checkout payment payments invoice invoices refund refunds coupon coupons address addresses card
cards wallet wallets ticket tickets note notes message messages mailbox channel channels chat chats comment comments
post posts article articles page pages wiki doc docs document documents file files folder folders image images photo
photos avatar avatars upload uploads download downloads media report reports statistics stats dashboard search find
filter list lists all new create add edit update delete remove restore archive export import login logout signin signout
signup register registration auth oauth authorize token tokens session sessions password passwords reset forgot change
confirm confirmation verify verification invite invites invitation activate profile profiles account accounts settings
preferences config configuration role roles permission permissions group groups admin administration manage management
health status metrics version info about help contact feedback review reviews rating ratings favorites wishlist
notification notifications event events calendar booking bookings appointment appointments slots schedule grades courses
course lesson lessons job jobs task tasks audit log logs webhook webhooks callback integrations keys history count
summary details detail preview print share shares send receive approve reject cancel close open start stop run""".split())
_PRODUCT = re.compile(r"([A-Za-z][A-Za-z0-9 .+_-]{0,30}?)(?:/\d{1,5}(?:\.\d{1,5}){0,3})?")
_PRODUCTS = frozenset({"nginx", "openresty", "apache", "apache tomcat", "apache-coyote", "microsoft-iis", "caddy", "envoy",
                       "istio-envoy", "traefik", "haproxy", "varnish", "lighttpd", "litespeed", "jetty", "undertow",
                       "gunicorn", "uvicorn", "hypercorn", "werkzeug", "waitress", "cherrypy", "tornadoserver", "wsgiserver",
                       "python", "php", "asp.net", "express", "next.js", "nuxt", "node.js", "ruby", "puma", "unicorn",
                       "phusion passenger", "kestrel", "cowboy", "cloudflare", "amazons3", "cloudfront", "netlify", "vercel",
                       "akamaighost", "servlet", "jboss", "wildfly", "glassfish", "weblogic", "websphere", "go", "perl",
                       "openssl", "mod_ssl", "plesklin", "wordpress", "drupal", "django", "flask", "laravel", "symfony"})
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


@functools.lru_cache(maxsize=1)
def route_words() -> frozenset[str]:
    """The segments an address may keep: the discovery's wordlists and the ones above."""
    from harness import api_surface_discovery as data
    lists = (*data.DEFAULT_NOUNS, *data.DEFAULT_COLLECTIONS, *data.DEFAULT_ACTIONS, *data.DEFAULT_PREFIXES)
    return _MORE_WORDS | {part.lower() for word in lists for part in word.split("/") if part}


def address_form(path: str, names: frozenset[str] = frozenset()) -> str:
    """`path` with every segment that is no known route word replaced by {id}: a name, a
    token and an id look alike, so only what is known to be none of them stays. `names`
    (the run's own accounts) go even when they are route words."""
    def shown(segment: str) -> str:
        low = segment.lower()
        known = not low or (low in route_words() or _VERSION.fullmatch(low)) and low not in names
        return low if known else "{id}"
    return "/".join(map(shown, str(path or "/").split("?")[0].split("/")))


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
    if doc.get("schema") != SCHEMA or not _whole(doc.get("hosts")):
        raise MemoryRefused(f"the memory of client {client} is damaged or has another format; it is not used")
    return doc


def _whole(hosts: Any) -> bool:
    """Whether every part of the file has the shape `remember` writes."""
    def texts(value: Any) -> bool:
        return isinstance(value, list) and all(isinstance(v, str) for v in value)

    def judged(value: Any) -> bool:
        return isinstance(value, list) and all(
            isinstance(j, dict) and all(isinstance(j.get(k), str) for k in ("check", "verdict", "version", "on")) for j in value)
    return isinstance(hosts, dict) and all(
        isinstance(h, dict) and texts(h.get("technologies")) and isinstance(h.get("endpoints"), dict)
        and all(isinstance(e, dict) and texts(e.get("roles")) and judged(e.get("judged")) for e in h["endpoints"].values())
        for h in hosts.values())


def _write(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        path.parent.chmod(0o700)
    security.write_private_credential_file(path, json.dumps(doc, sort_keys=True, indent=1) + "\n")


def _product(text: str) -> bool:
    found = _PRODUCT.fullmatch(text)
    return found is not None and found[1].lower() in _PRODUCTS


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
            if str(name).lower() in ("server", "x-powered-by") and _product(first := str(value).split(" (")[0].split(",")[0].strip()):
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
        _write(path_of(client, folder), doc)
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
            "technologies": [t for t in host.get("technologies") or [] if _product(t)][:_MAX_PRODUCTS]}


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
