"""
Scope lock (safety item #12) -- one shared home for the host-in-scope check that
22 validators each reimplemented inline, plus the central defense-in-depth used by
the safety gate.

The engagement is authorised against `server.allowed_hosts`. An active probe must
never send to a host outside that set -- and in particular must never FOLLOW an
off-scope link (a redirect, a URL scraped from the target's own content, an
attacker-planted webhook value) to a third party. Individual validators already
gate their own primary send, but the checks drifted (different spellings, and
`SqlmapValidator` had none at all -- it ran sqlmap straight at `exchange.url`).
This module makes the check one function so it cannot drift, and the gate calls it
so even a validator that forgets is stopped at the transport.

`allowed_hosts` empty means "no host restriction configured" -- the historical
default for a standalone caller that never set scope. It is deliberately
fail-OPEN only when unset and fail-CLOSED (deny) for any host not listed once a
non-empty scope IS configured.

CONTRACT: `host_in_scope` (like `ScopePolicy.in_scope` in run_context.py,
the other scope authority) is a HOSTNAME-STRING membership check. It runs
before DNS resolution and does not itself resolve the hostname or pin the
address ultimately connected to -- httpx resolves and connects afterwards, on
its own, outside this check. An unlisted hostname is refused regardless of
what it would resolve to (tested); but a hostname that IS in `allowed_hosts`
and later resolves to a different address than it did at scope-check time
(DNS rebinding) is NOT caught by this function -- the string is still allowed,
so this still returns True. This is a hostname-authorization boundary, not an
address-level rebinding defense; see harness/test_dns_resolution_boundary.py
for the characterization. That defense lives at the connect: a run's
clients pin each name to its first answer for the run and refuse special-purpose
addresses (run_context.AddressPins).
"""
from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def canonical_host(value: str) -> str | None:
    """The host name as it is contacted, without authorizing aliases or dropping a final
    dot; None for a name that cannot be. An internationalised name is encoded exactly as
    httpx encodes it (the `idna` package), so the name scope checks is the name the
    client connects to."""
    if not value or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        if value.isascii():
            host = value.lower()
        else:   # imported here: tools that run without the dependencies load this module
            import idna
            host = idna.encode(value.lower()).decode("ascii")
    except (UnicodeError, ImportError):
        return None
    labels = host[:-1].split(".") if host.endswith(".") else host.split(".")
    if len(host) > 254 or not all(_LABEL.fullmatch(label) for label in labels):
        return None
    return host


@dataclass(frozen=True)
class ScopeURL:
    scheme: str
    host: str
    port: int
    explicit_port: bool = False

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port == _DEFAULT_PORTS[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{host}{port}"


def parse_scope_url(url: str) -> ScopeURL | None:
    """Validate before every policy decision; malformed URLs return a denial."""
    if not isinstance(url, str) or not url or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url) or "\\" in url:
        return None
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in _DEFAULT_PORTS or not parsed.netloc or parsed.username is not None or parsed.password is not None:
            return None
        # urlsplit accepts an empty explicit port, which is ambiguous at clients.
        if parsed.netloc.endswith(":"):
            return None
        host = canonical_host(parsed.hostname or "")
        explicit_port = parsed.port is not None
        port = parsed.port if explicit_port else _DEFAULT_PORTS[scheme]
        if host is None or not 1 <= port <= 65535:
            return None
        return ScopeURL(scheme, host, port, explicit_port)
    except (ValueError, UnicodeError):
        return None


@dataclass(frozen=True)
class ScopeEntry:
    host: str | None = None
    scheme: str | None = None
    port: int | None = None
    network: object | None = None
    subdomains: bool = False


def parse_scope_entry(entry: str, *, extended: bool = False) -> ScopeEntry | None:
    """One parser with explicit caller profiles; strict remains exact-host only.

    Extended parsing remains available for compatibility/inspection. Production
    authorization adapters use only the strict intersection, so these richer
    forms never grant wildcard/network/origin reachability to a strict caller.
    """
    if not isinstance(entry, str) or not entry or entry != entry.strip() or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in entry) or "\\" in entry or "@" in entry:
        return None
    scheme = None
    value = entry
    if "://" in value:
        if not extended:
            return None
        scheme, value = value.split("://", 1)
        scheme = scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            return None
    if "/" in value:
        if not extended:
            return None
        try:
            network = ipaddress.ip_network(value, strict=False)
            return ScopeEntry(scheme=scheme, network=network)
        except ValueError:
            return None  # never discard a malformed path and widen the entry
    # Bare IPv6 is unambiguous as an exact address, with no port suffix.
    try:
        address = ipaddress.ip_address(value)
        return ScopeEntry(host=str(address), scheme=scheme)
    except ValueError:
        pass
    wildcard = value.startswith("*.")
    if wildcard:
        if not extended:
            return None
        value = value[2:]
    if "*" in value:
        return None
    if not extended:
        # Bare hostname remains host-wide for backwards compatibility. An
        # explicitly configured port narrows that host to one service; this is
        # important when a loopback target shares its address with local tools.
        if "[" in value or "]" in value:
            if not value.startswith("[") or "]" not in value:
                return None
            close = value.find("]")
            raw_host, suffix = value[1:close], value[close + 1:]
            if not suffix.startswith(":") or not suffix[1:].isdigit():
                return None
            host = canonical_host(raw_host)
            port = int(suffix[1:])
        elif value.count(":") == 1:
            raw_host, raw_port = value.rsplit(":", 1)
            if not raw_port.isdigit():
                return None
            host, port = canonical_host(raw_host), int(raw_port)
        elif ":" in value:
            # Bare IPv6 was handled above; do not guess whether a colon is a
            # port delimiter or part of a malformed address.
            return None
        else:
            host, port = canonical_host(value), None
        return ScopeEntry(host=host, port=port) if host and (port is None or 1 <= port <= 65535) else None
    if "[" in value or "]" in value:
        # The discovery adapter never supported bracketed IPv6 allow entries;
        # recognizing URL brackets must not create new configured reachability.
        return None
    try:
        parsed = urlsplit("//" + value)
        if parsed.path or parsed.query or parsed.fragment or parsed.username is not None or not parsed.netloc or parsed.netloc.endswith(":"):
            return None
        host = canonical_host(parsed.hostname or "")
        port = parsed.port
        if not host or port is not None and not 1 <= port <= 65535:
            return None
        if wildcard:
            try:
                ipaddress.ip_address(host)
                return None
            except ValueError:
                pass
        return ScopeEntry(host=host, scheme=scheme, port=port, subdomains=wildcard)
    except (ValueError, UnicodeError):
        return None


def ascii_entry(entry: str) -> str:
    """An extended scope entry with its host name as it is contacted; an entry already in
    ASCII, or one that cannot be read, as it is."""
    parsed = None if entry.isascii() else parse_scope_entry(entry, extended=True)
    if parsed is None or parsed.host is None:
        return entry
    return (f"{parsed.scheme}://" if parsed.scheme else "") + ("*." if parsed.subdomains else "") \
        + parsed.host + (f":{parsed.port}" if parsed.port else "")


# Government and military names are never in scope, whatever the configuration says.
# This is the owner's rule: the .gov/.mil top-level domains, their second-level forms under a
# country code (gov.uk, mil.br), and national spellings of the same.
_PROTECTED_LABELS = frozenset({"gov", "mil", "govt", "gouv", "gob", "gub"})
_PROTECTED_SUFFIXES = ("gc.ca", "admin.ch", "bund.de", "bundeswehr.org", "mod.uk", "europa.eu", "nato.int")


def is_protected_host(host: str) -> bool:
    """Whether `host` is a government or military name this harness refuses to test."""
    name = (host or "").strip().lower().rstrip(".").removeprefix("*.")
    labels = name.split(".")
    if any(name == s or name.endswith("." + s) for s in _PROTECTED_SUFFIXES):
        return True
    if len(labels) >= 2 and labels[-1] in ("gov", "mil"):
        return True
    return len(labels) >= 2 and len(labels[-1]) == 2 and labels[-2] in _PROTECTED_LABELS


def scope_matches(url: str, allowed_hosts, *, extended: bool = False,
                  allow_unset: bool = False, allowed_schemes=None) -> bool:
    target = parse_scope_url(url)
    if target is None or allowed_schemes is not None and target.scheme not in allowed_schemes:
        return False
    if is_protected_host(target.host):
        return False
    entries = configured_entries(allowed_hosts)
    if not entries:
        return allow_unset
    for raw in entries:
        entry = parse_scope_entry(raw, extended=extended)
        if (entry is None or entry.scheme is not None and target.scheme != entry.scheme
                or entry.port is not None and (target.port != entry.port or not target.explicit_port)):
            continue
        if entry.network is not None:
            try:
                if ipaddress.ip_address(target.host) in entry.network:
                    return True
            except ValueError:
                pass
        elif target.host == entry.host or entry.subdomains and target.host.endswith("." + entry.host):
            return True
    return False


def configured_entries(values) -> frozenset:
    """Keep malformed container types invalid through caller configuration copies."""
    if values is None:
        return frozenset()
    if not isinstance(values, (list, tuple, set, frozenset)) or any(not isinstance(value, str) for value in values):
        return frozenset({None})  # nonempty invalid scope, never passive-unset
    return frozenset(values)


def entry_problem(entry) -> str:
    """Why the configured scope entry `entry` does not cover the target it seems to
    name, with what to write instead; "" for an entry that works as written."""
    if not isinstance(entry, str):
        return "an entry that is not text matches nothing; quote it"
    strict = parse_scope_entry(entry)
    if strict is not None:
        scheme = {port: name for name, port in _DEFAULT_PORTS.items()}.get(strict.port)
        if scheme is None:
            return ""
        return (f"{entry!r} matches only a URL that spells out :{strict.port}, not "
                f"{scheme}://{strict.host}/; list {strict.host!r} to cover every port of the host")
    loose = parse_scope_entry(entry, extended=True)
    if loose is not None and loose.network is not None:
        return f"{entry!r} matches nothing: address ranges are not supported; list each address"
    if loose is not None and loose.subdomains:
        return f"{entry!r} matches nothing: wildcards are not supported; list each hostname"
    url = parse_scope_url(entry.strip())
    if url is not None:
        name = f"[{url.host}]" if ":" in url.host else url.host
        host = url.host if url.port == _DEFAULT_PORTS[url.scheme] else f"{name}:{url.port}"
        return f"{entry!r} matches nothing: an entry is a hostname, not a URL; list {host!r}"
    return f"{entry!r} matches nothing: it is not a valid hostname, IP address or host:port"


def scope_problems(allowed_hosts) -> list[str]:
    """entry_problem of every configured entry that has one, in a stable order."""
    if allowed_hosts is not None and not isinstance(allowed_hosts, (list, tuple, set, frozenset)):
        return ["server.allowed_hosts must be a list of hostnames; as written it matches nothing"]
    return sorted(filter(None, map(entry_problem, allowed_hosts or ())))


# The names of this machine that count as one host for a listed login.
LOOPBACK_NAMES = ("localhost", "127.0.0.1", "::1")


def login_host(host: str) -> str:
    """The host of a login, in one form for its spellings."""
    host = host.rstrip(".")
    return LOOPBACK_NAMES[0] if host in LOOPBACK_NAMES else host


def login_address(url: str) -> tuple[str, str]:
    """The origin and path of a login, in one form for the spellings a server takes as the same. The names of this
    machine are one host, and http and https, each on its default port, are one origin."""
    parsed = parse_scope_url(url)
    if parsed is not None:
        usual = parsed.port == _DEFAULT_PORTS[parsed.scheme]
        parsed = ScopeURL("http" if usual else parsed.scheme, login_host(parsed.host), 80 if usual else parsed.port)
    path = "/".join(segment.partition(";")[0] for segment in unquote(urlsplit(url).path).casefold().split("/"))
    return parsed.origin if parsed else "", "/" + posixpath.normpath("/" + path).strip("/")


def host_of(url: str) -> str:
    parsed = parse_scope_url(url)
    return parsed.host if parsed else ""


def host_in_scope(url: str, allowed_hosts, *, active_mode: bool = False) -> bool:
    """Exact-host profile. Unset passive scope retains standalone admission;
    active scope and malformed URLs fail closed. Extended entries remain denied."""
    return scope_matches(url, allowed_hosts, allow_unset=not active_mode)


def refusal_reason(url: str, allowed_hosts) -> str:
    """Why an active run on `url` is refused, for the person who typed it; "" when it is in
    scope. Says what is different when an entry names the same host with another port."""
    if host_in_scope(url, allowed_hosts, active_mode=True):
        return ""
    target = parse_scope_url(url)
    if target is None:
        return (f"{url!r} is not an http(s) URL with a valid host name, IP address (IPv6 in brackets) "
                "and port, and without a user name")
    if is_protected_host(target.host):
        return f"host {target.host!r} is a government or military name; this harness never tests one"
    entries = configured_entries(allowed_hosts)
    if not entries:
        return "server.allowed_hosts is empty: no host is in scope"
    ports = sorted(e.port for e in map(parse_scope_entry, entries) if e is not None and e.host == target.host and e.port)
    if ports:
        named = ", ".join(str(p) for p in ports)
        has = f"the URL's port is {target.port}" if target.explicit_port else "the URL names no port"
        return f"server.allowed_hosts has {target.host!r} only on port {named}, written out in the URL; {has}"
    problems = "".join(f"; {problem}" for problem in scope_problems(allowed_hosts))
    return (f"host {target.host!r} is not in server.allowed_hosts "
            f"({', '.join(sorted(str(e) for e in entries))}){problems}")


def out_of_scope_reason(url: str, allowed_hosts) -> str:
    if is_protected_host(host_of(url)):
        return f"host {host_of(url)!r} is a government or military name; this harness never tests one"
    entries = configured_entries(allowed_hosts)
    problems = "".join(f"; {problem}" for problem in scope_problems(allowed_hosts))
    return (f"host {host_of(url)!r} is out of scope "
            f"(allowed_hosts={sorted(str(h).lower() for h in entries)}){problems}")
