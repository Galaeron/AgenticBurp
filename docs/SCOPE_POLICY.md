# Scope normalization and containment

`harness.scope_lock` owns URL parsing, entry parsing and matching. `ScopePolicy`,
`HostAllowScope`, scope discovery admission and SafetyGate use this same boundary.
This policy authorizes hostnames and declared literal addresses. DNS aliases,
`localhost`/`127.0.0.1` equivalence and connect-time DNS address authorization are
not inferred. Optional existing connect-address pinning remains a separate policy.

HTTP(S) URLs must have a valid hostname and port. Userinfo, backslashes, control
characters, whitespace, invalid ports, empty explicit ports and malformed IPv6 are
denied before sending. Default HTTP port 80 and HTTPS port 443 normalize for origin
comparison; distinct ports and schemes remain distinct credential destinations.
IPv6 origins retain brackets. A trailing DNS dot remains distinct for matching.
Hostnames use lowercase IDNA spelling; IP literals use canonical address spelling.
These are textual normalization rules, not permission to resolve hostname aliases.

All production scope adapters authorize the conservative intersection: exact
hostname or literal address entries. The extended parser remains available for
inspection/compatibility, but no production adapter uses it to grant authority.
This tightens former discovery admission instead of expanding the strict gate.

| Entry | ScopePolicy / scope_lock / SafetyGate / discovery / HostAllowScope |
| --- | --- |
| `target.test` | Exact hostname, HTTP(S), any valid port |
| `::1` / `127.0.0.1` | Exact literal address |
| `target.test:8443` | That hostname, only in a URL that names the port |
| `target.test:443` | The same: `https://target.test:443/`, not `https://target.test/` |
| `https://target.test:8443` | Denied |
| `https://target.test` | Denied |
| `*.target.test` | Denied |
| `10.0.0.0/24` | Denied |
| `[::1]:8443` | That literal address, only in a URL that names the port |
| Malformed entry / path suffix | Denied; suffixes are never discarded |

An entry that matches nothing, or a default port written out, is reported with what to
write instead (`scope_lock.entry_problem`): a warning at startup, `scope_problems` in
`GET /health/details` and on the web UI's Settings tab, and in the out-of-scope refusal.

An empty strict scope and an empty active scope fail closed. Historical standalone
passive admission can still accept an unset scope for a valid HTTP(S) URL; this is
not an authorization for captured-only analysis to fetch. SafetyGate with active_enabled true refuses an unset scope.
TargetTransport checks both run scope and gate before each hop. All configured
entry decisions now agree across the shared adapters. ScopePolicy remains closed
when unset; passive admission adapters' compatibility allowance for unset scope
is distinct from authorization to fetch.

Migration tightening: a bare hostname no longer grants implicit subdomain access
in discovery. Extended entries previously accepted by discovery are now denied
there as well as by the strict gate. List required subdomains or literal addresses
explicitly only when the operator authorizes those exact hosts. Do not replace a
port/scheme-constrained entry with a bare host: that would broaden its restriction.
Scheme-constrained configured entries authorize no destination; supporting them
requires a separate capability decision that preserves prior denials. No wildcard is automatically added. Malformed/non-HTTP URLs and userinfo
URLs that older checks accepted are now denied; supply a valid URL and credentials
through the existing session mechanism. No feature flags are enabled by migration.

Government and military names (`.gov`, `.mil`, and their country forms such as `gov.uk`) are refused by the shared
matcher before the configured list is read, for every caller; `server.allowed_hosts` cannot allow one.
