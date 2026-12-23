# 0005 h2 becomes a direct dependency

Date: 2026-12-21. Status: accepted.

## Context

Race and time-of-check bursts need an HTTP/2 single-packet send: N requests whose last bytes
leave together. httpx cannot hold requests back that way, so `harness/wire_raw.py` frames
them itself with the `h2` library.

## Decision

The owner approved the dependency. No download was needed: `h2==4.4.1` (with `hpack==4.2.0`
and `hyperframe==6.1.0`) was already pinned in `harness/requirements.lock` through mitmproxy.
It is now also a direct requirement in `harness/requirements.txt`, the lock is unchanged, and
the h2 send is registered in `harness/transport_inventory.py`. A different version, if one is
ever needed, is approved too.

## Consequences

- The single-packet send opens its own socket and goes through the same checks as every other
  target send (scope, terms, gate, address pins, pace, budget, evidence).
- An egress proxy must route these sockets too; httpx-only interception would miss them.
