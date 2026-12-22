# 0006 No hard floor for government, military or intergovernmental targets

Date: 2026-12-21. Status: accepted.

## Context

The four-way comparison review proposed a hard guardrail that refuses government, military and
intergovernmental targets whatever the configuration.

## Decision

Dropped. In the owner's words: "This is not required given that this is for research".

## Consequences

- No such deny list exists. What may be tested is decided by the operator's authorization and
  the configured scope (`server.allowed_hosts`, the engagement terms), as for any target.
- The special-purpose address rules (link-local and cloud metadata, carrier-grade NAT,
  multicast, reserved) still apply to every target.
