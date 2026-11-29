# Batch: JNDI lookup injection confirmed by an out-of-band callback (2026-11-29)

## Problem
No check covers JNDI lookup injection (the Log4Shell class, CVE-2021-44228 and kin; CWE-917).
The harness already confirms blind classes through its own out-of-band collaborator
(`harness/collaborator.py`; used by the XXE, SSRF, command-injection OOB and `deserialization_oob`
legs; tests `test_oob_oracle.py`, `test_callback_configuration.py`). deep-eye's equivalent only
injects strings and says confirmation needs an OOB server.

## Requirements
1. A validator registered like the other OOB legs (`harness/validators/registry.py`), driven by the
   coverage catalog where it fits (WSTG-INJT-11 Code Injection or the closest current row; add a
   row only if the catalog's rules allow it, otherwise say why).
2. Detection only: the injected lookup names a unique per-attempt collaborator host and causes at
   most a DNS resolution of it. No payload that loads or executes remote code; no LDAP/RMI server
   that serves a class. Confirmation = the collaborator records the lookup for that attempt's
   unique token; nothing else confirms.
3. Held control: the same request with an inert value (no lookup expression) produces no callback;
   a callback with a token from another attempt or no matching token never confirms.
4. Injection points: headers commonly logged (User-Agent, Referer, X-Forwarded-For and similar),
   query and body parameters of the captured request, bounded per endpoint; reuse the existing OOB
   batching (`test_cmdi_oob_batching.py`) so the callback wait is shared.
5. Gated like other active legs: `validators.active_enabled`; through the run's transport (scope,
   gate, budget, per-origin pacing and backoff); passive-only forces it off. Without a configured
   collaborator the leg is unavailable (a readiness reason, never a negative).
6. CWE-917 recorded for the class (coordinate with the cwe-ids batch via HANDOFF).

## Tests (fixture target on 127.0.0.1 and the existing collaborator test double)
- A fixture that resolves `${jndi:...}`-shaped values from a logged header (by calling the
  collaborator stand-in, never loading anything) confirms; the inert control sends no callback.
- A non-vulnerable fixture: no confirmation; a stray callback with a foreign token: no confirmation.
- Off/passive/no collaborator: nothing sent, reason recorded.
