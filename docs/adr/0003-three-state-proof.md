# 0003 Keep the three-state confirmation outcome

Date: 2026-12-21. Status: accepted.

## Context

The four-way comparison review proposed a graded proof level from 0 to 4 for every finding,
replacing the harness's existing outcome.

## Decision

Keep the three-state outcome: a finding is **confirmed** (a leg proved it), **refuted** (its
class has a live-verified leg that ran and stayed silent) or **unproven** (its class's leg is
not yet live-verified, so its silence is weak evidence). `harness/confirmation_gate.py`
assigns the state. No 0-4 proof level is added.

## Consequences

- Reports, the store and the Burp extension keep one vocabulary; no migration of stored
  verdicts is needed.
- Proof-record integrity work (digests, a bundle verifier) wraps the three-state verdicts;
  it does not add a new scale.
