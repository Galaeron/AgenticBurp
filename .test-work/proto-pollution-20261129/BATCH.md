# Batch: server-side prototype pollution, non-destructive detection (2026-11-29)

## Problem
No check covers server-side prototype pollution (CWE-1321), relevant to Node/Express targets
such as the owned Juice Shop. deep-eye sends `__proto__` JSON and judges by baseline diffs or a 500.

## Safety (binding)
Pollution of `Object.prototype` persists in the server process until it restarts and can break the
application for every user. So:
- Only probes whose effect is benign and self-limited, and that the leg reverts in the same run
  where the technique allows (for example a property that changes only response formatting or a
  harmless response field, then set back). Never properties known to change control flow,
  authorization, templating or process behaviour (spawn options, shell, env and similar).
- Behind `validators.active_enabled` AND the mutating-replay opt-in (a polluting request is a state
  change); one attempt per endpoint, bounded; passive-only forces it off.
- The leg records whether its revert succeeded; an unreverted probe is reported by name (the way
  write_integrity names what it could not restore, docs/WRITE_CHECKS.md).

## Requirements
1. A validator registered like the others; coverage catalog row where the rules allow (say which).
2. Oracle: a deterministic, observable change caused only by the polluted property, shown by a
   held control: the same request with an inert key (e.g. a non-prototype key of the same shape)
   produces no change; a baseline before and a check after the revert.
3. Detection candidates: endpoints that accept JSON objects (merge/update style), from captures
   and templates. GET-only endpoints are not probed.
4. Through the run's transport (scope, gate, budget, pacing, backoff). CWE-1321 recorded.

## Tests (127.0.0.1 fixture servers)
- A fixture with a vulnerable recursive merge: confirms, the revert restores the baseline, and the
  inert-key control shows no change.
- A safe merge (prototype keys dropped): no confirmation.
- With mutating replay off: nothing sent, reason recorded.
- A probe whose revert fails is reported by name, not hidden.
