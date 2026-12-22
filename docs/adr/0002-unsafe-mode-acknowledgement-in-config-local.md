# 0002 The unsafe-mode acknowledgement lives in config.local.yaml

Date: 2026-12-21. Status: accepted.

## Context

Starting an unsafe run needs an engagement acknowledgement: the target, the dates and the
operator's name. It could be sent in each run-start API body or kept in configuration.

## Decision

The acknowledgement lives in `harness/config.local.yaml` only, as the `engagement_terms` fields
`target`, `operator`, `start` and `end`; it is not part of any per-run API body. The run start
checks it (start reached, end not passed, every field present) and the GUI shows it read-only.

## Consequences

- An operator acknowledges once, in a file that is never committed, not on every request; a
  script or a model cannot supply its own acknowledgement through the API.
- `start` and `end` also set the engagement send window, so the acknowledged dates bound
  every send of the run.
- Safe runs are unchanged: a send window is enforced only when engagement terms set one.
