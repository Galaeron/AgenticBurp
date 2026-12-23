# 0004 The tier below confirmed is named `unsafe-reproduced`

Date: 2026-12-21. Status: accepted.

## Context

A lead raised in unsafe mode ([0001](0001-unsafe-mode-naming-and-gating.md)) that a harness
proof then reproduces needs its own tier, below confirmed: the original observation came
from a mode the harness does not bound in the usual way.

## Decision

The tier is named `unsafe-reproduced` everywhere it appears (store, API, report, GUI).

## Consequences

- `harness/unsafe_mode.py` reserves the name as `UNSAFE_REPRODUCED`; no finding carries it
  until unsafe mode can raise leads.
- The name says both where the lead came from and that the harness reproduced it, so a reader
  never takes it for a plain confirmation.
