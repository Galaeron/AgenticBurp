"""Readiness declarations for catalog dispatch.

`ValidatorRegistry.capability_for_check` answers, without I/O, whether a coverage
check's leg can run on a capture. The generic steps (adapter missing, validator
off, active mode off, no capture, out of scope, long-polling transport) live in
the registry; each validator class declares its own shape and permission gates:

- `Validator.check_precondition(q)`: before availability (the capture may be None),
  for checks whose class has no exact procedure bound (`unbound_checks`);
- `Validator.readiness(q)`: after the generic steps, with a capture. It returns a
  `Refusal`, a `Ready` (ready now, skipping later gates), or None (the shape is
  fine). It may set `q.mechanism` / `q.finding_class` for the decision.

The class is the one `factory.SPECS` names for the check's confirmation family.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, NamedTuple
from urllib.parse import urlsplit

# The catalog's confirmation marker for checks that need an operator (no leg).
MANUAL = "manual"


class Refusal(NamedTuple):
    status: str     # unsupported | disabled | needs_prerequisite | policy_denied
    code: str
    reason: str


class Ready(NamedTuple):
    reason: str


@dataclass
class ReadinessQuery:
    """One readiness question: a catalog check, the capture it would run on, the
    owning run (None outside a run) and the leg's typed `validators.<name>` section
    (config_model.validator_section; read an operator key with factory.setting)."""
    check: Any
    exchange: Any
    run_context: Any
    settings: Any
    mechanism: str
    finding_class: str
    # The registered or bound validator, set after the availability steps. For a leg
    # whose readiness depends on what it was built with (its callback listener).
    validator: Any = None

    @property
    def check_id(self) -> str:
        return self.check.id

    @property
    def method(self) -> str:
        """The captured method, upper-cased. Metadata for shape comparisons only:
        readiness sends nothing."""
        return (self.exchange.method or "GET").upper()

    @property
    def path(self) -> str:
        return urlsplit(self.exchange.url).path.lower()

    @property
    def gate_config(self):
        """The run's safety-gate config, or None outside a run."""
        return self.run_context.gate.config if self.run_context is not None else None

    @property
    def writes_allowed(self) -> bool:
        """A run exists and allows mutating replay."""
        config = self.gate_config
        return config is not None and bool(config.allow_mutating_replay)

    @property
    def writes_refused_by_run(self) -> bool:
        """A run exists and refuses mutating replay (no run: no opinion)."""
        return self.run_context is not None and not self.writes_allowed


def needs_writes(q: ReadinessQuery, reason: str) -> Refusal | None:
    """The common refusal of a leg whose proof is a write: no run, or a run
    without allow_mutating_replay."""
    if not q.writes_allowed:
        return Refusal("policy_denied", "mutating_policy_denied", reason)
    return None
