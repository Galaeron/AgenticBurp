"""
Late hours (R13-2): stop the iterative agent re-running what it already settled, and,
after a long run of unconfirmed probes, give the time left to pending coverage cells.

r13 (job 979faca0ec90) confirmed nothing in its last 7 hours. That time went to one
retry round of 116 iterative probes: 18 "found", none confirmed. R13-6 showed every
"found" claim already reached its validator. The waste was elsewhere:
- the same target was probed again and again (8 of 15 idor runs on one exchange, as
  one capture variant after another);
- injection probes ran on Engine.IO polling requests, which no injection leg tests
  (planner.POLLING_EXCLUDED_CAPABILITIES);
- 3,506 coverage cells were still pending at the end.

`IterativeGuard` is one per engagement, passed to every worklist sweep
(worklist_investigator.investigate_worklist's `iterative_guard`). It does three things:

1. Repeat suppression (`repeat_suppression`, default ON; it only removes sends). An
   agent probe is not started when its target -- specialty, method, normalized route
   and parameter names -- was already probed in this run and came back with a verdict
   but no confirmation, unless new evidence arrived: the node now carries a finding
   (class, confirmed) the earlier probe did not see or produce. A probe that raised or
   ended `error` / `exhausted_steps` records nothing, so the retry rounds still give
   it a larger budget.
2. Shape skip (`skip_untestable_shapes`, default ON; it only removes sends). An
   injection probe is not started on a polling-transport request
   (volatile_params.is_polling_transport): its query and body are transport framing.
3. Unconfirmed streak (`unconfirmed_streak`, K; default 0 = off). Counting starts with
   the finish stage (retry rounds and final pass: the run's late hours), not in the
   first sweeps. After K agent probes in a row with no confirmed finding, no further
   agent probe starts in the run; deterministic legs still run. The retry rounds stop
   (`unconfirmed_streak`) and the time up to their stop point goes to the coverage
   cells the drive queued and never attempted, in the drive's own order
   (CoverageTracker.drive_remaining). A confirmation resets the count. OFF by default
   because it moves traffic from the worklist into the coverage legs.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

__all__ = ["LateHoursConfig", "IterativeGuard", "SKIP_REPEAT_UNCONFIRMED",
           "SKIP_UNCONFIRMED_STREAK", "SKIP_SHAPE_UNTESTABLE"]

SKIP_REPEAT_UNCONFIRMED = "repeat_unconfirmed"
SKIP_UNCONFIRMED_STREAK = "unconfirmed_streak"
SKIP_SHAPE_UNTESTABLE = "shape_untestable"

NEXT_ACTIONS = {
    SKIP_REPEAT_UNCONFIRMED: "Already probed in this run without a confirmation; "
                             "new evidence on the route reopens it",
    SKIP_UNCONFIRMED_STREAK: "Iterative probing stopped after a run of unconfirmed probes; "
                             "the time went to pending coverage cells",
    SKIP_SHAPE_UNTESTABLE: "No leg can test this probe on this request shape",
}

# Iterative specialties whose probe mutates request parameters or the body.
_PARAMETER_MUTATING = frozenset({"injection"})


@dataclass(frozen=True)
class LateHoursConfig:
    repeat_suppression: bool = True
    skip_untestable_shapes: bool = True
    unconfirmed_streak: int = 0       # K; 0 = off

    @classmethod
    def from_config(cls, config: dict | None) -> "LateHoursConfig":
        raw = ((config or {}).get("engagement", {}) or {}).get("late_hours") or {}
        if not isinstance(raw, dict):
            return cls()
        try:
            streak = max(0, int(raw.get("unconfirmed_streak", 0) or 0))
        except (TypeError, ValueError):
            streak = 0
        return cls(repeat_suppression=bool(raw.get("repeat_suppression", True)),
                   skip_untestable_shapes=bool(raw.get("skip_untestable_shapes", True)),
                   unconfirmed_streak=streak)

    @property
    def active(self) -> bool:
        return self.repeat_suppression or self.skip_untestable_shapes or self.unconfirmed_streak > 0


def _parameter_names(node: dict) -> tuple[str, ...]:
    """The query names and top-level JSON/form body names of the node's captured request."""
    from urllib.parse import parse_qsl
    template = node.get("template") or {}
    names = {name for name, _ in parse_qsl(str(template.get("query") or ""), keep_blank_values=True)
             if name}
    body = str(template.get("body") or "").strip()
    if body:
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            names.update(f"body.{k}" for k in parsed)
        elif parsed is None and "=" in body:
            names.update(f"body.{k}" for k, _ in parse_qsl(body, keep_blank_values=True) if k)
    return tuple(sorted(names))


def target_key(node: dict, specialty: str) -> tuple:
    """(specialty, METHOD, normalized route, parameter names): what one probe tests.
    Capture variants of a route (another principal's capture, another object id) share it."""
    from harness.engagement import normalize_path
    return (str(specialty or ""), str(node.get("method") or "GET").upper(),
            normalize_path(str(node.get("path") or "/")), _parameter_names(node))


def _evidence(findings) -> frozenset:
    return frozenset((str(f.get("vulnerability_class") or "").strip().lower(), bool(f.get("confirmed")))
                     for f in findings or [] if isinstance(f, dict))


@dataclass
class IterativeGuard:
    cfg: LateHoursConfig = field(default_factory=LateHoursConfig)
    seen: dict = field(default_factory=dict)       # target_key -> evidence it was probed on
    counting: bool = False                         # the streak counts (finish stage on)
    streak: int = 0
    longest_streak: int = 0
    tripped: bool = False
    tripped_after: int | None = None               # counted probes when it tripped
    counted: int = 0
    suppressed: dict = field(default_factory=dict)  # skip reason -> probes not started
    reopened: int = 0                              # repeats let through on new evidence
    handoff: dict | None = None                    # what the late-hours drive did

    @classmethod
    def from_config(cls, config: dict | None) -> "IterativeGuard | None":
        cfg = LateHoursConfig.from_config(config)
        return cls(cfg) if cfg.active else None

    def start_counting(self) -> None:
        self.counting = self.cfg.unconfirmed_streak > 0

    def block_reason(self, node: dict, specialty: str, url: str = "") -> str | None:
        """Why an agent probe of `specialty` on `node` must not start, or None."""
        if self.tripped:
            return SKIP_UNCONFIRMED_STREAK
        if self.cfg.skip_untestable_shapes and specialty in _PARAMETER_MUTATING and url:
            from harness.volatile_params import is_polling_transport
            if is_polling_transport(url):
                return SKIP_SHAPE_UNTESTABLE
        if self.cfg.repeat_suppression:
            recorded = self.seen.get(target_key(node, specialty))
            if recorded is not None:
                if _evidence(node.get("findings")) - recorded:
                    self.reopened += 1
                    return None
                return SKIP_REPEAT_UNCONFIRMED
        return None

    def note_blocked(self, reason: str) -> None:
        self.suppressed[reason] = self.suppressed.get(reason, 0) + 1

    def record(self, node: dict, specialty: str, stop_reason, findings) -> None:
        """After an agent probe returned (findings already through confirm_fn)."""
        from harness.retry_rounds import RETRYABLE_STOPS
        confirmed = any(isinstance(f, dict) and f.get("confirmed") for f in findings or [])
        if self.counting and not self.tripped:
            self.counted += 1
            self.streak = 0 if confirmed else self.streak + 1
            self.longest_streak = max(self.longest_streak, self.streak)
            if self.streak >= self.cfg.unconfirmed_streak:
                self.tripped = True
                self.tripped_after = self.counted
        key = target_key(node, specialty)
        if confirmed:
            self.seen.pop(key, None)
        elif stop_reason is not None and stop_reason not in RETRYABLE_STOPS:
            self.seen[key] = (self.seen.get(key, frozenset()) | _evidence(node.get("findings"))
                              | _evidence(findings))

    def report(self) -> dict:
        return {"repeat_suppression": self.cfg.repeat_suppression,
                "skip_untestable_shapes": self.cfg.skip_untestable_shapes,
                "unconfirmed_streak": self.cfg.unconfirmed_streak,
                "probes_counted": self.counted, "longest_streak": self.longest_streak,
                "tripped": self.tripped, "tripped_after": self.tripped_after,
                "suppressed": dict(self.suppressed), "reopened_on_new_evidence": self.reopened,
                "targets_settled_unconfirmed": len(self.seen), "handoff": self.handoff}
