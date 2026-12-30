"""Per-validation send accounting: unanswered probes cannot establish a negative."""
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from harness import guardrails
from harness.safety_gate import HARD_MAX_BURST_SIZE, SafetyGateBlocked
from .base import ValidationResult


@dataclass
class SendFailures:
    attempted: int = 0
    failures: list[str] = field(default_factory=list)
    refused: int = 0
    # G2a: the first guardrail a refused send carried (gate refusal or transport outcome).
    guardrail: dict | None = None
    # What the writes of these sends count against (see case_of).
    case_ref: str = ""

    @staticmethod
    def label(method, url):
        # Query strings may carry tokens, especially email confirmation links.
        p = urlsplit(url)
        return f"{method} {urlunsplit((p.scheme, p.netloc.rsplit('@', 1)[-1], p.path, '', ''))}"

    def exception(self, label, error):
        blocked = isinstance(error, SafetyGateBlocked)
        self.refused += int(blocked)
        if blocked and self.guardrail is None:
            g = guardrails.from_authorization(error.decision)
            self.guardrail = g.to_dict() if g else None
        reason = f"refused ({error.decision.reason})" if blocked else type(error).__name__
        self.failures.append(f"{label}: {reason}")

    def outcome(self, label, result):
        if result.ok:
            return
        blocked = not result.executed
        self.refused += int(blocked)
        if blocked and self.guardrail is None:
            self.guardrail = guardrails.from_outcome(result)
        artifact = getattr(result, 'artifact', None)
        reason = getattr(artifact, 'transport_outcome', '') or result.outcome
        self.failures.append(f"{label}: {'refused ' if blocked else ''}{reason}")

    def result(self, validator, finding_class, check):
        return ValidationResult(
            validator, 'blocked' if self.refused == len(self.failures) == self.attempted
            else 'inconclusive', finding_class, confidence=0.0,
            summary=f"{check} incomplete: {len(self.failures)} of {self.attempted} send(s) "
                    f"got no response ({'; '.join(self.failures[:4])}); not a negative result",
            evidence='; '.join(self.failures), guardrail=self.guardrail)


def refusal_guardrail(decision) -> dict | None:
    """G2a: the guardrail dict a refused gate decision carries (None when it names none)."""
    g = guardrails.from_authorization(decision)
    return g.to_dict() if g else None


def burst_guardrail(decision, requested: int) -> dict | None:
    """G2a: the guardrail dict of a burst the gate refused or clamped below 2 copies."""
    g = guardrails.burst_clamped(decision, requested)
    return g.to_dict() if g else None


def ceiling_guardrail(gate, case_ref, leg: str, need: int, reason: str = ""):
    """G2a: the ceiling guardrail behind a leg's headroom refusal: the
    `mutating_ceiling_by_check.<leg>` entry missing (or below `need` with no entry, or
    absent where the leg needs an explicit one), below `need`, or spent this run."""
    if limit := guardrails.finding_limit(gate, case_ref, leg, need):
        return limit
    _remaining, _used, ceiling = gate.mutating_headroom(case_ref, leg)
    present = leg in (getattr(gate.config, "mutating_ceiling_by_check", None) or {})
    explicit = guardrails.CEILING_LEGS.get(leg, (0, False))[1]
    code = ("ceiling_missing" if not present and (explicit or ceiling < need) else
            "ceiling_too_low" if ceiling < need else "ceiling_reached")
    return guardrails.make(code, check=leg, required=need, reason=reason)


_READS = ("GET", "HEAD", "OPTIONS")


def case_of(finding) -> str:
    """What the writes of a check count against: its finding's id, "" for a check run on its own."""
    return getattr(finding, "finding_id", "") or ""


def _counts(run, case_ref: str, method: str) -> bool:
    return bool(case_ref) and method.upper() not in _READS and run.gate.config.allow_mutating_replay


def planned_burst(run, requested: int) -> int:
    """The copies authorize_burst would allow of `requested`, before anything is sent."""
    return min(requested, run.gate.config.max_burst_size, HARD_MAX_BURST_SIZE)


def write_shortfall(run, leg: str, case_ref: str, method: str, need: int, what: str,
                    unsent: str = "nothing was sent"):
    """Before the first send of a check that makes `need` writes: (why the finding's write
    ceiling does not pay for them, the guardrail naming the entry to raise), or None when it
    does, when the request is a read, when writes are off (the gate says that itself), or when
    the finding has no id to count them against (a check run on its own)."""
    if not _counts(run, case_ref, method):
        return None
    left, _used, ceiling = run.gate.mutating_headroom(case_ref, leg)
    if left >= need:
        return None
    if limit := guardrails.finding_limit(run.gate, case_ref, leg, need):
        return f"{what} needs {need} write{'s' if need != 1 else ''}, and {limit.reason}; {unsent}", limit
    why = (f"{what} needs {need} write{'s' if need != 1 else ''} and {left} of {ceiling} are left "
           f"(validators.mutating_ceiling_by_check.{leg} >= {need}); {unsent}")
    return why, ceiling_guardrail(run.gate, case_ref, leg, need, why)


def within_ceiling(run, leg: str, case_ref: str, method: str, targets: list, cost) -> tuple[list, str]:
    """(the first of `targets` the finding's write ceiling pays for, a sentence that names the
    rest): `cost(n)` is what n of them need. Every target where write_shortfall counts nothing."""
    if not _counts(run, case_ref, method):
        return targets, ""
    left, _used, ceiling = run.gate.mutating_headroom(case_ref, leg)
    count = next((n for n in range(len(targets), 0, -1) if cost(n) <= left), 0)
    rest = ", ".join(f"{loc} {name!r}" for loc, name in targets[count:])
    limit = guardrails.finding_limit(run.gate, case_ref, leg, cost(len(targets))) if rest else None
    if limit:
        return targets[:count], f" Not tested: {rest}; {cost(len(targets))} writes would be needed, and {limit.reason}."
    return targets[:count], (f" Not tested: {rest}; {cost(len(targets))} writes would be needed and {left} of {ceiling} are left "
                             f"(validators.mutating_ceiling_by_check.{leg})." if rest else "")


def held_guardrail(run, case_ref, leg: str, need: int) -> dict:
    """G2a: the guardrail behind a "headroom < need or the run budget is short" refusal:
    the leg's ceiling when the headroom is short, else the run's request budget."""
    if run.gate.mutating_headroom(case_ref, leg)[0] < need:
        return ceiling_guardrail(run.gate, case_ref, leg, need).to_dict()
    return guardrails.make("run_budget", reason="the run's request budget is short").to_dict()


def attach_guardrail(result, guardrail, held: str = "", *, run_context=None, method: str = "",
                     url: str = "", capability: str = ""):
    """G2a, a partial run: `result` keeps its verdict from what ran and carries the
    guardrail that held the rest; `held` names the held part in a short clause added
    to a non-confirmed summary. A result carries one guardrail (the first met); a
    second is noted in the run handoff instead. Returns `result`."""
    g = guardrails.Guardrail.from_dict(guardrail)
    if g is None or result is None:
        return result
    if getattr(result, "guardrail", None):
        if result.guardrail.get("code") != g.code or result.guardrail.get("setting") != g.setting:
            from harness import run_changes
            run_changes.note_guardrail(run_context, method=method, url=url,
                                       capability=capability or result.validator,
                                       guardrail=g.to_dict(), reason=held or g.reason)
        return result
    result.guardrail = g.to_dict()
    if held and result.status != "confirmed":
        result.summary = (result.summary.rstrip() + f" Not tested: {held} (held by {g.code}"
                          + (f", {g.setting}" if g.setting else "") + ").")
    return result


def guardrail_skip(validator: str, finding_class: str, guardrail: guardrails.Guardrail | dict, summary: str = "",
         **fields):
    """A `skipped` ValidationResult for a leg's own guardrail refusal. Nothing was sent;
    `control_outcome` stays "" (an unsent case, as legs leave it) and the summary says
    "not tested", naming the setting."""
    g = guardrails.Guardrail.from_dict(guardrail) or guardrails.make("policy_other")
    text = summary or f"{validator}: not tested, held by {g.code}" + (
        f" ({g.setting})" if g.setting else "") + "; nothing was sent"
    fields.setdefault("limitation", text[:400])
    return ValidationResult(validator, "skipped", finding_class, summary=text,
                            guardrail=g.to_dict(), **fields)
