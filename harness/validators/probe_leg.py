"""What the checks for odd types and repeated parameters share: the gates in front of them, and
a sender that is bound to the capture's session, goes through the run's transport, counts, and
stops at the first answer that says nothing about the application."""
from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import global_throttle, guardrails, scope_lock
from harness.control_outcome import CONTROL_NOT_RUN, PARTIAL_COVERAGE
from harness.intermediary_block import intermediary_block, throttled
from harness.models import Finding, HttpExchange
from .base import ValidationResult, Validator, artifact_id_of
from .injection_targets import replay_headers
from .probe_inputs import closing_repeats, writes_left, write_refusal
from .random_order import follows, shuffled

# "At most 24 requests an input before the closing repeats."
CAP = 24


class Stopped(Exception):
    """Nothing more is sent for this input; the message says why."""

    def __init__(self, reason: str, guardrail: Any = None):
        super().__init__(reason)
        self.reason, self.guardrail = reason, guardrail


class Sender:
    def __init__(self, run, leg: str, exchange: HttpExchange, case_ref: str, cap: int = CAP):
        from .transport import bind_session
        self.run, self.leg, self.exchange, self.case_ref, self.cap = run, leg, exchange, case_ref, cap
        self.method = (exchange.method or "GET").upper()
        self.session_ref, self.headers = bind_session(run, replay_headers(exchange))
        self.sent = self.reads = 0

    async def send(self, url: str, body: str | None, content_type: str = "") -> Any:
        """The answered outcome of the captured request with this address and body."""
        from harness.run_context import TypedRequest
        headers = dict(self.headers)
        if content_type:
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            headers["Content-Type"] = content_type
        return await self.request(TypedRequest(self.method, url, headers=headers, body=body or None), self.session_ref)

    async def request(self, request, session_ref: str | None = None, *, counted: bool = True,
                      cleanup: bool = False) -> Any:
        """`counted=False`: a read beside a login proof, which the write ceiling does not hold.
        `cleanup`: puts back what the check changed, and goes out after a cancel too."""
        if counted and self.sent >= self.cap:
            raise Stopped(f"the limit of {self.cap} requests for one input was reached")
        await global_throttle.acquire(self.run)
        out = await self.run.target_transport().execute(
            request, capability=self.leg, session_ref=session_ref, case_ref=self.case_ref, max_redirects=0,
            **({"allow_cancelled_cleanup": True} if cleanup else {}))
        return self.answered(out, counted)

    def answered(self, out: Any, counted: bool = True) -> Any:
        """The outcome, counted; Stopped when it is none of the application's."""
        if not out.executed:
            raise Stopped(f"a request was not sent ({out.error or out.outcome})", guardrails.from_outcome(out))
        self.sent += counted
        self.reads += not counted
        if not out.ok or out.status is None:
            raise Stopped("the target did not answer a request")
        if why := throttled(out.status):
            raise Stopped(why)
        if vendor := intermediary_block(out.body or ""):
            raise Stopped(f"a {vendor} page answered, not the application")
        return out

    async def close(self, attack: Callable[[], Awaitable[bool]], controls: list[Callable[[], Awaitable[bool]]],
                    repeats: int, order: list[bool] | None = None) -> bool:
        """The closing proof: `attack` and one of `controls` in turn, `repeats` times each, in a
        secret random order; every answer must be its own side's. `order`: one drawn already."""
        self.cap = self.sent + 2 * repeats
        turns = iter(controls[i % len(controls)] for i in shuffled(repeats))
        return await follows(attack, lambda: next(turns)(), repeats, order) is True


@dataclass
class Tried:
    """What came of one input."""
    location: str
    name: str
    verdict: str = "negative"           # confirmed | lead | negative | incomplete | unavailable
    reason: str = ""
    notes: list[str] = field(default_factory=list)
    facts: dict = field(default_factory=dict)       # what other checks can use
    sent: int = 0
    guardrail: Any = None
    proof: dict = field(default_factory=dict)       # summary, evidence, baseline, attack, controls

    def to_dict(self) -> dict:
        shown = {"location": self.location, "parameter": self.name, "verdict": self.verdict, "reason": self.reason,
                 "requests": self.sent, "notes": self.notes, **self.facts}
        return {k: v for k, v in shown.items() if v not in ("", [], None)}


class ProbeLeg(Validator):
    """The gates and the result of a check that asks a captured read about its inputs."""
    active = True
    takes_ownership = True
    polling_excluded = True
    finding_class = ""
    cwe = ""
    # A POST search needs room in the write ceiling for the least that proves anything.
    least_writes = 0

    def __init__(self, *, allowed_hosts=None, run_context=None, ownership=None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context
        self.ownership = ownership

    def _result(self, status: str, summary: str, **kw) -> ValidationResult:
        raw = {"class": self.finding_class, "cwe": self.cwe, **kw.pop("raw", {})}
        return ValidationResult(self.name, status, self.finding_class, summary=summary,
                                evidence=kw.pop("evidence", "") or summary,
                                raw_output=json.dumps(raw, sort_keys=True, default=str),
                                mechanism_classes=(self.finding_class,) if status == "confirmed" else (), **kw)

    def _skip(self, why: str, guardrail: Any = None) -> ValidationResult:
        return self._result("skipped", f"{why}; nothing was sent", limitation=why,
                            guardrail=guardrail.to_dict() if guardrail else None)

    def _held_back(self, finding: Finding, exchange: HttpExchange) -> ValidationResult | None:
        """The refusal of a request that may not carry a probe at all, else None."""
        run = self.run_context
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            why = f"host {urlsplit(exchange.url).hostname!r} out of scope"
            return self._skip(why, guardrails.make("scope", reason=why))
        if not run.gate.config.active_enabled:
            why = "active validation is off (validators.active_enabled)"
            return self._skip(why, guardrails.make("active_disabled", reason=why))
        why, guardrail = write_refusal(run, (exchange.method or "GET").upper(), self.name,
                                       finding.finding_id or "", self.least_writes)
        return self._skip(why, guardrail) if why else None

    def _sender(self, finding: Finding, exchange: HttpExchange) -> Sender:
        return Sender(self.run_context, self.name, exchange, finding.finding_id or "")

    def _repeats(self, sender: Sender) -> int:
        return closing_repeats(sender.method, writes_left(self.run_context, self.name, sender.case_ref)[0])

    def _judged(self, exchange: HttpExchange, tried: list[Tried], left_out: str = "") -> ValidationResult:
        """One result for every input that was tried."""
        where = f"{(exchange.method or 'GET').upper()} {urlsplit(exchange.url).path}"
        raw = {"endpoint": where, "inputs": [t.to_dict() for t in tried], **({"left_out": left_out} if left_out else {})}
        for t in tried:
            if t.verdict == "confirmed":
                p = t.proof
                result = self._result("confirmed", f"{p['summary']} ({self.cwe}) at {where}", raw=raw, confidence=0.9,
                                      evidence=p["evidence"], severity_cap=p.get("severity_cap", ""))
                return result.with_artifacts(baseline=artifact_id_of(p["baseline"]), attack=artifact_id_of(p["attack"]),
                                             controls=tuple(map(artifact_id_of, p["controls"])))
        lines = "; ".join(f"{t.location} {t.name!r}: {t.verdict}" + (f" ({t.reason})" if t.reason else "") for t in tried)
        lines += f"; {left_out}" if left_out else ""
        held = next((t.guardrail for t in tried if t.guardrail), None)
        held = held.to_dict() if held else None
        open_inputs = left_out or any(t.verdict in ("incomplete", "unavailable") for t in tried)
        if any(t.verdict == "lead" for t in tried):
            return self._result("not_confirmed", f"Lead, not confirmed, at {where}: {lines}", raw=raw | {"lead": True},
                                control_outcome=PARTIAL_COVERAGE if open_inputs else "", limitation=lines, guardrail=held,
                                manual_verification="Repeat the named request by hand and check who may see its answer.")
        if not any(t.verdict == "negative" for t in tried):
            return self._result("inconclusive", f"Not tested at {where}: {lines}", raw=raw, guardrail=held,
                                control_outcome=CONTROL_NOT_RUN, limitation=lines)
        return self._result("not_confirmed", f"Nothing observed at {where}: {lines}", raw=raw, guardrail=held,
                            control_outcome=PARTIAL_COVERAGE if open_inputs else "",
                            limitation=lines if open_inputs else "")


__all__ = ["CAP", "ProbeLeg", "Sender", "Stopped", "Tried"]
