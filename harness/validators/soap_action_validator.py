"""Do a SOAP service's SOAPAction and body have to agree? validators.message_checks.soap_action, off (CWE-436).

A gateway may decide who may ask by the SOAPAction (SOAP 1.2: the action of the Content-Type), while the service behind it answers
what the body asks, or the other way round. Then an account gets an operation it is refused by naming one it may use. The check
needs two captured operations of one address, both of which only read:

  refused   one of them, header and body agreed, as an account to which the service refuses it
  allowed   the other, agreed as well, which the same account gets
  crossed   the allowed one's action over the refused one's body, then the reverse

Confirmed when a crossed request gets the refused operation's answer every time and the agreeing one never does, five times a side
in a secret random order. For the reverse the refused operation is also asked with the fields of the allowed one: when that is
answered, the fields made the difference and not the header. An answer counts by its fields: one that the
allowed operation's answer does not have has to be there. Some frameworks run what the action names and call the answer after the body, so
the element in the soap:Body alone says little, and the status nothing. Where the capture of the refused operation is a refusal, another
account of the run that gets it in the same examination shows its fields; a crossed answer that waited for them is judged then. Needs validators.messages.soap. A fault is no answer.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

from harness import message_settings
from harness.models import Finding, HttpExchange
from harness.run_context_requests import TypedRequest
from . import effects as fx
from harness import soap_body
from .injection_targets import _name_words
from .probe_inputs import captured, input_key, may_ask, same_address, write_refusal
from .probe_leg import ProbeLeg, Stopped, Tried
from .random_order import follows, out_of_step
from .readiness import Ready, Refusal

LEG = "soap_action"
FINDING_CLASS = "soap_action_mismatch"
REPEATS = 5             # a side
_EXAMINED = 10          # requests before the closing repeats
LEAST = _EXAMINED + 2 * REPEATS
_MAX_IDENTITIES = 3
_READS = frozenset({"get", "list", "find", "search", "read", "query", "fetch", "view", "show", "describe", "count", "lookup", "retrieve"})
_WRITES = frozenset({"add", "create", "delete", "remove", "set", "update", "insert", "save", "send", "reset", "cancel", "mark", "and"})
_ACTION = re.compile(r'(;\s*action\s*=\s*)("[^"]*"|[^;\s]+)', re.I)


def action_of(exchange: HttpExchange) -> str:
    """The SOAPAction as it was sent, quotes included; "" when there is none or an empty one."""
    for name, value in (exchange.request_headers or {}).items():
        found = value.strip() if name.lower() == "soapaction" else ""
        if name.lower() == "content-type" and (inside := _ACTION.search(value)):
            found = inside[2]
        if found.strip('"'):
            return found
    return ""


def with_action(headers: dict[str, str], action: str) -> dict[str, str]:
    quoted = f'"{action.strip(chr(34))}"'
    return {k: action if k.lower() == "soapaction" else _ACTION.sub(lambda m: m[1] + quoted, v) if k.lower() == "content-type" else v
            for k, v in headers.items()}


def only_reads(name: str) -> bool:
    if name in message_settings.current().read_messages:
        return True
    words = _name_words(name)
    return bool(words) and words[0] in _READS and not _WRITES & set(words)


@dataclass(frozen=True)
class Call:
    """One captured operation."""
    exchange: HttpExchange
    asks: soap_body.Operation
    action: str
    shown: soap_body.Operation | None = None    # its answer to an account that gets it, where the capture has none

    @classmethod
    def of(cls, exchange: HttpExchange) -> Call | None:
        """None when it is no captured POST of a reading operation with an action."""
        if (exchange.method or "GET").upper() != "POST" or not (action := action_of(exchange)):
            return None
        asks = soap_body.operation(exchange.request_body or "")
        return cls(exchange, asks, action) if asks is not None and only_reads(asks.name) else None

    @property
    def body(self) -> str:
        return self.exchange.request_body or ""

    @property
    def own_answer(self) -> soap_body.Operation | None:
        return _given(self.exchange.response_status or 0, self.exchange.response_body)

    def answered_by(self, out: Any, beside: frozenset[tuple[str, ...]] = frozenset()) -> bool:
        """Whether `out` is this operation's own answer, with something in it. `beside`: the fields of the other operation's answer.
        A framework may run what the action names and call the answer after the body, so its element alone says little: a field
        that the other operation does not have must be there, and none that a captured answer of this one lacks."""
        got = _given(out.status, out.body)
        if got is None:
            return False
        has = fields_of(got)
        seen = self.own_answer or self.shown
        if seen is not None:
            return has <= fields_of(seen) and not (beside and has <= beside) and (bool(beside) or got.name == seen.name)
        return got.name == f"{self.asks.name}Response" and not (beside and has <= beside)


def _given(status: int, body: str | None) -> soap_body.Operation | None:
    """The answer of an operation that was carried out and gave something."""
    got = soap_body.operation(body or "") if 200 <= status < 300 else None
    return got if got is not None and not got.is_fault and got.values else None


def fields_of(answer: soap_body.Operation) -> frozenset[tuple[str, ...]]:
    return frozenset(path for path, _ in answer.values)


def _refuses(out: Any) -> bool:
    got = soap_body.operation(out.body or "")
    return out.status in (401, 403) or (got is not None and got.is_fault)


@dataclass
class _Crossing:
    words: str
    action: str
    body: str
    twin: str = ""      # the refused operation with the fields of the allowed one, for the reverse


class SoapActionValidator(ProbeLeg):
    name = LEG
    finding_class = FINDING_CLASS
    cwe = "CWE-436"
    least_writes = LEAST
    effects = frozenset({fx.WRITES, fx.USES_CREDENTIALS})
    finding_classes = {FINDING_CLASS, "soap action mismatch"}

    @classmethod
    def readiness(cls, q: Any) -> Ready | Refusal:
        q.mechanism = f"{LEG}.random_order"
        if not message_settings.current().soap:
            return Refusal("needs_prerequisite", "missing_parameter", "needs validators.messages.soap, which keeps the SOAPAction of a capture")
        call = Call.of(q.exchange)
        if call is None:
            return Refusal("unsupported", "unsupported_boundary", "needs a captured SOAP request with an action, of an operation that only reads")
        if not list(cls.others(q.run_context, call)):
            return Refusal("needs_prerequisite", "missing_parameter", "needs a second captured operation of this address that only reads")
        if write_refusal(q.run_context, "POST", LEG, "", LEAST)[0]:
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"a SOAP request is a POST: needs allow_mutating_replay and mutating_ceiling_by_check.{LEG} >= {LEAST}")
        return Ready("two reading operations of one address")

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and Call.of(exchange) is not None

    @staticmethod
    def others(run: Any, call: Call) -> Iterator[Call]:
        """The other captured operations of the address, each once."""
        seen = {call.asks.name}
        for exchange in captured(run) if run is not None else ():
            other = Call.of(exchange) if same_address(exchange, call.exchange) else None
            if other is not None and other.asks.name not in seen and other.action != call.action:
                seen.add(other.asks.name)
                yield other

    async def validate(self, finding: Finding, exchange: HttpExchange):
        if not message_settings.current().soap:
            return self._skip("validators.messages.soap is off")
        call = Call.of(exchange)
        if call is None:
            return self._skip("this is no captured SOAP request with an action whose operation only reads")
        if (held := self._held_back(finding, exchange)) is not None:
            return held
        others = list(self.others(self.run_context, call))[:2]
        if not others:
            return self._skip("no second captured operation of this address only reads")
        # Each of the operations stands on both sides, so the capture of another one would ask the same again.
        key = (*input_key(exchange, "body", " ".join(sorted(c.asks.name for c in (call, *others)))), *exchange.url.partition("?")[1:])
        if key in self.run_context.probed_inputs.get(LEG, ()):
            return self._skip("these operations already have their verdict in this run")
        if not may_ask(self.run_context, LEG, key):
            return self._skip("the run has asked as many operations as this check may")
        sender = self._sender(finding, exchange)
        sender.cap = _EXAMINED
        tried = Tried("operation", call.asks.name)
        try:
            await self._ask(sender, call, others, tried)
        except Stopped as stopped:
            if tried.verdict != "confirmed":
                tried.verdict, tried.guardrail = "incomplete", stopped.guardrail
                tried.reason = "; ".join(filter(None, [tried.reason, stopped.reason]))
        tried.sent = sender.sent
        return self._judged(exchange, [tried])

    async def _ask(self, sender: Any, call: Call, others: list[Call], tried: Tried) -> None:
        """Each account asks every operation, action and body agreed; one it is refused is crossed with one it gets."""
        tried.reason = "no account of the run was refused an operation of this address"
        shown: dict[str, soap_body.Operation] = {}      # by operation: what an account that gets it was answered
        waiting: list[tuple] = []       # crossed answers whose refused operation nobody has shown yet
        for ref, headers in self._identities(sender):
            async def send(action: str, body: str, ref: Any = ref, headers: dict = headers) -> Any:
                return await sender.request(TypedRequest("POST", call.exchange.url, headers=with_action(headers, action), body=body), ref)
            refused, given = [], []
            for one in (call, *others):
                out = await send(one.action, one.body)
                if _refuses(out):
                    refused.append(one)
                elif one.answered_by(out):
                    shown[one.asks.name] = _given(out.status, out.body)     # type: ignore[assignment]
                    given.append((one, fields_of(_given(out.status, out.body))))        # type: ignore[arg-type]
            if refused:
                tried.reason = "the action and the body have to agree, or only the refused one counts" if given else (
                    "the account that was refused got no other operation either")
            for barred in refused:
                for other, beside in given:
                    for crossing in self._crossings(barred, other):
                        out = await send(crossing.action, crossing.body)
                        if barred.answered_by(out, beside):
                            return await self._prove(sender, send, barred, other, crossing, tried, beside)
                        if barred.own_answer is None:
                            waiting.append((out, send, barred, other, crossing, beside))
            for out, its_send, barred, other, crossing, beside in waiting:
                known = replace(barred, shown=shown.get(barred.asks.name))
                if known.shown is not None and known.answered_by(out, beside):
                    return await self._prove(sender, its_send, known, other, crossing, tried, beside)

    def _identities(self, sender: Any) -> Iterator[tuple[str | None, dict[str, str]]]:
        """(session, headers) of the capture's own account, then of others of the run."""
        yield sender.session_ref, sender.headers
        if sender.session_ref is None:      # the capture's credentials are nobody's here, and stay in its headers
            return
        from harness.run_context_scope import ScopePolicy
        origin = ScopePolicy.origin_of(sender.exchange.url)
        others = [s for s in self.run_context.sessions.identities() if s.session_id != sender.session_ref and origin in s.allowed_origins]
        for session in others[:_MAX_IDENTITIES - 1]:
            yield session.session_id, sender.headers

    @staticmethod
    def _crossings(call: Call, other: Call) -> list[_Crossing]:
        found = [_Crossing(f"the action of {other.asks.name} over the body of {call.asks.name}", other.action, call.body)]
        twin = soap_body.renamed(other.body, call.asks.name) if call.asks.space == other.asks.space else None
        if twin is not None:
            found.append(_Crossing(f"the action of {call.asks.name} over the body of {other.asks.name}", call.action, other.body, twin))
        return found

    async def _prove(self, sender: Any, send: Any, call: Call, other: Call, crossing: _Crossing, tried: Tried,
                     beside: frozenset[tuple[str, ...]]) -> None:
        tried.name = call.asks.name
        tried.verdict, tried.reason = "lead", f"{crossing.words} was answered once"
        sender.cap = sender.sent + 2 * REPEATS
        last: dict[str, Any] = {}
        controls = [body for body in (crossing.twin, call.body) if body]
        turn = 0

        async def attack() -> bool:
            last["attack"] = out = await send(crossing.action, crossing.body)
            return call.answered_by(out, beside)

        async def control() -> bool:
            nonlocal turn
            last["control"] = out = await send(call.action, controls[turn % len(controls)])
            turn += 1
            return _refuses(out) and not call.answered_by(out)
        if await follows(attack, control, order=out_of_step(REPEATS)) is not True:
            tried.reason += (", but not every time" + (", or the operation is answered with the other one's fields" if crossing.twin else ""))
            return
        tried.verdict, tried.reason = "confirmed", ""
        tried.proof = {
            "summary": f"An account that is refused the SOAP operation {call.asks.name} gets it with {crossing.words}",
            "evidence": f"With action and body agreed the service refused {call.asks.name} {REPEATS} of {REPEATS} times; with {crossing.words} it gave "
                        f"{call.asks.name}'s own answer {REPEATS} of {REPEATS} times. Secret random order, one account, which may use {other.asks.name}. "
                        "Both operations only read, as their names say.",
            "baseline": last["control"], "attack": last["attack"], "controls": (last["control"],)}


__all__ = ["Call", "FINDING_CLASS", "LEAST", "LEG", "SoapActionValidator", "action_of", "only_reads", "with_action"]
