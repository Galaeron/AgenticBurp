"""Does an input run a function of the target? One call to our own listener is the whole proof.

Used by ssti (`validators.ssti.execution_proof`) once an expression computed, and by deserialization_oob
(`validators.deserialization.execution_proof`) for a value that is a serialized Java object. Both off
by default. Every payload comes from execution_proof_table.py, which holds the rule they obey.

Per input, one request at a time: each payload that fits is sent once. The one whose address the
listener saw is confirmed only when its inert twin, sent next, is not called, and when both hold again
`repeats` times a side in a secret random order, each request with an address of its own. A lookup leaves no
trace in the answer that could show the payload as mere text, so it is repeated READ_REPEATS times a side,
whatever `repeats` says. A twin that is
called, then or late, means that something opens every address it sees: no confirmation.

Needs `active_enabled` and, whatever the method, `allow_mutating_replay`; a write also needs room in
`mutating_ceiling_by_check.execution_proof`, and the captured request is sent once more at the end.
Nothing is resent: an input whose answer was lost, throttled or refused is not decided.
"""
from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

import harness.collaborator as _collab
from harness import global_throttle, guardrails, security
from harness.intermediary_block import throttled
from harness.models import HttpExchange
from harness.safety_gate import ActionRiskTier
from .execution_proof_table import FETCHES, RESOLVES, Entry
from .injection_targets import replay_headers
from .random_order import READ_REPEATS, follows

__all__ = ["CAPABILITY", "ExecutionProof", "NOT_SHOWN", "PROVEN", "ProofSettings", "Shown", "UNDECIDED", "UNTESTED"]

CAPABILITY = "execution_proof"      # the gate's name for these sends, and the write ceiling's
PROVEN, NOT_SHOWN, UNDECIDED, UNTESTED = "proven", "not shown", "undecided", "not tested"

# (method, url, headers, body) that carry a payload.
Request = tuple[str, str, dict[str, str], str]


@dataclass(frozen=True)
class ProofSettings:
    """The typed `validators.execution_proof` section."""
    max_payloads_per_input: int = 4
    max_inputs: int = 6
    repeats: int = 3
    wait_seconds: float = 5.0

    @classmethod
    def of(cls, section: Any) -> "ProofSettings":
        return cls(section.max_payloads_per_input, section.max_inputs, section.repeats, float(section.wait_seconds))

    def repeats_for(self, entry: Entry) -> int:
        return READ_REPEATS if entry.effect == RESOLVES else self.repeats

    def writes_for(self, entry: Entry) -> int:
        """The writes a payload needs that is confirmed: the first pair, the repeats, and the
        captured request once more."""
        return 2 + 2 * self.repeats_for(entry) + 1


@dataclass
class Shown:
    """What one input gave."""
    verdict: str
    reason: str
    entry: Entry | None = None
    payload: str = ""
    requests: int = 0
    attack: Any = None                      # the first answered request whose address was called
    controls: list[Any] = field(default_factory=list)       # the answers to the twins
    baseline: Any = None                    # the captured request, sent again after a write
    unrestored: str = ""                    # why that last request did not go through
    guardrail: dict | None = None

    @property
    def sentence(self) -> str:
        """For the report. Never reads as a clean result."""
        if self.verdict == PROVEN and self.entry is not None:
            how = "was loaded" if self.entry.effect == FETCHES else "was looked up"
            return (f"Proven by one call to our own listener ({self.entry.name}): {self.entry.does}. {self.reason}; "
                    f"each address {how} by the server only when the payload asked for it.")
        return f"Execution proof {self.verdict}: {self.reason}."


class _Stopped(Exception):
    """No more requests for this input."""

    def __init__(self, reason: str, guardrail: dict | None = None) -> None:
        super().__init__(reason)
        self.reason, self.guardrail = reason, guardrail


class ExecutionProof:
    """The switched-on stage, with the listener its addresses belong to."""

    def __init__(self, settings: ProofSettings, collaborator: Any = None, *, oob_callbacks_enabled: bool = True):
        self.settings = settings
        self._collaborator = collaborator
        self.oob_callbacks_enabled = oob_callbacks_enabled

    async def examine(self, run: Any, exchange: HttpExchange, where: str, entries: Sequence[Entry],
                      build: Callable[[str], Request], *, case_ref: str = "", max_redirects: int = 0,
                      came_back: Callable[[str, str], bool] = lambda text, address: False) -> Shown:
        """One input (`where`, as the report names it). `build(payload)` gives the request that carries it.
        `came_back(answer, address)`: the answer shows that the payload was printed, not run."""
        if not entries:
            return Shown(UNTESTED, "no payload exists for this engine or format that only calls our listener")
        async with run.execution_proof_lock:
            method = (exchange.method or "GET").upper()
            key = (method, exchange.url.partition("?")[0], where, tuple(e.name for e in entries),
                   run.sessions.bind_headers(replay_headers(exchange))[0])
            done = run.execution_proofs
            if key in done and done[key].verdict != PROVEN:
                return done[key]                # asked before in this run: its answer stands
            if key not in done and len(done) >= self.settings.max_inputs:
                return Shown(UNTESTED, f"the run's limit of {self.settings.max_inputs} inputs is reached "
                                       "(validators.execution_proof.max_inputs)")
            case = _Case(self, run, exchange, build, case_ref, max_redirects, came_back)
            shown = await case.examine(entries)
            if shown.requests:
                done[key] = shown
            return shown

    # -- the listener ----------------------------------------------------------
    def listener(self, target_url: str, effect: str) -> tuple[Any, str, dict | None]:
        """(listener, "", None) or (None, why it cannot see a call of this target, the guardrail)."""
        from .jndi_injection_validator import callback_unavailable_reason
        if not self.oob_callbacks_enabled:
            why = callback_unavailable_reason(oob_enabled=False, advertise_host=None, target_url=target_url)
            return None, why, guardrails.make("callbacks_disabled", reason=why).to_dict()
        try:
            listener = _collab.resolve(self._collaborator)
            if _collab.listener_stopped(listener):
                return None, "the callback listener is stopped", None
            if effect == RESOLVES:
                if not listener.settings.dns_zone:
                    return None, ("a lookup goes to the target's own name server, so it reaches our listener only under a "
                                  "domain delegated to it: set collaborator.dns_zone to such a domain and "
                                  "collaborator.dns_port (docs/CALLBACK_CONFIGURATION.md)"), None
                listener.dns_endpoint()         # bound now: a lookup before that would be lost
                return listener, "", None
        except (OSError, ValueError) as exc:
            return None, f"the callback listener could not start ({type(exc).__name__})", None
        why = callback_unavailable_reason(oob_enabled=True, target_url=target_url,
                                          advertise_host=getattr(listener, "advertise_host", None))
        return (None, why, None) if why else (listener, "", None)


def address_of(listener: Any, token: str, effect: str) -> str:
    return listener.url(token) if effect == FETCHES else listener.lookup_name(token)


@dataclass
class _Case:
    """The requests of one input."""
    stage: ExecutionProof
    run: Any
    exchange: HttpExchange
    build: Callable[[str], Request]
    case_ref: str
    max_redirects: int
    came_back: Callable[[str, str], bool]
    requests: int = 0
    twins: list[str] = field(default_factory=list)          # the tokens of every twin sent
    controls: list[Any] = field(default_factory=list)

    @property
    def writes(self) -> bool:
        method = (self.exchange.method or "GET").upper()
        return self.run.gate.classify(method, self.exchange.request_body or None, self.exchange.url,
                                      validator_name=CAPABILITY) != ActionRiskTier.SAFE

    async def examine(self, entries: Sequence[Entry]) -> Shown:
        if not self.run.gate.config.active_enabled:
            return self._held("active_disabled", "it needs validators.active_enabled")
        if not self.run.gate.config.allow_mutating_replay:
            return self._held("mutating_replay_off", "it needs validators.allow_mutating_replay, whatever the "
                              "method: a function that runs on the target counts as a write")
        shown: Shown | None = None
        for entry in entries[:self.stage.settings.max_payloads_per_input]:
            listener, why, guardrail = self.stage.listener(self.exchange.url, entry.effect)
            if listener is None:
                shown = shown or Shown(UNTESTED, why, guardrail=guardrail)
                continue
            if (short := self._no_room(entry)) is not None:
                shown = short
                break
            try:
                shown = await self._entry(listener, entry)
            except _Stopped as stop:
                shown = Shown(UNDECIDED, stop.reason, entry, guardrail=stop.guardrail)
            if shown.verdict != NOT_SHOWN:
                break
        assert shown is not None
        if shown.verdict == NOT_SHOWN:
            shown = self._none_called(shown, len(entries))
        if self.requests and self.writes:
            await self._captured_again(shown)
        shown.requests, shown.controls = self.requests, self.controls
        return shown

    def _held(self, code: str, reason: str) -> Shown:
        return Shown(UNTESTED, reason, guardrail=guardrails.make(code, check=CAPABILITY, reason=reason).to_dict())

    def _no_room(self, entry: Entry) -> Shown | None:
        """Why the next payload may not be sent: it is sent only when its proof can be finished
        and a write can be followed by the captured request."""
        need = self.stage.settings.writes_for(entry)
        verdict = UNDECIDED if self.requests else UNTESTED
        remaining = self.run.budget.remaining
        if remaining is not None and remaining < need:
            return Shown(verdict, f"the run has {remaining} request(s) left and one payload ({entry.name}) needs {need}")
        if not self.writes:
            return None
        left, used, _ = self.run.gate.mutating_headroom(self.case_ref, CAPABILITY)
        if left >= need:
            return None
        named = CAPABILITY in (self.run.gate.config.mutating_ceiling_by_check or {})
        limit = guardrails.finding_limit(self.run.gate, self.case_ref, CAPABILITY, need)
        if named and limit:
            return Shown(verdict, f"one payload ({entry.name}) needs {need} writes, and {limit.reason}",
                         guardrail=limit.to_dict())
        reason = (f"the write ceiling leaves {left} of the {need} writes one payload ({entry.name}) needs "
                  f"(validators.mutating_ceiling_by_check.{CAPABILITY}; {used} used on this finding)")
        code = "ceiling_missing" if not named else "ceiling_reached" if used else "ceiling_too_low"
        return Shown(verdict, reason, guardrail=guardrails.make(
            code, check=CAPABILITY, required=need, reason=reason).to_dict())

    def _none_called(self, last: Shown, fitting: int) -> Shown:
        entry = last.entry
        tried = f"{min(fitting, self.stage.settings.max_payloads_per_input)} payload(s) sent, none of their addresses was called"
        unsure = ""
        if entry is not None and entry.effect == RESOLVES:
            unsure = "whether a lookup of the target reaches the listener was not verified"
        elif entry is not None:
            listener = _collab.resolve(self.stage._collaborator)
            unsure = listener.unavailable_reason(self.exchange.url)
        if unsure:
            return Shown(UNDECIDED, f"{tried}, and {unsure} (docs/CALLBACK_CONFIGURATION.md)", entry)
        return Shown(NOT_SHOWN, tried, entry)

    # -- one payload ------------------------------------------------------------
    async def _entry(self, listener: Any, entry: Entry) -> Shown:
        first: list[tuple[str, Any]] = []

        async def attack() -> bool:
            token = listener.token()
            payload = entry.attack(address_of(listener, token, entry.effect))
            answer = await self._send(self.build(payload))
            called = await listener.wait_for_hit(token, timeout=self.stage.settings.wait_seconds)
            if called and not first:
                first.append((payload, answer))
            return called and not self.came_back(answer.body or "", token)

        async def twin() -> bool:
            token = listener.token()
            self.twins.append(token)
            self.controls.append(await self._send(
                self.build(entry.twin(address_of(listener, token, entry.effect)))))
            return not await listener.wait_for_hit(token, timeout=self.stage.settings.wait_seconds)

        if not await attack():
            if first:
                return Shown(UNDECIDED, "our address was called, but the answer shows the payload as text: "
                                        "something opens the addresses it sees", entry)
            return Shown(NOT_SHOWN, "", entry)
        repeats = self.stage.settings.repeats_for(entry)
        if not await twin():
            return Shown(UNDECIDED, "the address in the inert twin was called too: something opens every address "
                                    "it sees, so the calls prove nothing", entry)
        if not await follows(attack, twin, repeats):
            return Shown(UNDECIDED, "the calls did not follow the payload when it and its inert twin were sent "
                                    f"{repeats} times each in a random order", entry)
        if any(listener.was_hit(token) for token in self.twins):
            return Shown(UNDECIDED, "the address of an inert twin was called late", entry)
        payload, answer = first[0]
        return Shown(PROVEN, f"The payload called in {repeats + 1} of {repeats + 1} requests, its inert twin of the same "
                             f"shape and length in none of {repeats + 1}, after the first pair in a random order",
                     entry, payload=payload, attack=answer)

    async def _send(self, request: Request, *, last: bool = False) -> Any:
        """One request, never resent. Raises _Stopped when its answer says nothing about the input."""
        from harness.run_context import TypedRequest
        method, url, supplied, body = request
        session_ref, headers = self._session(url, supplied)
        await global_throttle.acquire(self.run)
        # wait_seconds=0: the transport neither resends it nor lets it outlive a cancelled run.
        out = await self.run.target_transport().execute(
            TypedRequest(method, url, headers=headers, body=body or None, wait_seconds=0.0,
                         restore_ref=CAPABILITY if last else ""),
            capability=CAPABILITY, session_ref=session_ref, case_ref=self.case_ref,
            max_redirects=self.max_redirects, allow_cancelled_cleanup=last)
        if not out.executed:
            raise _Stopped(f"the run did not send the next request ({out.error or out.outcome})",
                           guardrails.from_outcome(out))
        self.requests += 1
        if not out.ok or out.status is None:
            raise _Stopped("a request got no answer, and it is not sent again")
        if throttled(out.status):
            raise _Stopped(f"the target limits the rate of requests (HTTP {out.status})")
        return out

    def _session(self, url: str, headers: dict[str, str]) -> tuple[str | None, dict[str, str]]:
        """The run's session these credentials belong to, else one for this send alone (a
        cookie that carries the payload belongs to nobody)."""
        sessions = self.run.sessions
        ref, rest = sessions.bind_headers(headers)
        credentials = {k: v for k, v in headers.items() if security.is_identity_credential_header(k)}
        if ref is not None or not credentials:
            return ref, rest
        ref = f"{CAPABILITY}-{uuid.uuid4().hex[:8]}"
        sessions.register(ref, ref, headers=credentials, allowed_origins=[url], ephemeral=True)
        return ref, {k: v for k, v in headers.items() if k not in credentials}

    async def _captured_again(self, shown: Shown) -> None:
        """After writes: the captured request once more, so that the last value the target got is its own."""
        try:
            out = await self._send(((self.exchange.method or "GET").upper(), self.exchange.url,
                                    replay_headers(self.exchange), self.exchange.request_body or ""), last=True)
            shown.baseline = out
            if out.status >= 400:
                shown.unrestored = f"the target answered HTTP {out.status}"
        except _Stopped as stop:
            shown.unrestored = stop.reason
