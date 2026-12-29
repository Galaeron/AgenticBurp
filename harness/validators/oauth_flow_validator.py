"""Finishes OAuth and OpenID Connect flows with accounts the run owns (validators.oauth.complete_flows).

`oauth_validator` reads one captured request. Whether a server really hands a code to the wrong
address, or takes one without its verifier, is only seen when the flow is finished. For each client
the captures show, the flow is walked as a run identity (oauth_walk.py) and then finished in ways
the right client never would (RFC 6749, 7636, 8252, 9700):

  oauth_redirect_address  CWE-601   a changed redirect address gets the code or token
  oauth_pkce_bypass       CWE-1390  a code is redeemed without its verifier, or a flow whose challenge was
                                    taken out is redeemed as if it had one. The verifier is what shows that
                                    whoever redeems the code began the flow, so its absence is weak
                                    authentication, not a missing permission
  oauth_code_replay       CWE-294   one code gives two tokens
  oauth_code_binding      CWE-863   a code is redeemed by another client, or for another redirect address
  oauth_account_link      CWE-352   one account's code, finished in another account's session, links the two
  oauth_scope_upgrade     CWE-863   the token request asks for more scope than was agreed to, and gets it

Each client is examined once a run, with at most `max_flows` codes. What the server let through is
then proven: `proof_repeats` attacks and as many controls, each with a code of its own, in a secret
random order (random_order.follows). A status proves nothing: a token has to work on a captured read
that refuses a visitor and a made-up token. The right client with the right values is among the
controls. A redirect address of ours is read in `Location` and never visited.

Codes and tokens are held in memory while the check runs, are withheld from evidence, ledger and logs
(private_sends), and appear in no result. Tokens are revoked at the end where the server offers it.
"""
from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from harness import guardrails, private_sends, scope_lock
from harness.categories import canonicalize
from harness.control_outcome import CONTROL_NOT_RUN, PARTIAL_COVERAGE
from harness.models import Finding, HttpExchange
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from . import effects as fx
from .base import ValidationResult, Validator, artifact_id_of
from .oauth_finish import (
    ACCEPTED, BINDING, LEAD, LINK, OPEN, PKCE, REDIRECT, REFUSED, REPLAY, SCOPE, Examination, Examined, Flow,
    LinkProof, Proof, Settings, Tried, Undecided)
from .oauth_known import DOCUMENTS, KnownClient, Known, fields_of, oauth_shape, query_of
from .oauth_walk import LEG, Account, AccountEnded, Wire, Writes
from .owned_login import owned_logins
from .probe_inputs import captured
from .probe_leg import Stopped
from .readiness import Ready, Refusal

CWES = {REDIRECT: "CWE-601", PKCE: "CWE-1390", REPLAY: "CWE-294", BINDING: "CWE-863", LINK: "CWE-352",
        SCOPE: "CWE-863"}
# One proof with three attacks: a login, and for each side its consent, its redemption and a second one.
LEAST_WRITES = 16
_SENTINEL = "oob-openredirect.example"      # open_redirect_validator's own destination


@dataclass
class _State:
    """What the leg keeps on the run: one examination a client, one browser an account."""
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    seen: dict[tuple[str, str], Examined] = field(default_factory=dict)
    writes: dict[tuple[str, str], Writes] = field(default_factory=dict)
    accounts: dict[str, Account] = field(default_factory=dict)
    documents: set[str] = field(default_factory=set)
    fetched: list[HttpExchange] = field(default_factory=list)


class OAuthFlowValidator(Validator):
    name = LEG
    finding_classes = {"oauth", *CWES}
    active = True
    takes_ownership = False
    polling_excluded = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    @classmethod
    def readiness(cls, q):
        if not oauth_shape(q.exchange):
            return Refusal("unsupported", "not_an_oauth_request",
                           "needs a captured authorization request, token request or discovery document")
        config = q.gate_config
        if config is None or not config.allow_mutating_replay or LEG not in (config.mutating_ceiling_by_check or {}) \
                or q.run_context.gate.mutating_headroom(None, LEG)[2] < LEAST_WRITES:
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"every code is a write: needs allow_mutating_replay and mutating_ceiling_by_check.{LEG} "
                           f">= {LEAST_WRITES}")
        q.mechanism = f"{LEG}.{q.finding_class}"
        return Ready("a finished flow with accounts the run owns")

    def __init__(self, *, allowed_hosts=None, run_context=None, settings: Settings | None = None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context
        self.settings = settings or Settings()

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and bool(oauth_shape(exchange))

    # -- results ------------------------------------------------------------------------------------

    def _result(self, status: str, case: str, summary: str, *, raw: dict | None = None, **kw: Any) -> ValidationResult:
        return ValidationResult(self.name, status, case, summary=summary, evidence=kw.pop("evidence", "") or summary,
                                raw_output=json.dumps({"class": case, "cwe": CWES.get(case, ""), **(raw or {})}, sort_keys=True),
                                mechanism_classes=(case,) if status == "confirmed" else (), **kw)

    def _skip(self, case: str, why: str, guardrail: Any = None) -> ValidationResult:
        return self._result("skipped", case, f"{why}; nothing was sent", limitation=why,
                            guardrail=guardrail.to_dict() if guardrail else None)

    def _held_back(self, case: str, exchange: HttpExchange) -> ValidationResult | None:
        run = self.run_context
        if run is None:
            return self._skip(case, "it needs the run's transport and its registered identities")
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts) \
                or not run.scope.in_scope(exchange.url):
            why = f"host {urlsplit(exchange.url).hostname!r} is not in the allowed hosts"
            return self._skip(case, why, guardrails.make("scope", reason=why))
        gate = run.gate.config
        if not gate.active_enabled or not gate.allow_mutating_replay:
            why = "every code is a write: needs validators.active_enabled and validators.allow_mutating_replay"
            return self._skip(case, why, guardrails.make(
                "mutating_replay_off" if gate.active_enabled else "active_disabled", reason=why))
        ceiling = run.gate.mutating_headroom(None, LEG)[2]
        listed = LEG in (gate.mutating_ceiling_by_check or {})
        if not listed or ceiling < LEAST_WRITES:
            why = f"needs validators.mutating_ceiling_by_check.{LEG} of {LEAST_WRITES} at least"
            return self._skip(case, why, guardrails.make("ceiling_too_low" if listed else "ceiling_missing", check=LEG,
                                                         required=LEAST_WRITES, reason=why))
        return None

    # -- what the run has -----------------------------------------------------------------------------

    def _state(self) -> _State:
        return self.run_context.probed_inputs.setdefault(LEG, _State())

    def _accounts(self, state: _State, client: KnownClient) -> list[Account]:
        """The run identities that can use this server: a declared login there, or a stored session."""
        logins: dict[str, Any] = {getattr(login.session, "session_id", ""): login for login in owned_logins(self.run_context)}
        out = []
        for session in self.run_context.sessions.identities():
            login = logins.get(session.session_id)
            stored = client.server in session.allowed_origins and any(
                is_identity_credential_header(k) for k in session.headers or {})
            if session.principal_id != "anonymous" and (stored or login is not None and self.run_context.scope.in_scope(login.url)):
                out.append(state.accounts.setdefault(session.session_id, Account(session, login)))
        return out

    async def _known(self, state: _State, exchange: HttpExchange, wire: Wire) -> Known:
        """The run's captures, and the discovery documents of the servers they name (fetched once)."""
        # The one handed over comes last: the drive may have put another identity's credential in
        # the place of the client's own.
        known = Known([*captured(self.run_context), exchange, *state.fetched])
        for origin in {c.server for c in known.clients if c.server}:
            if origin in state.documents or origin in known.documents or not self.run_context.scope.in_scope(origin):
                continue
            state.documents.add(origin)
            for path in DOCUMENTS:
                out = await wire.send_as("GET", origin + path, {})
                if known.learn_document(origin + path, out.status, out.body):
                    state.fetched.append(HttpExchange(url=origin + path, method="GET", request_headers={}, request_body="",
                                                      response_status=200, response_headers={}, response_body=out.body))
                    break
        return known

    def _client_of(self, known: Known, exchange: HttpExchange) -> KnownClient | None:
        name = query_of(exchange.url).get("client_id") or fields_of(exchange)[0].get("client_id")
        origin = ScopePolicy.origin_of(exchange.url)
        return next((c for c in known.clients if c.id == name), None) or next(
            (c for c in known.clients if c.server == origin), None)

    # -- the check --------------------------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        label = canonicalize(finding.vulnerability_class) or finding.vulnerability_class
        cases = [label] if label in CWES else list(CWES)
        if held := self._held_back(cases[0], exchange):
            return held
        if not oauth_shape(exchange):
            return self._skip(cases[0], "no authorization request, token request or discovery document")
        state, keeper = self._state(), private_sends.Keeper()
        async with state.lock:
            with private_sends.hiding(keeper):
                try:
                    return await self._check(state, keeper, finding, exchange, cases)
                finally:
                    keeper.forget()

    async def _check(self, state: _State, keeper: private_sends.Keeper, finding: Finding, exchange: HttpExchange,
                     cases: list[str]) -> ValidationResult:
        key = finding.finding_id or finding.case_id or f"{LEG}-{secrets.token_hex(6)}"
        wire = Wire(self.run_context, LEG, exchange, key, self.settings.max_requests)
        try:
            known = await self._known(state, exchange, wire)
        except Stopped as stopped:
            return self._not_tested(cases[0], stopped.reason, stopped.guardrail)
        client = self._client_of(known, exchange)
        if client is None:
            return self._not_tested(cases[0], "the discovery document names the server's addresses; no capture shows a client of it")
        known.complete(client, self.run_context.scope)
        if not client.authorize_url or not client.redirect:
            return self._not_tested(cases[0], "; ".join(client.notes) or "no authorization address or redirect address is known")
        wire.writes = state.writes.setdefault((client.server, client.id), Writes(self.settings.max_writes))
        found = state.seen.get((client.server, client.id))
        if found is None:
            if len(state.seen) >= self.settings.max_clients:
                return self._not_tested(cases[0], f"this run has examined its {self.settings.max_clients} clients")
            examined = await self._examine(state, known, client, wire, key, keeper)
            if isinstance(examined, ValidationResult):
                return examined
            found = examined
        open_cases = [c for c in cases if c not in found.closed]
        if not open_cases:
            return self._skip(cases[0], f"client {client.id!r} already has its verdict in this run")
        if LINK in open_cases:
            self._plan_link(state, known, found)
        for case in open_cases:
            accepted = next((t for t in found.of(case) if t.verdict == ACCEPTED), None)
            if accepted is not None and (result := await self._prove(state, known, found, accepted, wire, key, keeper)):
                return result
        found.closed |= set(open_cases)
        return self._unproven(found, open_cases)

    def _not_tested(self, case: str, why: str, guardrail: Any = None) -> ValidationResult:
        return self._result("inconclusive", case, f"Not tested: {why}", limitation=why, control_outcome=CONTROL_NOT_RUN,
                            guardrail=guardrail.to_dict() if guardrail else None)

    def _other(self, known: Known, client: KnownClient) -> KnownClient | None:
        return next((c for c in known.clients if c.id != client.id and (not c.server or c.server == client.server)), None)

    def _open_redirects(self) -> list[tuple[str, str, str]]:
        return self.run_context.observations.redirects_to(_SENTINEL)

    async def _examine(self, state: _State, known: Known, client: KnownClient, wire: Wire, key: str,
                       keeper: private_sends.Keeper) -> Examined | ValidationResult:
        accounts = self._accounts(state, client)
        usable = [a for a in accounts if not a.ended]
        if not usable:
            why = "; ".join(f"{a.name}: {a.ended}" for a in accounts) or (
                "no run identity has a declared login or a stored session at this server")
            return self._not_tested(REDIRECT, why)
        keeper.keep(client.secret)
        # The examination has a write budget of its own; each proof has its finding's.
        wire.case_ref = f"{key}:examine"
        ended_before: list[str] = []
        for account in usable:
            wire.cap = wire.sent + self.settings.max_requests
            seen = Examined(client, account)
            flow = Flow(wire, known, seen, keeper, self.settings)
            try:
                await Examination(flow, self._other(known, client), self._open_redirects()).run()
            except AccountEnded as ended:
                ended_before.append(ended.reason)
                seen.why_not = "; ".join(ended_before)
                if not seen.right and account is not usable[-1]:
                    await flow.end()
                    continue
            except (Stopped, Undecided) as stopped:
                seen.why_not = getattr(stopped, "reason", "") or str(stopped)
                seen.guardrail = getattr(stopped, "guardrail", None)
            await flow.end()
            wire.case_ref = key
            seen.observed += known.observed(client)
            state.seen[(client.server, client.id)] = seen
            return seen
        raise AssertionError("the last account returns")

    def _plan_link(self, state: _State, known: Known, seen: Examined) -> None:
        """Whether the account link can be tried and undone; the reason when it cannot."""
        if seen.of(LINK):
            return
        client = seen.client
        tried = Tried(LINK, "one account's code finished in another account's session")
        seen.tried.append(tried)
        parts = self._link_parts(state, known, seen)
        if client.bound:
            tried.verdict, tried.reason = REFUSED, "the client's request carries a state, nonce or challenge that can tie the callback"
        elif not self.run_context.scope.in_scope(client.redirect):
            tried.reason = "the client's callback is not in the allowed hosts"
        elif parts[0] is None or parts[1] is None:
            tried.reason = "no second run identity with a captured page of its account"
        elif len(seen.account.login_name) < 3:
            tried.reason = "the first account has no login name to look for"
        elif parts[2] is None:
            tried.verdict, tried.reason = LEAD, ("the client sends nothing that ties its callback to who began the flow; not tried, "
                                                 "because no captured request takes a linked login off again")
        else:
            tried.verdict = ACCEPTED        # worth its proof, which starts with nothing assumed

    def _link_parts(self, state: _State, known: Known, seen: Examined) -> tuple:
        origin = ScopePolicy.origin_of(seen.client.redirect)
        sessions = self.run_context.sessions
        for session in sessions.identities():
            if session.principal_id in ("anonymous", seen.account.session.principal_id) or origin not in session.allowed_origins:
                continue
            page = next((c for c in known.reads(self.run_context.scope) if ScopePolicy.origin_of(c.url) == origin
                         and sessions.identity_principal(c.request_headers) == session.principal_id), None)
            if page is not None:
                return state.accounts.setdefault(session.session_id, Account(session, None)), page, known.unlink(origin)
        return None, None, None

    async def _prove(self, state: _State, known: Known, seen: Examined, tried: Tried, wire: Wire, key: str,
                     keeper: private_sends.Keeper) -> ValidationResult | None:
        """The confirmed result, or None with the reason kept on `tried`."""
        keeper.keep(seen.client.secret)
        wire.case_ref, wire.cap = key, wire.sent + self.settings.max_requests
        flow = Flow(wire, known, seen, keeper, self.settings)
        proof: Proof
        if tried.case == LINK:
            second, page, unlink = self._link_parts(state, known, seen)
            proof = LinkProof(flow, tried, second, page, unlink)
        else:
            proof = Proof(flow, tried, self._other(known, seen.client), self._open_redirects())
        held = False
        try:
            held = await proof.holds()
        except (Stopped, Undecided) as stopped:
            tried.reason = f"the closing repeats were cut short: {getattr(stopped, 'reason', '') or stopped}"
            seen.guardrail = getattr(stopped, "guardrail", None)
        await flow.end()
        left = getattr(proof, "changed", "")
        if not held:
            tried.verdict = LEAD if tried.case != LINK or left else REFUSED
            tried.reason = tried.reason or ("the link did not hold" if tried.case == LINK else "it did not hold in the closing repeats")
            if left:
                tried.reason += f"; LEFT CHANGED: {left}"
            return None
        seen.closed.add(tried.case)
        count = self.settings.proof_repeats
        where = f"{seen.client.server} (client {seen.client.id!r})"
        result = self._result(
            "confirmed", tried.case, f"{_SAYS[tried.case]} ({CWES[tried.case]}) at {where}: {tried.way}",
            raw=self._raw(seen), confidence=0.9, limitation=_left(seen),
            evidence=f"Finished {2 * count} flows as {seen.account.name}, each with a new code, in a random order: "
                     f"{_SHOWS[tried.case].format(way=tried.way)} {count} of {count} times, and the {count} controls answered as "
                     f"they must. Codes and tokens are withheld. {_left(seen)}".strip())
        return result.with_artifacts(baseline=artifact_id_of(proof.rights[0]) if proof.rights else "",
                                     attack=artifact_id_of(proof.attacks[-1]),
                                     controls=tuple(artifact_id_of(c) for c in proof.controls[-2:]))

    def _raw(self, seen: Examined) -> dict:
        until = "unknown" if seen.until_unknown else (
            datetime.fromtimestamp(seen.until, timezone.utc).isoformat(timespec="seconds") if seen.until else "")
        return {"client": seen.client.id, "server": seen.client.server, "account": seen.account.name,
                "flows_examined": seen.flows, "tried": {case: [t.to_dict() for t in seen.of(case)] for case in CWES if seen.of(case)},
                "tokens": {"revoked": seen.revoked, "left_valid": seen.left, "until": until},
                "codes_left_unused": seen.unused_codes, "observed": seen.observed, "notes": seen.client.notes}

    def _unproven(self, seen: Examined, cases: list[str]) -> ValidationResult:
        tried = [t for case in cases for t in seen.of(case)]
        for t in tried:
            if t.verdict == OPEN and not t.reason:
                t.reason = seen.why_not
        lines = "; ".join(f"{t.way}: {t.verdict}" + (f" ({t.reason})" if t.reason else "") for t in tried) \
            or seen.why_not or "nothing could be tried"
        lines += "".join(f"; {note}" for note in [*seen.client.notes, _left(seen)] if note)
        if seen.observed:
            lines += f"; seen, no finding: {', '.join(seen.observed)}"
        guardrail = seen.guardrail.to_dict() if seen.guardrail else None
        where = f"{seen.client.server} (client {seen.client.id!r})"
        some_open = any(t.verdict == OPEN for t in tried)
        if any(t.verdict == LEAD for t in tried):
            return self._result("not_confirmed", cases[0], f"Lead, not confirmed, at {where}: {lines}",
                                raw=self._raw(seen) | {"lead": True}, control_outcome=PARTIAL_COVERAGE if some_open else "",
                                limitation=lines, guardrail=guardrail,
                                manual_verification="Finish the named flow by hand with two accounts of your own.")
        if not any(t.verdict == REFUSED for t in tried):
            return self._result("inconclusive", cases[0], f"Not tested at {where}: {lines}", raw=self._raw(seen),
                                control_outcome=CONTROL_NOT_RUN, limitation=lines, guardrail=guardrail)
        return self._result("not_confirmed", cases[0], f"Nothing let through at {where}: {lines}", raw=self._raw(seen),
                            control_outcome=PARTIAL_COVERAGE if some_open else "", limitation=lines if some_open else _left(seen),
                            guardrail=guardrail)


def _left(seen: Examined) -> str:
    if not seen.left:
        return ""
    when = "nobody said until when" if seen.until_unknown or not seen.until else (
        "until " + datetime.fromtimestamp(seen.until, timezone.utc).isoformat(timespec="seconds"))
    return f"{seen.left} tokens of the run's own account stay valid ({when})"


_SAYS = {
    REDIRECT: "The authorization server sends the code to an address the client did not register",
    PKCE: "The token address takes a code without the proof of who began the flow",
    REPLAY: "An authorization code can be redeemed twice",
    BINDING: "The token address takes a code from a request it was not issued to",
    LINK: "A login can be linked to somebody else's account",
    SCOPE: "The token request can widen the scope the user agreed to"}
_SHOWS = {
    REDIRECT: "with {way} the Location carried a new code or token to that address",
    PKCE: "with {way} the server issued a token that opened a captured read",
    REPLAY: "{way} gave a second, different token that opened a captured read",
    BINDING: "with {way} the server issued a token that opened a captured read",
    LINK: "with {way} the second account's page showed the first one's login, which was then taken off again",
    SCOPE: "with {way} the token opened a captured read that is refused to the ordinary token"}

__all__ = ["CWES", "LEAST_WRITES", "LEG", "OAuthFlowValidator"]
