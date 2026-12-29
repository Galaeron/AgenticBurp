"""The whole password-reset flow, with accounts and a mailbox of the run (validators.reset_flow, off by default).

`reset_token_validator` reads tokens an application shows. One that mails them, as it should, is judged here by
what its mail and its login do:

  reset_link_poisoning         CWE-640  a host name the request brings becomes the host of the mailed link, so the
                                        token goes to whoever sent the request. The flaw is in how the recovery
                                        mail is made, not in a redirect, hence not CWE-601
  reset_token_reuse            CWE-640  a used token sets a second password
  reset_account_swap           CWE-639  one account's token sets the password of the account the request names
  reset_without_token          CWE-640  the password is set without a token, with an empty or a made-up one
  reset_token_outlives_change  CWE-640  a token asked for before the password was changed still sets one

Only run identities with a declared login at the application's origin and a declared address
(mail_sink.addresses) take part. The poisoned link is read, never visited. Tokens, passwords and mail content are
held in memory while the check runs and are in no result, log or evidence. See reset_flow.py for the proofs.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from harness import guardrails, private_sends, scope_lock
from harness.categories import canonicalize
from harness.control_outcome import CONTROL_NOT_RUN, PARTIAL_COVERAGE
from harness.mail_sink import mailroom
from harness.models import Finding, HttpExchange
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from .base import ValidationResult, Validator, artifact_id_of
from .owned_login import owned_logins
from .probe_inputs import captured
from .probe_leg import Stopped
from .readiness import Ready, Refusal
from .reset_flow import (
    CASES, CLEAR, CONFIRMED, LEAD, LEG, NO_TOKEN, OPEN, OUTLIVES, POISON, REUSE, SWAP, Account, Settings, State, Verdict,
    Walk, mails_needed)
from .reset_known import Known, reset_shape
from .send_failures import write_shortfall

CWES = {POISON: "CWE-640", REUSE: "CWE-640", SWAP: "CWE-639", NO_TOKEN: "CWE-640", OUTLIVES: "CWE-640"}
# reset_flow.outlives: a login, three times ask, change, login, set, login, and three logins and a made-up token.
LEAST_WRITES = 20
_TITLES = {
    POISON: "The mailed password-reset link can be pointed at another host",
    REUSE: "A password-reset token can be used twice",
    SWAP: "A password-reset token works for another account",
    NO_TOKEN: "The password can be set without the mailed token",
    OUTLIVES: "A password-reset token survives a password change"}


class ResetFlowValidator(Validator):
    name = LEG
    finding_classes = set(CASES)
    active = True
    takes_ownership = False
    polling_excluded = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    @classmethod
    def readiness(cls, q):
        if not reset_shape(q.exchange):
            return Refusal("unsupported", "not_a_reset_request",
                           "needs the captured request that asks for a reset mail, or the one that sets the password")
        config = q.gate_config
        if config is None or not config.allow_mutating_replay or LEG not in (config.mutating_ceiling_by_check or {}) \
                or q.run_context.gate.mutating_headroom(None, LEG)[2] < LEAST_WRITES:
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"every step is a write: needs allow_mutating_replay and mutating_ceiling_by_check.{LEG} "
                           f">= {LEAST_WRITES}")
        q.mechanism = f"{LEG}.{q.finding_class}"
        return Ready("a reset flow with accounts and a mailbox of the run")

    def __init__(self, *, allowed_hosts=None, run_context=None, settings: Settings | None = None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context
        self.settings = settings or Settings()

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and bool(reset_shape(exchange))

    # -- results -----------------------------------------------------------------------------------------

    def _result(self, status: str, case: str, summary: str, *, raw: dict | None = None, **kw: Any) -> ValidationResult:
        return ValidationResult(self.name, status, case, summary=summary, evidence=kw.pop("evidence", "") or summary,
                                raw_output=json.dumps({"class": case, "cwe": CWES[case], **(raw or {})}, sort_keys=True),
                                mechanism_classes=(case,) if status == "confirmed" else (), **kw)

    def _skip(self, case: str, why: str, guardrail: Any = None) -> ValidationResult:
        return self._result("skipped", case, f"{why}; nothing was sent", limitation=why,
                            guardrail=guardrail.to_dict() if guardrail else None)

    def _not_tested(self, case: str, why: str) -> ValidationResult:
        return self._result("inconclusive", case, f"Not tested: {why}", limitation=why, control_outcome=CONTROL_NOT_RUN)

    def _held_back(self, case: str, exchange: HttpExchange, case_ref: str) -> ValidationResult | None:
        run = self.run_context
        if run is None:
            return self._skip(case, "it needs the run's transport, its registered identities and its mailbox")
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts) \
                or not run.scope.in_scope(exchange.url):
            why = f"host {urlsplit(exchange.url).hostname!r} is not in the allowed hosts"
            return self._skip(case, why, guardrails.make("scope", reason=why))
        gate = run.gate.config
        if not gate.active_enabled or not gate.allow_mutating_replay:
            why = "every step is a write: needs validators.active_enabled and validators.allow_mutating_replay"
            return self._skip(case, why, guardrails.make(
                "mutating_replay_off" if gate.active_enabled else "active_disabled", reason=why))
        if LEG not in (gate.mutating_ceiling_by_check or {}):
            why = f"needs validators.mutating_ceiling_by_check.{LEG} of {LEAST_WRITES} at least"
            return self._skip(case, why, guardrails.make("ceiling_missing", check=LEG, required=LEAST_WRITES, reason=why))
        short = write_shortfall(run, LEG, case_ref, "POST", LEAST_WRITES, "one class of the reset flow")
        return self._skip(case, *short) if short is not None else None

    # -- the check -----------------------------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        label = canonicalize(finding.vulnerability_class) or finding.vulnerability_class
        case = label if label in CWES else POISON
        case_ref = finding.finding_id or finding.case_id or ""
        if not case_ref:
            return self._skip(case, "the finding has no id to count its writes against")
        if held := self._held_back(case, exchange, case_ref):
            return held
        if not reset_shape(exchange):
            return self._skip(case, "no request that asks for a reset mail or sets a password with its token")
        state = self.run_context.probed_inputs.setdefault(LEG, State())
        async with state.lock:
            if state.broken:
                return self._skip(case, state.broken)
            return await self._check(state, case, case_ref, exchange)

    def _accounts(self, origin: str, room: Any) -> list[Account]:
        out: list[Account] = []
        for login in owned_logins(self.run_context):
            session: Any = login.session
            address = room.address_of(session.name, session.principal_id, session.session_id)
            if address and ScopePolicy.origin_of(login.url) == origin and address not in {a.address for a in out}:
                out.append(Account(login, address))
        return out

    async def _check(self, state: State, case: str, case_ref: str, exchange: HttpExchange) -> ValidationResult:
        origin = ScopePolicy.origin_of(exchange.url)
        if (origin, case) in state.closed:
            return self._skip(case, f"{origin} already has its verdict for this class in this run")
        known, room = Known.of(origin, captured(self.run_context), exchange), mailroom(self.run_context)
        accounts = self._accounts(origin, room)
        if why := self._missing(case, known, accounts) or await room.ready():
            return self._not_tested(case, why)
        if (need := mails_needed(case, known)) > room.left:
            return self._not_tested(case, f"it needs {need} mails and {room.left} of the run's {room.settings.max_mails} are left "
                                          "(mail_sink.max_mails)")
        keeper = private_sends.Keeper()
        walk = Walk(self.run_context, exchange, case_ref, room, known, state, keeper, self.settings)
        verdict, home = Verdict(OPEN, "it was interrupted"), ""
        with private_sends.hiding(keeper):
            try:
                verdict = await walk.check(case, accounts[0], accounts[1] if len(accounts) > 1 else None)
            except Stopped as stopped:
                verdict = Verdict(OPEN, stopped.reason, guardrail=stopped.guardrail)
            finally:
                try:
                    home = await walk.put_back()
                finally:
                    keeper.forget()
        if verdict.kind != OPEN:
            state.closed.add((origin, case))
        if walk.unverified:
            verdict.facts = verdict.facts | {"password_unverified": True}
        return self._told(case, verdict, home, state.broken, exchange, accounts[0].name)

    def _missing(self, case: str, known: Known, accounts: list[Account]) -> str:
        """What the captures or the configuration lack for this class, or ""."""
        if known.ask is None:
            return "no capture asks for a reset mail"
        if known.ask.captcha or known.set is not None and known.set.captcha:
            return "the captured request carries a captcha"
        if case != POISON and known.set is None:
            return "no capture sets a password with a mailed token"
        if case == OUTLIVES and known.change is None:
            return "no capture changes the password on the account page"
        if case == SWAP and known.set is not None and not known.set.user_key:
            return "the captured request that sets the password names no account"
        if len(accounts) < (2 if case == SWAP else 1):
            return ("it needs two run identities" if case == SWAP else "no run identity has") + (
                " with a declared login at this origin and an address in mail_sink.addresses")
        return ""

    def _told(self, case: str, verdict: Verdict, home: str, broken: str, exchange: HttpExchange, name: str) -> ValidationResult:
        where = f"{(exchange.method or 'POST').upper()} {urlsplit(exchange.url).path}"
        first = f"{broken}. " if broken else ""
        after = f" Afterwards: {home}." if home and not broken else ""
        raw = {"endpoint": where, "identity": name, "verdict": verdict.kind, "password_restored": not broken and not verdict.facts.get("password_unverified"), **verdict.facts}
        limitation = broken or (home if verdict.facts.get("password_unverified") else "")
        if verdict.kind == CONFIRMED:
            text = f"{first}{_TITLES[case]} ({CWES[case]}) at {where}: {verdict.text}."
            result = self._result("confirmed", case, text, raw=raw, confidence=0.9, limitation=limitation,
                                  evidence=f"{text} Three of three attempts and three of three controls, in a secret random "
                                           f"order, with run identity {name!r}: {json.dumps(verdict.facts, sort_keys=True)}.{after} "
                                           "Tokens and passwords are not recorded.")
            return result.with_artifacts(baseline=artifact_id_of(verdict.baseline), attack=artifact_id_of(verdict.attack),
                                         controls=(artifact_id_of(verdict.control),))
        guardrail = verdict.guardrail.to_dict() if verdict.guardrail else None
        if verdict.kind == LEAD:
            return self._result("not_confirmed", case, f"{first}Lead, not confirmed, at {where}: {verdict.text}.{after}",
                                raw=raw | {"lead": True}, limitation=limitation or verdict.text, control_outcome=PARTIAL_COVERAGE,
                                guardrail=guardrail, manual_verification="Repeat the named step by hand and read the mail.")
        if verdict.kind == CLEAR:
            partial = bool(verdict.facts.get("partial"))
            return self._result("not_confirmed", case, f"{first}Not observed at {where}: {verdict.text}.{after}", raw=raw,
                                limitation=limitation or (verdict.text if partial else ""),
                                control_outcome=PARTIAL_COVERAGE if partial else "")
        return self._result("inconclusive", case, f"{first}Undecided at {where}: {verdict.text}.{after}", raw=raw,
                            limitation=limitation or verdict.text, control_outcome=CONTROL_NOT_RUN, guardrail=guardrail)


__all__ = ["CWES", "LEAST_WRITES", "ResetFlowValidator"]
