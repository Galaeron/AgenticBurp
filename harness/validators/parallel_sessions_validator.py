"""Several sessions of one account at once (validators.session_identity.parallel_sessions; WSTG-SESS-11).

Two logins of one run identity, and the first session asked again after the second login. Two sessions
that both work are normal, so this is an observation; it is a finding only when the engagement terms say
that one session is the rule here (`engagement_terms.one_session_per_account: true`).

CWE-613 (Insufficient Session Expiration): under that rule the second login has to end the first session.

Confirmed, under that rule, when the first session is shown the account's page in each of READ_REPEATS
reads that alternate in a secret random order with reads without a session, which never are: by chance at
most once in 12,870.
"""
from __future__ import annotations

from harness import engagement_terms, private_sends
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .probe_leg import Stopped
from .run_visitor import IdentityLeg, Visitor, logins_at, reads_follow
from .session_owner import MISSING, SessionOwner


class ParallelSessionsValidator(IdentityLeg):
    name = "parallel_sessions"
    finding_class = "parallel_sessions"
    finding_classes = {"parallel_sessions", "parallel sessions", "concurrent sessions", "concurrent_sessions"}
    cwe = "CWE-613"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = 2

    @classmethod
    def readiness(cls, q):
        from .readiness import Refusal
        if not logins_at(q.run_context, q.exchange):
            return Refusal("needs_prerequisite", "missing_identity", "needs an account of the run with a declared login here")
        return cls.writes_refusal(q)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        if held := self._held_back(finding, exchange):
            return held
        logins = logins_at(self.run_context, exchange)
        if not logins:
            return self._skip("no account of the run has a declared login at this application")
        login = logins[0]
        if not self._once(login.url):
            return self._skip("this login already has its verdict in this run")
        sender, keeper = self._open(finding, exchange), private_sends.Keeper()
        with private_sends.hiding(keeper):
            try:
                first, second = Visitor(sender, keeper), Visitor(sender, keeper)
                owner = SessionOwner(sender, login)
                baseline = await first.sign_in(login)
                old = first.credential(login.url)
                if not old:
                    return self._not_tested("the declared login gave no session")
                await owner.learn(old)
                if owner.read is None:
                    return self._not_tested(MISSING)
                await second.sign_in(login)
                new = second.credential(login.url)
                if not new or new == old:
                    return self._nothing("both logins gave the same session")
                if await owner.same(new) is not True:
                    return self._not_tested("the second login gave no session of the account")
                if await owner.same(old) is not True:
                    return self._nothing("the second login ended the first session")
                if not engagement_terms.current().one_session_per_account and not self._rule():
                    return self._result(
                        "not_confirmed", "OBSERVATION: two sessions of one account work at the same time. That is normal; it is a "
                        "finding only where one session is the rule (engagement_terms.one_session_per_account)")

                async def works() -> bool:
                    return await owner.same(old) is True

                async def nobody() -> bool:
                    return await owner.same({}) is False
                if not await reads_follow([works], [nobody]):
                    return self._lead("the first session answered as the account's once, not every time")
                seen = await first.send("GET", owner.read.url, headers=owner.read.headers, counted=False, private=False)
                none = await Visitor(sender, keeper).send("GET", owner.read.url, counted=False, private=False)
            except Stopped as stopped:
                return self._not_tested(stopped.reason, stopped.guardrail)
            finally:
                keeper.forget()
        return self._result(
            "confirmed", f"A second login leaves the first session of the account working, where the engagement terms allow one "
            f"session only ({self.cwe})", confidence=0.9,
            evidence=f"{login.label} logged in twice. The first session was shown the account's page 8 times after the second login; "
                     "the same page without a session was not (8 reads, in a random order)."
        ).with_artifacts(baseline=artifact_id_of(baseline), attack=artifact_id_of(seen), controls=(artifact_id_of(none),))

    def _rule(self) -> bool:
        terms = getattr(self.run_context.target_policy, "terms", None)
        return bool(getattr(terms, "one_session_per_account", False))


__all__ = ["ParallelSessionsValidator"]
