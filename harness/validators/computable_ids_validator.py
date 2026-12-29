"""Identifiers that can be computed (validators.session_identity.computable_ids; CWE-340).

Which kind the captured ids are is read from the captures (id_kinds.py) and is an observation alone. The
proof makes three objects: ours, one of a second run identity, and ours again. The ids between our two
are computed from those two only, at most `max_candidates` (50 at most), and read as the first identity.
A larger span is never swept. Confirmed when one of them is the second identity's object: the id was all
it took. A visitor without a session must be refused it and the first identity's list must not show it,
else the object is public or shared by design.

READ_REPEATS reads a side in a secret random order (the computed object, our own): by chance or by turns
at most once in 12,870. An answer for an object nobody of the run made ends the check at once: its id is
named by a digest, and its body is kept nowhere.
"""
from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

from harness.access_shown import refusal
from harness.models import Finding, HttpExchange
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .id_kinds import between, kind_of
from .made_objects import Made, Maker, makes_objects
from .probe_inputs import captured
from .probe_leg import Stopped
from .run_visitor import IdentityLeg, reads_follow, where
from .write_integrity_support import _created_id, _item_url


def seen_ids(run, exchange: HttpExchange) -> list[str]:
    """The ids the captures show below the create request's address, or in its answers."""
    base, out = urlsplit(exchange.url).path.rstrip("/"), []
    for c in [exchange, *captured(run)]:
        path = urlsplit(c.url).path.rstrip("/")
        if ScopePolicy.origin_of(c.url) != ScopePolicy.origin_of(exchange.url):
            continue
        if path.rpartition("/")[0] == base:
            out.append(path.rpartition("/")[2])
        elif path == base and (c.method or "").upper() == "POST" and (c.response_status or 500) < 400:
            from types import SimpleNamespace
            out.append(_created_id(SimpleNamespace(body=c.response_body, headers=c.response_headers)))
    return [i for i in dict.fromkeys(out) if i]


class ComputableIdsValidator(IdentityLeg):
    name = "computable_ids"
    finding_class = "computable_identifier"
    finding_classes = {"computable_identifier", "computable identifier", "predictable identifier", "predictable_identifier",
                       "guessable identifier"}
    cwe = "CWE-340"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = 6        # three objects made, and taken away again

    @classmethod
    def readiness(cls, q):
        from .readiness import Refusal
        if not makes_objects(q.exchange):
            return Refusal("unsupported", "unsupported_boundary", "needs a captured create request that answers with the new id")
        return cls.writes_refusal(q)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        if not makes_objects(exchange):
            return self._skip("the capture is no create request with a text of its own and an id in its answer")
        kind = kind_of(seen_ids(self.run_context, exchange))
        if held := self._held_back(finding, exchange):
            if kind:
                held.summary = f"OBSERVATION: the captured ids are of the kind {kind}, whose neighbours can be computed. {held.summary}"
            return held
        origin = ScopePolicy.origin_of(exchange.url)
        people = [s for s in self.run_context.sessions.identities()
                  if s.headers and s.principal_id != "anonymous" and origin in s.allowed_origins and s.session_id != "captured"]
        if len({s.principal_id for s in people}) < 2:
            return self._skip("it needs two identities of the run with a session here")
        mine = next((s for s in people if s.principal_id == self.run_context.sessions.identity_principal(exchange.request_headers)),
                    people[0])
        theirs = next(s for s in people if s.principal_id != mine.principal_id)
        if not self._once(where(exchange)):
            return self._skip(f"{where(exchange)} already has its verdict in this run")
        maker, made = Maker(self._open(finding, exchange), exchange), []
        try:
            for who in (mine, theirs, mine):
                one = await maker.make(who.session_id)
                if one is None:
                    result = self._not_tested("the create request, sent again, made no object with an id")
                    break
                made.append(one)
            else:
                result = await self._judge(maker, *made)
        except Stopped as stopped:
            result = self._not_tested(stopped.reason, stopped.guardrail)
        for one in made:
            await maker.remove(one)
        if made:
            result.evidence += maker.left_text()
        return result

    async def _judge(self, maker: Maker, first: Made, theirs: Made, last: Made) -> ValidationResult:
        me = first.session_ref
        own = await maker.read(first.url, me)
        if first.marker not in (own.body or ""):
            return self._not_tested("no page shows an object the check made to the identity that made it")
        kind = kind_of([first.id, last.id])
        if not kind:
            return self._nothing("the ids of two objects made one after the other have nothing in common that could be computed")
        candidates, total = between(first.id, last.id, kind, self.settings.max_candidates)
        if not candidates:
            many = "a random part lies between two of them" if total is None else f"{total} ids lie between two of ours"
            return self._result("not_confirmed", f"OBSERVATION: the ids are of the kind {kind}; {many}, and nothing was tried")
        refused = None
        for number, oid in enumerate(candidates, 1):
            out = await maker.read(_item_url(maker.create.url, oid), me, private=True)
            if out.status in (404, 410) or refusal(out.status, out.body or ""):
                refused = refused or out
                continue
            if theirs.marker in (out.body or ""):
                return await self._prove(maker, first, theirs, kind, number, len(candidates), own, refused)
            digest = hashlib.sha256(oid.encode()).hexdigest()[:12]
            return self._lead(f"a computed id ({kind}) answered for an object nobody of the run made; the check stopped there. "
                              f"sha256 of the id begins {digest}; nothing of the answer was kept")
        return self._result("not_confirmed", f"OBSERVATION: the ids can be computed ({kind}), and each of {len(candidates)} "
                                             "reads of a computed id was refused")

    async def _prove(self, maker: Maker, first: Made, theirs: Made, kind: str, number: int, total: int, own, refused
                     ) -> ValidationResult:
        me = first.session_ref
        visitor = await maker.read(theirs.url, None)
        if theirs.marker in (visitor.body or ""):
            return self._lead(f"a computed id ({kind}) opened another account's object, but a visitor without a session is shown it "
                              "too: it may be public by design")
        listed = await maker.read(maker.create.url, me)
        if theirs.marker in (listed.body or ""):
            return self._lead(f"a computed id ({kind}) opened another account's object, which the list of the first account shows "
                              "too: it may be shared by design")

        async def computed() -> bool:
            out = await maker.read(theirs.url, me)
            return theirs.marker in (out.body or "")

        async def ours() -> bool:
            out = await maker.read(first.url, me)
            return first.marker in (out.body or "") and theirs.marker not in (out.body or "")
        if not await reads_follow([computed], [ours]):
            return self._lead(f"a computed id ({kind}) opened another account's object once, not every time")
        attack = await maker.read(theirs.url, me)
        return self._result(
            "confirmed", f"Computable identifier: another account's object was found from two ids of our own ({kind}) and opened "
            f"at {where(maker.create)} ({self.cwe})", confidence=0.9,
            raw={"kind": kind, "candidates": total, "found_at": number},
            evidence=(f"One account of the run made two objects and a second account one between them. The {total} ids between the "
                      f"first two were computed; number {number} is the second account's object, and the first account read it 8 "
                      f"times out of 8. A visitor without a session is refused it, and the first account's list does not show it.")
        ).with_artifacts(baseline=artifact_id_of(own), attack=artifact_id_of(attack),
                         controls=(artifact_id_of(visitor), artifact_id_of(listed), artifact_id_of(refused)))


__all__ = ["ComputableIdsValidator", "seen_ids"]
