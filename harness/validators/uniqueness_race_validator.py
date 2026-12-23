"""Uniqueness race (AV-RACE-UNIQUE-01; WSTG-BUSL-05, CWE-362).

Question: is a "unique" field (an email, a username, a handle) checked in application
code rather than by a unique index, so that two creates arriving together both pass the
check and both insert? write_integrity sends a duplicate one after the other; that is a
different question (and its finding), so this leg starts by asking it and stops when the
sequential duplicate is already accepted.

Input: a captured create (POST to a collection, JSON object body) with a unique-looking
field (write_integrity_support._UNIQUE_KEY), and a collection read that lists what was
created: a GET of the same collection URL (write_integrity's object location rule: the
listing, then each item's id). Every value the leg writes is fresh (write_integrity's
_uniquify), and a password field gets a fresh random value.

Order of one case (sends only with validators.active_enabled, allow_mutating_replay, an
explicit validators.mutating_ceiling_by_check.uniqueness_race that pays for the whole
case, and validators.uniqueness_race.enabled; off by default):
  1. positive control: create once with a fresh value U1; the listing must show exactly
     one object carrying U1;
  2. sequential control: the same create again; the listing must still show one (a
     refusal or a no-op). Two objects stop the case: write_integrity's duplicate finding;
  3. restore the control: every U1 object is DELETEd and verified gone (an item GET
     answering 404/410/empty) BEFORE the attack, so a restore path that does not work
     costs one object, never N;
  4. attack: N identical creates with a second fresh value U2, sent as one
     TargetTransport.execute_burst (transport.burst_sync: gather, last_byte or
     single_packet; the mode run is recorded), N clamped by the gate's authorize_burst
     (validators.max_burst_size >= 2);
  5. read-back: two or more listed objects carrying U2 confirm; exactly one is the held
     control (the uniqueness held under concurrency);
  6. restore in `finally` (shielded from cancellation, each delete carrying TypedRequest.restore_ref):
     every U2 object is DELETEd and verified gone, and a final listing must show none.

With no DELETE route for the created objects (route inventory or
validators.write_integrity.restore_routes) nothing is sent, except an anonymous
self-service registration (a unique email plus a password, no session) whose email domain
is on the operator's list (validators.uniqueness_race.mail_domains, else
validators.identity_drift.mail_domains): its accounts are created and named LEFT IN
PLACE. No address or password is logged or reported; objects are named by id.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets

from harness import guardrails
from harness.models import Finding, HttpExchange
from . import effects as fx
from .send_failures import burst_guardrail, ceiling_guardrail, refusal_guardrail
from .cross_identity_validator import _auth_signature, _source_identity
from .write_integrity_support import (
    _absent, _Case, _ends_with_id, _field_of, _flat, _ID_KEYS, _item_url, _json_object,
    _ok2xx, _PASSWORD_KEY, _pid, _refused, _run_identities, _unique_keys, _uniquify,
)
from .write_integrity_validator import WriteIntegrityValidator
from .readiness import Refusal

log = logging.getLogger(__name__)

LEG = "uniqueness_race"
BURST_DEFAULT = 5
FINDING_CLASSES = frozenset({
    "uniqueness_race", "uniqueness race", "unique constraint race", "unique_constraint_race",
    "duplicate creation race", "duplicate_creation_race", "concurrent duplicate creation",
    "race_condition", "race condition",
})


def _cls(text: str) -> str:
    return re.sub(r"[\s-]+", "_", (text or "").strip().lower())


def candidate_shape(exchange: HttpExchange) -> str:
    """Why this capture is not a uniqueness-race input ("" when it is). No I/O."""
    if (exchange.method or "").upper() != "POST" or _ends_with_id(exchange.url):
        return "needs a POST create to a collection"
    body = _json_object(exchange.request_body)
    if body is None:
        return "needs a JSON object request body"
    if not _unique_keys(body):
        return "the create carries no unique-looking field (email, username, login, handle)"
    return ""


def _items(outcome) -> list | None:
    """The objects a collection read lists, or None when it lists nothing readable."""
    if not _ok2xx(outcome):
        return None
    try:
        doc = json.loads(outcome.body or "")
    except (TypeError, ValueError):
        return None
    if isinstance(doc, dict):
        doc = doc.get("data") if isinstance(doc.get("data"), list) else next(
            (v for v in doc.values() if isinstance(v, list)), None)
    return [i for i in doc if isinstance(i, dict)] if isinstance(doc, list) else None


def _carrying(items, key: str, value: str) -> list[str]:
    """Ids (or "" for an id-less object) of the listed objects whose `key` is `value`."""
    out = []
    for item in items or ():
        found, stored = _field_of(item, key)
        if found and isinstance(stored, str) and stored.lower() == value.lower():
            out.append(next((str(v) for k, v in item.items() if _flat(k) in _ID_KEYS and str(v)), ""))
    return out


class UniquenessRaceValidator(WriteIntegrityValidator):
    """write_integrity's create, location and restore rules, with a concurrent attack."""
    name = LEG
    finding_classes = set(FINDING_CLASSES)
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BURST})
    mechanism_version = "1"

    takes_ownership = False
    engagement_labels = None

    @classmethod
    def readiness(cls, q):
        why = candidate_shape(q.exchange)
        if why:
            return Refusal("unsupported", "unsupported_boundary", why)
        if not q.writes_allowed or LEG not in (q.gate_config.mutating_ceiling_by_check or {}):
            return Refusal("policy_denied", "mutating_policy_denied",
                           "the creates and deletes need allow_mutating_replay and an explicit "
                           "mutating_ceiling_by_check.uniqueness_race")
        q.mechanism = "uniqueness_race.concurrent_create"
        return None

    def __init__(self, *, allowed_hosts=None, run_context=None, restore_routes=(),
                 route_inventory=None, allow_writes: bool = False, mail_domains=(),
                 burst_size: int = BURST_DEFAULT):
        super().__init__(allowed_hosts=allowed_hosts, run_context=run_context,
                         restore_routes=restore_routes, route_inventory=route_inventory,
                         allow_writes=allow_writes)
        self.mail_domains = tuple(str(d) for d in (mail_domains or ()) if d)
        self.burst_size = max(2, int(burst_size or BURST_DEFAULT))

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return (self.allow_writes and _cls(finding.vulnerability_class) in {_cls(c) for c in FINDING_CLASSES}
                and not candidate_shape(exchange))

    def _result(self, status: str, fc: str, summary: str, **kw):
        # The class is the harness's, never the label that routed the finding here.
        return super()._result(status, LEG, summary, **kw)

    def _skip(self, fc: str, why: str, guardrail=None):
        if isinstance(guardrail, guardrails.Guardrail):
            guardrail = guardrail.to_dict()
        return self._result("skipped", fc, f"uniqueness_race: {why}; nothing was written",
                            guardrail=guardrail)

    # -- gates ---------------------------------------------------------------------

    def _registration_domain_ok(self, case: _Case) -> str:
        """"" when a no-DELETE registration may run on the operator's mail domains."""
        if case.actor is not None or not any(_PASSWORD_KEY.match(_flat(k)) for k in case.body):
            return "not an anonymous self-service registration (no DELETE route either)"
        from .identity_drift_validator import mail_allowed, split_email
        emails = [v for k, v in case.body.items() if k in _unique_keys(case.body) and "@" in str(v)]
        if not emails:
            return "the registration carries no email address whose domain could be checked"
        domains = self.mail_domains or tuple(
            ((self._cfg().get("identity_drift") or {}).get("mail_domains")) or ())
        if not domains:
            return ("validators.uniqueness_race.mail_domains (and identity_drift.mail_domains) is "
                    "empty, so no registration may be sent")
        if not all(mail_allowed(split_email(e)[1], domains) for e in emails):
            return "the registration's mail domain is not on the operator's mail_domains list"
        return ""

    def _cfg(self) -> dict:
        cfg = getattr(self.run_context, "config", None) or {}
        return (cfg.get("validators") or {}) if isinstance(cfg, dict) else {}

    def _refuse(self, case: _Case) -> tuple[str, dict | None]:
        """(why not, the guardrail behind it (G2a), or None); ("", None) when the case may run."""
        run = self.run_context
        gate = run.gate.config
        if self.name not in (gate.mutating_ceiling_by_check or {}):
            return ("it needs an explicit validators.mutating_ceiling_by_check.uniqueness_race "
                    "(two control creates, N concurrent creates and their deletes)",
                    guardrails.make("ceiling_missing", check=self.name, required=1).to_dict())
        if not self._restore_route(case.exchange.url):
            why = self._registration_domain_ok(case)
            if why:
                from harness.engagement import normalize_path
                return (f"no restore path is known for objects created at "
                        f"{normalize_path(case.exchange.url)} (needs DELETE "
                        f"{normalize_path(_item_url(case.exchange.url, '1'))} in the route inventory or "
                        f"validators.write_integrity.restore_routes), so the attack is NOT sent; {why}", None)
            case.unrestorable = True
        for verb, url in (("POST", case.exchange.url),) + (
                () if case.unrestorable else (("DELETE", _item_url(case.exchange.url, "1")),)):
            decision = run.gate.authorize(validator_name=self.name, method=verb, url=url,
                                          body=json.dumps(case.body) if verb == "POST" else None)
            if not decision.allowed:
                return f"{verb} preflight refused: {decision.reason}", refusal_guardrail(decision)
        return "", None

    def _fresh(self, case: _Case, label: str) -> tuple[dict, str, str]:
        """(body, unique key, its fresh value) of one fresh create."""
        body, _marker = _uniquify(case.body, label + secrets.token_hex(4))
        key = _unique_keys(case.body)[0]
        for k in body:
            if _PASSWORD_KEY.match(_flat(k)) and isinstance(body[k], str):
                body[k] = "Ur-" + secrets.token_urlsafe(12)
        return body, key, str(body[key])

    # -- the case ------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange):
        fc, run = finding.vulnerability_class, self.run_context
        if run is None:
            return self._skip(fc, "it needs a run transport")
        gate = run.gate.config
        if not self.allow_writes or not gate.active_enabled or not gate.allow_mutating_replay:
            return self._skip(fc, "it runs only with validators.active_enabled and "
                                  "validators.allow_mutating_replay on",
                              guardrails.make("mutating_replay_off" if gate.active_enabled else "active_disabled"))
        why = candidate_shape(exchange)
        if why:
            return self._skip(fc, why)
        if not run.scope.in_scope(exchange.url):
            return self._skip(fc, "the target is out of scope", guardrails.make("scope"))
        from harness.security import is_identity_credential_header
        idents = _run_identities(run)
        signature = _auth_signature(exchange.request_headers)
        actor = _source_identity(idents, signature)
        if signature and actor is None:
            return self._skip(fc, "the capture's credentials belong to no registered session")
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if not is_identity_credential_header(k)
                   and k.lower() not in {"host", "content-length", "if-match", "if-none-match"}}
        headers["Content-Type"] = "application/json"
        case_ref = finding.finding_id or finding.case_id or "uniqueness-race-" + secrets.token_hex(8)
        case = _Case(finding, exchange, "uniqueness_race", case_ref, actor, idents, headers,
                     _json_object(exchange.request_body))
        refusal, held = self._refuse(case)
        if refusal:
            return self._skip(fc, refusal, held)
        decision = run.gate.authorize_burst(validator_name=self.name, method="POST", url=exchange.url,
                                            requested_burst_size=self.burst_size,
                                            body=json.dumps(case.body))
        copies = int(decision.allowed_burst_size or 0) if decision.allowed else 0
        if copies < 2:
            return self._skip(fc, "the concurrent creates need validators.max_burst_size >= 2 ("
                                  + (decision.reason if not decision.allowed else f"allowed {copies}") + ")",
                              burst_guardrail(decision, self.burst_size))
        per = 1 if case.unrestorable else 2
        headroom, _u, ceiling = run.gate.mutating_headroom(case_ref, self.name)
        copies = min(copies, (headroom - 2 * per) // per)
        if copies < 2:
            return self._skip(fc, f"the ceiling {ceiling} does not pay for two control creates, a "
                                  f"burst of two and their deletes ({4 * per} mutating sends)",
                              ceiling_guardrail(run.gate, case_ref, self.name, 4 * per))
        return await self._run(case, copies)

    async def _list(self, case: _Case, *, cleanup: bool = False):
        return await self._send(case, "GET", case.exchange.url, cleanup=cleanup)

    async def _delete(self, case: _Case, oid: str, state: dict) -> bool:
        """DELETE one listed object and verify it is gone (write_integrity's _undo order)."""
        item = _item_url(case.exchange.url, oid)
        for who in self._readers(case):
            undo = await self._send(case, "DELETE", item, ident=who, cleanup=True,
                                    restore_ref=f"{case.case_ref}:uniqueness_race_restore")
            check = await self._send(case, "GET", item, ident=who, cleanup=True)
            state["deletes"] += 1
            if _absent(check):
                return True
            if not _refused(undo) and getattr(undo, "executed", False) is False:
                return False   # the gate or the ceiling refused it: nobody fares better
        return False

    async def _remove(self, case: _Case, key: str, value: str, state: dict) -> None:
        """Delete every listed object carrying `value`; record what stayed."""
        state["removed"].add(value)
        if case.unrestorable:
            return
        items = _items(await self._list(case, cleanup=True))
        if items is None:
            state["failed"].append(f"objects carrying the {state['label'][value]} value (the "
                                   f"listing did not answer)")
            return
        for oid in _carrying(items, key, value):
            if not oid or not await self._delete(case, oid, state):
                state["failed"].append(_item_url(case.exchange.url, oid) if oid else
                                       f"an id-less object carrying the {state['label'][value]} value")
        left = _carrying(_items(await self._list(case, cleanup=True)), key, value)
        if left and not state["failed"]:
            state["failed"].append(f"{len(left)} object(s) still listed with the {state['label'][value]} value")

    async def _run(self, case: _Case, copies: int):
        from harness.run_context import TypedRequest
        fc = case.finding.vulnerability_class
        c_body, key, u1 = self._fresh(case, "c")
        a_body, _k, u2 = self._fresh(case, "a")
        state: dict = {"deletes": 0, "failed": [], "label": {u1: "control", u2: "attack"}, "created": set(),
                 "removed": set()}
        notes, legs, verdict = [], {}, None
        outs = []

        async def attempt():
            nonlocal verdict, outs
            first = legs["control"] = await self._send(case, "POST", case.exchange.url, c_body)
            if _ok2xx(first):
                state["created"].add(u1)
            n1 = _carrying(_items(await self._list(case)), key, u1)
            if not _ok2xx(first) or len(n1) != 1:
                verdict = ("inconclusive", f"Positive control failed: the fresh create answered HTTP "
                           f"{first.status} and the collection read lists {len(n1)} object(s) carrying "
                           f"its unique {key} value (needs exactly one); no burst was sent", "")
                return
            second = legs["sequential"] = await self._send(case, "POST", case.exchange.url, c_body)
            n2 = _carrying(_items(await self._list(case)), key, u1)
            await self._remove(case, key, u1, state)
            if state["failed"]:
                return
            if len(n2) >= 2:
                verdict = ("inconclusive", f"The sequential duplicate was accepted (HTTP {second.status}; "
                           f"the listing shows {len(n2)} objects with one {key}): that is "
                           f"write_integrity's create_validation finding, not a race; no burst was sent", "")
                return
            notes.append(f"the sequential duplicate was {'refused' if _refused(second) else 'a no-op'} "
                         f"(HTTP {second.status})")
            from harness import transport_burst
            burst = await self.run_context.executor().execute_burst(
                [TypedRequest("POST", case.exchange.url, headers=dict(case.headers), body=json.dumps(a_body))
                 for _ in range(copies)],
                capability=self.name, session_ref=(case.actor or {}).get("session_ref"),
                case_ref=case.case_ref, sync=transport_burst.mode_for(self.run_context))
            outs = list(burst)
            state["dispatch"] = dict(burst.dispatch)
            if any(_ok2xx(o) for o in outs):
                state["created"].add(u2)
            listed = _carrying(_items(await self._list(case)), key, u2)
            accepted = sum(1 for o in outs if _ok2xx(o))
            statuses = ",".join(str(getattr(o, "status", None)) for o in outs)
            if len(listed) >= 2:
                verdict = ("confirmed", f"Uniqueness race confirmed: {copies} concurrent creates with one "
                           f"fresh {key} value were accepted {accepted} time(s) and the collection read "
                           f"lists {len(listed)} objects carrying that one {key}, while the same create "
                           f"sent twice in sequence stored one ({notes[0]})", "")
            elif len(listed) == 1:
                verdict = ("not_confirmed", f"The {key} uniqueness held under concurrency: {copies} "
                           f"concurrent creates ({statuses}) stored one object", "control_held")
            else:
                verdict = ("inconclusive", f"No object carrying the burst's {key} value was listed after "
                           f"{copies} concurrent creates ({statuses})", "")

        async def cleanup():
            for value in (u1, u2):
                if value in state["created"] and value not in state["removed"]:
                    await self._remove(case, key, value, state)

        failure, cancelled = "", False
        try:
            await attempt()
        except asyncio.CancelledError:
            cancelled = True
        except Exception as exc:  # boundary: reported as the probe's failure after the cleanup
            failure = f"probe raised {type(exc).__name__}"
        finally:
            task = asyncio.ensure_future(cleanup())
            try:
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    cancelled = True
                    await task
            except Exception as exc:  # boundary: reported as a failed restore
                state["failed"].append(f"the restore raised {type(exc).__name__}")
        self._mark(case, legs, outs, state)
        dispatch = state.get("dispatch") or {}
        evidence = (f"kind=uniqueness_race; target=POST {case.exchange.url}; writer={_pid(case.actor)}; "
                    f"unique_field={key}; control={getattr(legs.get('control'), 'status', None)}; "
                    f"sequential={getattr(legs.get('sequential'), 'status', None)}; burst={len(outs)}x"
                    f"[{','.join(str(getattr(o, 'status', None)) for o in outs)}]; burst_sync="
                    f"{dispatch.get('mode', 'none')}"
                    + (f" (fallback: {dispatch['fallback']})" if dispatch.get("fallback") else "")
                    + (f"; spread_ms={dispatch['spread_ms']}" if dispatch.get("spread_ms") is not None else "")
                    + f"; restore={'LEFT IN PLACE' if case.unrestorable else 'deleted'}"
                    + f"; restore_succeeded={str(not state['failed']).lower()}")
        if state["failed"]:
            message = ("RESTORE FAILED: uniqueness_race could not delete and verify the removal of "
                       + "; ".join(state["failed"]) + " -- remove it manually. " + evidence)
            log.error(message)
            if cancelled:
                raise asyncio.CancelledError(message)
            return self._result("error", fc, message, evidence=evidence)
        if cancelled:
            raise asyncio.CancelledError
        if failure:
            return self._result("error", fc, "uniqueness_race incomplete; " + failure, evidence=evidence)
        status, summary, control = verdict or ("inconclusive", "no verdict", "")
        if case.unrestorable and state["created"]:
            summary += (". The registrations were LEFT IN PLACE (no DELETE route; the domain is on the "
                        "operator's mail_domains list)")
            log.warning("uniqueness_race: registrations created at %s LEFT IN PLACE", case.exchange.url)
        elif state["created"]:
            summary += ". Every created object was deleted and its removal verified"
        result = self._result(status, fc, summary + ".", evidence=evidence,
                              
                              confidence=0.9 if status == "confirmed" else 0.0, control_outcome=control)
        return result.with_artifacts(baseline=legs.get("control"),
                                     attack=next((o for o in outs if _ok2xx(o)), None),
                                     controls=[legs.get("sequential")])

    def _mark(self, case: _Case, legs: dict, outs: list, state: dict) -> None:
        if case.unrestorable:
            return
        artifacts = [getattr(o, "artifact_id", "") for o in [*legs.values(), *outs]
                     if o is not None and _ok2xx(o)]
        if not [a for a in artifacts if a]:
            return
        try:
            from harness import run_changes
            run_changes.mark_restore(self.run_context, [a for a in artifacts if a], ok=not state["failed"],
                                     detail="uniqueness_race creates deleted and verified gone"
                                     if not state["failed"] else "uniqueness_race creates NOT all removed")
        except Exception:  # boundary: handoff bookkeeping; never decides a result
            log.debug("uniqueness_race: mark_restore failed", exc_info=True)
