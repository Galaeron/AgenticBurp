"""
Write-integrity leg: business-logic and cross-identity WRITE flaws, each
confirmed by reading the object back, every write restored afterwards.

The existing legs either read (cross_identity's read leg), modify an existing
object (cross_identity's write leg, verb_tamper), or write without undoing it
(sequence's mass-assignment write, client_trust's price tamper). None of them
creates an object, reads it back and deletes it again. This leg covers the five
write classes that need that:

  cross_identity_write    A creates an object that references B's object (an
                          owned foreign key in the body, or B's container id in
                          the path).
  forged_authorship       A creates an object whose author/owner/user field names
                          someone other than A.
  business_rule_tamper    a negative quantity, rating, price or total is stored,
                          on a create or on an update of A's own object.
  mass_assignment_create  a role/admin field sent on a create is stored.
  create_validation       a create with every string field empty, or a duplicate
                          of a unique create (same email/username), is accepted.

Every case follows one order:

  1. refuse before writing when anything below cannot be paid for: the run's
     active/write gate (validators.active_enabled + allow_mutating_replay), the
     per-case mutating ceiling (validators.mutating_ceiling_by_check.write_integrity),
     a restore path (a known DELETE route for the created object, or the captured
     update route itself), and a preflight of every payload through the gate;
  2. positive control: the legitimate write (the captured create with unique
     values, or an in-range update) succeeds and reads back;
  3. for a create, the control object is deleted and the deletion verified BEFORE
     any attack is sent, so a restore path that does not work costs one object,
     never the attack's;
  4. the attack write, then a read-back of what the server stored;
  5. restore in ``finally`` (shielded from cancellation, inside
     each restore write carrying TypedRequest.restore_ref): DELETE each created object and verify it is gone,
     or write the snapshot value back and verify the object matches it; the
     outcome is recorded on the run's change log (run_changes.mark_restore) and in
     the evidence (restore=..., restore_succeeded=...). A failed restore is a loud
     ``error`` result naming what to clean up by hand.

Confirmation always rests on the read-back, never on a status code alone. The
negative controls are the server's own answers: a refused or session-bound
reference (ownership enforced), a refused or normalized value (bounds enforced),
a role field the stored object does not carry (field ignored).

Nothing here is application-specific: fields are recognised by generic names
(``*Id`` references, author/owner/user, quantity/rating/price/total, email/
username) and other principals' objects come from the run's ownership facts
(operator declarations, or self-observed ownership when enabled).
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import re
import secrets
from urllib.parse import urlsplit

from harness import guardrails, run_changes
from harness.intermediary_block import throttled
from harness.models import Finding, HttpExchange
from . import effects as fx
from .send_failures import attach_guardrail, held_guardrail, refusal_guardrail
from .base import ValidationResult, Validator
from .readiness import Refusal, needs_writes
from .cross_identity_validator import (_PRIVILEGED_ROLE, _auth_signature,
                                       _distinct_other_principals, _object_lock, _principal_for,
                                       _source_identity)
# These helpers live in sibling modules. The names below are what this
# module's own code reads, or what callers import from it.
from .write_integrity_support import (
    _absent, BUSINESS_RULE_TAMPER, _Case, CREATE_VALIDATION, _created_id, CROSS_IDENTITY_WRITE,
    _ends_with_id, FINDING_CLASSES, _is_create, kind_for, foreign_ref, _flat, FORGED_AUTHORSHIP, _item_url, _json_object,
    _KIND_ALIASES, _LOGIN_SENDS, _Made, MASS_ASSIGNMENT_CREATE,
    _object_of, _ok2xx, _PASSWORD_KEY, _pid, _Plan, _polluted, _refused,
    route_set, _run_identities, UNAUTHORIZED_UPDATE, _unique_keys,
)
from . import encoding_parity
from .write_integrity_plans import _PlanningMixin
from .write_integrity_account import _AccountReadMixin
from .write_integrity_judges import _JudgingMixin
from .write_integrity_updates import _AuthorshipUpdate, _shielded, _TamperUpdate, _UnauthorizedUpdate

log = logging.getLogger(__name__)
_SCOPE = lambda: guardrails.make("scope").to_dict()   # noqa: E731


@dataclasses.dataclass
class _CreateRun:
    """Per-call state of one create case: what was created, in order, and how the
    attempt ended."""
    case: _Case
    plan: _Plan
    made: list[_Made] = dataclasses.field(default_factory=list)
    failure: str = ""
    cancelled: bool = False


def _kind_of(finding: Finding, exchange: HttpExchange) -> str | None:
    """The sub-check a finding asks for, or None when this leg has nothing to test."""
    return kind_for(finding.vulnerability_class, exchange)


def _login_session(outcome) -> str:
    """What a 2xx login issued -- "a token in the JSON field 'token'", "a session
    cookie (sid)" -- or "" when it issued neither. Never the value."""
    if not _ok2xx(outcome):
        return ""
    from types import SimpleNamespace
    from .auth_sequence_validator import _SESSION_COOKIE_RE, _login_token
    headers = {str(k).lower(): v for k, v in (getattr(outcome, "headers", None) or {}).items()}
    minted = _login_token(SimpleNamespace(text=outcome.body or "", headers=headers))
    if minted is not None:
        return "a token in " + minted[0].removeprefix("the ")
    names = re.findall(r"(?:^|,\s*|\n)([^=;,\s]+)=", str(headers.get("set-cookie") or ""))
    session = [n for n in names if _SESSION_COOKIE_RE.search(n)]
    return f"a session cookie ({', '.join(session)})" if session else ""


def _login_refused(outcome) -> bool:
    """An answered login that issued no session or token (a 5xx, a 429 or no answer
    is not a refusal: it says nothing about the credentials)."""
    return (outcome is not None and outcome.ok and outcome.status is not None
            and outcome.status < 500 and not throttled(outcome.status) and not _login_session(outcome))


class WriteIntegrityValidator(_PlanningMixin, _JudgingMixin, _AccountReadMixin, Validator):
    name = "write_integrity"
    takes_ownership = True

    @classmethod
    def readiness(cls, q):
        kind = kind_for(q.finding_class, q.exchange)
        if q.method not in {"POST", "PUT", "PATCH"} or kind is None:
            return Refusal("unsupported", "unsupported_method",
                           "write checks need a captured JSON create or update")
        if _json_object(q.exchange.request_body) is None:
            return Refusal("needs_prerequisite", "missing_json_body",
                           "a captured JSON object body is required")
        if not _is_create(q.exchange) and kind not in (BUSINESS_RULE_TAMPER, FORGED_AUTHORSHIP,
                                                       UNAUTHORIZED_UPDATE):
            return Refusal("unsupported", "unsupported_method",
                           "this write check needs a POST create to a collection")
        refusal = needs_writes(q, "write checks require explicit mutating replay permission")
        if refusal is not None:
            return refusal
        q.mechanism = "write_integrity." + kind
        return None
    finding_classes = FINDING_CLASSES
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts: list[str] | None = None, run_context=None,
                 restore_routes=(), route_inventory=None, allow_writes: bool = False,
                 encoding_parity: bool = False):
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context
        # The validators.allow_mutating_replay policy frozen at construction (as
        # cross_identity's): off, this leg is never dispatched and never writes.
        self.allow_writes = bool(allow_writes)
        self.encoding_parity = encoding_parity is True   # validators.encoding_parity.enabled
        # Operator-declared undo routes ("DELETE /api/things/{id}"), plus a callable
        # the chain supplies that returns the routes this engagement observed.
        self.restore_routes = tuple(restore_routes or ())
        self.route_inventory = route_inventory
        self.ownership = None

    # -- dispatch --------------------------------------------------------------

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return (self.allow_writes and (exchange.method or "").upper() in ("POST", "PUT", "PATCH")
                and _kind_of(finding, exchange) is not None
                and _json_object(exchange.request_body) is not None)

    def _result(self, status: str, fc: str, summary: str, **kw) -> ValidationResult:
        return ValidationResult(self.name, status, fc, summary=summary, **kw)

    def _skip(self, fc: str, why: str, guardrail: dict | None = None) -> ValidationResult:
        return self._result("skipped", fc, why, guardrail=guardrail)

    def _gates(self, run) -> dict:
        """G2a: the guardrail behind the active/write gate refusal."""
        return guardrails.make("mutating_replay_off" if run.gate.config.active_enabled else "active_disabled").to_dict()

    def _held(self, status: str, fc: str, summary: str, held: bool = True, **kw) -> ValidationResult:
        """A result whose negative control held (control_outcome control_held) when
        `held`; the update legs (write_integrity_updates) build theirs here."""
        return self._result(status, fc, summary, control_outcome="control_held" if held else "", **kw)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        # Another principal's object a create references, or the object an
        # unauthorized update writes, counts against the finding's cap
        # (run_changes.FOREIGN_OBJECT_CAP).
        objects = run_changes.finding_objects(self.run_context, finding, exchange.url, exchange.method)
        return objects.stamp(await self._validate(finding, exchange, objects))

    def _over_cap(self, fc: str, tag: str, object_id: str,
                  objects: "run_changes.FindingObjects") -> ValidationResult | None:
        """A skipped result naming the cap when `object_id` (owned by another
        identity) may not be touched for this finding, else None."""
        if objects.admit(object_id):
            return None
        return self._skip(fc, f"{tag} NOT tested ({run_changes.FOREIGN_OBJECT_CAP_REASON}): this "
                              f"finding's checks already touched {run_changes.FOREIGN_OBJECT_CAP} objects "
                              f"owned by another identity; nothing was written")

    async def _validate(self, finding: Finding, exchange: HttpExchange,
                        objects: "run_changes.FindingObjects") -> ValidationResult:
        fc = finding.vulnerability_class
        kind = _kind_of(finding, exchange)
        run = self.run_context
        if kind is None:
            return self._skip(fc, "write_integrity: no write-integrity class in this finding")
        if kind == UNAUTHORIZED_UPDATE:
            return await self.unauthorized_update(finding, exchange)
        if run is None:
            return self._skip(fc, "write_integrity needs a run transport and registered sessions; "
                                  "nothing was written")
        if (not self.allow_writes or not run.gate.config.active_enabled
                or not run.gate.config.allow_mutating_replay):
            return self._skip(fc, "write_integrity runs only with validators.active_enabled and "
                                  "validators.allow_mutating_replay on; nothing was written", self._gates(run))
        if not run.scope.in_scope(exchange.url):
            return self._skip(fc, "write_integrity: target is out of scope; nothing was written", _SCOPE())
        body = _json_object(exchange.request_body)
        if body is None:
            return self._skip(fc, "write_integrity needs a JSON object request body; nothing was written")
        from harness.security import is_identity_credential_header
        idents = _run_identities(run)
        signature = _auth_signature(exchange.request_headers)
        actor = _source_identity(idents, signature)
        if signature and actor is None:
            return self._skip(fc, "write_integrity: the capture's credentials belong to no registered "
                                  "session, so its writes could not be restored as their owner")
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if not is_identity_credential_header(k)
                   and k.lower() not in {"host", "content-length", "if-match", "if-none-match"}}
        headers["Content-Type"] = "application/json"
        case_ref = finding.finding_id or finding.case_id or "write-integrity-" + secrets.token_hex(8)
        others = [i for i in _distinct_other_principals(idents, _auth_signature(actor["headers"]) if actor else ())
                  if not _PRIVILEGED_ROLE.search(i.get("role") or "") and not _principal_for(i).provisional
                  and (actor is None or _pid(i) != _pid(actor))]
        case = _Case(finding, exchange, kind, case_ref, actor, idents, headers, body, others)
        method = (exchange.method or "").upper()
        if kind == BUSINESS_RULE_TAMPER and method in ("PUT", "PATCH") and _ends_with_id(exchange.url):
            async with _object_lock(exchange.url):
                return await self._update_tamper(case)
        if kind == FORGED_AUTHORSHIP and method in ("PUT", "PATCH"):
            if not _ends_with_id(exchange.url):
                return self._skip(fc, self._no_update_object(case))
            async with _object_lock(exchange.url):
                return await self._update_authorship(case)
        if not _is_create(exchange):
            return self._skip(fc, f"write_integrity {kind} needs a POST create to a collection "
                                  f"(got {method} {urlsplit(exchange.url).path}); nothing was written")
        planner = {CROSS_IDENTITY_WRITE: self._plan_cross_identity,
                   FORGED_AUTHORSHIP: self._plan_authorship,
                   BUSINESS_RULE_TAMPER: self._plan_tamper,
                   MASS_ASSIGNMENT_CREATE: self._plan_mass_assignment,
                   CREATE_VALIDATION: self._plan_validation}[kind]
        # The owner's opt-in (off by default): a self-service registration with no
        # DELETE route may run and leave its throwaway accounts in place, named.
        case.unrestorable = (self._self_service(case) and self._allows_unrestorable()
                             and not self._restore_route(exchange.url))
        plan = planner(case)
        if isinstance(plan, str):
            return self._skip(fc, f"write_integrity {kind}: {plan}; nothing was written")
        refusal = self._refusal(case, plan)
        if refusal:
            return self._skip(fc, f"write_integrity {kind}: {refusal}; nothing was written", case.guardrail)
        if case.unrestorable and kind == CREATE_VALIDATION:
            self._plan_logins(case, plan)
        if kind == CROSS_IDENTITY_WRITE and plan.other is not None:
            over = self._over_cap(fc, f"write_integrity {kind}", foreign_ref(case, plan), objects)
            if over is not None:
                return over
        return attach_guardrail(await self._run_creates(case, plan), case.guardrail)   # a partial run

    # -- what may be written -----------------------------------------------------

    def _route_entries(self) -> list:
        routes = list(self.restore_routes)
        if callable(self.route_inventory):
            try:
                routes += list(self.route_inventory() or ())
            except Exception:  # boundary: logged at debug
                log.debug("write_integrity: route inventory failed", exc_info=True)
        return routes

    def _known_routes(self) -> set[tuple[str, str]]:
        return route_set(self._route_entries())

    def _restore_route(self, url: str) -> str:
        """The DELETE route that undoes a create at `url`, if one is known; ""."""
        from harness.engagement import normalize_path
        template = normalize_path(_item_url(url, "1"))
        return template if ("DELETE", template.rstrip("/").lower()) in self._known_routes() else ""

    def _refusal(self, case: _Case, plan: _Plan) -> str:
        """Why this plan must not start, or ""."""
        run, creates = self.run_context, 1 + len(plan.attacks)
        urls = {plan.control.url} | {m.url for m in plan.attacks}
        for url in urls if not case.unrestorable else ():
            if not self._restore_route(url):
                from harness.engagement import normalize_path
                hint = ("; a self-service registration with no DELETE route is left in place only "
                        "under the owner's opt-in validators.write_integrity."
                        "allow_unrestorable_self_service_creates (off by default)"
                        if self._self_service(case) else "")
                return (f"no restore path known for objects created at {urlsplit(url).path} "
                        f"(needs DELETE {normalize_path(_item_url(url, '1'))} in the route inventory or "
                        f"validators.write_integrity.restore_routes){hint}")
        need = creates if case.unrestorable else 2 * creates
        headroom, _, ceiling = run.gate.mutating_headroom(case.case_ref, self.name)
        if headroom < need:
            case.guardrail = held_guardrail(run, case.case_ref, self.name, need)
            return (f"{creates} create(s) and their verified deletes need {need} mutating sends "
                    f"for this case (validators.mutating_ceiling_by_check.write_integrity >= {need}; "
                    f"ceiling is {ceiling})")
        if run.budget.remaining is not None and run.budget.remaining < 4 * creates + 2:
            return f"the run's request budget cannot pay for {creates} create(s), read-backs and deletes"
        for made in [plan.control] + plan.attacks:
            decision = run.gate.authorize(validator_name=self.name, method="POST", url=made.url,
                                          body=made.raw if made.raw is not None else json.dumps(made.body))
            if not decision.allowed:
                case.guardrail = refusal_guardrail(decision)
                return "write preflight refused: " + decision.reason
        # An optional variant the gate refuses is dropped, never the whole plan.
        for made in list(plan.variants):
            decision = run.gate.authorize(validator_name=self.name, method="POST", url=made.url,
                                          body=made.raw if made.raw is not None else json.dumps(made.body))
            if not decision.allowed:
                plan.variants.remove(made)
                case.guardrail = case.guardrail or refusal_guardrail(decision)
                plan.unsent.append(f"{made.label} (preflight refused: {decision.reason})")
        if case.unrestorable:
            return ""
        decision = run.gate.authorize(validator_name=self.name, method="DELETE",
                                      url=_item_url(plan.control.url, "1"))
        if not decision.allowed:
            case.guardrail = refusal_guardrail(decision)
            return "restore preflight refused: " + decision.reason
        return ""

    def _self_service(self, case: _Case) -> bool:
        """An anonymous registration-shaped create: a unique email/username and a
        password, sent with no session (a throwaway account anyone may make)."""
        return (case.actor is None and case.kind in (MASS_ASSIGNMENT_CREATE, CREATE_VALIDATION)
                and bool(_unique_keys(case.body))
                and any(_PASSWORD_KEY.match(_flat(k)) for k in case.body))

    def _allows_unrestorable(self) -> bool:
        """The owner's opt-in to leave self-service throwaway accounts in place when no
        DELETE route exists. Off unless the run's config sets
        validators.write_integrity.allow_unrestorable_self_service_creates to true."""
        from harness import config_model
        validators = config_model.section_of(getattr(self.run_context, "config", None), "validators")
        return validators.write_integrity.allow_unrestorable_self_service_creates

    # -- login read-back of a self-service sign-up (opt-in path only) ----------------
    # A sign-up the server answers 4xx (or 2xx with nothing readable) may still have
    # stored the account. Logging in with the credentials that create submitted reads
    # it back: it must fail before the create, succeed after it with a session or a
    # token, and a wrong password must still fail.


    def _plan_logins(self, case: _Case, plan: _Plan) -> None:
        """Arm the login read-back for each attack whose credential pair no other create
        of this case submits (a login cannot tell two creates with one pair apart),
        while the case's mutating headroom pays for every create plus three logins each."""
        url, template, source = self._login_target(case)
        id_key, pw_key = self._login_keys(case.body)
        if not url or not id_key or not pw_key:
            plan.login_note = ("a refused or unreadable sign-up was not read back by logging in: the "
                               "run observed no login route (none in the route inventory or its "
                               "captured exchanges)" if not url else
                               "a refused or unreadable sign-up was not read back by logging in: the "
                               "sign-up has no identifier and password pair to log in with")
            return
        plan.login_url, plan.login_source = url, source
        plan.login_keys = self._login_keys(template) if template else (id_key, pw_key)
        t_id, t_pw = plan.login_keys
        everyone = [plan.control] + plan.attacks

        def pair(m):
            return m.body.get(id_key), m.body.get(pw_key)

        run, armed = self.run_context, 0
        headroom, _, ceiling = run.gate.mutating_headroom(case.case_ref, self.name)
        for m in plan.attacks:
            if sum(pair(x) == pair(m) for x in everyone) > 1:
                m.login_why = ("it submits the same credentials as another create of this case, so a "
                               "login cannot tell which of them stored the account")
                continue
            if not all(isinstance(v, str) for v in pair(m)):
                continue
            need = len(everyone) + _LOGIN_SENDS * (armed + 1)
            if headroom < need or (run.budget.remaining is not None
                                   and run.budget.remaining < 4 * len(everyone) + 2 + _LOGIN_SENDS * (armed + 1)):
                m.login_why = (f"its login read-back needs {need} mutating sends for this case "
                               f"(validators.mutating_ceiling_by_check.write_integrity; ceiling is {ceiling})")
                continue
            body = {**(template or {}), t_id: m.body[id_key], t_pw: m.body[pw_key]}
            decision = run.gate.authorize(validator_name=self.name, method="POST", url=url,
                                          body=json.dumps(body))
            if not decision.allowed:
                m.login_why = "its login read-back was refused by the preflight: " + decision.reason
                continue
            m.login = body
            armed += 1

    async def _login(self, case: _Case, plan: _Plan, body: dict, *, session: str = ""):
        """One login through a fresh ephemeral session: its own cookie jar, never one
        of the run's identities, so a session it is issued reaches no other send (but
        the caller's that named `session`)."""
        sid = session or "wi-login-" + secrets.token_hex(6)
        p = urlsplit(plan.login_url)
        self.run_context.sessions.register(sid, sid, {}, allowed_origins=[f"{p.scheme}://{p.netloc}"],
                                           role="negative-control", ephemeral=True)
        return await self._send(case, "POST", plan.login_url, body, ident={"session_ref": sid})

    async def _login_before(self, case: _Case, plan: _Plan, m: _Made) -> None:
        if m.login is None:
            return
        m.logins["before"] = before = await self._login(case, plan, m.login)
        issued = _login_session(before)
        if issued:
            m.login_result = "existing"
            m.login_why = (f"a login with the credentials it submits already succeeded before the "
                           f"create (HTTP {before.status}, {issued}), so an account with them exists")
        elif not _login_refused(before):
            m.login_result = "unsure"
            m.login_why = f"the login before the create got no usable answer (HTTP {before.status})"

    async def _login_after(self, case: _Case, plan: _Plan, m: _Made) -> None:
        if (m.login is None or m.login_result or m.sent is None or not m.sent.ok
                or m.sent.status is None or (_ok2xx(m.sent) and m.obj is not None)):
            return   # not armed, settled before the create, unanswered, or read back directly
        before = m.logins["before"]
        m.logins["after"] = after = await self._login(case, plan, m.login)
        issued = _login_session(after)
        if not issued:
            m.login_result = "not_stored" if _login_refused(after) else "unsure"
            m.login_why = (f"a login with the credentials it submitted failed before (HTTP "
                           f"{before.status}) and after it (HTTP {after.status})"
                           if m.login_result == "not_stored" else
                           f"the login after the create got no usable answer (HTTP {after.status})")
            return
        t_id, t_pw = plan.login_keys
        m.logins["wrong"] = wrong = await self._login(
            case, plan, {**m.login, t_pw: "wi-wrong-" + secrets.token_hex(8)})
        if not _login_refused(wrong):
            m.login_result = "unsure"
            m.login_why = (f"a login with its credentials succeeded after the create, but the "
                           f"wrong-password control did not fail (HTTP {wrong.status}), so that login "
                           f"does not show the credentials were checked")
            return
        m.login_result, m.left = "stored", True
        m.account = (f"the account {t_id}={m.login[t_id]!r} (logs in at POST "
                     f"{urlsplit(plan.login_url).path})")
        m.login_why = (f"a login with the credentials it submitted failed before the create (HTTP "
                       f"{before.status}) and succeeded after it (HTTP {after.status}, {issued}), "
                       f"while a wrong password was refused (HTTP {wrong.status})")

    # -- per-class plans ---------------------------------------------------------


    # -- the create engine ---------------------------------------------------------

    async def _send(self, case: _Case, verb: str, url: str, body=None, *, ident="actor",
                    cleanup: bool = False, raw: str | None = None, restore_ref: str = ""):
        from harness.run_context import TypedRequest
        who = case.actor if ident == "actor" else ident
        text = raw if raw is not None else json.dumps(body) if body is not None else None
        return await self.run_context.executor().execute(
            TypedRequest(verb, url, headers=dict(case.headers), body=text, restore_ref=restore_ref),
            capability=self.name, session_ref=(who or {}).get("session_ref"),
            case_ref=case.case_ref, allow_cancelled_cleanup=cleanup)


    async def _create(self, case: _Case, made: _Made) -> None:
        made.sent = await self._send(case, "POST", made.url, made.body, raw=made.raw)
        if not _ok2xx(made.sent):
            return
        oid = _created_id(made.sent)
        made.item = _item_url(made.url, oid) if oid else await self._find_by_marker(case, made, cleanup=False)
        if not made.item:
            return
        for reader in self._readers(case):
            made.read = await self._send(case, "GET", made.item, ident=reader)
            made.obj = _object_of(made.read)
            if made.obj is not None:
                return

    async def _undo(self, case: _Case, made: _Made, first: dict | None = None) -> None:
        """Delete what `made` created and verify it is gone. Leaves `restored` None
        when nothing was created, True when a read shows it gone, False otherwise.
        With `first` (the principal the read-back shows owns the object), that
        principal's sessions delete first, and a principal whose delete was refused
        is not asked again through its other sessions: at most one delete per
        principal, which is what the variant headroom check reserves."""
        if made.done:
            return
        made.done = True
        sent = made.sent
        if sent is None or not getattr(sent, "executed", False) or _refused(sent):
            return   # never sent, or the server refused it: nothing was created
        if case.unrestorable:
            # The owner's opt-in: a self-service create with no DELETE route stays.
            made.left = _ok2xx(sent)
            return
        if not made.item:
            made.item = await self._find_by_marker(case, made, cleanup=True)
        if not made.item:
            # A 2xx create nobody can locate cannot be undone; a 5xx or an
            # exception without a trace in the listing is taken as not created.
            made.restored = False if _ok2xx(sent) else None
            return
        made.restored = False
        order = self._readers(case)
        if first is not None:
            lead = _pid(first)
            order = [i for i in order if _pid(i) == lead] + [i for i in order if _pid(i) != lead]
        denied: set[str] = set()
        for who in order:
            if first is not None and _pid(who) in denied:
                continue
            made.undo = await self._send(case, "DELETE", made.item, ident=who, cleanup=True,
                                         restore_ref=f"{case.case_ref}:write_integrity_restore")
            made.check = await self._send(case, "GET", made.item, ident=who, cleanup=True)
            if _absent(made.check):
                made.restored = True
                return
            if not _refused(made.undo) and getattr(made.undo, "executed", False) is False:
                return   # refused by the gate or the ceiling: no other deleter will fare better
            if _refused(made.undo):
                denied.add(_pid(who))


    async def _run_creates(self, case: _Case, plan: _Plan) -> ValidationResult:
        """One create case: a driver over the attempt, cleanup, evidence, restore
        check and verdict steps, sharing one per-call _CreateRun."""
        run = _CreateRun(case, plan)
        try:
            await self._create_attempt(run)
        except asyncio.CancelledError:
            run.cancelled = True
        except Exception as exc:  # boundary: the probe error is recorded in `failure` and reported as a failed/incomplete write
            run.failure = f"probe raised {type(exc).__name__}: {exc}"
        finally:
            await self._create_cleanup(run)
        for m in run.made:
            self._record(case, m)
        evidence = self._create_evidence(run)
        left = [m for m in run.made if m.left]
        if left:
            log.warning("write_integrity: %d self-service create(s) left in place by the owner's opt-in "
                        "(validators.write_integrity.allow_unrestorable_self_service_creates): %s",
                        len(left), ", ".join(m.item or m.account or m.url for m in left))
        failed = self._create_restore_failed(run, evidence)
        if failed is not None:
            return failed
        if run.cancelled:
            raise asyncio.CancelledError
        return await self._create_verdict(run, evidence, left)

    async def _create_attempt(self, run: _CreateRun) -> None:
        """The control create (and, unless creates may stay, its proven delete),
        then each attack create, then the pollution variants when none landed."""
        case, plan, made = run.case, run.plan, run.made
        made.append(plan.control)
        await self._create(case, plan.control)
        if not _ok2xx(plan.control.sent):
            return
        await self._read_as_account(case, plan, plan.control)
        if not case.unrestorable:
            # Prove the restore path on the control before any attack is sent.
            await self._undo(case, plan.control)
            if plan.control.restored is not True:
                return
        for leg in plan.attacks:
            made.append(leg)
            await self._login_before(case, plan, leg)
            await self._create(case, leg)
            await self._login_after(case, plan, leg)
            await self._read_as_account(case, plan, leg)
        if plan.variants and not any(self._landed(plan, m) for m in plan.attacks):
            await self._send_variants(case, plan, made)

    async def _create_cleanup(self, run: _CreateRun) -> None:
        """Delete every created object, shielded from cancellation; a restore that
        raised marks each 2xx create with no verified removal as not restored."""
        async def cleanup():
            for m in run.made:
                await self._undo(run.case, m, first=self._deleter(run.case, run.plan, m))

        cancelled, failure = await _shielded(cleanup)
        run.cancelled = run.cancelled or cancelled
        if failure:
            run.failure += failure
            for m in run.made:
                if m.restored is None and _ok2xx(m.sent):
                    m.restored = False

    def _create_evidence(self, run: _CreateRun) -> str:
        """The evidence line of a create case: target, legs, logins and restores."""
        case, plan, made = run.case, run.plan, run.made
        restore_ok = all(m.restored is not False for m in made)
        sent_restores = [m for m in made if m.restored is not None]
        left = [m for m in made if m.left]
        return (f"kind={case.kind}; target=POST {case.exchange.url}; writer={_pid(case.actor)}; "
                + (f"other={_pid(plan.other)}; " if plan.other else "")
                + f"change={plan.detail}; legs="
                + ",".join(f"{m.label}:{m.status}" for m in made)
                + (f"; variants_unsent={' | '.join(plan.unsent)}" if plan.unsent else "")
                + (f"; login={plan.login_source}" if plan.login_url else "")
                + "".join(f"; login_{m.label}=" + ",".join(f"{k}:{getattr(v, 'status', None)}"
                                                          for k, v in m.logins.items())
                          + f"->{m.login_result or 'unread'}" for m in made if m.logins)
                + f"; restore={'sent' if sent_restores else 'left_in_place' if left else 'not_needed'}; restored="
                + ",".join(f"{m.label}:{'ok' if m.restored else 'FAILED'}" for m in sent_restores)
                + (f"; left_in_place={' | '.join(m.item or m.account or m.label for m in left)}"
                   if left else "")
                + f"; restore_succeeded={str(restore_ok).lower()}")

    def _create_restore_failed(self, run: _CreateRun, evidence: str) -> ValidationResult | None:
        """The loud error result when a created object's removal was not verified
        (re-raising a cancellation with the same message), else None."""
        if all(m.restored is not False for m in run.made):
            return None
        left = [m.item or f"an object created at {m.url} (not located)" for m in run.made if m.restored is False]
        message = ("RESTORE FAILED: write_integrity could not delete and verify the removal of "
                   + "; ".join(left) + " -- remove it manually. " + evidence
                   + (" " + run.failure if run.failure else ""))
        log.error(message)
        if run.cancelled:
            raise asyncio.CancelledError(message)
        return self._result("error", run.case.finding.vulnerability_class, message, evidence=evidence)

    async def _create_verdict(self, run: _CreateRun, evidence: str, left: list) -> ValidationResult:
        """The result once every create was restored: an incomplete probe or a failed
        control is reported as such, otherwise the case's judge decides."""
        case, plan = run.case, run.plan
        fc = case.finding.vulnerability_class
        control = plan.control
        if run.failure:
            return self._result("error", fc, "write_integrity probe incomplete; every created object "
                                             "was deleted. " + run.failure, evidence=evidence)
        if not _ok2xx(control.sent):
            return self._result("inconclusive", fc,
                                f"Positive control failed: the legitimate create returned HTTP "
                                f"{control.status}; no attack was sent", evidence=evidence)
        undone = " Every created object was deleted and its removal verified."
        if left:
            undone = (f" {len(left)} throwaway account(s) were created and NOT deleted (no DELETE route; "
                      f"validators.write_integrity.allow_unrestorable_self_service_creates is on): "
                      + ", ".join(m.item or m.account or f"an object created at {urlsplit(m.url).path}"
                                  for m in left)
                      + ".")
        if control.obj is None:
            return self._result("inconclusive", fc,
                                "Positive control created an object that could not be read back"
                                + (f" ({control.unread_why})" if control.unread_why else "")
                                + "; no verdict on the other creates." + undone, evidence=evidence)
        return await self._create_judged(run, evidence, undone)

    async def _create_judged(self, run: _CreateRun, evidence: str, undone: str) -> ValidationResult:
        """The judge's verdict on a create case, with the baseline, attack and
        read-back exchanges attached."""
        case, plan, control = run.case, run.plan, run.plan.control
        judge = {CROSS_IDENTITY_WRITE: self._judge_cross_identity, FORGED_AUTHORSHIP: self._judge_reference,
                 BUSINESS_RULE_TAMPER: self._judge_reference,
                 MASS_ASSIGNMENT_CREATE: self._judge_mass_assignment,
                 CREATE_VALIDATION: self._judge_validation}[case.kind]
        status, summary, control_outcome = judge(case, plan)
        retried, note = await encoding_parity.retry_creates(self, case, plan, status, control_outcome, evidence)
        if retried is not None:
            return retried
        evidence += note
        tried = plan.attacks + plan.sent
        controls = [control.read, control.check] + [x for m in tried for x in (m.read, m.check)]
        landed = next((m for m in tried if case.kind == CROSS_IDENTITY_WRITE and self._landed(plan, m)), None)
        attack = landed.sent if landed is not None else next(
            (m.sent for m in tried if _ok2xx(m.sent)), plan.attacks[0].sent)
        return self._result(status, case.finding.vulnerability_class, summary + undone, evidence=evidence,
                            confidence=0.9 if status == "confirmed" else 0.4 if status == "supported" else 0.0,
                            control_outcome=control_outcome
                            ).with_artifacts(baseline=control.sent, attack=attack,
                                             controls=[c for c in controls if c is not None])

    # -- cross-identity parameter pollution ------------------------------------------


    async def _send_variants(self, case: _Case, plan: _Plan, made: list) -> None:
        """Send the pollution variants one at a time, each only while the case's
        mutating headroom pays for its create and one delete per principal, deleting
        each one that did not land before the next (a unique rule would refuse it)."""
        for m in plan.attacks:   # the plain attack's object, bound to the writer's own
            await self._undo(case, m, first=case.actor)
            if m.restored is False:
                plan.unsent += [f"{v.label} (an earlier create could not be removed)" for v in plan.variants]
                return
        need = 1 + len({_pid(r) for r in self._readers(case)})
        for i, v in enumerate(plan.variants):
            headroom, _, ceiling = self.run_context.gate.mutating_headroom(case.case_ref, self.name)
            if headroom < need:
                case.guardrail = case.guardrail or held_guardrail(self.run_context, case.case_ref, self.name, need)
                plan.unsent += [f"{x.label} (mutating headroom {headroom} < {need}; ceiling {ceiling})"
                                for x in plan.variants[i:]]
                return
            made.append(v)
            plan.sent.append(v)
            await self._create(case, v)
            if self._landed(plan, v):
                return
            await self._undo(case, v, first=case.actor)
            if v.restored is False:
                plan.unsent += [f"{x.label} (an earlier create could not be removed)"
                                for x in plan.variants[i + 1:]]
                return


    # -- verdicts --------------------------------------------------------------------


    # -- update tamper (business_rule_tamper on PUT/PATCH) --------------------------------

    async def _update_tamper(self, case: _Case) -> ValidationResult:
        """Business-rule tamper on one object's update: a driver over _TamperUpdate's
        plan, attempt and verdict steps (write_integrity_updates)."""
        method = (case.exchange.method or "").upper()
        return await _TamperUpdate(self, case, method).probe()


    # -- forged authorship on an update (PUT/PATCH of one object) --------------------


    async def _update_authorship(self, case: _Case) -> ValidationResult:
        """Forged authorship on one object's update: a driver over _AuthorshipUpdate's
        pick, plan, attempt and verdict steps (write_integrity_updates)."""
        method = (case.exchange.method or "").upper()
        return await _AuthorshipUpdate(self, case, method).probe()


    # -- unauthorized update: write as someone else, read back as owner/admin --


    async def unauthorized_update(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        """Snapshot one object as its owner (or an admin), change one
        restorable scalar field of it as anonymous -- and, when anonymous is
        refused, as the capture's own non-owner session -- read it back as the
        reader, and write the snapshot back as the reader (as the writer if the
        reader cannot), verified equal.

        The field and the body come from the reader's snapshot, never from the
        captured body alone: a capture whose body the crawler guessed ({name,
        value}) still gets a write of a field the object really has. A changed
        object is confirmed only against a declared boundary (_declared_boundary);
        otherwise it is a labelled LEAD. A 2xx that leaves the object unchanged is
        not_confirmed. Nothing is sent unless validators.active_enabled and
        allow_mutating_replay are on and the per-case ceiling pays for the write
        and the write-back (a second writer only when it also pays for that)."""
        from harness.security import is_identity_credential_header
        fc, run, url = finding.vulnerability_class, self.run_context, exchange.url
        method = (exchange.method or "").upper()
        tag = "write_integrity unauthorized_update"
        if run is None:
            return self._skip(fc, f"{tag} needs a run transport and registered sessions; nothing was written")
        if (not self.allow_writes or not run.gate.config.active_enabled
                or not run.gate.config.allow_mutating_replay):
            return self._skip(fc, f"{tag} runs only with validators.active_enabled and "
                                  f"validators.allow_mutating_replay on; nothing was written", self._gates(run))
        if not run.scope.in_scope(url):
            return self._skip(fc, f"{tag}: target is out of scope; nothing was written", _SCOPE())
        if method not in ("PUT", "PATCH") or not _ends_with_id(url):
            return self._skip(fc, f"{tag} needs a PUT/PATCH of one object (a path ending in its id); "
                                  f"got {method} {urlsplit(url).path}; nothing was written")
        idents = _run_identities(run)
        signature = _auth_signature(exchange.request_headers)
        actor = _source_identity(idents, signature)
        if signature and actor is None:
            return self._skip(fc, f"{tag}: the capture's credentials belong to no registered session; "
                                  f"nothing was written")
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if not is_identity_credential_header(k)
                   and k.lower() not in {"host", "content-length", "if-match", "if-none-match"}}
        headers["Content-Type"] = "application/json"
        case_ref = finding.finding_id or finding.case_id or "write-integrity-" + secrets.token_hex(8)
        captured = _json_object(exchange.request_body) or {}
        case = _Case(finding, exchange, UNAUTHORIZED_UPDATE, case_ref, None, idents, headers, captured)
        reader, reader_kind = self._update_reader(url, method, idents)
        if reader is None:
            return self._skip(fc, f"{tag}: nobody can read {urlsplit(url).path} back: {reader_kind}; "
                                  f"nothing was written")
        # Writers: anonymous first; then the capture's own session, only when it is
        # a registered, non-privileged identity other than the reader.
        writers = [None]
        if (actor is not None and not _PRIVILEGED_ROLE.search(actor.get("role") or "")
                and _pid(actor) != _pid(reader)):
            writers.append(actor)
        headroom, _, ceiling = run.gate.mutating_headroom(case_ref, self.name)
        if headroom < 2 or (run.budget.remaining is not None and run.budget.remaining < 6):
            return self._skip(fc, f"{tag}: the write and its write-back need 2 mutating sends "
                                  f"(validators.mutating_ceiling_by_check.write_integrity >= 2; ceiling "
                                  f"is {ceiling}); nothing was written", held_guardrail(run, case_ref, self.name, 2))
        if headroom < 3:
            writers = writers[:1]
        objects = run_changes.finding_objects(run, finding, url, method)
        over = self._over_cap(fc, tag, run_changes.foreign_object_id(url), objects)
        if over is not None:
            return objects.stamp(over)
        async with _object_lock(url):
            return objects.stamp(
                await self._unauthorized_update_locked(case, reader, reader_kind, writers, captured))

    async def _unauthorized_update_locked(self, case: _Case, reader: dict, reader_kind: str,
                                          writers: list, captured: dict) -> ValidationResult:
        """The probe under the object's lock: a driver over _UnauthorizedUpdate's
        plan, attempt and verdict steps (write_integrity_updates)."""
        method = (case.exchange.method or "").upper()
        return await _UnauthorizedUpdate(self, case, reader, reader_kind, writers, method).probe(captured)

    def _preflight(self, fc: str, tag: str, method: str, url: str, bodies) -> ValidationResult | None:
        """A skip naming the gate's refusal when the run's gate refuses any of the
        write/write-back `bodies` for `method` `url`, else None (nothing sent)."""
        for body in bodies:
            decision = self.run_context.gate.authorize(validator_name=self.name, method=method, url=url,
                                                       body=json.dumps(body))
            if not decision.allowed:
                return self._skip(fc, f"{tag}: write/restore preflight refused: " + decision.reason,
                                  refusal_guardrail(decision))
        return None
