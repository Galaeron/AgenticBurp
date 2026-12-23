"""
Multi-step business flows: checkout/payment tamper at the
settlement step, coupon/voucher misuse, and disabling 2FA without the step-up
secret.

Every check starts from the run's own captured flow, never from knowledge of the
target application: the settlement capture and the cart writes the same identity
made before it, the coupon write, the 2FA-disable request, and the captured GETs
that read the resulting state back (an order history, a balance, a basket, a 2FA
status). Operators may add read-backs in `validators.business_flow.read_backs`.

Owner decision (2026-11-19): these checks may drive multi-step writes on
run-owned accounts, restoring what they can and naming in the finding what they
could not. So:

- only a run-owned identity acts: the capture's credentials must belong to a
  session the run registered (never an ephemeral or foreign credential), and
  every send goes through `RunContext.executor()` as that session;
- every check needs `validators.active_enabled`, `validators.allow_mutating_replay`
  and an explicit `validators.mutating_ceiling_by_check.business_flow` entry that
  pays for the plan's writes before the first one is sent; the committed config
  sets none of them, so a default run sends nothing;
- no DELETE is ever sent (owner policy): a placed order cannot be undone and is
  named `LEFT IN PLACE`; a coupon is cleared by re-sending the write with the
  code emptied (or the earlier code put back); 2FA is re-enabled by replaying the
  run's own captured enable request, else named `LEFT DISABLED`;
- a verdict rests on a read-back of the resulting state, never on a 2xx alone.

Kinds (the finding class the coverage drive hands the leg):

  payment_tamper      a client-chosen amount, quantity or delivery value at the
                      settlement step (or in a cart write before it) makes the
                      server settle for less than the untampered control flow;
                      or a settlement with its payment field dropped or forged
                      grants a standing (membership, tier) without a debit.
  coupon_misuse       a forged code, an expired code or another identity's code
                      earns a discount the read-back shows.
  mfa_disable_stepup  a captured 2FA-disable request with its password/TOTP field
                      missing or wrong turns 2FA off on the status read-back.

R11-7c additions (all inside the same gates):

- Settlement race (`validators.business_flow.settlement_race`, off by default):
  after a payment_tamper check that did not confirm, a flow with cart steps is
  settled twice in sequence (the control: how many settlements one filled basket
  allows), then refilled once and settled by N concurrent copies, N authorized by
  the gate's `authorize_burst` (so `validators.max_burst_size` caps it). Confirmed
  only when the read-back shows more settled entries, or more balance spent, from
  the one filled basket than the sequential control allowed. The N copies are sent
  as `transport.burst_sync` says (TargetTransport.execute_burst: last_byte or
  single_packet release them together on pre-opened connections; gather, the
  default, is one execute() per copy); the evidence names the mode and its spread.
- 2FA restore with the identity's declared TOTP secret (`role.login.totp_secret`):
  the captured enable request is replayed with a freshly computed one-time code.
  The secret and the codes are never logged or put in a finding.
- Cart steps are the actor's captured writes before the settlement that either
  have a cart-shaped path or are shown by the run's own captured read-backs to
  add an entry carrying the write's values (so a basket filled through any path
  is found); tampered variants are spread over the value families first and
  bounded by `validators.business_flow.max_variants` (hard cap 4) and the ceiling.
"""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
import string
from urllib.parse import quote, urlsplit, urlunsplit

from harness import guardrails, run_changes
from harness.intermediary_block import throttled
from harness.models import Finding, HttpExchange
from . import effects as fx
from .send_failures import attach_guardrail, ceiling_guardrail
from .base import class_key, Validator, ValidationResult
from .readiness import Refusal, needs_writes
from .client_trust_validator import _discounts, _flat, _flatten, _json
from .cross_identity_validator import _auth_signature, _object_lock
# These helpers moved verbatim into sibling modules. The names below are what this
# module's own code reads, or what callers import from it.
from .business_flow_support import (_CART_PATH, _Case, _claimed_kind, _CLASS_KEYS, _doc, _Effect,
                                    _effect, _encode, FINDING_CLASSES, _GENERIC_KEYS, _get,
                                    _KIND_KEYS,
                                    _MAX_AMOUNT_VARIANTS, _MAX_CAPTURED, _MAX_PREREQS,
                                    _MAX_RACE_COPIES, _MAX_READS, _MAX_VARIANTS_HARD, _MFA_ON_PATH,
                                    _norm, _ok, _origin, _OTP_FIELD, _path, _race_evidence,
                                    _race_excess, _RaceRun, _read_state, _record_amount, _refused,
                                    _top, totp_code, _TOTP_SECRET_KEYS, _with)
from harness.flow_kinds import (_amount_tampers, _AUTH_PATH, coupon_location, COUPON_MISUSE,
                                _COUPON_PATH, flow_kind, _leaves, _like, MFA_DISABLE, _MFA_OFF_PATH,
                                _MFA_PATH, _number, _parse, _payment_fields, _SETTLE_PATH, _STEP_UP,
                                _Tamper, _WRITE_METHODS)

log = logging.getLogger(__name__)


# -- body and capture helpers ------------------------------------------------------


# -- shapes ----------------------------------------------------------------------------


def kind_for(vulnerability_class: str, exchange: HttpExchange) -> str | None:
    """The kind this leg runs for a finding class on a capture, or None."""
    cls = class_key(vulnerability_class)
    shape = flow_kind(exchange.method, exchange.url, exchange.request_body or "")
    for kind, keys in _KIND_KEYS.items():
        if cls in keys:
            return kind if shape == kind else None
    if cls in _GENERIC_KEYS:
        # client_trust owns a plain cart tamper; this leg takes the multi-step shapes.
        return shape
    return None


# -- read-back state ---------------------------------------------------------------------


# -- the leg ------------------------------------------------------------------------------


class BusinessFlowValidator(Validator):
    name = "business_flow"

    @classmethod
    def readiness(cls, q):
        if q.method not in {"POST", "PUT", "PATCH"}:
            return Refusal("unsupported", "unsupported_method",
                           "a business flow replays a captured POST/PUT/PATCH write")
        kind = kind_for(q.finding_class, q.exchange)
        if kind is None:
            return Refusal("unsupported", "no_flow_shape",
                           "the capture has no checkout, coupon or 2FA-disable shape for this check")
        refusal = needs_writes(q, "business flows require explicit mutating replay permission")
        if refusal is not None:
            return refusal
        if "business_flow" not in (q.gate_config.mutating_ceiling_by_check or {}):
            return Refusal("policy_denied", "mutating_ceiling_missing",
                           "business flows need an explicit mutating_ceiling_by_check.business_flow")
        q.mechanism = "business_flow." + kind
        return None
    finding_classes = FINDING_CLASSES
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BURST})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts: list[str] | None = None, run_context=None,
                 allow_writes: bool = False, read_backs=(), coupons: dict | None = None,
                 mfa_status_reads=(), settlement_race: bool = False, race_copies: int = 2,
                 max_variants: int = _MAX_AMOUNT_VARIANTS):
        # R11-7c: the settlement race is its own off-by-default switch, on top of
        # the leg's write gates and the gate's burst authorization.
        self.settlement_race = bool(settlement_race)
        self.race_copies = max(2, min(int(race_copies or 2), _MAX_RACE_COPIES))
        self.max_variants = max(1, min(int(max_variants or _MAX_AMOUNT_VARIANTS), _MAX_VARIANTS_HARD))
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context
        # validators.allow_mutating_replay frozen at construction (as write_integrity's).
        self.allow_writes = bool(allow_writes)
        self.read_backs = tuple(read_backs or ())
        self.coupons = dict(coupons or {})
        self.mfa_status_reads = tuple(mfa_status_reads or ())

    # -- dispatch ----------------------------------------------------------------------

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return self.allow_writes and kind_for(finding.vulnerability_class, exchange) is not None

    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        return class_key(finding.vulnerability_class) in _CLASS_KEYS

    def _result(self, status: str, case_or_fc, summary: str, **kw) -> ValidationResult:
        if isinstance(case_or_fc, _Case):
            fc, kind = case_or_fc.finding.vulnerability_class, case_or_fc.kind
        else:
            fc, kind = case_or_fc, _claimed_kind(case_or_fc) or ""
        # FIX-429: a write the rate limiter answered (429/503) leaves a negative undecided,
        # and an undecided result names it.
        limited = next((throttled(o.status) for o in getattr(case_or_fc, "sent", ())
                        if throttled(getattr(o, "status", None))), "")
        if limited and status == "not_confirmed":
            status, summary = "inconclusive", (f"business_flow not decided: a write was not answered by "
                                               f"the application ({limited})" + self._residue_text(case_or_fc))
            kw.pop("control_outcome", None)
        elif limited and status == "inconclusive":
            summary += f" (a write was not answered by the application: {limited})"
        res = ValidationResult(self.name, status, fc, summary=summary,
                               **kw)
        if kind:
            res.mechanism_classes = (kind,)
        if status not in ("confirmed", "not_confirmed"):
            res.limitation = summary[:400]
        return res

    def _skip(self, fc: str, why: str, guardrail=None) -> ValidationResult:
        return self._result("skipped", fc, f"business_flow: {why}; nothing was sent",
                            guardrail=guardrail.to_dict() if guardrail else None)

    def _ceiling(self, case: _Case, need: int, held: str | None = ""):
        """G2a: the ceiling guardrail behind a headroom refusal; `held` records a partial run's part."""
        g = ceiling_guardrail(self.run_context.gate, case.case_ref, self.name, need)
        if held is not None:
            case.held.append((g, held))
        return g

    def _refusal(self, finding: Finding, exchange: HttpExchange):
        """(kind, actor) or a skip result. Sends nothing."""
        fc = finding.vulnerability_class
        run = self.run_context
        kind = kind_for(fc, exchange)
        if kind is None:
            return self._skip(fc, "the capture has no checkout, coupon or 2FA-disable shape "
                                  "for this finding class")
        if run is None:
            return self._skip(fc, "it needs the run's transport and registered sessions")
        gate = run.gate.config
        if not self.allow_writes or not gate.active_enabled or not gate.allow_mutating_replay:
            return self._skip(fc, "it runs only with validators.active_enabled and "
                                  "validators.allow_mutating_replay on",
                              guardrails.make("mutating_replay_off" if gate.active_enabled
                                              else "active_disabled"))
        if self.name not in (gate.mutating_ceiling_by_check or {}):
            return self._skip(fc, "it needs an explicit validators.mutating_ceiling_by_check."
                                  "business_flow entry (each flow is several writes)",
                              guardrails.make("ceiling_missing", check=self.name, required=1))
        if not run.scope.in_scope(exchange.url):
            return self._skip(fc, "the target is out of scope", guardrails.make("scope"))
        if self.allowed_hosts:
            from harness import scope_lock
            if not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
                return self._skip(fc, "the host is outside server.allowed_hosts", guardrails.make("scope"))
        signature = _auth_signature(exchange.request_headers)
        actor = next((s for s in run.sessions.identities()
                      if s.principal_id != "anonymous" and s.health != "expired"
                      and _auth_signature(s.headers) == signature), None) if signature else None
        if actor is None:
            return self._skip(fc, "the capture's credentials belong to no identity the run "
                                  "registered, so the flow would not act on a run-owned account")
        return kind, actor

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        got = self._refusal(finding, exchange)
        if isinstance(got, ValidationResult):
            return got
        kind, actor = got
        from harness.security import is_identity_credential_header
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if not is_identity_credential_header(k)
                   and k.lower() not in {"host", "content-length", "if-match", "if-none-match"}}
        fields, body_kind = _parse(exchange.request_body or "")
        case_ref = finding.finding_id or finding.case_id or "business-flow-" + secrets.token_hex(8)
        case = _Case(finding, exchange, kind, case_ref, actor, headers, fields, body_kind)
        case.objects = run_changes.finding_objects(self.run_context, finding, exchange.url, exchange.method)
        # One flow at a time per run-owned account: two flows on one basket or one
        # 2FA setting would read each other's effects.
        async with _object_lock(_origin(exchange.url) + "/__business_flow__/" + actor.session_id):
            try:
                if kind == MFA_DISABLE:
                    result = await self._mfa(case)
                elif kind == COUPON_MISUSE:
                    result = case.objects.stamp(await self._coupon(case))
                else:
                    result = await self._settlement(case)
                for g, held in case.held:   # the part a guardrail held back
                    attach_guardrail(result, g, held, run_context=self.run_context,
                                     method=exchange.method, url=exchange.url, capability=self.name)
                return result
            finally:
                self._record_residue(case)

    # -- sending ------------------------------------------------------------------------

    async def _send(self, case: _Case, method: str, url: str, body: str | None = None,
                    headers: dict | None = None, *, cleanup: bool = False, restore_ref: str = ""):
        from harness.run_context import TypedRequest
        method = (method or "GET").upper()
        if method == "DELETE":
            raise ValueError("business_flow never sends DELETE (owner policy)")
        hdrs = dict(case.headers if headers is None else headers)
        if method == "GET":
            hdrs = {k: v for k, v in hdrs.items() if k.lower() != "content-type"}
        outcome = await self.run_context.executor().execute(
            TypedRequest(method, url, headers=hdrs, body=body, restore_ref=restore_ref),
            capability=self.name, session_ref=case.actor.session_id, case_ref=case.case_ref,
            allow_cancelled_cleanup=cleanup)
        if method != "GET" and getattr(outcome, "executed", False):
            case.sent.append(outcome)
        return outcome

    def _headroom(self, case: _Case) -> int:
        remaining, _used, _ceiling = self.run_context.gate.mutating_headroom(case.case_ref, self.name)
        return remaining

    def _record_residue(self, case: _Case) -> None:
        """Name every write the leg could not undo in the run's change log."""
        if not case.left:
            return
        from harness import run_changes
        ids = [getattr(o, "artifact_id", "") for o in case.sent]
        try:
            run_changes.mark_restore(self.run_context, ids, ok=False,
                                     detail="business_flow LEFT IN PLACE: " + " | ".join(case.left))
        except Exception:  # boundary: logged at debug
            log.debug("business_flow: mark_restore failed", exc_info=True)

    def _restored(self, outcomes, detail: str) -> None:
        from harness import run_changes
        try:
            run_changes.mark_restore(self.run_context, [getattr(o, "artifact_id", "") for o in outcomes],
                                     ok=True, detail=detail)
        except Exception:  # boundary: logged at debug
            log.debug("business_flow: mark_restore failed", exc_info=True)

    # -- the run's captured flow ----------------------------------------------------------

    def _captured(self) -> list:
        context = getattr(self.run_context, "experiment_context", None)
        return list(((context.get("captured") if isinstance(context, dict) else None) or ()))[:_MAX_CAPTURED]

    def _mine(self, case: _Case, item) -> bool:
        return (_origin(str(_get(item, "url") or "")) == _origin(case.exchange.url)
                and _auth_signature(_get(item, "request_headers") or {})
                == _auth_signature(case.actor.headers))

    def _plan_reads(self, case: _Case, want) -> list[str]:
        """Read-back URLs: declared ones first, then the actor's captured 2xx JSON GETs
        whose answer `want` accepts, those sharing most of the write's path first."""
        origin = _origin(case.exchange.url)
        out = []
        for entry in self.read_backs:
            bits = str(entry).split(None, 1)
            path = bits[-1].strip()
            if len(bits) == 2 and bits[0].upper() != "GET":
                continue
            out.append(path if path.lower().startswith("http") else origin + path)
        here = [s for s in _path(case.exchange.url).lower().split("/") if s]
        found = []
        for item in self._captured():
            url = str(_get(item, "url") or "")
            status = _get(item, "response_status")
            if (str(_get(item, "method") or "GET").upper() != "GET" or not self._mine(case, item)
                    or status is None or not 200 <= int(status) < 300):
                continue
            doc = _json(_get(item, "response_body"))
            if doc is None or not want(url, doc):
                continue
            segs = [s for s in _path(url).lower().split("/") if s]
            shared = next((i for i, (a, b) in enumerate(zip(segs, here)) if a != b), min(len(segs), len(here)))
            found.append((-shared, len(found), url))
        out += [u for _, _, u in sorted(found)]
        return list(dict.fromkeys(u for u in out if _origin(u) == origin))[:_MAX_READS]

    def _read_index(self, case: _Case, captured: list) -> list:
        """(index, url, _ReadState) of the actor's captured 2xx JSON GETs."""
        out = []
        for i, item in enumerate(captured):
            status = _get(item, "response_status")
            if (str(_get(item, "method") or "GET").upper() != "GET" or not self._mine(case, item)
                    or status is None or not 200 <= int(status) < 300):
                continue
            state = _read_state(_json(_get(item, "response_body")))
            if state is not None:
                out.append((i, str(_get(item, "url") or ""), state))
        return out

    @staticmethod
    def _shared_pairs(fields: dict, record: dict) -> int:
        """How many of a write's (leaf name, value) pairs a read-back record carries."""
        wrote = {(_flat(p[-1]), str(v)) for p, v in _leaves(fields)
                 if isinstance(v, (int, str)) and not isinstance(v, bool) and str(v) != ""}
        held = {(_flat(p.rsplit(".", 1)[-1]), str(v)) for p, v in _flatten(record)
                if isinstance(v, (int, str)) and not isinstance(v, bool)}
        return len(wrote & held)

    def _fills_basket(self, fields: dict, at: int, reads: list, upto: int) -> bool:
        """R11-7c: whether the run's own captured read-backs show this write adding an
        entry that carries its values (judged by effect, not by the write's path). A
        read before and after the write: a new entry sharing one (name, value) pair.
        Only a read after it: an entry sharing two."""
        for url in dict.fromkeys(u for _i, u, _s in reads):
            before = next((s for i, u, s in reversed(reads) if u == url and i < at), None)
            after = next((s for i, u, s in reads if u == url and at < i < upto), None)
            if after is None:
                continue
            new = [r for k, r in after.records.items() if before is None or k not in before.records]
            need = 1 if before is not None else 2
            if any(self._shared_pairs(fields, r) >= need for r in new):
                return True
        return False

    def _plan_prereqs(self, case: _Case) -> list:
        """The actor's captured writes made before the settlement capture that fill the
        basket the settlement consumes, at most three: a cart-shaped path, or any path
        whose effect the captured read-backs show (_fills_basket)."""
        target = (case.exchange.method.upper(), _norm(_path(case.exchange.url)))
        captured = self._captured()
        upto = next((i for i, item in enumerate(captured)
                     if (str(_get(item, "method") or "").upper(), _norm(_path(str(_get(item, "url") or ""))))
                     == target), len(captured))
        reads = self._read_index(case, captured)
        steps = []
        for idx, item in enumerate(captured[:upto]):
            method = str(_get(item, "method") or "").upper()
            url = str(_get(item, "url") or "")
            path = _path(url)
            status = _get(item, "response_status")
            if (method not in _WRITE_METHODS or not self._mine(case, item)
                    or _SETTLE_PATH.search(path) or _AUTH_PATH.search(path) or _COUPON_PATH.search(path)
                    or _MFA_PATH.search(path) or status is None or not 200 <= int(status) < 300):
                continue
            fields, kind = _parse(_get(item, "request_body") or "")
            if not kind:
                continue
            if not _CART_PATH.search(path) and not self._fills_basket(fields, idx, reads, upto):
                continue
            from harness.security import is_identity_credential_header
            hdrs = {k: v for k, v in (_get(item, "request_headers") or {}).items()
                    if not is_identity_credential_header(k) and k.lower() not in {"host", "content-length"}}
            steps.append((method, url, hdrs, fields, kind))
        return steps[-_MAX_PREREQS:]

    async def _snapshot(self, case: _Case, reads) -> dict:
        out = {}
        for url in reads:
            outcome = await self._send(case, "GET", url)
            out[url] = _read_state(_doc(outcome))
        return out

    # -- 1. checkout / payment tamper ---------------------------------------------------------

    async def _flow(self, case: _Case, tamper: _Tamper | None, settle_fields=None, *,
                    skip_prereqs: bool = False):
        """Replay the prerequisites and the settlement (one tamper applied). Returns
        (settlement outcome or None, refused step label or ""). `skip_prereqs`
        settles the basket a refused settlement left filled."""
        for i, (method, url, hdrs, fields, kind) in enumerate(() if skip_prereqs else case.prereqs):
            body = fields
            if tamper is not None and tamper.step == i:
                body = _with(fields, tamper.path, tamper.value, drop=tamper.drop)
            outcome = await self._send(case, method, url, _encode(body, kind), hdrs)
            if tamper is not None and tamper.step == i and not _ok(outcome):
                return None, f"the tampered cart step answered HTTP {getattr(outcome, 'status', None)}"
            if not getattr(outcome, "executed", False):
                return None, f"a cart step was not sent ({outcome.outcome})"
        body = settle_fields if settle_fields is not None else case.fields
        if tamper is not None and tamper.step < 0:
            body = _with(body, tamper.path, tamper.value, drop=tamper.drop)
        outcome = await self._send(case, case.exchange.method, case.exchange.url,
                                   _encode(body, case.body_kind) if case.body_kind else
                                   (case.exchange.request_body or None))
        return outcome, ""

    def _wants_money(self, url, doc) -> bool:
        state = _read_state(doc)
        return bool(state and (state.scalars or state.standing or any(
            _record_amount(r) for r in state.records.values())))

    async def _settlement(self, case: _Case) -> ValidationResult:
        case.prereqs = self._plan_prereqs(case)
        case.reads = self._plan_reads(case, self._wants_money)
        if not case.reads:
            return self._skip(case.finding.vulnerability_class,
                              "no read-back of the settled state (an order history, a balance) was "
                              "captured for this identity or declared in validators.business_flow."
                              "read_backs, so a settlement could not be judged")
        tampers = list(_amount_tampers(case.fields, -1))
        for i, (_m, _u, _h, fields, _k) in enumerate(case.prereqs):
            tampers += [t for t in _amount_tampers(fields, i) if t.family in ("amount", "quantity")]
        tampers = self._pick_variants(tampers)
        flow_writes = len(case.prereqs) + 1
        payments = _payment_fields(case.fields)
        if tampers:
            result = await self._amount_flows(case, tampers, flow_writes)
        elif payments:
            result = await self._payment_skip(case, payments, flow_writes)
        else:
            result = self._skip(case.finding.vulnerability_class,
                                "the settlement carries no amount, quantity, delivery or payment field "
                                "to tamper")
        if not self.settlement_race or result.status == "confirmed":
            return result
        before_left = len(case.left)
        raced, note = await self._race(case)
        if raced is not None:
            return raced
        extra = case.left[before_left:]
        result.summary = (result.summary.rstrip() + f" Settlement race: {note}."
                          + ((" LEFT IN PLACE: " + " | ".join(extra) + ".") if extra else ""))
        if result.limitation:
            result.limitation = result.summary[:400]
        return result

    # -- 1b. settlement race (R11-7c, Strix #25) ---------------------------------------------

    @staticmethod
    def _entries(eff: _Effect) -> dict:
        counts: dict = {}
        for url, _amount, _where in eff.new:
            counts[url] = counts.get(url, 0) + 1
        return counts

    async def _race(self, case: _Case):
        """(confirmed result, "") or (None, why it held or did not run).

        The flow is filled once and settled twice in sequence (the control: how many
        settled entries, and how much balance, one filled basket allows), then filled
        once more and settled by N concurrent copies. Confirmed only on the read-back:
        more new entries on a read that gained exactly one in the sequential control,
        or more balance spent than the one sequential settlement spent."""
        run, why = self._race_plan(case)
        if run is None:
            return None, why
        why = await self._race_control(case, run) or await self._race_refill(case, run)
        if why:
            return None, why
        accepted, statuses = await self._race_burst(case, run)
        return self._race_verdict(case, run, accepted, statuses)

    def _race_plan(self, case: _Case):
        """(the race's request and burst size, "") or (None, why it cannot run)."""
        if not case.prereqs:
            return None, ("not run: the flow has no captured cart step, so one filled basket "
                          "cannot be told apart from repeated purchases (a race on one balance or "
                          "one-time grant is left open)")
        if not case.reads:
            return None, "not run: no read-back of the settled state"
        method, url = case.exchange.method.upper(), case.exchange.url
        body = _encode(case.fields, case.body_kind) if case.body_kind else (case.exchange.request_body or None)
        decision = self.run_context.gate.authorize_burst(
            validator_name=self.name, method=method, url=url,
            requested_burst_size=self.race_copies, body=body)
        held = guardrails.burst_clamped(decision, self.race_copies)
        if held is not None:
            case.held.append((held, ""))
        if not decision.allowed:
            return None, f"not run: the safety gate refused the burst ({decision.reason})"
        copies = int(decision.allowed_burst_size)
        if copies < 2:
            return None, "not run: the burst ceiling (validators.max_burst_size) is below 2"
        need = 2 * len(case.prereqs) + 2 + copies
        if self._headroom(case) < need:
            self._ceiling(case, need)
            return None, (f"not run: the business_flow ceiling does not pay for the sequential control "
                          f"and a race of {copies} ({need} writes)")
        return _RaceRun(method, url, body, copies), ""

    async def _race_control(self, case: _Case, run: _RaceRun) -> str:
        """The sequential control: settle the filled basket, then repeat the settlement.
        "" when it shows what one settlement adds or spends, else why the race cannot run."""
        before = await self._snapshot(case, case.reads)
        if all(v is None for v in before.values()):
            return "not run: no read-back answered"
        first, why = await self._flow(case, None)
        if first is None or not _ok(first):
            if first is not None:
                self._left_basket(case, "the race's refused sequential control")
            return (f"not run: the sequential control did not settle "
                    f"({why or 'HTTP ' + str(getattr(first, 'status', None))})")
        run.first = first
        run.second = second = await self._send(case, run.method, run.url, run.body)
        run.seq = await self._snapshot(case, case.reads)
        seq_eff = _effect(before, run.seq)
        self._left_orders(case, "the race's sequential control", seq_eff)
        seq_counts = self._entries(seq_eff)
        if _ok(second) and any(n >= 2 for n in seq_counts.values()):
            return ("not run: a second settlement in sequence settled again from one filled "
                    "basket, so the basket is not consumed and a concurrent repeat proves nothing")
        run.ledgers = [u for u, n in seq_counts.items() if n == 1]
        run.debits = {} if _ok(second) else {k: v for k, v in seq_eff.deltas.items() if v < 0}
        if not run.ledgers and not run.debits:
            return "not run: no read-back showed what one settlement of the filled basket added or spent"
        return ""

    async def _race_refill(self, case: _Case, run: _RaceRun) -> str:
        """The cart steps once more, so one filled basket waits for the burst."""
        for m, u, hdrs, fields, kind in case.prereqs:
            refill = await self._send(case, m, u, _encode(fields, kind), hdrs)
            if not getattr(refill, "executed", False):
                return f"not run: a cart step of the refill was not sent ({refill.outcome})"
        return ""

    async def _race_burst(self, case: _Case, run: _RaceRun):
        """`copies` concurrent settlements released together, then the read-back.
        (the accepted answers, their statuses as text)."""
        run.outs, run.sync_note = await self._race_sends(case, run.method, run.url, run.body, run.copies)
        after = await self._snapshot(case, case.reads)
        run.race_eff = _effect(run.seq, after)
        accepted = [o for o in run.outs if _ok(o)]
        statuses = ", ".join(str(getattr(o, "status", None) if o is not None else "error") for o in run.outs)
        if accepted:
            self._left_orders(case, f"the race's {len(accepted)} concurrent", run.race_eff)
        else:
            self._left_basket(case, "the refused race")
        return accepted, statuses

    def _race_verdict(self, case: _Case, run: _RaceRun, accepted: list, statuses: str):
        """Confirmed when an accepted burst settled more than the sequential control allowed."""
        excess = _race_excess(run, self._entries(run.race_eff))
        evidence = _race_evidence(run, case.reads, len(case.prereqs), statuses) + run.sync_note
        if excess and accepted:
            copies = run.copies
            res = self._result(
                "confirmed", case,
                f"Settlement race confirmed: {copies} concurrent settlements of one filled basket were "
                f"accepted {len(accepted)} time(s) and the read-back shows more settled than one "
                f"basket allows: {excess}." + self._residue_text(case),
                confidence=0.85, evidence=evidence,
                impact_hits=len(accepted), impact_trials=copies,
                impact_unit="concurrent settlements accepted")
            return res.with_artifacts(attack=accepted[0], baseline=run.first,
                                      controls=[o for o in (run.second, *run.outs[1:]) if o is not None][:3]), ""
        return None, (f"held: {run.copies} concurrent settlements of one filled basket ({statuses}) "
                      f"settled no more than the sequential control allowed"
                      + (f" ({run.sync_note.strip().rstrip('.')})" if run.sync_note else ""))

    async def _race_sends(self, case: _Case, method: str, url: str, body, copies: int):
        """(outcomes, evidence note) of the race's concurrent settlements. Under
        transport.burst_sync gather (the default) each copy is one execute(),
        released together on an Event; last_byte / single_packet send them as one
        TargetTransport.execute_burst and the note names the mode and its spread."""
        from harness import transport_burst
        sync = transport_burst.mode_for(self.run_context)
        if sync == transport_burst.GATHER:
            release = asyncio.Event()

            async def one():
                await release.wait()
                return await self._send(case, method, url, body)

            tasks = [asyncio.ensure_future(one()) for _ in range(copies)]
            await asyncio.sleep(0)
            release.set()
            return [o if not isinstance(o, BaseException) else None
                    for o in await asyncio.gather(*tasks, return_exceptions=True)], ""
        from harness.run_context import TypedRequest
        burst = await self.run_context.executor().execute_burst(
            [TypedRequest(method, url, headers=dict(case.headers), body=body) for _ in range(copies)],
            capability=self.name, session_ref=case.actor.session_id, case_ref=case.case_ref,
            sync=sync)
        case.sent.extend(o for o in burst if getattr(o, "executed", False))
        d = burst.dispatch
        spread = d.get("spread_ms")
        note = (f" The concurrent settlements were sent with burst_sync {d.get('mode')}"
                + (f" (single_packet fell back: {d['fallback']})" if d.get("fallback") else "")
                + (f", release spread {spread:.3f} ms (first to last final-byte write; responses "
                   f"at {d.get('complete_ms')} ms after release)." if spread is not None
                   else ", but no copy was released."))
        return list(burst), note

    def _pick_variants(self, tampers: list[_Tamper]) -> list[_Tamper]:
        """R11-7c: one variant per value family first (amount, quantity, delivery, in
        that order: a delivery tamper is most often refused), then the rest; at most
        `max_variants`. The ceiling bounds it again before each flow."""
        rank = {"amount": 0, "quantity": 1, "delivery": 2, "payment": 3, "coupon": 4}
        ordered = sorted(tampers, key=lambda t: rank.get(t.family, 9))
        seen, first, rest = set(), [], []
        for t in ordered:
            (rest if t.family in seen else first).append(t)
            seen.add(t.family)
        return (first + rest)[:self.max_variants]

    def _left_orders(self, case: _Case, label: str, eff: _Effect | None) -> None:
        new = [f"{_path(u)} (+1 entry{'' if a is None else f', {p}={a}'})" for u, a, p in (eff.new if eff else [])]
        moved = [f"{k.split(' ', 1)[0] and _path(k.split(' ', 1)[0])} {k.split(' ', 1)[1]} {v:+}"
                 for k, v in (eff.deltas.items() if eff else [])]
        what = "; ".join(new + moved + list(eff.elevated if eff else [])) or "no read-back showed its trace"
        case.left.append(f"{label} settlement {case.exchange.method.upper()} "
                         f"{_path(case.exchange.url)} placed by the run-owned identity "
                         f"{case.actor.name or case.actor.principal_id} ({what}); no DELETE is "
                         f"sent (owner policy), so it stays")

    async def _amount_flows(self, case: _Case, tampers: list[_Tamper], flow_writes: int):
        if self._headroom(case) < 2 * flow_writes:
            return self._skip(case.finding.vulnerability_class,
                              f"the business_flow ceiling does not pay for an untampered control flow "
                              f"and one tampered flow ({2 * flow_writes} writes)",
                              self._ceiling(case, 2 * flow_writes, None))
        before = await self._snapshot(case, case.reads)
        if all(v is None for v in before.values()):
            return self._result("inconclusive", case, "business_flow incomplete: no read-back answered "
                                                      "before the flow; nothing was written")
        control, why = await self._flow(case, None)
        mid = await self._snapshot(case, case.reads)
        ctl_eff = _effect(before, mid)
        if control is not None and _ok(control):
            self._left_orders(case, "the untampered control", ctl_eff)
        if control is None or not _ok(control):
            return self._result("inconclusive", case,
                                f"business_flow not decided: the untampered control flow did not settle "
                                f"({why or 'HTTP ' + str(getattr(control, 'status', None))}), so a refused "
                                f"tamper would prove nothing" + self._residue_text(case))
        if not ctl_eff.traced or not (ctl_eff.amounts() or ctl_eff.deltas):
            return self._result("inconclusive", case,
                                "business_flow not decided: the untampered control settled (HTTP "
                                f"{control.status}) but no read-back showed what it settled, so a "
                                "tamper could not be compared" + self._residue_text(case))
        tried, hit, prev, left_full, stray = [], None, mid, False, False
        for tamper in tampers:
            # R11-7c: a refused settlement leaves its flow's cart items in the basket.
            # A further settlement-step variant settles that basket (no refill, so it
            # is no fuller than the control's); a cart-step variant would overfill it.
            reuse = left_full and tamper.step < 0
            if left_full and not reuse:
                case.notes.append(f"{tamper.describe()} not sent: a refused settlement left this "
                                  f"flow's cart items in place, so a refill would overfill the basket")
                break
            need = 1 if reuse else flow_writes
            if self._headroom(case) < need:
                case.notes.append(f"{tamper.describe()} not sent: the ceiling is spent")
                self._ceiling(case, need, "the remaining tamper variants")
                break
            outcome, why = await self._flow(case, tamper, skip_prereqs=reuse)
            if reuse:
                case.notes.append(f"{tamper.describe()} settled the basket the refused flow left")
            after = await self._snapshot(case, case.reads)
            eff = _effect(prev, after)
            prev = after
            if outcome is not None and _ok(outcome):
                self._left_orders(case, f"the tampered ({tamper.describe()})", eff)
            verdict = self._compare(ctl_eff, eff)
            tried.append((tamper, outcome, why, eff, verdict))
            if verdict[0] == "strong" and outcome is not None and _ok(outcome):
                hit = tried[-1]
                break
            if outcome is not None and _ok(outcome):
                left_full = False
            elif outcome is not None and case.prereqs and (reuse or not why):
                left_full = True
            elif outcome is None and tamper.step > 0:
                stray = True        # the cart steps before the refused one went in
        if left_full:
            self._left_basket(case, "a refused tampered settlement")
        elif stray:
            self._left_basket(case, "a flow stopped at a refused tampered cart step")
        return self._amount_verdict(case, control, ctl_eff, tried, hit)

    def _left_basket(self, case: _Case, label: str) -> None:
        case.left.append(f"the cart items {label} did not consume stay in the basket of the run-owned "
                         f"identity {case.actor.name or case.actor.principal_id} "
                         f"({len(case.prereqs)} captured cart step(s)); emptying it needs a DELETE "
                         f"(owner policy), so they stay")

    @staticmethod
    def _compare(ctl: _Effect, eff: _Effect):
        """("strong", why) when the tampered flow settled for less than the control."""
        c_amounts, v_amounts = ctl.amounts(), eff.amounts()
        for key, v in v_amounts.items():
            if v is None:
                continue
            c = c_amounts.get(key)
            if v < 0:
                return "strong", f"{_path(key[0])} shows a new entry with {key[1]}={v} (negative)"
            if c is not None and v < c:
                return "strong", (f"{_path(key[0])} shows a new entry with {key[1]}={v}, the untampered "
                                  f"control's was {c}")
        for key, v in eff.deltas.items():
            c = ctl.deltas.get(key)
            url, path = key.split(" ", 1)
            if c is not None and c < 0 and v > c:
                return "strong", (f"{_path(url)} {path} moved by {v:+} where the control's moved by "
                                  f"{c:+} (less was charged)")
            if (c is None or c == 0) and v > 0:
                return "strong", f"{_path(url)} {path} rose by {v:+} (the settlement credited the account)"
        if not eff.traced:
            return "untraced", ""
        return "same", ""

    def _residue_text(self, case: _Case) -> str:
        return (" LEFT IN PLACE: " + " | ".join(case.left) + ".") if case.left else ""

    def _amount_verdict(self, case, control, ctl_eff, tried, hit) -> ValidationResult:
        sent = [f"control -> HTTP {control.status}"] + [
            f"{t.describe()} -> " + (f"HTTP {o.status}" if o is not None and o.status is not None
                                     else why or "not sent") for t, o, why, _e, _v in tried]
        evidence = (f"{case.exchange.method.upper()} {_path(case.exchange.url)} after "
                    f"{len(case.prereqs)} captured cart step(s); read back from "
                    f"{', '.join(_path(u) for u in case.reads)}: " + "; ".join(sent) + "."
                    + (" " + "; ".join(case.notes) if case.notes else ""))
        reads = [o for o in case.sent]
        art = dict(baseline=control, controls=[o for o in reads if o is not control][:3])
        if hit is not None:
            tamper, outcome, _why, _eff, (_s, how) = hit
            return self._result(
                "confirmed", case,
                f"Checkout tamper confirmed: the settlement accepted a client-chosen value "
                f"({tamper.describe()}, HTTP {outcome.status}) and the read-back shows it took effect: "
                f"{how}." + self._residue_text(case), confidence=0.9,
                evidence=evidence).with_artifacts(attack=outcome, **art)
        if not tried:
            return self._result("inconclusive", case, "business_flow incomplete: no tampered flow was "
                                                      "sent" + self._residue_text(case), evidence=evidence)
        accepted = [x for x in tried if x[1] is not None and _ok(x[1])]
        if accepted and all(x[4][0] == "untraced" for x in accepted):
            return self._result("inconclusive", case,
                                "business_flow not decided: a tampered settlement was accepted but no "
                                "read-back showed what it settled" + self._residue_text(case),
                                evidence=evidence).with_artifacts(attack=accepted[0][1], **art)
        held = ("every tampered step or settlement was refused" if not accepted else
                "the tampered flows settled for the same amount as the control (the server "
                "re-derives its own price)")
        return self._result("not_confirmed", case,
                            f"The settlement enforces its own amounts: {held}." + self._residue_text(case),
                            evidence=evidence).with_artifacts(
            attack=(accepted or tried)[0][1], **art)

    async def _payment_skip(self, case: _Case, payments, flow_writes: int) -> ValidationResult:
        """A settlement with its payment field dropped, then forged: confirmed when the
        read-back grants a standing (or an entry) with no debit."""
        path, original = payments[0]
        tampers = [_Tamper(-1, path, "payment", original, drop=True)]
        n = _number(original)
        tampers.append(_Tamper(-1, path, "payment", original,
                               _like(original, 987654321) if n is not None else "x" + secrets.token_hex(4)))
        if self._headroom(case) < flow_writes:
            return self._skip(case.finding.vulnerability_class,
                              f"the business_flow ceiling does not pay for one flow ({flow_writes} writes)",
                              self._ceiling(case, flow_writes, None))
        prev = await self._snapshot(case, case.reads)
        if all(v is None for v in prev.values()):
            return self._result("inconclusive", case, "business_flow incomplete: no read-back answered "
                                                      "before the flow; nothing was written")
        tried, hit, lead = [], None, None
        for tamper in tampers:
            if self._headroom(case) < flow_writes:
                case.notes.append(f"{tamper.describe()} not sent: the ceiling is spent")
                self._ceiling(case, flow_writes, "the remaining payment variants")
                break
            outcome, why = await self._flow(case, tamper)
            after = await self._snapshot(case, case.reads)
            eff = _effect(prev, after)
            prev = after
            tried.append((tamper, outcome, why, eff))
            if outcome is None or not _ok(outcome):
                continue
            self._left_orders(case, f"the unpaid ({tamper.describe()})", eff)
            charged = [k for k, v in eff.deltas.items() if v < 0]
            if eff.elevated and not charged:
                hit = tried[-1]
                case.left.append(f"the standing it granted ({'; '.join(eff.elevated[:2])}) is not undone")
                break
            if eff.new and not charged and lead is None:
                lead = tried[-1]
        sent = "; ".join(f"{t.describe()} -> " + (f"HTTP {o.status}" if o is not None and o.status is not None
                                                  else why or "not sent") for t, o, why, _e in tried)
        evidence = (f"{case.exchange.method.upper()} {_path(case.exchange.url)}; read back from "
                    f"{', '.join(_path(u) for u in case.reads)}: {sent}.")
        if hit is not None:
            tamper, outcome, _why, eff = hit
            return self._result(
                "confirmed", case,
                f"Payment skip confirmed: the settlement with {tamper.describe()} was accepted (HTTP "
                f"{outcome.status}) and the read-back shows a granted standing "
                f"({'; '.join(eff.elevated[:2])}) with no debit on any balance read."
                + self._residue_text(case), confidence=0.85,
                evidence=evidence).with_artifacts(attack=outcome, controls=case.sent[:3])
        if lead is not None:
            tamper, outcome, _why, eff = lead
            return self._result(
                "supported", case,
                f"LEAD: the settlement with {tamper.describe()} was accepted (HTTP {outcome.status}) and "
                f"added an entry with no debit on a balance read; the server may have charged a saved "
                f"instrument, so this is not confirmed." + self._residue_text(case),
                confidence=0.4, evidence=evidence).with_artifacts(attack=outcome)
        if tried and all(o is not None and _refused(o) for _t, o, _w, _e in tried):
            return self._result("not_confirmed", case, "The settlement requires its payment: every "
                                                       "dropped or forged payment was refused.",
                                evidence=evidence).with_artifacts(attack=tried[0][1])
        return self._result("inconclusive", case,
                            "business_flow not decided: no unpaid settlement both settled and showed a "
                            "standing or entry on a read-back" + self._residue_text(case),
                            evidence=evidence)

    # -- 2. coupon / voucher misuse -----------------------------------------------------------

    def _codes(self, case: _Case, original: str, *,
               confirming_only: bool = False) -> list[tuple[str, str, bool]]:
        """(label, code, may confirm) to try: a forged code of the captured code's
        shape, then an expired code and another identity's code when the run knows one
        (`confirming_only`: only codes that may confirm, the ones a settlement sends)."""
        alphabet = (string.digits if original.isdigit() else
                    string.ascii_uppercase + string.digits if original.isupper() or not original else
                    string.ascii_letters + string.digits)
        length = min(max(len(original), 8), 40)
        forged = "".join(secrets.choice(alphabet) for _ in range(length))
        out = [("a forged code", forged, True)]
        declared = self.coupons or {}
        expired = [str(c) for c in (declared.get("expired") or ())]
        others = {}
        for name, code in (declared.get("by_identity") or {}).items():
            if str(name) not in (case.actor.name, case.actor.principal_id, case.actor.session_id):
                others[str(code)] = True
        sigs = {_auth_signature(s.headers): s for s in self.run_context.sessions.identities()
                if s.principal_id != "anonymous"}
        mine = _auth_signature(case.actor.headers)
        for item in self._captured():
            loc = coupon_location(str(_get(item, "method") or ""), str(_get(item, "url") or ""),
                                  _get(item, "request_body") or "")
            if loc is None or _origin(str(_get(item, "url") or "")) != _origin(case.exchange.url):
                continue
            status = _get(item, "response_status")
            code, sig = loc[2], _auth_signature(_get(item, "request_headers") or {})
            if status is not None and 400 <= int(status) < 500 and \
                    re.search(r"expir", str(_get(item, "response_body") or ""), re.I):
                expired.append(code)
            elif status is not None and 200 <= int(status) < 300 and sig and sig != mine and sig in sigs:
                others.setdefault(code, False)
        for code in list(dict.fromkeys(expired))[:1]:
            if code != original:
                out.append(("an expired code", code, True))
        for code, declared_own in list(others.items())[:1]:
            # Another identity's code is an object it owns: not sent past the cap.
            if code == original or (confirming_only and not declared_own):
                continue
            if case.objects is None or case.objects.admit(f"coupon:{code}"):
                out.append(("another identity's code", code, declared_own))
        return out

    def _wants_coupon_state(self, url, doc) -> bool:
        state = _read_state(doc)
        return bool(state and (state.codes or state.discounts or state.scalars
                               or _CART_PATH.search(_path(url))))

    def _apply(self, case: _Case, loc, code):
        """(method, url, body) of the coupon write carrying `code`."""
        method, url = case.exchange.method.upper(), case.exchange.url
        if loc[0] == "path":
            p = urlsplit(url)
            segs = p.path.split("/")
            segs[loc[1]] = quote(str(code), safe="")
            return method, urlunsplit((p.scheme, p.netloc, "/".join(segs), p.query, "")), \
                case.exchange.request_body or None
        return method, url, _encode(_with(case.fields, loc[1], code), case.body_kind)

    async def _coupon(self, case: _Case) -> ValidationResult:
        loc = coupon_location(case.exchange.method, case.exchange.url, case.exchange.request_body or "")
        if _SETTLE_PATH.search(_path(case.exchange.url)) and loc[0] == "body":
            return await self._coupon_at_settlement(case, loc)
        case.reads = self._plan_reads(case, self._wants_coupon_state)
        if not case.reads:
            return self._skip(case.finding.vulnerability_class,
                              "no read-back of the basket or order the coupon applies to was captured "
                              "for this identity or declared, so a discount could not be read back")
        codes = self._codes(case, loc[2])
        per = 2 if loc[0] == "body" else 1
        if self._headroom(case) < per:
            return self._skip(case.finding.vulnerability_class,
                              f"the business_flow ceiling does not pay for one coupon write and its "
                              f"removal ({per} writes)", self._ceiling(case, per, None))
        tried, hit, lead = [], None, None
        for label, code, may_confirm in codes:
            if self._headroom(case) < per:
                case.notes.append(f"{label} not sent: the ceiling is spent")
                self._ceiling(case, per, "the remaining coupon codes")
                break
            base = await self._snapshot(case, case.reads)
            if all(v is None for v in base.values()):
                return self._result("inconclusive", case, "business_flow incomplete: no read-back "
                                                          "answered; nothing more was written")
            method, url, body = self._apply(case, loc, code)
            outcome = await self._send(case, method, url, body)
            after = await self._snapshot(case, case.reads)
            how, weak = self._discount_shown(base, after, code, _doc(outcome))
            tried.append((label, outcome, how or weak))
            if _ok(outcome):
                await self._clear_coupon(case, loc, base, code, label)
            if how and _ok(outcome):
                if may_confirm:
                    hit = (label, outcome, how)
                    break
                lead = lead or (label, outcome, how + " (the code was seen used by another identity "
                                                      "in this run; whether codes are per-account is not "
                                                      "known, so this is a lead)")
            elif weak and _ok(outcome):
                lead = lead or (label, outcome, weak)
        sent = "; ".join(f"{label} -> " + (f"HTTP {o.status}" if o is not None and o.status is not None
                                           else getattr(o, "outcome", "not sent")) for label, o, _ in tried)
        evidence = (f"{case.exchange.method.upper()} {_path(case.exchange.url)}; read back from "
                    f"{', '.join(_path(u) for u in case.reads)}: {sent}."
                    + (" " + "; ".join(case.notes) if case.notes else ""))
        if hit is not None:
            label, outcome, how = hit
            return self._result("confirmed", case,
                                f"Coupon misuse confirmed: {label} was accepted (HTTP {outcome.status}) "
                                f"and the read-back shows the discount: {how}." + self._residue_text(case),
                                confidence=0.9, evidence=evidence).with_artifacts(
                attack=outcome, controls=[o for _l, o, _h in tried if o is not outcome][:3])
        if lead is not None:
            label, outcome, how = lead
            return self._result("supported", case, f"LEAD: {label} was accepted (HTTP {outcome.status}): "
                                                   f"{how}." + self._residue_text(case),
                                confidence=0.4, evidence=evidence).with_artifacts(attack=outcome)
        if tried and all(o is not None and getattr(o, "ok", False) and o.status is not None
                         for _l, o, _h in tried):
            return self._result("not_confirmed", case,
                                "The server enforces its codes: no forged, expired or foreign code earned "
                                "a discount on the read-back." + self._residue_text(case),
                                evidence=evidence).with_artifacts(attack=tried[0][1])
        return self._result("inconclusive", case, "business_flow incomplete: a coupon write got no "
                                                  "answer" + self._residue_text(case), evidence=evidence)

    @staticmethod
    def _discount_shown(base: dict, after: dict, code: str, answer):
        """(strong, weak) evidence that the applied code took effect on a read-back."""
        answer_discount = _discounts(_top(answer) if isinstance(_top(answer), dict) else answer) \
            if isinstance(answer, dict) else {}
        weak = ""
        for url, b in base.items():
            a = after.get(url)
            if a is None or b is None:
                continue
            for p, v in a.discounts.items():
                if v > b.discounts.get(p, 0):
                    return f"{_path(url)} shows {p}={v} (it read {b.discounts.get(p, 0)} before)", ""
            for p, v in a.scalars.items():
                if p in b.scalars and v < b.scalars[p] and _flat(p.rsplit(".", 1)[-1]) != "balance":
                    return f"{_path(url)} {p} fell from {b.scalars[p]} to {v}", ""
            stored = [p for p, v in a.codes.items() if str(v) == str(code)]
            if stored:
                if answer_discount:
                    p, v = next(iter(answer_discount.items()))
                    return (f"{_path(url)} stores the code ({stored[0]}) and the server answered "
                            f"{p}={v}"), ""
                weak = f"{_path(url)} stores the code ({stored[0]}) but no discount was read back"
        if answer_discount and not weak:
            p, v = next(iter(answer_discount.items()))
            weak = f"the answer reported {p}={v} but no read-back showed the discount"
        return "", weak

    async def _clear_coupon(self, case: _Case, loc, base: dict, code: str, label: str) -> None:
        """Take the applied code off again: re-send the write with the code emptied
        (a body field) or with the code the read-back held before (a path code).
        A code that cannot be cleared is named."""
        prior = next((str(v) for s in base.values() if s is not None for v in s.codes.values()), "")
        if loc[0] == "path" and not prior:
            case.left.append(f"{label} stays applied to {_path(case.exchange.url).rsplit('/', 2)[0]}: the "
                             f"code sits in the path and removing it needs a DELETE (owner policy)")
            return
        if self._headroom(case) < 1:
            case.left.append(f"{label} stays applied: the ceiling left no write to remove it")
            return
        undo_code = prior if loc[0] == "path" else (prior or "")
        method, url, body = self._apply(case, loc, undo_code)
        undo = await self._send(case, method, url, body, cleanup=True,
                                restore_ref=f"{case.case_ref}:business_flow_coupon")
        check = await self._snapshot(case, case.reads)
        still = [u for u, s in check.items() if s is not None and (
            any(str(v) == str(code) for v in s.codes.values())
            or any(v > ((base.get(u).discounts.get(p, 0)) if base.get(u) else 0) for p, v in s.discounts.items()))]
        if still or not _ok(undo):
            case.left.append(f"{label} stays applied ({', '.join(_path(u) for u in still) or 'the removal '}"
                             f"{'' if still else 'answered HTTP ' + str(getattr(undo, 'status', None))})")
        else:
            applied = case.sent[-2:] if len(case.sent) >= 2 else case.sent
            self._restored(applied, f"business_flow {label} removed and verified on the read-back")

    async def _coupon_at_settlement(self, case: _Case, loc) -> ValidationResult:
        """A code carried by the settlement itself: the control flow sends it emptied,
        each misuse flow a forged/expired/foreign code; confirmed when the misuse
        flow settles for less than the control."""
        case.prereqs = self._plan_prereqs(case)
        case.reads = self._plan_reads(case, self._wants_money)
        if not case.reads:
            return self._skip(case.finding.vulnerability_class,
                              "no read-back of the settled state was captured or declared")
        codes = self._codes(case, loc[2], confirming_only=True)
        tampers = [_Tamper(-1, loc[1], "coupon", loc[2], code) for _l, code, ok in codes if ok]
        cleared = _with(case.fields, loc[1], "")
        flow_writes = len(case.prereqs) + 1
        if self._headroom(case) < 2 * flow_writes:
            return self._skip(case.finding.vulnerability_class,
                              f"the business_flow ceiling does not pay for a control flow and one coupon "
                              f"flow ({2 * flow_writes} writes)", self._ceiling(case, 2 * flow_writes, None))
        saved, case.fields = case.fields, cleared
        try:
            return await self._amount_flows(case, tampers[:_MAX_AMOUNT_VARIANTS], flow_writes)
        finally:
            case.fields = saved

    # -- 3. 2FA disable without the step-up secret ----------------------------------------

    def _wants_mfa(self, url, doc) -> bool:
        state = _read_state(doc)
        return bool(_MFA_PATH.search(_path(url)) and state is not None and state.mfa is not None)

    def _mfa_reads(self, case: _Case) -> list[str]:
        origin = _origin(case.exchange.url)
        declared = [p if str(p).lower().startswith("http") else origin + str(p).split(None, 1)[-1]
                    for p in self.mfa_status_reads]
        saved, self.read_backs = self.read_backs, ()
        try:
            return list(dict.fromkeys(declared + self._plan_reads(case, self._wants_mfa)))[:2]
        finally:
            self.read_backs = saved

    async def _mfa_status(self, case: _Case):
        for url in case.reads:
            state = _read_state(_doc(await self._send(case, "GET", url)))
            if state is not None and state.mfa is not None:
                return state.mfa, url
        return None, ""

    def _enable_request(self, case: _Case):
        """The actor's own captured 2FA-enable write that succeeded, or None."""
        for item in reversed(self._captured()):
            method = str(_get(item, "method") or "").upper()
            url = str(_get(item, "url") or "")
            status = _get(item, "response_status")
            if (method in _WRITE_METHODS and self._mine(case, item) and _MFA_PATH.search(_path(url))
                    and _MFA_ON_PATH.search(_path(url)) and not _MFA_OFF_PATH.search(_path(url))
                    and status is not None and 200 <= int(status) < 300):
                return method, url, _get(item, "request_body") or None, _get(item, "request_headers") or {}
        return None

    async def _mfa(self, case: _Case) -> ValidationResult:
        case.reads = self._mfa_reads(case)
        who = case.actor.name or case.actor.principal_id
        if not case.reads:
            return self._skip(case.finding.vulnerability_class,
                              "no 2FA status read was captured for this identity or declared in "
                              "validators.business_flow.mfa_status_reads")
        steps = [p for p, _v in _leaves(case.fields) if _STEP_UP.match(_flat(p[-1]))]
        variants = [("the step-up field(s) " + ", ".join(".".join(map(str, p)) for p in steps) + " dropped",
                     self._without(case.fields, steps, drop=True)),
                    ("wrong step-up value(s)", self._without(case.fields, steps, drop=False))]
        if self._headroom(case) < 2:
            return self._skip(case.finding.vulnerability_class,
                              "the business_flow ceiling does not pay for a disable attempt and its "
                              "re-enable (2 writes)", self._ceiling(case, 2, None))
        status, read_url = await self._mfa_status(case)
        if status is not True:
            return self._result("inconclusive", case,
                                f"business_flow not decided: the status read does not show 2FA enabled on "
                                f"{who} ({'unreadable' if status is None else 'disabled'}); enabling it "
                                f"needs a secret, so nothing was written")
        tried, hit = [], None
        for label, fields in variants:
            if self._headroom(case) < 2:
                case.notes.append(f"{label} not sent: the ceiling keeps one write for the re-enable")
                self._ceiling(case, 2, "the remaining disable variants")
                break
            outcome = await self._send(case, case.exchange.method, case.exchange.url,
                                       _encode(fields, case.body_kind))
            now, _u = await self._mfa_status(case)
            tried.append((label, outcome, now))
            if now is False:
                hit = (label, outcome)
                break
        restore = ""
        if hit is not None:
            restore = await self._mfa_restore(case, who)
        sent = "; ".join(f"{label} -> " + (f"HTTP {o.status}" if o is not None and o.status is not None
                                           else getattr(o, "outcome", "not sent"))
                         + f", status read {'disabled' if now is False else 'enabled' if now else 'unreadable'}"
                         for label, o, now in tried)
        evidence = (f"{case.exchange.method.upper()} {_path(case.exchange.url)} as {who}; status read "
                    f"{_path(read_url)} showed 2FA enabled first: {sent}."
                    + (" " + "; ".join(case.notes) if case.notes else ""))
        if hit is not None:
            label, outcome = hit
            return self._result("confirmed", case,
                                f"2FA disabled without the step-up secret: the disable request with {label} "
                                f"was accepted (HTTP {outcome.status}) and the status read-back shows 2FA "
                                f"off for {who}. {restore}" + self._residue_text(case), confidence=0.9,
                                evidence=evidence).with_artifacts(attack=outcome)
        if tried and all(now is True for _l, _o, now in tried):
            return self._result("not_confirmed", case,
                                f"The 2FA disable requires its step-up secret: with it dropped or wrong, "
                                f"the status read-back still shows 2FA enabled for {who}.",
                                evidence=evidence).with_artifacts(attack=tried[0][1])
        return self._result("inconclusive", case, "business_flow incomplete: a disable attempt or its "
                                                  "status read got no answer", evidence=evidence)

    @staticmethod
    def _without(fields: dict, steps, *, drop: bool) -> dict:
        out = fields
        for p in steps:
            original = None
            cur = fields
            for k in p:
                cur = cur.get(k) if isinstance(cur, dict) else None
            original = cur
            wrong = ("".join(secrets.choice(string.digits) for _ in range(len(str(original))))
                     if str(original).isdigit() else "wrong-" + secrets.token_hex(4))
            out = _with(out, p, wrong, drop=drop)
        return out

    async def _mfa_restore(self, case: _Case, who: str) -> str:
        enable = self._enable_request(case)
        if enable is None:
            case.left.append(f"2FA LEFT DISABLED on the run-owned identity {who}: the run holds no captured "
                             f"enable request to turn it back on; re-enable it by hand")
            return ""
        if self._headroom(case) < 1:
            case.left.append(f"2FA LEFT DISABLED on {who}: the ceiling left no write for the re-enable")
            return ""
        method, url, body, hdrs = enable
        from harness.security import is_identity_credential_header
        headers = {k: v for k, v in hdrs.items()
                   if not is_identity_credential_header(k) and k.lower() not in {"host", "content-length"}}
        secret = self._totp_secret(case)
        fields, kind = _parse(body or "")
        code_paths = [p for p, v in _leaves(fields) if _OTP_FIELD.match(_flat(p[-1]))
                      and isinstance(v, (str, int)) and not isinstance(v, bool)
                      and re.fullmatch(r"\d{6,8}", str(v))]
        fresh = bool(secret and code_paths and kind)
        if fresh:
            try:
                # R11-7c: a fresh one-time code from the identity's declared secret,
                # computed just before the send. Neither is logged nor reported.
                for p in code_paths:
                    original = dict(_leaves(fields))[p]
                    code = totp_code(secret, digits=len(str(original)))
                    fields = _with(fields, p, _like(original, int(code)) if isinstance(original, int) else code)
                body = _encode(fields, kind)
            except (ValueError, TypeError):
                fresh = False
                case.notes.append("the declared TOTP secret is not valid base32, so no fresh code "
                                  "was computed")
        outcome = await self._send(case, method, url, body, headers, cleanup=True,
                                   restore_ref=f"{case.case_ref}:business_flow_mfa")
        now, _u = await self._mfa_status(case)
        how = ("replaying the run's captured enable request with a fresh one-time code from the "
               "identity's declared TOTP secret" if fresh else "replaying the run's captured enable request")
        if now is True:
            self._restored([o for o in case.sent], f"business_flow re-enabled 2FA on {who}, verified on "
                                                   f"the status read")
            case.sent = []
            return f"2FA was re-enabled by {how} and verified."
        if fresh:
            hint = ("the declared TOTP secret may not be this account's, or the setup needs a "
                    "server-issued value the capture no longer holds")
        elif code_paths:
            hint = ("it carries a one-time code; declare the identity's role.login.totp_secret so "
                    "the leg can compute a fresh one")
        else:
            hint = "it may need a fresh one-time code"
        case.left.append(f"2FA LEFT DISABLED on the run-owned identity {who}: {how} answered HTTP "
                         f"{getattr(outcome, 'status', None)} and the status still reads "
                         f"{'disabled' if now is False else 'unreadable'} ({hint}); re-enable it by hand")
        return ""

    @staticmethod
    def _totp_secret(case: _Case) -> str:
        """The TOTP secret the identity's declared login carries (role.login), or ""."""
        login = getattr(case.actor, "login", None) or {}
        for key in _TOTP_SECRET_KEYS:
            value = login.get(key) if isinstance(login, dict) else None
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ""
