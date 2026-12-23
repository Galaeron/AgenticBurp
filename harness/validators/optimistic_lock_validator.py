"""Unenforced optimistic locking: a write with a STALE version token is accepted
(lost update, CWE-362; internal row AV-BUSL-LOCK-01).

An API that offers optimistic concurrency hands the client a version with the read
(an `ETag` header, or a `version` / `lock_version` / `revision` / `_rev` / `updatedAt`
field) and expects it back on the write (`If-Match`, or the same field). A write that
carries a version the object has moved past must be refused (412 Precondition Failed,
409 Conflict, or a clear version-conflict error); otherwise two editors silently
overwrite each other.

Input, recognised conservatively (`version_shape`): a captured PUT or PATCH of one
object (the path ends in an id) whose request either carried `If-Match` (etag mode)
or whose JSON body holds a top-level version-like field (field mode). The leg's own
snapshot read must then show the token (the `ETag` header, or the same field with a
scalar value): the value the leg sends back is that read's value. Without a token on
the capture the readiness check marks the coverage cell not applicable
(`protocol_inapplicable`); a token missing from the live read, or one that does not
change on a write, is `skipped` as not applicable, never a negative.

Steps, all as the run identity that made the capture (a registered, non-anonymous
session with the capture's credentials), on one object, one attempt per object per run:

  snapshot   GET the object: the version V1 and the benign field's value S.
  positive   write the benign field := P carrying V1. Required: 2xx, the read shows P
             and a NEW version V2 (an unchanged token is not a concurrency token: the
             leg does not apply).
  attack     write the same field := A carrying the stale V1.
             confirmed  2xx and the read shows A: the lost update.
             held       412 or 409 (or a 4xx naming a version conflict) and the read
                        still shows P.
  no-token   only when the attack was held and the ceiling pays for it: write the field
             := N with the token REMOVED (no If-Match; the field left out of the body).
             2xx and the read shows N is a LEAD (the check is optional), not a
             confirmation, unless `validators.optimistic_lock.token_required_paths`
             declares the token required for the path, or (etag mode; owner answer
             2026-12-02, q23) the capture shows the same API (origin) answering
             428 Precondition Required to a token-less write elsewhere: a write with
             no If-Match there. That 428 is the API advertising the token, so the
             no-token acceptance confirms. The held control (the stale write
             refused) is required either way.
  restore    read the current version, write the benign field back to S with it, read
             again: the object must equal the snapshot (volatile keys such as the
             version and timestamps ignored). Sent whenever any write was sent; a
             failure is named `LEFT CHANGED` in the result and the run's change log.

The benign field is a top-level string field of the read that the captured write
also sends (or, with no captured body, any settable one): never an id, timestamp,
version, credential, authority-shaped or hiding/locking field. Every planned write
(positive, attack, no-token, restore) is preflighted through the safety gate before
the first is sent.

Gates: `validators.optimistic_lock.enabled` (false by default), `validators.active_enabled`,
`validators.allow_mutating_replay` and an explicit
`validators.mutating_ceiling_by_check.optimistic_lock` of at least 3 (positive, attack,
restore; 4 adds the no-token write). All sends go through the run's TargetTransport
(scope, gate, budget, pacing) as capability `optimistic_lock`.
"""
from __future__ import annotations

import json
import logging
import re
import secrets
from typing import Any
from urllib.parse import urlsplit

from harness import guardrails, scope_lock
from harness.control_outcome import CONTROL_HELD
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import Validator, ValidationResult
from .send_failures import attach_guardrail, ceiling_guardrail, refusal_guardrail
from .readiness import Refusal

log = logging.getLogger(__name__)

FINDING_CLASS = "lost_update"
CWE = "CWE-362"
CHECK_ID = "AV-BUSL-LOCK-01"
WRITES_CORE = 3          # positive, attack, restore
WRITES_WITH_NO_TOKEN = 4  # ... plus the write with the token removed
ETAG, FIELD = "etag", "field"
FINDING_CLASSES = frozenset({
    FINDING_CLASS, "lost update", "optimistic_lock_bypass", "optimistic lock bypass",
    "optimistic locking", "unenforced optimistic locking", "stale version write",
    "missing optimistic locking", "concurrent update overwrite",
})

# Top-level body keys that carry a version, normalized (lower case, alphanumerics only).
_VERSION_KEYS = frozenset({"version", "lockversion", "revision", "rev", "updatedat",
                           "rowversion", "objectversion"})
_DROP_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection",
                           "if-match", "if-none-match", "if-unmodified-since"})
_CONFLICT_STATUSES = frozenset({409, 412})
_CONFLICT_WORDS = re.compile(r"version|conflict|stale|precondition|etag|outdated|"
                             r"concurren|revision|modified by another|out of date", re.I)
# Names a benign edit prefers (descriptive text), tried first.
_BENIGN_PREFERRED = ("description", "notes", "note", "comment", "bio", "summary", "title",
                     "name", "label", "text", "content", "body", "subject", "nickname")


def _norm(key) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key or "").lower())


def _json_object(text):
    try:
        obj = json.loads(text) if isinstance(text, str) and text.strip() else None
    except (TypeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _header(headers, name: str) -> str:
    for k, v in (headers or {}).items():
        if (k or "").lower() == name:
            return str(v or "").strip()
    return ""


def version_key(body: dict | None) -> str:
    """The top-level version-like key of a JSON body with a scalar value, else ""."""
    for key, value in (body or {}).items():
        if _norm(key) in _VERSION_KEYS and isinstance(value, (str, int, float)) \
                and not isinstance(value, bool) and str(value) != "":
            return key
    return ""


def version_shape(exchange: HttpExchange) -> tuple[str, str]:
    """(mode, "") when the capture offers a version token, else ("", why not)."""
    from .sequence_validator import _names_an_item
    method = (exchange.method or "").upper()
    if method not in ("PUT", "PATCH"):
        return "", "optimistic locking is checked only on a captured PUT or PATCH"
    if not _names_an_item(exchange.url):
        return "", "the write does not name one object (its path does not end in an id)"
    body_text = exchange.request_body or ""
    body = _json_object(body_text)
    if body_text.strip() and body is None:
        return "", "the captured body is not a JSON object"
    if_match = _header(exchange.request_headers, "if-match")
    if if_match and if_match != "*":
        return ETAG, ""
    if version_key(body):
        return FIELD, ""
    return "", ("no version token: the capture carries no If-Match header and its body "
                "no version field (version, lock_version, revision, _rev, updatedAt)")


def advertised_by_428(run_context, exchange: HttpExchange) -> str:
    """'METHOD /path' of a captured write on the exchange's origin that carried no
    If-Match (nor If-Unmodified-Since) and was answered 428 Precondition Required, else "".
    The capture is the engagement's (`run_context.experiment_context["captured"]`);
    nothing is sent."""
    from harness.run_context import ScopePolicy
    origin = ScopePolicy.origin_of(exchange.url)
    context = getattr(run_context, "experiment_context", None)
    captured = (context.get("captured") if isinstance(context, dict) else None) or ()
    for item in list(captured)[:2000]:
        def get(key, _item=item):
            return _item.get(key) if isinstance(_item, dict) else getattr(_item, key, None)
        url, method = str(get("url") or ""), str(get("method") or "GET").upper()
        if method in ("GET", "HEAD", "OPTIONS") or get("response_status") != 428 \
                or ScopePolicy.origin_of(url) != origin:
            continue
        headers = get("request_headers") or {}
        if _header(headers, "if-match") or _header(headers, "if-unmodified-since"):
            continue
        return f"{method} {urlsplit(url).path or '/'}"
    return ""


def _token_required(path: str, declared) -> bool:
    from harness.engagement import template_object_ids
    templ = template_object_ids(path or "/")
    for item in declared or ():
        item = str(item or "").strip()
        if item and (item == path or item == templ or template_object_ids(item) == templ):
            return True
    return False


class OptimisticLockValidator(Validator):
    name = "optimistic_lock"
    mechanism_class = FINDING_CLASS
    finding_classes = set(FINDING_CLASSES)
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    @classmethod
    def readiness(cls, q):
        shape, why = version_shape(q.exchange)
        if not shape:
            # No version token on the capture: the check does not apply (not a negative).
            return Refusal("unsupported", "protocol_inapplicable", why)
        if not q.writes_allowed or cls.name not in (q.gate_config.mutating_ceiling_by_check or {}) or (
                q.run_context.gate.mutating_headroom(None, cls.name)[2] < WRITES_CORE):
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"the positive control, the stale write and the restore need "
                           f"allow_mutating_replay and an explicit mutating_ceiling_by_check."
                           f"optimistic_lock >= {WRITES_CORE}")
        q.mechanism = "optimistic_lock.stale_" + shape
        return None

    def __init__(self, *, allowed_hosts: list[str] | None = None, run_context=None,
                 token_required_paths=()):
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context
        self.token_required_paths = tuple(token_required_paths or ())
        # (run id, origin, object path) attempted: shared by the per-dispatch copies.
        self._attempted: set[tuple] = set()

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and bool(version_shape(exchange)[0])

    def claims_class(self, finding: Finding, exchange: Any = None) -> bool:
        return Validator.applies(self, finding, exchange)

    # -- results -------------------------------------------------------------------
    def _result(self, status, summary, evidence="", *, raw=None, confidence=0.0,
                control="", limitation="", manual="", guardrail=None):
        raw = {"cwe": CWE, "check": CHECK_ID, **(raw or {})}
        res = ValidationResult(
            self.name, status, FINDING_CLASS, confidence=confidence,
            summary=summary, evidence=evidence,
            raw_output=json.dumps(raw, sort_keys=True, default=str), control_outcome=control,
            manual_verification=manual, guardrail=guardrail,
            limitation=limitation or ("" if status in ("confirmed", "not_confirmed")
                                      else summary[:400]))
        if status == "confirmed":
            res.mechanism_classes = (FINDING_CLASS,)
        return res

    def _skip(self, why, raw=None, guardrail=None):
        if isinstance(guardrail, guardrails.Guardrail):
            guardrail = guardrail.to_dict()
        return self._result("skipped", f"optimistic_lock: {why}", raw=raw, guardrail=guardrail)

    # -- dispatch ------------------------------------------------------------------
    def _refusal(self, exchange: HttpExchange):
        """(mode, actor) or a skip result. Sends nothing."""
        run = self.run_context
        mode, why = version_shape(exchange)
        if not mode:
            return self._skip(f"not applicable: {why}; nothing was sent",
                              {"applicable": False})
        if run is None:
            return self._skip("it needs the run's transport and registered sessions; "
                              "nothing was sent")
        gate = run.gate.config
        if not gate.active_enabled:
            return self._skip("it needs validators.active_enabled; nothing was sent",
                              guardrail=guardrails.make("active_disabled"))
        if not gate.allow_mutating_replay:
            return self._skip("the controls and the stale write are state changes; it needs "
                              "validators.allow_mutating_replay. Nothing was sent",
                              guardrail=guardrails.make("mutating_replay_off"))
        ceiling = run.gate.mutating_headroom(None, self.name)[2]
        if self.name not in (gate.mutating_ceiling_by_check or {}) or ceiling < WRITES_CORE:
            return self._skip(f"the positive control, the stale write and the restore need an "
                              f"explicit validators.mutating_ceiling_by_check.{self.name} >= "
                              f"{WRITES_CORE} ({WRITES_WITH_NO_TOKEN} adds the no-token write; "
                              f"ceiling is {ceiling}). Nothing was sent",
                              guardrail=ceiling_guardrail(run.gate, None, self.name, WRITES_CORE))
        if not run.scope.in_scope(exchange.url) or (
                self.allowed_hosts and not scope_lock.host_in_scope(exchange.url,
                                                                    self.allowed_hosts)):
            return self._skip("the target is out of scope; nothing was sent", guardrail=guardrails.make("scope"))
        from .cross_identity_validator import _auth_signature
        signature = _auth_signature(exchange.request_headers)
        actor = next((s for s in run.sessions.identities()
                      if s.principal_id != "anonymous" and s.health != "expired"
                      and _auth_signature(s.headers) == signature), None) if signature else None
        if actor is None:
            return self._skip("the capture's credentials belong to no identity the run "
                              "registered, so the writes would not act on a run-owned object; "
                              "nothing was sent")
        return mode, actor

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        got = self._refusal(exchange)
        if isinstance(got, ValidationResult):
            return got
        mode, actor = got
        from harness.run_context import ScopePolicy
        from .cross_identity_validator import _object_lock
        path = urlsplit(exchange.url).path or "/"
        key = (getattr(self.run_context, "run_id", ""), ScopePolicy.origin_of(exchange.url), path)
        if key in self._attempted:
            return self._skip(f"{path} was already checked in this run (one attempt per "
                              f"object); nothing was sent")
        self._attempted.add(key)
        async with _object_lock(exchange.url):
            return await _Attempt(self, exchange, mode, actor).run()


class _Attempt:
    """One object's snapshot, positive control, stale write, optional no-token write
    and restore."""

    def __init__(self, leg: OptimisticLockValidator, exchange: HttpExchange, mode: str, actor):
        from harness.security import is_identity_credential_header
        self.leg, self.exchange, self.mode, self.actor = leg, exchange, mode, actor
        self.method = (exchange.method or "PUT").upper()
        self.url = exchange.url
        self.path = urlsplit(exchange.url).path or "/"
        self.where = f"{self.method} {self.path}"
        self.case_ref = f"{leg.name}:{secrets.token_hex(4)}"
        self.headers = {k: v for k, v in (exchange.request_headers or {}).items()
                        if not is_identity_credential_header(k)
                        and k.lower() not in _DROP_HEADERS}
        if not any(k.lower() == "content-type" for k in self.headers):
            self.headers["Content-Type"] = "application/json"
        self.read_headers = {k: v for k, v in self.headers.items()
                             if k.lower() != "content-type"}
        self.captured_body = _json_object(exchange.request_body) or {}
        self.vkey = version_key(self.captured_body) if mode == FIELD else ""
        self.writes: list = []         # executed write outcomes (for the change log)
        self.steps: dict = {}          # step -> {status, field value, token}
        self.left = ""
        self.snap_out = None

    # -- sends ---------------------------------------------------------------------
    async def _send(self, method, body=None, headers=None, *, cleanup=False, restore_ref=""):
        from harness.run_context import TypedRequest
        hdrs = dict(self.read_headers if method == "GET" else (headers or self.headers))
        outcome = await self.leg.run_context.executor().execute(
            TypedRequest(method, self.url, headers=hdrs, body=body, restore_ref=restore_ref),
            capability=self.leg.name, session_ref=self.actor.session_id,
            case_ref=self.case_ref, allow_cancelled_cleanup=cleanup)
        if method != "GET" and getattr(outcome, "executed", False):
            self.writes.append(outcome)
        return outcome

    async def _read(self, *, cleanup=False):
        """(outcome, object, token) of a GET of the object."""
        from harness.read_bodies import read_object
        outcome = await self._send("GET", cleanup=cleanup)
        if not outcome.ok or outcome.status is None or not 200 <= outcome.status < 300:
            return outcome, None, None
        obj = read_object(_json_object(outcome.body))
        if self.mode == ETAG:
            token = _header(outcome.headers, "etag") or None
        else:
            value = (obj or {}).get(self.vkey)
            token = value if isinstance(value, (str, int, float)) and \
                not isinstance(value, bool) else None
        return outcome, obj, token

    def _body(self, snapshot: dict, field: str, value, token) -> dict:
        """The write body: the captured body's keys at their snapshot values (else the
        read's settable fields), the benign field set, and the token in field mode
        (token None: the field is left out)."""
        from harness.read_bodies import settable_fields
        if self.captured_body:
            base = {k: snapshot.get(k, v) if not isinstance(snapshot.get(k), (dict, list))
                    else v for k, v in self.captured_body.items()}
        elif self.method == "PATCH":
            base = {}
        else:
            base = settable_fields(snapshot)
        base[field] = value
        if self.mode == FIELD:
            base.pop(self.vkey, None)
            if token is not None:
                base[self.vkey] = token
        return base

    def _write_headers(self, token) -> dict:
        hdrs = dict(self.headers)
        if self.mode == ETAG and token is not None:
            hdrs["If-Match"] = str(token)
        return hdrs

    async def _write(self, snapshot, field, value, token, *, cleanup=False, restore_ref=""):
        body = json.dumps(self._body(snapshot, field, value, token))
        return await self._send(self.method, body, self._write_headers(token), cleanup=cleanup,
                                restore_ref=restore_ref)

    def _benign_field(self, snapshot: dict) -> str:
        from harness.read_bodies import read_only_field
        from .sequence_validator import _AUTHORITY_RE, _HIDES_OBJECT
        pool = list(self.captured_body) if self.captured_body else list(snapshot)
        ok = [k for k in pool
              if isinstance(k, str) and isinstance(snapshot.get(k), str)
              and not read_only_field(k, snapshot.get(k)) and _norm(k) not in _VERSION_KEYS
              and not _AUTHORITY_RE.search(k) and not _HIDES_OBJECT.search(k)
              and len(snapshot[k]) <= 2000]
        ok.sort(key=lambda k: (_norm(k) not in _BENIGN_PREFERRED,
                               _BENIGN_PREFERRED.index(_norm(k)) if _norm(k) in _BENIGN_PREFERRED
                               else 0, k))
        return ok[0] if ok else ""

    def _preflight(self, snapshot, field, token) -> str:
        gate = self.leg.run_context.gate
        for value in ("p", "a", "n", snapshot.get(field)):
            body = json.dumps(self._body(snapshot, field, value, token))
            decision = gate.authorize(validator_name=self.leg.name, method=self.method,
                                      url=self.url, body=body)
            if not decision.allowed:
                self.refused_guardrail = refusal_guardrail(decision)   # G2a
                return decision.reason
        return ""

    # -- the attempt -----------------------------------------------------------------
    async def run(self) -> ValidationResult:
        leg = self.leg
        token_word = "ETag / If-Match" if self.mode == ETAG else f"body field {self.vkey!r}"
        raw: dict = {"endpoint": self.where, "mode": self.mode, "token": token_word}
        snap_out, snapshot, v1 = await self._read()
        self.snap_out = snap_out
        if snapshot is None:
            return leg._result("inconclusive", f"optimistic_lock not run at {self.where}: the "
                               f"object's read answered no JSON object "
                               f"(HTTP {snap_out.status}); nothing was written.", raw=raw,
                               control="not_run")
        if v1 is None:
            what = ("no ETag header" if self.mode == ETAG
                    else f"no scalar {self.vkey!r} field")
            return leg._skip(f"not applicable at {self.where}: the object's read carries {what}, "
                             f"so there is no version token to send stale; nothing was written",
                             raw | {"applicable": False})
        field = self._benign_field(snapshot)
        if not field:
            return leg._skip(f"no benign string field of {self.path} to edit (only ids, "
                             f"versions, timestamps, credentials or authority fields); nothing "
                             f"was written", raw)
        original = snapshot[field]
        headroom = leg.run_context.gate.mutating_headroom(self.case_ref, leg.name)[0]
        no_token_paid = headroom >= WRITES_WITH_NO_TOKEN
        refused = self._preflight(snapshot, field, v1)
        if refused:
            return leg._skip(f"write preflight refused at {self.where}: {refused}; nothing was "
                             f"written", raw, guardrail=getattr(self, "refused_guardrail", None))
        tag = secrets.token_hex(3)
        marks = {"positive": f"agb-ol-{tag}-p", "attack": f"agb-ol-{tag}-a",
                 "no_token": f"agb-ol-{tag}-n"}
        raw |= {"field": field, "markers": marks}
        try:
            verdict = await self._steps(snapshot, field, v1, marks, no_token_paid, raw)
        finally:
            restored = await self._restore(snapshot, field, original)
        raw |= {"steps": self.steps, "restored": restored,
                "left_changed": self.left or None}
        result = self._finish(verdict, restored, raw)
        if (self.steps.get("no_token") or {}).get("reason") == "ceiling below 4":   # G2a: a partial run
            attach_guardrail(result, ceiling_guardrail(leg.run_context.gate, self.case_ref, leg.name,
                                                       WRITES_WITH_NO_TOKEN), "the no-token write")
        return result

    async def _steps(self, snapshot, field, v1, marks, no_token_paid, raw):
        # 1. Positive control: the current version V1 is accepted and moves to V2.
        pos = await self._write(snapshot, field, marks["positive"], v1)
        _, after_pos, v2 = await self._read()
        self.steps["positive"] = {"status": pos.status, "stored": (after_pos or {}).get(field)
                                  == marks["positive"], "token_changed": v2 is not None and v2 != v1}
        if not pos.executed:
            return ("inconclusive", f"the positive-control write was not sent "
                    f"({pos.error or pos.outcome})", "not_run", None)
        if not (pos.status and 200 <= pos.status < 300) or not self.steps["positive"]["stored"]:
            return ("inconclusive", f"the positive control failed: the write with the current "
                    f"version answered HTTP {pos.status} and the read "
                    + ("shows the change" if self.steps["positive"]["stored"]
                       else "does not show the change") + ", so a refused stale write would "
                    "prove nothing", "control_failed", None)
        if v2 is None or v2 == v1:
            return ("not_applicable", "the version token did not change on a write "
                    f"({'no token on the read' if v2 is None else 'it stayed the same'}), so it "
                    "is not a concurrency token", "", None)
        # 2. Attack: the same field with the stale V1.
        att = await self._write(snapshot, field, marks["attack"], v1)
        att_read, after_att, v3 = await self._read()
        stored = (after_att or {}).get(field)
        self.steps["attack"] = {"status": att.status, "stored_value":
                                "attack" if stored == marks["attack"] else
                                "positive" if stored == marks["positive"] else "other"}
        if not att.executed:
            return ("inconclusive", f"the stale write was not sent ({att.error or att.outcome})",
                    "not_run", None)
        accepted = att.status is not None and 200 <= att.status < 300
        if accepted and stored == marks["attack"]:
            return ("confirmed", "", "", (att, att_read))
        conflict = att.status in _CONFLICT_STATUSES or (
            att.status is not None and 400 <= att.status < 500
            and bool(_CONFLICT_WORDS.search(att.body or "")))
        if not (conflict and stored == marks["positive"]):
            why = (f"the stale write answered HTTP {att.status} and the read shows "
                   + {"attack": "its value", "positive": "the positive control's value",
                      "other": "neither marker"}[self.steps["attack"]["stored_value"]])
            return ("inconclusive", why + " (not a clear version refusal)", "", (att, att_read))
        # 3. Held. The write with no token at all, when the ceiling pays for it.
        if not no_token_paid:
            self.steps["no_token"] = {"sent": False, "reason": "ceiling below 4"}
            return ("held", "", "", (att, att_read))
        bare = await self._write(snapshot, field, marks["no_token"], None)
        bare_read, after_bare, _ = await self._read()
        bare_stored = (after_bare or {}).get(field) == marks["no_token"]
        self.steps["no_token"] = {"sent": bool(bare.executed), "status": bare.status,
                                  "stored": bare_stored}
        if bare.executed and bare.status is not None and 200 <= bare.status < 300 and bare_stored:
            if _token_required(self.path, self.leg.token_required_paths):
                return ("confirmed_no_token", "", "", (bare, bare_read))
            advertised = advertised_by_428(self.leg.run_context, self.exchange) \
                if self.mode == ETAG else ""
            if advertised:
                raw["token_advertised_by_428"] = advertised
                return ("confirmed_no_token_428", advertised, "", (bare, bare_read))
            return ("lead", "", "", (att, att_read))
        return ("held", "", "", (att, att_read))

    async def _restore(self, snapshot, field, original) -> bool:
        """Write the benign field back to its snapshot value with the current version
        and verify the object equals the snapshot. True when nothing needed restoring."""
        from harness import run_changes
        from .cross_identity_validator import _stable
        if not self.writes:
            return True
        ok, detail = False, ""
        try:
            _, _, current = await self._read(cleanup=True)
            back = await self._write(snapshot, field, original, current, cleanup=True,
                                     restore_ref=f"{self.leg.name}: restore {self.path}")
            _, now, _ = await self._read(cleanup=True)
            ok = (back.executed and back.status is not None and 200 <= back.status < 300
                  and now is not None and _stable(now) == _stable(snapshot))
            self.steps["restore"] = {"status": back.status, "verified": ok}
            if not ok:
                detail = (f"the restore write answered HTTP {back.status}" if not
                          (back.status and 200 <= back.status < 300)
                          else "the object read after the restore differs from the snapshot")
        except Exception as e:  # boundary: the restore must never hide the verdict; reported as left changed
            detail = f"the restore raised {type(e).__name__}"
            self.steps["restore"] = {"status": None, "verified": False}
        if not ok:
            self.left = (f"LEFT CHANGED: field {field!r} of {self.path} (run identity "
                         f"{self.actor.name or self.actor.session_id}) may not be back at its "
                         f"snapshot value: {detail}")
        try:
            run_changes.mark_restore(
                self.leg.run_context, [o.artifact_id for o in self.writes], ok=ok,
                detail=(f"optimistic_lock restored {field!r} of {self.path} to its snapshot, "
                        f"verified equal" if ok else self.left))
        except Exception:  # boundary: handoff bookkeeping; never decides a result
            log.debug("optimistic_lock: mark_restore failed", exc_info=True)
        return ok

    # -- verdict ---------------------------------------------------------------------
    def _finish(self, verdict, restored, raw) -> ValidationResult:
        leg = self.leg
        kind, why, control, sends = verdict
        token = ("an If-Match header carrying the read's ETag" if self.mode == ETAG
                 else f"the body field {self.vkey!r} set to the read's value")
        tail = "" if restored else f" {self.left}."
        restore_note = ("Snapshot restored and verified equal." if restored
                        else self.left + ".")
        evidence = (f"Mode {self.mode}: each write carried {token}. Steps: "
                    + json.dumps(self.steps, sort_keys=True, default=str) + f". {restore_note}")
        limitation = "" if restored else self.left
        kw = dict(raw=raw, limitation=limitation)
        if kind == "not_applicable":
            res = leg._result("skipped", f"optimistic_lock: not applicable at {self.where}: "
                              f"{why}.{tail}", evidence, **(kw | {"raw": raw | {"applicable": False}}))
        elif kind == "confirmed":
            if self.mode == ETAG:
                head = (f"Lost update ({CWE}) confirmed at {self.where}: a write carrying the "
                        f"stale ETag in If-Match was accepted")
            else:
                head = (f"Lost update ({CWE}) confirmed at {self.where}: a write carrying the "
                        f"stale version field {self.vkey!r} was accepted")
            res = leg._result(
                "confirmed",
                head + f" after a newer write, and the read-back shows the stale write's value: "
                f"the optimistic lock is not enforced.{tail}", evidence, confidence=0.9, **kw)
        elif kind == "confirmed_no_token":
            res = leg._result(
                "confirmed",
                f"Lost update ({CWE}) confirmed at {self.where}: the version token is declared "
                f"required (validators.optimistic_lock.token_required_paths), the stale token "
                f"was refused, but a write with no token at all was accepted and stored.{tail}",
                evidence, confidence=0.8, **kw)
        elif kind == "confirmed_no_token_428":
            res = leg._result(
                "confirmed",
                f"Lost update ({CWE}) confirmed at {self.where}: the version token is declared "
                f"required by the API itself (the capture shows it answering 428 Precondition "
                f"Required to a token-less {why}), the stale token was refused, but a write "
                f"with no token at all was accepted and stored.{tail}",
                evidence, confidence=0.8, **kw)
        elif kind == "held":
            res = leg._result(
                "not_confirmed",
                f"Optimistic lock enforced at {self.where}: the stale-version write was refused "
                f"(HTTP {self.steps['attack']['status']}) and the read still shows the positive "
                f"control's value"
                + ("" if self.steps.get("no_token", {}).get("sent") else
                   "; the write with no token was not tried (ceiling below 4)")
                + f".{tail}", evidence, control=CONTROL_HELD, **kw)
        elif kind == "lead":
            res = leg._result(
                "not_confirmed",
                f"Lead, not confirmed: at {self.where} the stale-version write was refused "
                f"(HTTP {self.steps['attack']['status']}), but a write with the version token "
                f"removed was accepted and stored, so the check is optional; a client that "
                f"omits the token overwrites concurrent edits.{tail}", evidence,
                raw=raw | {"lead": True}, limitation=limitation or
                "the token is optional; not declared required",
                manual=("Confirm with the API owner whether the version token is mandatory; "
                        "if so, declare the path in validators.optimistic_lock."
                        "token_required_paths."))
        else:
            res = leg._result("inconclusive", f"optimistic_lock inconclusive at {self.where}: "
                              f"{why}.{tail}", evidence, control=control, **kw)
        if sends:
            res.with_artifacts(baseline=self.snap_out, attack=sends[0], controls=(sends[1],))
        return res
