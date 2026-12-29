"""
Stateful sequence leg -- Phase 3 (the missing confirmation SHAPE).

Every existing leg confirms by replaying ~one request and diffing the response.
That shape structurally cannot catch a bug whose effect shows up on a LATER,
DIFFERENT request: mass-assignment where a privileged field is silently accepted
(not echoed in the write's own response), self-assignment escalation, or a value
stored now and read back with new authority. The single-shot mass-assignment
probe in api_security even documents its own blind spot -- "a field silently
accepted but not echoed back would not be caught."

This leg is the A->verify-B differential that closes it:
  1. BASELINE read  -- GET the resource, record whether the privileged fields are set.
  2. MUTATE (A)     -- send the write with canonical privileged fields injected.
  3. VERIFY read (B)-- GET the resource AGAIN; if a privileged field is now set that
                       was not set in the baseline, the write both took AND persisted,
                       proven by an INDEPENDENT read -- not the mutation's own echo.

Session-13 generalisation (why it missed on a real target): the original leg only
injected a fixed set of privilege field NAMES and only looked for them at the TOP
LEVEL of the re-read response. Real APIs (a) name the field something outside that
list and (b) nest the object under a wrapper key (`{"user": {...}}`). So this
version also (a) derives AUTHORITY-named candidate fields from the resource's own
baseline schema and (b) detects a flipped field at ANY depth of the re-read
(recursive walk). Precision is preserved: schema-derived candidates are limited to
authority-named fields, and confirmation still requires an independent-read flip
against a baseline that did NOT have it -- the allowlisted control stays silent.

One mutating write (all candidate fields injected at once), bracketed by two
GETs, so it respects max_mutating_requests_per_finding. Scope-gated; the mutating
send is routed through the safety gate (needs validators.allow_mutating_replay).
"""
from __future__ import annotations
from harness import guardrails, scope_lock

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, parse_qsl

import httpx

from harness import global_throttle
from harness.control_outcome import CONTROL_HELD
from harness.intermediary_block import throttled
from harness.models import Finding, HttpExchange, request_body_is_placeholder
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .routing import LabelRule
from .base import Validator, ValidationResult
from . import effects as fx
from . import body_encoding, encoding_parity
from .send_failures import ceiling_guardrail, refusal_guardrail
from harness.validators.sqlmap import _looks_like_json, _content_type_of

# Canonical privilege/authority fields to inject. value = the privileged value.
_PRIV_FIELDS = {
    "role": "admin", "roles": "admin", "account_type": "admin", "privilege": "admin",
    "is_admin": True, "isAdmin": True, "admin": True, "is_staff": True, "isStaff": True,
    "is_superuser": True, "superuser": True, "verified": True, "isVerified": True,
    "email_verified": True, "approved": True,
}

# A field NAME is "authority-shaped" if it looks like it governs privilege, role,
# ownership, tenancy, plan/tier, or account status -- the class of field a client
# should not be able to set via mass-assignment. Used to derive extra candidate
# fields from the resource's OWN baseline schema (so a target that names its
# escalation field something outside _PRIV_FIELDS is still covered), kept narrow
# to preserve precision.
_AUTHORITY_RE = re.compile(
    r"admin|role|priv|superuser|super_user|staff|owner|tenant|verif|approv|"
    r"activ|enabl|premium|paid|vip|plan|tier|grade|level|access|perm|scope|"
    r"trust|confirm|elevat|is_|_admin|entitl|quota|credit|balance",
    re.I,
)


_HIDES_OBJECT = re.compile(r"delet|remov|ban|block|lock|disabl|suspend|archiv|hidden|expir", re.I)


def _is_priv(value, priv) -> bool:
    """Whether a response value counts as the privileged value we injected --
    tolerant of bool vs "true" string and case."""
    if value is None:
        return False
    if isinstance(priv, bool):
        return value is True or str(value).strip().lower() == "true"
    return str(value).strip().lower() == str(priv).strip().lower()


def _walk(obj):
    """Yield every (key, value) pair in a nested dict/list structure, so a field
    bound one level down (`{"user": {"role": "admin"}}`) is still found."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k, v
            if isinstance(v, (dict, list)):
                yield from _walk(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk(item)


def _lists_a_collection(doc) -> bool:
    """True when a GET answered with a listing envelope ({"data": [{...}, ...]}):
    the URL names a collection, so a POST to it creates rather than updates."""
    if not isinstance(doc, dict) or "id" in doc or any(isinstance(v, dict) for v in doc.values()):
        return False
    return any(str(k).lower() in _LISTING_KEYS and isinstance(v, list)
               and (not v or isinstance(v[0], dict)) for k, v in doc.items())


# An identifier as the last path segment: a number, a long hex string or a uuid.
_ITEM_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{4,})$")


def _names_an_item(url: str) -> bool:
    """True when the URL's last path segment is an object id (an update target),
    False for a collection (where a POST creates)."""
    segments = [s for s in urlsplit(url or "").path.split("/") if s]
    return bool(segments) and bool(_ITEM_SEGMENT.match(segments[-1]))


_LISTING_KEYS = frozenset({"data", "items", "results", "records", "rows", "entries", "list",
                           "content", "elements", "hits", "objects"})


def _present_privileged(obj, field, priv) -> bool:
    """True if `field` appears anywhere in the (possibly nested) response with the
    privileged value -- the recursive counterpart of a top-level `obj.get(field)`."""
    return any(k == field and _is_priv(v, priv) for k, v in _walk(obj))


@dataclass
class _ReadWrite:
    """One update built from the object's read: its bodies, sends and restore state."""
    method: str
    url: str
    path: str
    gate: Any
    headers: dict
    read_headers: dict
    ceiling: int = 0
    snap_resp: Any = None
    fields: dict = field(default_factory=dict)
    original: dict = field(default_factory=dict)
    withheld: list = field(default_factory=list)
    cands: dict = field(default_factory=dict)
    attack_body: dict = field(default_factory=dict)
    restore_body: dict = field(default_factory=dict)
    wrote: Any = None
    after_resp: Any = None
    after_doc: Any = None
    alt: Any = None            # the encoding-parity retry, when it ran
    restored: Any = None
    check_doc: Any = None
    attempted: bool = False
    failure: str = ""
    held: Any = None           # the guardrail that refused the write
    cancelled: bool = False


def _undone(wrote, restored) -> bool:
    """The write-back was accepted, or there was nothing to undo: the target refused the write.
    The caller also needs a fresh read that equals the snapshot."""
    def accepted(answer) -> bool:
        return answer is not None and 200 <= answer.status_code < 300
    return accepted(restored) or (wrote is not None and wrote.status_code >= 400)


class SequenceValidator(Validator):
    name = "sequence"
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("mass", "assignment", "privilege"),
                                  exact=frozenset({"api_security", "api security"}))
    finding_classes = {"mass_assignment", "mass assignment", "privilege_escalation",
                       "privilege escalation", "api_security", "api security",
                       "broken_access_control"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 encoding_parity: bool = False):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        # validators.encoding_parity.enabled: retry a refused read-built write as form/multipart.
        self.encoding_parity = encoding_parity is True

    def _json_object(self, body: str):
        try:
            obj = json.loads(body)
        except (ValueError, TypeError):
            return None
        return obj if isinstance(obj, dict) else None

    def _form_object(self, body: str):
        """Parse a urlencoded form body into a flat {name: value} dict, or None if
        it doesn't look like one (no '=' pairs)."""
        body = body or ""
        if "=" not in body or (body.lstrip().startswith(("{", "["))):
            return None
        pairs = parse_qsl(body, keep_blank_values=True)
        return dict(pairs) if pairs else None

    def _parse_body(self, exchange: HttpExchange):
        """(kind, dict) for the request body: 'json' for a JSON object, 'form' for
        urlencoded. None when neither -- mass-assignment needs settable fields."""
        body = exchange.request_body or ""
        if _looks_like_json(body, _content_type_of(exchange)):
            obj = self._json_object(body)
            if obj is not None:
                return "json", obj
        form = self._form_object(body)
        if form is not None:
            return "form", form
        return None, None

    def _encode(self, kind: str, fields: dict) -> str:
        return body_encoding.encode(fields, kind).body

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        if not super().applies(finding, exchange):
            return False
        if (exchange.method or "").upper() not in ("POST", "PUT", "PATCH"):
            return False
        if needs_read_body(exchange):
            return True
        kind, _ = self._parse_body(exchange)
        return kind is not None

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        if isinstance(guardrail, guardrails.Guardrail):
            guardrail = guardrail.to_dict()
        return ValidationResult(self.name, "skipped", "mass_assignment", summary=why, guardrail=guardrail)

    def _not_confirmed(self, why: str, control_outcome: str = "") -> ValidationResult:
        # control_outcome stays "" (unknown) unless the caller observed the
        # defence hold against a reference read (see validate_from_read).
        return ValidationResult(self.name, "not_confirmed", "mass_assignment",
                                confidence=0.0, summary=why,
                                control_outcome=control_outcome)

    async def _get_json(self, client, url, headers):
        await global_throttle.acquire(self.run_context)
        resp = await client.request("GET", url, headers=headers or None)
        try:
            return resp.status_code, json.loads(resp.text or "")
        except (ValueError, TypeError):
            return resp.status_code, None

    def _schema_candidates(self, baseline: dict, base_body: dict) -> dict:
        """Authority-named fields present in the resource's baseline that the
        request did not itself set -- injectable escalation candidates beyond the
        canonical list. A boolean field currently not-True -> try True; a string
        field not already 'admin' -> try 'admin'. Numbers are skipped (a bigger
        number is not unambiguously 'more privileged')."""
        out: dict = {}
        for k, v in _walk(baseline):
            if k in _PRIV_FIELDS or k in base_body or not isinstance(k, str):
                continue
            if not _AUTHORITY_RE.search(k):
                continue
            if isinstance(v, bool):
                if v is not True:
                    out[k] = True
            elif isinstance(v, str):
                if not _is_priv(v, "admin"):
                    out[k] = "admin"
        return out

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope", guardrails.make("scope"))
        method = (exchange.method or "").upper()
        if needs_read_body(exchange):
            return await self.validate_from_read(exchange, finding.finding_id or "")
        if request_body_is_placeholder(exchange):
            # The crawler's guessed body names no field of the endpoint; a
            # create (POST) has no object to read a body from or restore.
            return self._skip("the request body is a harness-guessed placeholder, not the "
                              "endpoint's parameters, and a create has no object to build a body "
                              "from; nothing was written")
        kind, base_body = self._parse_body(exchange)
        case_ref = finding.finding_id or ""
        if base_body is None:
            return self._skip("request body is not a JSON object or urlencoded form")
        # Fields not already privileged in the ORIGINAL request body.
        candidates = {f: v for f, v in _PRIV_FIELDS.items() if not _is_priv(base_body.get(f), v)}

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}
        headers.setdefault("Content-Type",
                           "application/json" if kind == "json" else "application/x-www-form-urlencoded")
        try:
            async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context, case_ref=case_ref, timeout=self.timeout,
                                        follow_redirects=False, verify=False) as client:
                # 1. baseline read
                b_status, baseline = await self._get_json(client, exchange.url, headers)
                if not 200 <= (b_status or 0) < 300:
                    baseline = None   # an error document ({"error": ...}) is not the resource
                if not isinstance(baseline, dict):
                    if method == "POST" and not _names_an_item(exchange.url):
                        # The GET already carried the capture's own session: a create
                        # (often an anonymous signup) whose collection that session may
                        # not list. There is no object to diff before the write exists.
                        return self._skip(
                            f"POST to a collection is a create the capture's own session cannot "
                            f"read back (GET {urlsplit(exchange.url).path} -> {b_status}): handed to "
                            f"write_integrity (mass_assignment_create, restored by DELETE) and "
                            f"api_security's create check; nothing was written")
                    return self._skip(f"resource not readable as a JSON object for a "
                                      f"differential (GET -> {b_status})")
                if method == "POST" and _lists_a_collection(baseline):
                    # A POST to a collection CREATES an object this leg could never
                    # delete again. write_integrity's mass_assignment_create runs it
                    # with a plain-create control, a read-back and a verified DELETE.
                    return self._skip("POST to a collection is a create: handed to write_integrity "
                                      "(mass_assignment_create, restored by DELETE); nothing was written")
                # Broaden with authority-named fields the resource itself exposes but
                # the request didn't set (covers escalation fields outside the canonical
                # list, e.g. a target-specific `is_premium`/`plan`/`org_owner`).
                candidates.update(self._schema_candidates(baseline, base_body))
                # keep only fields NOT already privileged on the resource (recursive).
                cands = {f: v for f, v in candidates.items()
                         if not _present_privileged(baseline, f, v)}
                if not cands:
                    return self._skip("no non-privileged candidate field to flip "
                                      "(request/resource already carry the privileged fields)")
                # The snapshot restore that undoes the write, and lets encoding parity retry it.
                plan, no_restore = self._captured_restore(method, exchange.url, kind, baseline, cands, case_ref)
                if plan is not None:
                    return await self._captured_with_restore(client, plan, method, exchange.url, kind,
                                                             headers, base_body, cands, baseline)
                # 2. mutate (A): inject all candidate privileged fields in ONE write,
                #    encoded in the SAME format as the captured request (json or form).
                try:
                    await global_throttle.acquire(self.run_context)
                    wrote = await client.request(method, exchange.url, headers=headers,
                                                 content=self._encode(kind, {**base_body, **cands}))
                except SafetyGateBlocked as e:
                    return self._skip(f"mutating replay not authorized: {e.decision.reason}",
                                      refusal_guardrail(e.decision))
                # 3. verify read (B): independent GET -- did any field persist (at any depth)?
                v_status, after = await self._get_json(client, exchange.url, headers)
                if limited := throttled(wrote.status_code) or throttled(v_status):
                    return ValidationResult(self.name, "inconclusive", "mass_assignment", confidence=0.0,
                                            summary=f"mass-assignment write->re-read "
                                            f"not decided: {limited}")
                if not isinstance(after, dict):
                    return self._not_confirmed(f"verification read returned no JSON object "
                                               f"(GET -> {v_status})")
                flipped = [f for f, v in cands.items()
                           if _present_privileged(after, f, v) and not _present_privileged(baseline, f, v)]
        except httpx.HTTPError as e:
            return self._skip(f"request failed: {e.__class__.__name__}")

        if flipped:
            return ValidationResult(
                self.name, "confirmed", "mass_assignment", confidence=0.9,
                summary=f"Mass-assignment / privilege escalation confirmed: field(s) {flipped} "
                        f"became privileged after a write and PERSISTED across an independent re-read."
                        + self._left_changed(wrote, method, exchange.url, flipped, no_restore),
                evidence=f"Baseline GET showed {flipped} not privileged; after a {method} with those "
                         f"field(s) injected, a fresh GET shows them set (matched at any nesting depth). "
                         f"Proven by the write->re-read differential -- catching a silent accept the "
                         f"single-shot echo check misses.")
        return self._not_confirmed(
            "no injected privileged field persisted across the write->re-read differential")

    # -- a snapshot restore for the captured-body path (owner answer 2026-12-24, 12) --

    def _captured_restore(self, method: str, url: str, kind: str, baseline, cands: dict, case_ref: str = ""):
        """((snapshot fields, restorable candidates, snapshot object, restore body, ceiling),
        "") when the captured-body write can be undone: an update (PUT/PATCH), a read that
        yields a settable body faithful in the captured encoding, a ceiling for the write and
        its restore, and a restore body the gate preflight allows. Else (None, why): the write
        runs with no restore and no retry, and a confirmation says what it left changed."""
        from harness.read_bodies import body_from_read, read_object
        if method not in ("PUT", "PATCH"):
            return None, f"a {method} is not an update that can be written back"
        fields, why = body_from_read(baseline)
        why = why if fields is None else body_encoding.fidelity(fields, kind)
        if fields is None or why:
            return None, f"the object's read gives no body to write back ({why})"
        gate = self.run_context.gate
        ceiling = gate.mutating_headroom(case_ref or None, self.name)[0]
        if ceiling < 2:
            return None, (f"a restore is a second write and the limit is {ceiling} "
                          f"(validators.mutating_ceiling_by_check.sequence >= 2 allows it)")
        restore_body = self._encode(kind, fields)
        decision = gate.authorize(validator_name=self.name, method=method, url=url, body=restore_body)
        if not decision.allowed:
            return None, f"the restore was refused: {decision.reason}"
        rcands = {f: v for f, v in cands.items() if f in fields}
        return (fields, rcands, read_object(baseline), restore_body, ceiling), ""

    def _left_changed(self, wrote, method: str, url: str, flipped: list, why: str) -> str:
        """The confirmation's clause (and the change log's detail) for a write not undone."""
        from harness import run_changes
        from .base import artifact_id_of
        left = (f"LEFT CHANGED: {sorted(flipped)} on {method} {urlsplit(url).path} still hold the "
                f"privileged value; set them back by hand ({why}).")
        run_changes.note_object(self.run_context, [i for i in [artifact_id_of(wrote)] if i], detail=left)
        return " " + left

    async def _captured_with_restore(self, client, plan, method, url, kind, headers, base_body,
                                     cands, baseline) -> ValidationResult:
        """The captured-body differential, then (encoding parity on, and it was refused or
        flipped nothing) the encoding-parity retry with the restorable candidates, then the snapshot written back
        in the captured encoding and verified (its settable fields equal the snapshot and no
        injected field is left privileged)."""
        import asyncio
        from harness import run_changes
        from harness.engagement import normalize_path
        from .cross_identity_validator import _stable
        from harness.read_bodies import read_object, settable_fields
        fields, rcands, original, restore_body, ceiling = plan
        path = normalize_path(url)
        read_headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        gate = self.run_context.gate
        wrote = after = restored = check_doc = alt = held = v_status = None
        flipped, attempted, failure, cancelled = [], False, "", False

        def equal(doc) -> bool:
            obj = read_object(doc)
            return obj is not None and _stable(settable_fields(obj)) == _stable(fields)

        async def restore():
            nonlocal restored, check_doc
            await global_throttle.acquire(self.run_context)
            restored = await client.request(method, url, headers=headers, content=restore_body,
                                            restore_ref=f"sequence_restore:{path}")
            _, check_doc = await self._read(client, url, read_headers)

        try:
            attempted = True
            await global_throttle.acquire(self.run_context)
            wrote = await client.request(method, url, headers=headers,
                                         content=self._encode(kind, {**base_body, **cands}))
            v_status, after = await self._get_json(client, url, headers)
            flipped = [f for f, v in cands.items() if isinstance(after, dict)
                       and _present_privileged(after, f, v) and not _present_privileged(baseline, f, v)]
            if self.encoding_parity and rcands and not flipped:
                alt = await encoding_parity.retry_read_write(
                    self, client, method, url, headers, read_headers, fields, rcands, wrote, after,
                    original, ceiling, lambda d: self._flipped(d, rcands, original), equal,
                    lambda enc: "" if (dec := gate.authorize(validator_name=self.name, method=method,
                                                             url=url, body=enc.body)).allowed
                    else dec.reason, captured=kind)
        except SafetyGateBlocked as e:
            attempted = wrote is not None
            failure, held = f"write not authorized: {e.decision.reason}", e.decision
        except asyncio.CancelledError:
            cancelled = True
        except Exception as e:  # boundary: reported as the leg's failure after the restore
            failure = f"write raised {type(e).__name__}"
        finally:
            if attempted:
                task = asyncio.ensure_future(restore())
                try:
                    try:
                        await asyncio.shield(task)
                    except asyncio.CancelledError:
                        cancelled = True
                        await task
                except Exception as e:  # boundary: a failed restore is reported as RESTORE FAILED
                    failure += f"; restore raised {type(e).__name__}"
        restore_ok = (not attempted) or (
            _undone(wrote, restored) and equal(check_doc) and not self._flipped_in(check_doc, cands, baseline))
        evidence = (f"restore=snapshot of GET {path} written back as {kind}; "
                    f"restore={'sent' if restored is not None else 'not_sent'}; "
                    f"restore_status={getattr(restored, 'status_code', None)}; "
                    f"restore_succeeded={str(restore_ok).lower()}")
        if attempted:
            try:
                from .base import artifact_id_of
                run_changes.mark_restore(self.run_context, [i for i in [artifact_id_of(wrote)] if i],
                                         ok=restore_ok, detail=f"sequence restore "
                                         f"{'verified' if restore_ok else 'NOT verified'} on {path}")
            except Exception:  # boundary: handoff bookkeeping; the verdict is unchanged
                pass
        if alt is not None:
            evidence += alt.note()
        elif self.encoding_parity and not rcands and not flipped:
            evidence += "; encoding_parity=not tried (no injected field is one the snapshot restore writes back)"
        if not restore_ok:
            left = self._flipped_in(check_doc, cands, baseline) or list(cands)
            flipped = alt.hit[1] if alt is not None and alt.hit is not None else flipped
            return self._unrestored(method, path, left, flipped, failure, cancelled, evidence)
        if cancelled:
            raise asyncio.CancelledError
        if wrote is None:
            if held is not None:
                return self._skip(f"mutating replay not authorized: {held.reason}", refusal_guardrail(held))
            return self._skip(f"request failed: {failure}")
        return self._restored_verdict(method, flipped, alt, wrote, v_status, after, failure, evidence)

    @staticmethod
    def _flipped_in(doc, cands: dict, baseline) -> list:
        """The injected fields `doc` shows privileged that the baseline did not."""
        return [f for f, v in cands.items()
                if _present_privileged(doc, f, v) and not _present_privileged(baseline, f, v)]

    def _unrestored(self, method, path, left, flipped, failure, cancelled, evidence) -> ValidationResult:
        """The write could not be undone: an error naming the fields left, or, when the flaw was
        proven first, the confirmation with the same words."""
        import asyncio
        message = (f"RESTORE FAILED: sequence could not write {path} back to its snapshot and "
                   f"verify it -- restore fields {sorted(left)} by hand." + (f" {failure}" if failure else ""))
        if cancelled:
            raise asyncio.CancelledError(f"{message} {evidence}")
        if flipped:
            return self._flip_confirmed(method, flipped, message, evidence)
        return ValidationResult(self.name, "error", "mass_assignment", confidence=0.0,
                                summary=f"{message} {evidence}", evidence=evidence)

    def _flip_confirmed(self, method: str, flipped: list, state: str, evidence: str) -> ValidationResult:
        """The proven privilege flip; `state` says how the object was left."""
        return ValidationResult(
            self.name, "confirmed", "mass_assignment", confidence=0.9,
            summary=f"Mass-assignment / privilege escalation confirmed: field(s) {flipped} "
                    f"became privileged after a write and PERSISTED across an independent re-read. {state}",
            evidence=f"Baseline GET showed {flipped} not privileged; after a {method} with those "
                     f"field(s) injected, a fresh GET shows them set (matched at any nesting depth). "
                     f"Proven by the write->re-read differential -- catching a silent accept the "
                     f"single-shot echo check misses. {evidence}")

    def _restored_verdict(self, method, flipped, alt, wrote, v_status, after, failure, evidence
                          ) -> ValidationResult:
        """The captured-body verdict once the snapshot is back in place and verified."""
        if alt is not None and alt.hit is not None:
            flipped = alt.hit[1]
        if flipped:
            done = alt.tail() if alt is not None and alt.hit is not None else ""
            return self._flip_confirmed(method, flipped, f"{done} Snapshot restored and verified.".strip(), evidence)
        limited = "" if alt is not None else throttled(wrote.status_code) or throttled(v_status)
        if limited:
            return ValidationResult(self.name, "inconclusive", "mass_assignment", confidence=0.0,
                                    summary=f"mass-assignment write->re-read not decided: {limited}; "
                                            f"snapshot restored and verified", evidence=evidence)
        why = ("no injected privileged field persisted across the write->re-read differential"
               if isinstance(after, dict) else f"verification read returned no JSON object (GET -> {v_status})")
        result = self._not_confirmed(why + "; snapshot restored and verified" + (f" ({failure})" if failure else ""))
        result.evidence = evidence
        return encoding_parity._attach(result, alt) if alt is not None else result

    # -- An update with no captured body, built from the object's read --

    def _read_candidates(self, fields: dict) -> dict:
        """Authority fields the READ itself holds (top level, settable, not already
        privileged), each with the privileged value to try. Only fields present in
        the read are injected: their snapshot value is what the restore writes back,
        so nothing is stored that the restore could not undo."""
        out: dict = {}
        for key, value in fields.items():
            if not isinstance(key, str) or not (key in _PRIV_FIELDS or _AUTHORITY_RE.search(key)):
                continue
            if _HIDES_OBJECT.search(key):
                continue   # a flag that could hide or lock the object from its own restore
            if isinstance(value, bool):
                if value is not True:
                    out[key] = True
            elif isinstance(value, str) and not isinstance(_PRIV_FIELDS.get(key), bool):
                if not _is_priv(value, "admin"):
                    out[key] = "admin"
        return out

    @staticmethod
    def _flipped(doc, cands: dict, original: dict) -> list[str]:
        """The injected fields the read `doc` stores privileged that the snapshot did not."""
        from harness.read_bodies import read_object
        stored = read_object(doc) or {}
        return sorted(f for f, v in cands.items()
                      if _is_priv(stored.get(f), v) and not _is_priv(original.get(f), v))

    async def _read(self, client, url, headers):
        await global_throttle.acquire(self.run_context)
        resp = await client.request("GET", url, headers=headers or None)
        try:
            doc = json.loads(resp.text or "")
        except (ValueError, TypeError):
            doc = None
        return resp, (doc if 200 <= resp.status_code < 300 else None)

    async def validate_from_read(self, exchange: HttpExchange, case_ref: str = "") -> ValidationResult:
        """Mass assignment on a PUT/PATCH of one object whose write was never
        captured (or only guessed): GET the object, send its settable fields back
        with the authority fields it holds set privileged, re-read it, then write
        the snapshot back and verify the object equals it (docs/WRITE_CHECKS.md:
        an update is restored to its snapshot and verified equal). The attack and
        its restore are both preflighted before either is sent."""
        from harness.engagement import normalize_path
        method, url = (exchange.method or "").upper(), exchange.url
        path = normalize_path(url)
        if self.allowed_hosts and not scope_lock.host_in_scope(url, self.allowed_hosts):
            return self._skip(f"host {urlsplit(url).hostname!r} out of scope", guardrails.make("scope"))
        gate = self.run_context.gate
        ceiling = gate.mutating_headroom(case_ref or None, self.name)[0]
        if ceiling < 2:
            return self._skip(f"a write built from the read and its restore need 2 mutating sends "
                              f"(validators.mutating_ceiling_by_check.sequence >= 2; ceiling is {ceiling}); "
                              f"nothing was written", ceiling_guardrail(gate, case_ref or None, self.name, 2))
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host", "content-type")}
        headers["Content-Type"] = "application/json"
        rw = _ReadWrite(method, url, path, gate, headers,
                        {k: v for k, v in headers.items() if k.lower() != "content-type"}, ceiling)
        try:
            async with GatedAsyncClient(gate, self.name, run_context=self.run_context, case_ref=case_ref, timeout=self.timeout,
                                        follow_redirects=False, verify=False) as client:
                skipped = await self._rw_prepare(client, rw)
                if skipped is not None:
                    return skipped
                await self._rw_write_and_restore(client, rw)
        except httpx.HTTPError as e:
            if not rw.attempted:
                return self._skip(f"request failed: {e.__class__.__name__}")
            rw.failure += f"; {e.__class__.__name__}"
        return self._rw_verdict(rw)

    async def _rw_prepare(self, client, rw: _ReadWrite) -> ValidationResult | None:
        """Read the object and build the attack and restore bodies, both preflighted;
        the skip result when there is nothing to write or the gate refuses either."""
        from harness.read_bodies import body_from_read, read_object
        path = rw.path
        rw.snap_resp, doc = await self._read(client, rw.url, rw.read_headers)
        fields, why = body_from_read(doc) if doc is not None else (
            None, f"GET -> {rw.snap_resp.status_code}")
        if fields is None:
            return self._skip(f"no write body could be built from the read of {path} "
                              f"({why}); nothing was written")
        rw.fields = fields
        rw.original = original = read_object(doc)
        rw.withheld = sorted(k for k in original if k not in fields)
        rw.cands = cands = self._read_candidates(fields)
        if not cands:
            return self._skip(f"the read of {path} holds no non-privileged authority field "
                              f"to flip; nothing was written")
        rw.attack_body, rw.restore_body = {**fields, **cands}, dict(fields)
        for body in (rw.attack_body, rw.restore_body):
            decision = rw.gate.authorize(validator_name=self.name, method=rw.method, url=rw.url,
                                         body=json.dumps(body))
            if not decision.allowed:
                return self._skip(f"write/restore preflight refused: {decision.reason}; "
                                  f"nothing was written", refusal_guardrail(decision))
        return None

    async def _rw_write_and_restore(self, client, rw: _ReadWrite) -> None:
        """The attack write and its re-read, then (once anything may have been
        written) the restore, shielded from cancellation."""
        import asyncio
        try:
            rw.attempted = True
            await global_throttle.acquire(self.run_context)
            rw.wrote = await client.request(rw.method, rw.url, headers=rw.headers,
                                            content=json.dumps(rw.attack_body))
            rw.after_resp, rw.after_doc = await self._read(client, rw.url, rw.read_headers)
            if self.encoding_parity:
                rw.alt = await self._rw_retry_encodings(client, rw)
        except SafetyGateBlocked as e:
            rw.attempted = rw.wrote is not None
            rw.failure = f"write not authorized: {e.decision.reason}"
            rw.held = refusal_guardrail(e.decision)
        except asyncio.CancelledError:
            rw.cancelled = True
        except Exception as e:  # boundary: the probe error is recorded in `failure` and reported as a failed/incomplete write
            rw.failure = f"write raised {type(e).__name__}"
        finally:
            if rw.attempted:
                task = asyncio.ensure_future(self._rw_restore(client, rw))
                try:
                    try:
                        await asyncio.shield(task)
                    except asyncio.CancelledError:
                        rw.cancelled = True
                        await task
                except Exception as e:  # boundary: the probe error is recorded in `failure` and reported as a failed/incomplete write
                    rw.failure += f"; restore raised {type(e).__name__}"

    async def _rw_retry_encodings(self, client, rw: _ReadWrite):
        """The refused write retried in another body encoding (validators.encoding_parity)."""
        from .cross_identity_validator import _stable
        from harness.read_bodies import read_object, settable_fields

        def equal(doc) -> bool:
            obj = read_object(doc)
            return obj is not None and _stable(settable_fields(obj)) == _stable(rw.fields)

        def refusal(enc) -> str:
            decision = rw.gate.authorize(validator_name=self.name, method=rw.method, url=rw.url,
                                         body=enc.body)
            return "" if decision.allowed else decision.reason

        return await encoding_parity.retry_read_write(
            self, client, rw.method, rw.url, rw.headers, rw.read_headers, rw.fields, rw.cands,
            rw.wrote, rw.after_doc, rw.original, rw.ceiling,
            lambda doc: self._flipped(doc, rw.cands, rw.original), equal, refusal)

    async def _rw_restore(self, client, rw: _ReadWrite) -> None:
        await global_throttle.acquire(self.run_context)
        rw.restored = await client.request(rw.method, rw.url, headers=rw.headers,
                                           content=json.dumps(rw.restore_body),
                                           restore_ref=f"sequence_restore:{rw.path}")
        _, rw.check_doc = await self._read(client, rw.url, rw.read_headers)

    def _rw_verdict(self, rw: _ReadWrite) -> ValidationResult:
        """The result once the write and its restore are done: an error (or a
        re-raised cancel) when the restore was not verified, else the flip verdict."""
        import asyncio
        from .cross_identity_validator import _stable
        from harness.read_bodies import read_object, settable_fields
        restored, check_doc, wrote, failure = rw.restored, rw.check_doc, rw.wrote, rw.failure
        restore_ok = (not rw.attempted) or (
            restored is not None and 200 <= restored.status_code < 300
            and read_object(check_doc) is not None
            and _stable(settable_fields(read_object(check_doc))) == _stable(rw.fields))
        evidence = (f"body_source=read of GET {rw.path}; sent_fields={sorted(rw.fields)}; "
                    f"injected={sorted(rw.cands)}; withheld_read_only={rw.withheld}; "
                    f"write_status={getattr(wrote, 'status_code', None)}; "
                    f"restore={'sent' if restored is not None else 'not_sent'}; "
                    f"restore_status={getattr(restored, 'status_code', None)}; "
                    f"restore_succeeded={str(restore_ok).lower()}")
        self._rw_mark_restore(rw, restore_ok)
        if not restore_ok:
            message = (f"RESTORE FAILED: sequence could not write {rw.path} back to its snapshot and "
                       f"verify it -- restore fields {sorted(rw.cands)} by hand. {evidence}"
                       + (f" {failure}" if failure else ""))
            if rw.cancelled:
                raise asyncio.CancelledError(message)
            return ValidationResult(self.name, "error", "mass_assignment", confidence=0.0,
                                    summary=message, evidence=evidence)
        if rw.cancelled:
            raise asyncio.CancelledError
        if wrote is None:
            return self._skip(f"mutating replay not authorized ({failure}); nothing was written", rw.held)
        if limited := throttled(wrote.status_code) or throttled(getattr(rw.after_resp, "status_code", None)):
            return ValidationResult(self.name, "inconclusive", "mass_assignment", confidence=0.0,
                                    summary=f"the {rw.method} of {rw.path}: {limited}; "
                                    f"snapshot restored and verified")
        return self._rw_flip_verdict(rw, evidence)

    def _rw_mark_restore(self, rw: _ReadWrite, restore_ok: bool) -> None:
        """Record the restore outcome against the write in the run's change log."""
        from .base import artifact_id_of
        try:
            from harness import run_changes
            ids = [i for i in [artifact_id_of(rw.wrote)] if i]
            run_changes.mark_restore(self.run_context, ids, ok=restore_ok,
                                     detail=f"sequence restore {'verified' if restore_ok else 'NOT verified'} "
                                            f"on {rw.path}")
        except Exception:  # boundary: handoff bookkeeping; never decides a result
            pass

    def _rw_flip_verdict(self, rw: _ReadWrite, evidence: str) -> ValidationResult:
        """Confirmed when an injected field flipped on an accepted write, else not_confirmed."""
        from harness.read_bodies import read_object
        method, path, wrote, cands = rw.method, rw.path, rw.wrote, rw.cands
        stored = read_object(rw.after_doc) or {}
        flipped, alt = self._flipped(rw.after_doc, cands, rw.original), rw.alt
        if alt is not None:
            evidence += alt.note()
        if alt is not None and alt.hit is not None:
            return ValidationResult(
                self.name, "confirmed", "mass_assignment", confidence=0.9,
                summary=f"Mass-assignment / privilege escalation confirmed: field(s) {alt.hit[1]} of "
                        f"{path} became privileged after a {method} built from the object's own read, "
                        f"and persisted across an independent re-read." + alt.tail()
                        + " Snapshot restored and verified.",
                evidence=evidence).with_artifacts(baseline=rw.snap_resp, attack=alt.hit[0])
        if flipped and 200 <= wrote.status_code < 300:
            return ValidationResult(
                self.name, "confirmed", "mass_assignment", confidence=0.9,
                summary=f"Mass-assignment / privilege escalation confirmed: field(s) {flipped} of "
                        f"{path} became privileged after a {method} built from the object's own "
                        f"read, and persisted across an independent re-read. Snapshot restored "
                        f"and verified.",
                evidence=evidence).with_artifacts(baseline=rw.snap_resp, attack=wrote)
        # The control HELD only when the server accepted the write (2xx) and
        # the independent re-read shows every injected field -- so the read would
        # have revealed a flip, and it shows the field kept its unprivileged value.
        # A refused write or a read that omits the field compared nothing.
        kept = (200 <= wrote.status_code < 300 and bool(stored)
                and all(f in stored for f in cands))
        return self._not_confirmed(
            f"no injected authority field persisted after a {method} built from the read of "
            f"{path} (write HTTP {wrote.status_code}); snapshot restored and verified. "
            f"{evidence}" + (f" {rw.failure}" if rw.failure else ""),
            control_outcome=CONTROL_HELD if kept else "")


def needs_read_body(exchange: HttpExchange) -> bool:
    """A PUT/PATCH of one object (its path ends in an id) whose request body
    is absent or the crawler's guess: the leg builds its body from the object's read."""
    if (exchange.method or "").upper() not in ("PUT", "PATCH") or not _names_an_item(exchange.url):
        return False
    return not (exchange.request_body or "").strip() or request_body_is_placeholder(exchange)
