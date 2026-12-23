"""The write-integrity update legs: one PUT/PATCH of an existing object,
snapshot first, read back, and the snapshot written back and verified.

Each leg is a per-call class over named steps (plan, attempt, verdict). Every
send goes through the validator's own `_send` (the run executor) and every
preflight through its `_preflight` (the run's gate); this module holds neither.
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any
from urllib.parse import urlsplit

from harness import run_changes
from harness.read_bodies import _masked_paths
from harness.intermediary_block import throttled
from . import encoding_parity
from .cross_identity_fields import _choose_write_field, _mutation_for, _stable
from .write_integrity_support import (_RATING, _TAMPER_VALUE, _tamper_field, UNAUTHORIZED_UPDATE, _field_of, _flat, _number,
                                     _object_of, _ok2xx, _pid, _refused, _restore_check, _restore_note,
                                     _restore_summary, _same_value)
from .send_failures import held_guardrail

# Moved code logs under the validator's logger, as the other siblings do.
log = logging.getLogger("harness.validators.write_integrity_validator")


async def _shielded(restore) -> tuple[bool, str]:
    """Run `restore()` to its end, shielded so a cancellation cannot abandon it:
    (whether a cancellation arrived meanwhile, the failure text to append)."""
    cancelled = False
    task = asyncio.ensure_future(restore())
    try:
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
            await task
    except Exception as exc:  # boundary: the probe error is recorded in `failure` and reported as a failed/incomplete write
        return cancelled, f"; restore raised {type(exc).__name__}: {exc}"
    return cancelled, ""


def _mark(run, ids: list, ok: bool, detail: str) -> None:
    """Record a restore outcome on the run's change log; bookkeeping only, never raises."""
    try:
        run_changes.mark_restore(run, [i for i in ids if i], ok=ok, detail=detail)
    except Exception:  # boundary: logged at debug
        log.debug("write_integrity: mark_restore failed", exc_info=True)


def _restore_failed(leg, fc: str, what: str, url: str, evidence: str, failure: str,
                    cancelled: bool):
    """The loud error result of a write-back that was not verified (re-raising a
    cancellation with the same message)."""
    message = (f"RESTORE FAILED: write_integrity could not {what} on {url} "
               f"and verify it -- restore it manually. " + evidence
               + (" " + failure if failure else ""))
    log.error(message)
    if cancelled:
        raise asyncio.CancelledError(message)
    return leg._result("error", fc, message, evidence=evidence)


class _UnauthorizedUpdate:
    """One unauthorized-update probe (WriteIntegrityValidator.unauthorized_update):
    the reader's snapshot, the planned write and write-back, each writer's
    attempt, and the restore. One per call, never shared."""

    TAG = "write_integrity unauthorized_update"

    def __init__(self, leg, case, reader: dict, reader_kind: str, writers: list, method: str):
        self.leg, self.case, self.run = leg, case, leg.run_context
        self.fc, self.url, self.method = case.finding.vulnerability_class, case.exchange.url, method
        self.reader, self.reader_kind, self.writers = reader, reader_kind, writers
        self.path = urlsplit(self.url).path
        self.snapshot: Any = None
        self.original: Any = None
        self.field: Any = None
        self.source = ""
        self.before: Any = None
        self.marker: Any = None
        self.attack_body: Any = None
        self.restore_body: Any = None
        self.attempts: list = []          # (writer, write outcome, read-back outcome)
        self.undo: Any = None
        self.check: Any = None
        self.restorer = ""

    async def probe(self, captured: dict):
        refused = await self.plan(captured)
        if refused is not None:
            return refused
        failure, cancelled = await self.attempt()
        restore_sent = self.undo is not None
        proof = (self.undo, self.check, self.original, self.field)
        restore_ok = _restore_check(*proof)[0] if restore_sent else not self.may_have_changed()
        note = "; " + _restore_note(*proof) if restore_sent else ""
        detail = (f"write_integrity restore {'verified' if restore_ok else 'NOT verified'} "
                  f"(restore HTTP {getattr(self.undo, 'status', None)} as {self.restorer or 'nobody'}) "
                  f"on {self.url}{note}")
        _mark(self.run, [getattr(a, "artifact_id", "") for _, a, _ in self.attempts], restore_ok, detail)
        tried = "; ".join(f"{'anonymous' if w is None else _pid(w)} -> HTTP {getattr(a, 'status', None)}, "
                          f"{self.state(r)}" for w, a, r in self.attempts)
        evidence = (f"kind={UNAUTHORIZED_UPDATE}; target={self.method} {self.url}; reader={_pid(self.reader)} "
                    f"({self.reader_kind}); field={self.field} (from the {self.source} body); writes=[{tried}]; "
                    f"restore={'sent' if restore_sent else 'not_needed'}; "
                    f"restore_status={getattr(self.undo, 'status', None)}; restored_by={self.restorer or '-'}; "
                    f"restore_succeeded={str(restore_ok).lower()}{note}")
        if not restore_ok:
            return _restore_failed(self.leg, self.fc, f"write {self.field}={self.before!r} back", self.url,
                                   evidence, failure, cancelled)
        if cancelled:
            raise asyncio.CancelledError
        undone = _restore_summary(*proof, f" {self.field} was written back and verified.") \
            if restore_sent else ""
        if failure or not self.attempts:
            return self.leg._result("error", self.fc, f"{self.TAG} probe incomplete." + undone + " " + failure,
                                    evidence=evidence)
        return self.verdict(evidence, undone)

    async def plan(self, captured: dict):
        """The reader's snapshot and the field, marker and bodies of the write and
        its write-back; a skip (nothing was written) when the probe cannot run."""
        fc, tag, path, method = self.fc, self.TAG, self.path, self.method
        self.snapshot = await self.leg._send(self.case, "GET", self.url, ident=self.reader)
        original = self.original = _object_of(self.snapshot)
        if original is None:
            return self.leg._skip(fc, f"{tag}: the {self.reader_kind}'s read of {path} returned no object (HTTP "
                                      f"{getattr(self.snapshot, 'status', None)}) to snapshot; nothing was written")
        # A captured key the object really has, else any field of the snapshot.
        field, self.source = _choose_write_field(captured, original), "captured"
        if field is None:
            field, self.source = _choose_write_field(original, original), "snapshot"
        self.field = field
        if field is None:
            return self.leg._skip(fc, f"{tag}: the object has no string, number or boolean field outside the "
                                      f"fixed denylist (identifiers, owner/user references, roles, "
                                      f"credentials) to change and restore; nothing was written")
        if _masked_paths(original if method == "PUT" else {field: original[field]}):
            return self.leg._skip(fc, f"{tag}: the object's read is not safely round-trippable (masked "
                                      f"value); nothing was written")
        before = self.before = original[field]
        marker = self.marker = _mutation_for(before)
        if marker is None or _same_value(marker, before):
            return self.leg._skip(fc, f"{tag}: {field!r} has no distinct value of its type to write; "
                                      f"nothing was written")
        self.attack_body = {**original, field: marker} if method == "PUT" else {field: marker}
        self.restore_body = original if method == "PUT" else {field: before}
        return self.leg._preflight(fc, tag, method, self.url, (self.attack_body, self.restore_body))

    def changed(self, outcome):
        """True: the object differs from the snapshot; False: it reads back
        unchanged; None: the read says nothing."""
        obj = _object_of(outcome)
        if obj is None:
            return None
        return not (_stable(obj) == _stable(self.original)
                    and not (isinstance(self.marker, str) and self.marker in json.dumps(obj)))

    def may_have_changed(self) -> bool:
        return any(self.changed(r) is not False for _, a, r in self.attempts
                   if getattr(a, "executed", False) and not _refused(a))

    def state(self, read) -> str:
        return {True: "changed", False: "unchanged"}.get(self.changed(read), "unread")

    async def restore(self):
        if not self.may_have_changed():
            return
        for who in [self.reader] + [w for w, a, _ in self.attempts if _ok2xx(a)]:
            if self.run.gate.mutating_headroom(self.case.case_ref, self.leg.name)[0] < 1:
                return
            self.undo = await self.leg._send(self.case, self.method, self.url, self.restore_body, ident=who,
                                             cleanup=True,
                                             restore_ref=f"{self.case.case_ref}:write_integrity_restore")
            self.check = await self.leg._send(self.case, "GET", self.url, ident=self.reader, cleanup=True)
            self.restorer = "anonymous" if who is None else _pid(who)
            if _restore_check(self.undo, self.check, self.original, self.field)[0]:
                return

    async def attempt(self) -> tuple[str, bool]:
        """Each writer's write and the reader's read-back, then the write-back:
        (failure, cancelled)."""
        failure, cancelled = "", False
        try:
            for writer in self.writers:
                attack = await self.leg._send(self.case, self.method, self.url, self.attack_body, ident=writer)
                read = await self.leg._send(self.case, "GET", self.url, ident=self.reader)
                self.attempts.append((writer, attack, read))
                if not _refused(attack) or self.changed(read):
                    break   # only a refused write earns the next writer a try
        except asyncio.CancelledError:
            cancelled = True
        except Exception as exc:  # boundary: the probe error is recorded in `failure` and reported as a failed/incomplete write
            failure = f"probe raised {type(exc).__name__}: {exc}"
        finally:
            if any(getattr(a, "executed", False) for _, a, _ in self.attempts):
                was_cancelled, raised = await _shielded(self.restore)
                cancelled = cancelled or was_cancelled
                failure += raised
        return failure, cancelled

    def verdict(self, evidence: str, undone: str):
        """The result of a probe whose write-back was verified (or not needed)."""
        fc, path, kind, attempts = self.fc, self.path, self.reader_kind, self.attempts
        hit = next(((w, a, r) for w, a, r in attempts if self.changed(r)), None)
        last = attempts[-1][1]
        artifacts = dict(baseline=self.snapshot, attack=hit[1] if hit else last,
                         controls=[r for _, _, r in attempts if r is not None] + ([self.check] if self.check else []))
        if hit is None:
            unsent = [a for _, a, _ in attempts if not getattr(a, "executed", False)]
            if unsent:
                return self.leg._result("blocked", fc,
                                        f"{self.TAG}: a write was not sent ({getattr(unsent[0], 'outcome', '') or 'not sent'}); "
                                        f"a refused send is not evidence the control held." + undone,
                                        evidence=evidence)
            if all(_refused(a) for _, a, _ in attempts):
                statuses = ", ".join(str(getattr(a, "status", None)) for _, a, _ in attempts)
                return self.leg._held("not_confirmed", fc,
                                      f"Every writer was refused (HTTP {statuses}) and the {kind}'s "
                                      f"read-back of {path} is unchanged." + undone,
                                      evidence=evidence).with_artifacts(**artifacts)
            if any(self.changed(r) is None for _, _, r in attempts):
                return self.leg._result("inconclusive", fc,
                                        f"The {kind}'s read-back of {path} returned no object, so the "
                                        f"write's effect is unknown." + undone,
                                        evidence=evidence).with_artifacts(**artifacts)
            limited = next((throttled(a.status) for _, a, _ in attempts if throttled(getattr(a, "status", 0))), "")
            if limited:
                return self.leg._result("inconclusive", fc, f"A write was not answered by the application "
                                                            f"({limited})." + undone,
                                        evidence=evidence).with_artifacts(**artifacts)
            return self.leg._result("not_confirmed", fc,
                                    f"The write returned HTTP {getattr(last, 'status', None)} but the "
                                    f"{kind}'s read-back of {path} is unchanged ({self.field} still "
                                    f"{self.before!r})." + undone, evidence=evidence).with_artifacts(**artifacts)
        return self.changed_verdict(hit[0], hit[1], evidence, undone, artifacts)

    def changed_verdict(self, writer, attack, evidence: str, undone: str, artifacts: dict):
        """A writer changed the object: confirmed against a declared boundary, else a LEAD."""
        fc, path, kind = self.fc, self.path, self.reader_kind
        who = "anonymous" if writer is None else repr(_pid(writer))
        boundary = self.leg._declared_boundary(writer, self.url, self.method)
        if boundary:
            result = self.leg._result(
                "confirmed", fc,
                f"Unauthorized update: {who} changed {self.field} of {path} (HTTP {attack.status}) and the "
                f"{kind}'s read-back shows it; {boundary}." + undone,
                evidence=evidence + f"; boundary={boundary}", confidence=0.9)
            # Name what this proves; an anonymous write is also missing authentication.
            result.mechanism_classes = (("broken_access_control", "missing_authentication")
                                        if writer is None else ("broken_access_control",))
            return result.with_artifacts(**artifacts)
        return self.leg._result(
            "supported", fc,
            f"LEAD: {who} changed {self.field} of {path} (HTTP {attack.status}) and the {kind}'s "
            f"read-back shows it, but the route is not on authz.protected_paths and authz.owners "
            f"declares no owner it violates, so whether {who} may modify it is an owner decision. "
            f"Declare the route or its owner to confirm." + undone,
            evidence=evidence + "; boundary=undeclared", confidence=0.4).with_artifacts(**artifacts)


class _AuthorshipUpdate:
    """One forged-authorship update (WriteIntegrityValidator._update_authorship):
    snapshot one object, re-write its author/owner field with the writer's own
    value (control), then with another identity's, read it back, and write the
    snapshot back (as the forged identity too if the writer can no longer). One
    per call, never shared."""

    TAG = "write_integrity forged_authorship"

    def __init__(self, leg, case, method: str):
        self.leg, self.case, self.run = leg, case, leg.run_context
        self.fc, self.url, self.method = case.finding.vulnerability_class, case.exchange.url, method
        self.key: Any = None
        self.forged: Any = None
        self.whose = ""
        self.snapshot: Any = None
        self.original: Any = None
        self.before: Any = None
        self.stored_key: Any = None
        self.restore_body: Any = None
        self.other: Any = None
        self.control: Any = None
        self.control_read: Any = None
        self.attack: Any = None
        self.attack_read: Any = None
        self.undo: Any = None
        self.check: Any = None
        self.restorer = ""

    async def probe(self):
        refused = self.pick() or await self.plan()
        if refused is not None:
            return refused
        failure, cancelled = await self.attempt()
        fc, url, key, before = self.fc, self.url, self.key, self.before
        control, attack = self.control, self.attack
        restore_sent = self.undo is not None
        restore_ok = (not restore_sent and not any(getattr(x, "executed", False) for x in (control, attack))) \
            or self.restored()
        proof = (self.undo, self.check, self.original, key)
        note = "; " + _restore_note(*proof) if restore_sent else ""
        detail = (f"write_integrity restore {'verified' if restore_ok else 'NOT verified'} "
                  f"(restore HTTP {getattr(self.undo, 'status', None)} as {self.restorer or 'nobody'}) on {url}{note}")
        _mark(self.run, [getattr(x, "artifact_id", "") for x in (control, attack) if x is not None],
              restore_ok, detail)
        stored = _field_of(_object_of(self.attack_read), key)[1] if self.attack_read is not None else None
        evidence = (f"kind={self.case.kind}; target={self.method} {url}; writer={_pid(self.case.actor)}; "
                    f"change={key}: {before!r} -> {self.forged!r} ({self.whose}); "
                    f"control_status={getattr(control, 'status', None)}; "
                    f"attack_status={getattr(attack, 'status', None)}; stored={stored!r}; "
                    f"restore={'sent' if restore_sent else 'not_needed'}; "
                    f"restore_status={getattr(self.undo, 'status', None)}; restored_by={self.restorer or '-'}; "
                    f"restore_succeeded={str(restore_ok).lower()}{note}")
        if not restore_ok:
            return _restore_failed(self.leg, fc, f"write {key}={before!r} back", url, evidence, failure,
                                   cancelled)
        if cancelled:
            raise asyncio.CancelledError
        undone = _restore_summary(*proof, f" {key} was written back and verified.") if restore_sent else ""
        if failure:
            return self.leg._result("error", fc, "write_integrity probe incomplete." + undone + " " + failure,
                                    evidence=evidence)
        return self.verdict(stored, evidence, undone)

    def pick(self):
        """The author/owner field to forge and whose value replaces it, and the
        headroom for the three writes; a skip (nothing was written) otherwise."""
        fc, tag, case = self.fc, self.TAG, self.case
        if case.actor is None:
            return self.leg._skip(fc, f"{tag}: needs the capture to be an authenticated, registered "
                                      f"session; nothing was written")
        for k, v in case.body.items():
            f, w = self.leg._forge_author(case, k, v)
            if f is not None:
                self.key, self.forged, self.whose = k, f, w
                break
        if self.key is None:
            return self.leg._skip(fc, f"{tag}: the update carries no author/owner/user field whose value "
                                      f"can be replaced by another principal's known identifier; nothing "
                                      f"was written")
        headroom, _, ceiling = self.run.gate.mutating_headroom(case.case_ref, self.leg.name)
        if headroom < 3 or (self.run.budget.remaining is not None and self.run.budget.remaining < 10):
            return self.leg._skip(fc, f"{tag}: the control, the forged update and the write-back need 3 "
                                      f"mutating sends (validators.mutating_ceiling_by_check.write_integrity "
                                      f">= 3; ceiling is {ceiling}); nothing was written",
                                  held_guardrail(self.run, case.case_ref, self.leg.name, 3))
        return None

    async def plan(self):
        """The snapshot and the bodies of the control, the forged write and the
        write-back; a skip (nothing was written) when they cannot be sent."""
        fc, tag, url, key, method = self.fc, self.TAG, self.url, self.key, self.method
        self.snapshot = await self.leg._send(self.case, "GET", url)
        original = self.original = _object_of(self.snapshot)
        if original is None:
            return self.leg._skip(fc, f"{tag}: a read of {urlsplit(url).path} returned no object (HTTP "
                                      f"{getattr(self.snapshot, 'status', None)}) to snapshot, so nothing could be "
                                      f"read back or written back; nothing was written")
        found, before = _field_of(original, key)
        self.before = before
        if not found:
            return self.leg._skip(fc, f"{tag}: the object's read does not return {key!r}, so a forged value "
                                      f"could not be read back; nothing was written")
        if _same_value(before, self.forged):
            return self.leg._skip(fc, f"{tag}: the object's {key} already reads {before!r}; nothing was written")
        if method == "PUT" and _masked_paths(original):
            return self.leg._skip(fc, f"{tag}: the object's read is not safely round-trippable (masked "
                                      f"value); nothing was written")
        self.stored_key = next((k for k in original if _flat(k) == _flat(key)), key)
        self.restore_body = original if method == "PUT" else {key: before}
        refused = self.leg._preflight(fc, tag, method, url,
                                      (self.payload(before), self.payload(self.forged), self.restore_body))
        if refused is not None:
            return refused
        self.other = next((o for o in self.case.others if _pid(o) == self.whose), None)
        return None

    def payload(self, value):
        return {**self.original, self.stored_key: value} if self.method == "PUT" else {self.key: value}

    def restored(self) -> bool:
        return _restore_check(self.undo, self.check, self.original, self.key)[0]

    async def restore(self):
        case, url, method, other = self.case, self.url, self.method, self.other
        self.undo = await self.leg._send(case, method, url, self.restore_body, cleanup=True,
                                         restore_ref=f"{case.case_ref}:write_integrity_restore")
        self.check = await self.leg._send(case, "GET", url, cleanup=True)
        self.restorer = _pid(case.actor)
        if self.restored() or other is None or not _ok2xx(self.attack):
            return
        # The forged author may own the object now: write it back as that identity.
        if self.run.gate.mutating_headroom(case.case_ref, self.leg.name)[0] < 1:
            return
        self.undo = await self.leg._send(case, method, url, self.restore_body, ident=other, cleanup=True,
                                         restore_ref=f"{case.case_ref}:write_integrity_restore")
        self.check = await self.leg._send(case, "GET", url, ident=other, cleanup=True)
        self.restorer = _pid(other)

    async def attempt(self) -> tuple[str, bool]:
        """The control re-write and its read-back, the forged write and its
        read-back, then the write-back: (failure, cancelled)."""
        case, url, method, send = self.case, self.url, self.method, self.leg._send
        failure, cancelled = "", False
        try:
            self.control = await send(case, method, url, self.payload(self.before))
            self.control_read = await send(case, "GET", url)
            if _ok2xx(self.control) and _object_of(self.control_read) is not None:
                self.attack = await send(case, method, url, self.payload(self.forged))
                self.attack_read = await send(case, "GET", url)
                if _object_of(self.attack_read) is None and self.other is not None:
                    self.attack_read = await send(case, "GET", url, ident=self.other)
        except asyncio.CancelledError:
            cancelled = True
        except Exception as exc:  # boundary: the probe error is recorded in `failure` and reported as a failed/incomplete write
            failure = f"probe raised {type(exc).__name__}: {exc}"
        finally:
            if any(getattr(x, "executed", False) for x in (self.control, self.attack)):
                was_cancelled, raised = await _shielded(self.restore)
                cancelled = cancelled or was_cancelled
                failure += raised
        return failure, cancelled

    def verdict(self, stored, evidence: str, undone: str):
        """The result of a forged update whose write-back was verified (or not needed)."""
        fc, url, key, before, forged, whose = self.fc, self.url, self.key, self.before, self.forged, self.whose
        control, attack = self.control, self.attack
        artifacts = dict(baseline=control, attack=attack,
                         controls=[c for c in (self.snapshot, self.control_read, self.attack_read, self.check)
                                   if c is not None])
        if attack is None:
            return self.leg._result("inconclusive", fc,
                                    f"Positive control failed: re-writing the object's own {key}={before!r} "
                                    f"returned HTTP {getattr(control, 'status', None)} and did not read back; "
                                    f"no forged value was sent." + undone, evidence=evidence)
        if limited := throttled(attack.status) or throttled(getattr(self.attack_read, "status", None)):
            return self.leg._result("inconclusive", fc, f"The forged update or its read-back was not answered "
                                                        f"by the application ({limited})." + undone,
                                    evidence=evidence).with_artifacts(**artifacts)
        if _refused(attack):
            return self.leg._held("not_confirmed", fc,
                                  f"The server refused an update setting {key} to {forged!r} ({whose}) "
                                  f"(HTTP {attack.status}) after accepting the object's own value."
                                  + undone, evidence=evidence).with_artifacts(**artifacts)
        if _ok2xx(attack) and _same_value(stored, forged):
            return self.leg._result("confirmed", fc,
                                    f"Forged authorship on update: {_pid(self.case.actor)!r} rewrote {key} of "
                                    f"{urlsplit(url).path} to {stored!r} ({whose}), not the writer; the "
                                    f"read-back stores it (it was {before!r})." + undone,
                                    evidence=evidence, confidence=0.9).with_artifacts(**artifacts)
        return self.leg._held("not_confirmed", fc,
                              f"The update returned HTTP {attack.status} but the server kept authorship "
                              f"bound: the read-back stores {key}={stored!r}, not {forged!r}." + undone,
                              held=_ok2xx(attack), evidence=evidence).with_artifacts(**artifacts)


class _TamperUpdate:
    """One business-rule tamper on an update (WriteIntegrityValidator._update_tamper):
    snapshot a numeric quantity/rating/price/total of one object, write an
    in-range value (control), then the tamper value, read each back, and write
    the snapshot value back. One per call, never shared."""

    TAG = "write_integrity business_rule_tamper"

    def __init__(self, leg, case, method: str):
        self.leg, self.case, self.run = leg, case, leg.run_context
        self.fc, self.url, self.method = case.finding.vulnerability_class, case.exchange.url, method
        self.key: Any = None
        self.label: Any = None
        self.snapshot: Any = None
        self.original: Any = None
        self.before: Any = None
        self.in_range: Any = None
        self.stored_key: Any = None
        self.restore_body: Any = None
        self.control: Any = None
        self.control_read: Any = None
        self.attack: Any = None
        self.attack_read: Any = None
        self.undo: Any = None
        self.check: Any = None
        self.alt_kinds: list = []          # the other body encodings a refused tamper may be retried in
        self.alt: Any = None               # encoding_parity.Retry, when they were tried

    async def probe(self):
        refused = await self.plan()
        if refused is not None:
            return refused
        failure, cancelled = await self.attempt()
        fc, url, key, before, control, attack = self.fc, self.url, self.key, self.before, self.control, self.attack
        restore_sent = self.undo is not None
        restore_ok = (not restore_sent and not any(getattr(x, "executed", False) for x in (control, attack))) \
            or _restore_check(self.undo, self.check, self.original, key)[0]
        proof = (self.undo, self.check, self.original, key)
        note = "; " + _restore_note(*proof) if restore_sent else ""
        detail = (f"write_integrity restore {'verified' if restore_ok else 'NOT verified'} "
                  f"(restore HTTP {getattr(self.undo, 'status', None)}) on {url}{note}")
        _mark(self.run, [getattr(x, "artifact_id", "") for x in (control, attack) if x is not None],
              restore_ok, detail)
        stored = _field_of(_object_of(self.attack_read), key)[1] if self.attack_read is not None else None
        evidence = (f"kind={self.case.kind}; target={self.method} {url}; writer={_pid(self.case.actor)}; "
                    f"change={self.label} {key}: {before!r} -> control {self.in_range!r}, attack {_TAMPER_VALUE}; "
                    f"control_status={getattr(control, 'status', None)}; "
                    f"attack_status={getattr(attack, 'status', None)}; stored={stored!r}; "
                    f"restore={'sent' if restore_sent else 'not_needed'}; "
                    f"restore_status={getattr(self.undo, 'status', None)}; "
                    f"restore_succeeded={str(restore_ok).lower()}{note}") + (self.alt.note() if self.alt else "")
        if not restore_ok:
            return _restore_failed(self.leg, fc, f"restore {key}={before!r}", url, evidence, failure, cancelled)
        if cancelled:
            raise asyncio.CancelledError
        undone = _restore_summary(*proof, " Original value restored and verified.") if restore_sent else ""
        if failure:
            return self.leg._result("error", fc, "write_integrity probe incomplete." + undone + " " + failure,
                                    evidence=evidence)
        return self.verdict(stored, evidence, undone)

    async def plan(self):
        """The field, the headroom, the snapshot and the bodies of the control, the
        tamper and the write-back; a skip (nothing was written) when they cannot
        be sent."""
        fc, tag, run, url, method = self.fc, self.TAG, self.run, self.url, self.method
        self.key, self.label = _tamper_field(self.case.body)
        key = self.key
        if not key:
            return self.leg._skip(fc, f"{tag}: no positive quantity, rating, "
                                      "price or total field in the update; nothing was written")
        headroom, _, ceiling = run.gate.mutating_headroom(self.case.case_ref, self.leg.name)
        if headroom < 3 or (run.budget.remaining is not None and run.budget.remaining < 8):
            return self.leg._skip(fc, f"{tag}: an in-range control, the "
                                      "tamper and the restore need 3 mutating sends "
                                      f"(validators.mutating_ceiling_by_check.write_integrity >= 3; "
                                      f"ceiling is {ceiling}); nothing was written",
                                  held_guardrail(run, self.case.case_ref, self.leg.name, 3))
        self.snapshot = await self.leg._send(self.case, "GET", url)
        original = self.original = _object_of(self.snapshot)
        found, before = _field_of(original, key)
        self.before = before
        if original is None or not found or _number(before) is None:
            return self.leg._skip(fc, f"{tag}: the object's read does not "
                                      f"return a numeric {key!r} to restore; nothing was written")
        if method == "PUT" and _masked_paths(original):
            return self.leg._skip(fc, f"{tag}: the object's read is not "
                                      "safely round-trippable (masked value); nothing was written")
        # A different, still-valid value: one more, or one less for a rating already at 5.
        self.in_range = before - 1 if _RATING.match(_flat(key)) and before >= 5 else before + 1
        self.stored_key = next((k for k in original if _flat(k) == _flat(key)), key)
        self.restore_body = original if method == "PUT" else {key: before}
        refused = self.leg._preflight(fc, tag, method, url, (self.payload(self.in_range),
                                                             self.payload(_TAMPER_VALUE), self.restore_body))
        if refused is None:
            self.alt_kinds = encoding_parity.update_kinds(self.leg, self.case, method, url, self.payload,
                                                          before, _TAMPER_VALUE)
        return refused

    def payload(self, value):
        return {**self.original, self.stored_key: value} if self.method == "PUT" else {self.key: value}

    async def restore(self):
        self.undo = await self.leg._send(self.case, self.method, self.url, self.restore_body, cleanup=True,
                                         restore_ref=f"{self.case.case_ref}:write_integrity_restore")
        self.check = await self.leg._send(self.case, "GET", self.url, cleanup=True)

    async def attempt(self) -> tuple[str, bool]:
        """The in-range control and its read-back, the tamper and its read-back,
        then the write-back: (failure, cancelled)."""
        case, url, method, key, send = self.case, self.url, self.method, self.key, self.leg._send
        failure, cancelled = "", False
        try:
            self.control = await send(case, method, url, self.payload(self.in_range))
            self.control_read = await send(case, "GET", url)
            if _ok2xx(self.control) and _same_value(_field_of(_object_of(self.control_read), key)[1],
                                                    self.in_range):
                self.attack = await send(case, method, url, self.payload(_TAMPER_VALUE))
                self.attack_read = await send(case, "GET", url)
            if self.alt_kinds:
                self.alt = await encoding_parity.retry_update_tamper(
                    self.leg, case, method, url, self.payload, key, self.before, self.in_range, _TAMPER_VALUE,
                    self.control_read, self.attack, self.attack_read, self.alt_kinds)
        except asyncio.CancelledError:
            cancelled = True
        except Exception as exc:  # boundary: the probe error is recorded in `failure` and reported as a failed/incomplete write
            failure = f"probe raised {type(exc).__name__}: {exc}"
        finally:
            sent_any = any(getattr(x, "executed", False) for x in (self.control, self.attack))
            if sent_any:
                was_cancelled, raised = await _shielded(self.restore)
                cancelled = cancelled or was_cancelled
                failure += raised
        return failure, cancelled

    def verdict(self, stored, evidence: str, undone: str):
        """The result of a tamper whose write-back was verified (or not needed)."""
        fc, key, label, control, attack = self.fc, self.key, self.label, self.control, self.attack
        artifacts = dict(baseline=control, attack=attack,
                         controls=[c for c in (self.snapshot, self.control_read, self.attack_read, self.check)
                                   if c is not None])
        if attack is None:
            return self.leg._result("inconclusive", fc,
                                    f"Positive control failed: an in-range {self.method} of {key} returned HTTP "
                                    f"{getattr(control, 'status', None)} and did not read back; no tamper "
                                    f"was sent." + undone, evidence=evidence)
        if limited := throttled(attack.status) or throttled(getattr(self.attack_read, "status", None)):
            return self.leg._result("inconclusive", fc, f"The tamper or its read-back was not answered by the "
                                                        f"application ({limited})." + undone,
                                    evidence=evidence).with_artifacts(**artifacts)
        if self.alt is not None and self.alt.hit is not None:
            return encoding_parity.update_tamper_result(self.leg, fc, self.alt, key, label, self.in_range,
                                                        evidence, undone, artifacts)
        if _refused(attack):
            return self.leg._held("not_confirmed", fc,
                                  f"The server refused {key}={_TAMPER_VALUE} (HTTP {attack.status}) after "
                                  f"accepting an in-range value." + undone,
                                  evidence=evidence).with_artifacts(**artifacts)
        if _ok2xx(attack) and _same_value(stored, _TAMPER_VALUE):
            return self.leg._result("confirmed", fc,
                                    f"Business-rule tampering: an update stored {key}={stored!r} "
                                    f"({label}; an in-range value {self.in_range!r} was the control)." + undone,
                                    evidence=evidence, confidence=0.9).with_artifacts(**artifacts)
        return self.leg._held("not_confirmed", fc,
                              f"The tamper returned HTTP {attack.status} but the read-back stores "
                              f"{key}={stored!r}, not {_TAMPER_VALUE}." + undone,
                              held=_ok2xx(attack), evidence=evidence).with_artifacts(**artifacts)
