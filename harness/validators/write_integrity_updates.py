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
from .cross_identity_fields import _choose_write_field, _mutation_for, _stable
from .write_integrity_support import UNAUTHORIZED_UPDATE, _object_of, _ok2xx, _pid, _refused, _same_value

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
        restore_ok = self.changed(self.check) is False if restore_sent else not self.may_have_changed()
        detail = (f"write_integrity restore {'verified' if restore_ok else 'NOT verified'} "
                  f"(restore HTTP {getattr(self.undo, 'status', None)} as {self.restorer or 'nobody'}) "
                  f"on {self.url}")
        _mark(self.run, [getattr(a, "artifact_id", "") for _, a, _ in self.attempts], restore_ok, detail)
        tried = "; ".join(f"{'anonymous' if w is None else _pid(w)} -> HTTP {getattr(a, 'status', None)}, "
                          f"{self.state(r)}" for w, a, r in self.attempts)
        evidence = (f"kind={UNAUTHORIZED_UPDATE}; target={self.method} {self.url}; reader={_pid(self.reader)} "
                    f"({self.reader_kind}); field={self.field} (from the {self.source} body); writes=[{tried}]; "
                    f"restore={'sent' if restore_sent else 'not_needed'}; "
                    f"restore_status={getattr(self.undo, 'status', None)}; restored_by={self.restorer or '-'}; "
                    f"restore_succeeded={str(restore_ok).lower()}")
        if not restore_ok:
            return _restore_failed(self.leg, self.fc, f"write {self.field}={self.before!r} back", self.url,
                                   evidence, failure, cancelled)
        if cancelled:
            raise asyncio.CancelledError
        undone = " The snapshot was written back and verified." if restore_sent else ""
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
            if self.changed(self.check) is False:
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
