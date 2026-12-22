"""The run's target change log: every non-read send (POST/PUT/PATCH/DELETE/...)
whose exchange ended 2xx, with method, path, object ref, capability, case, and its
restore status.

`TargetTransport.execute` records into the run's log (`RunContext.change_log`, always
on, in memory); the workflow engine and the write legs mark a write `restored` or
`restore_failed` when the cleanup step that undoes it runs. A failed restore is an
error-level entry: it is logged at ERROR, published on the activity feed at level
error, and listed first in the handoff and the report section (run_handoff).

Pure bookkeeping: nothing here sends a request. When run_handoff.attach gives the
run an output directory the log is rewritten atomically to <run_id>.changes.json.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger("harness.run_changes")

__all__ = ["ChangeLog", "READ_METHODS", "RESTORED", "RESTORE_FAILED", "RESTORE_NONE",
           "RESTORE_SEND", "mark_restore", "note_object", "object_ref", "observe_execution"]

SCHEMA_VERSION = 1

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

RESTORE_NONE = "none_declared"      # the write has no registered cleanup
RESTORED = "restored"
RESTORE_FAILED = "restore_failed"   # error level
RESTORE_SEND = "restore_send"       # this send IS a cleanup step

def redacted_path(url: str) -> str:
    try:
        from harness import security
        url = security.redact_secrets_in_url(url or "")
    except Exception:  # boundary: handoff bookkeeping; never decides a result
        pass
    try:
        return urlsplit(url).path or "/"
    except Exception:  # boundary: handoff bookkeeping; never decides a result
        return "/"


def url_netloc(url: str) -> str:
    try:
        return (urlsplit(url or "").netloc or "").lower()
    except Exception:  # boundary: handoff bookkeeping; never decides a result
        return ""


def object_ref(path: str, response_body: str | None = None) -> str:
    """The object a write touched: the last id-shaped path segment (the same rule
    engagement.normalize_path collapses to {id}), else a top-level scalar `id` in a
    JSON response (a create), else ""."""
    try:
        from harness.engagement import template_object_ids
        concrete = (path or "").split("/")
        templ = template_object_ids(path or "").split("/")
        if len(concrete) == len(templ):
            ids = [c for c, t in zip(concrete, templ) if t == "{id}" and c != "{id}"]
            if ids:
                return ids[-1]
    except Exception:  # boundary: handoff bookkeeping; never decides a result
        pass
    if response_body:
        try:
            data = json.loads(response_body[:65536])
        except Exception:  # boundary: handoff bookkeeping; never decides a result
            data = None
        if isinstance(data, dict):
            inner = data.get("data")
            if not isinstance(inner, dict):
                inner = data
            value = inner.get("id")
            if isinstance(value, (int, str)) and not isinstance(value, bool) and str(value):
                return f"created:{str(value)[:64]}"
    return ""


def atomic_write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Change log
# ---------------------------------------------------------------------------

class ChangeLog:
    """The run's target change log. Thread-safe; never raises into a send."""

    def __init__(self, run_id: str = ""):
        self.run_id = run_id
        self._entries: list[dict] = []
        self._lock = threading.Lock()
        self.path: Path | None = None   # set by attach(); None keeps it in memory

    def record_send(self, *, method: str, url: str, status: int | None, capability: str = "",
                    case_ref: str = "", artifact_id: str = "", principal: str = "",
                    final_url: str = "", response_body: str | None = None,
                    restore_ref: str = "") -> dict | None:
        """Record one answered send if it is a non-read method that ended 2xx.
        A non-empty `restore_ref` marks it a cleanup send (`restore_send`)."""
        method = (method or "GET").upper()
        if method in READ_METHODS or status is None or not 200 <= int(status) < 300:
            return None
        path = redacted_path(url)
        restoring = restore_ref
        entry = {
            "ts": time.time(), "run_id": self.run_id, "method": method, "path": path,
            "host": url_netloc(url), "object_ref": object_ref(path, response_body),
            "capability": capability or "", "case_ref": case_ref or "",
            "artifact_id": artifact_id or "", "principal": principal or "", "status": int(status),
            "restore_status": RESTORE_SEND if restoring else RESTORE_NONE,
            "restore_detail": restoring or "", "level": "info",
        }
        if final_url and final_url != url:
            entry["redirected_to"] = redacted_path(final_url)
        with self._lock:
            entry["seq"] = len(self._entries) + 1
            self._entries.append(entry)
        self._persist()
        return entry

    def mark_restore(self, artifact_ids, *, ok: bool, detail: str = "") -> int:
        """Set the restore status of the writes made by `artifact_ids`. Returns the
        number of entries changed. A failed restore is logged at ERROR."""
        ids = {a for a in (artifact_ids or ()) if a}
        if not ids:
            return 0
        changed: list[dict] = []
        with self._lock:
            for entry in self._entries:
                if entry["artifact_id"] in ids and entry["restore_status"] in (RESTORE_NONE, RESTORE_FAILED):
                    entry["restore_status"] = RESTORED if ok else RESTORE_FAILED
                    entry["restore_detail"] = (detail or "")[:300]
                    entry["level"] = "info" if ok else "error"
                    changed.append(dict(entry))
        for entry in changed:
            if entry["level"] == "error":
                msg = (f"RESTORE FAILED: {entry['method']} {entry['path']} "
                       f"(object {entry['object_ref'] or '?'}, {entry['capability']}) "
                       f"was not undone: {entry['restore_detail'] or 'cleanup did not complete'}")
                log.error(msg)
                try:
                    from harness import activity_feed
                    activity_feed.publish("note", msg, level="error", change=entry,
                                          run_id=self.run_id)
                except Exception:  # boundary: handoff bookkeeping; never decides a result
                    pass
        if changed:
            self._persist()
        return len(changed)

    def note_object(self, artifact_ids, *, object_ref: str = "", detail: str = "") -> int:
        """Name the object the writes made by `artifact_ids` created when the send's
        own answer did not (`object_ref`), and why a write with no registered
        cleanup was left in place (`detail`). The restore status is unchanged."""
        ids = {a for a in (artifact_ids or ()) if a}
        if not ids or not (object_ref or detail):
            return 0
        changed = 0
        with self._lock:
            for entry in self._entries:
                if entry["artifact_id"] not in ids:
                    continue
                if object_ref and not entry["object_ref"]:
                    entry["object_ref"] = object_ref[:300]
                if detail and entry["restore_status"] == RESTORE_NONE:
                    entry["restore_detail"] = detail[:300]
                changed += 1
        if changed:
            self._persist()
        return changed

    def entries(self) -> list[dict]:
        with self._lock:
            return [dict(e) for e in self._entries]

    def failed_restores(self) -> list[dict]:
        return [e for e in self.entries() if e["restore_status"] == RESTORE_FAILED]

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for e in self.entries():
            counts[e["restore_status"]] = counts.get(e["restore_status"], 0) + 1
        return {"writes": sum(counts.values()), "by_restore_status": counts,
                "restore_failed": counts.get(RESTORE_FAILED, 0)}

    def _persist(self) -> None:
        if self.path is None:
            return
        try:
            atomic_write(self.path, {"schema_version": SCHEMA_VERSION, "run_id": self.run_id,
                                      "entries": self.entries()})
        except Exception as exc:  # boundary: bookkeeping; never fail the send
            log.warning("change log persistence failed (%s)", type(exc).__name__)


def observe_execution(ctx, request, outcome, *, capability: str, case_ref: str = "") -> None:
    """TargetTransport.execute's one hook: `ctx`'s change log + handoff. Never raises."""
    try:
        method = (getattr(request, "method", "") or "GET").upper()
        url = getattr(request, "url", "") or ""
        executed = bool(getattr(outcome, "executed", False))
        rc = ctx
        log_ = getattr(rc, "change_log", None)
        if log_ is not None and outcome.outcome == "ok" and outcome.status is not None:
            session = None
            try:
                session = rc.sessions.get(getattr(outcome.artifact, "session_ref", None) or None)
            except Exception:  # boundary: handoff bookkeeping; never decides a result
                pass
            log_.record_send(
                method=method, url=url, status=outcome.status, capability=capability,
                case_ref=case_ref, artifact_id=getattr(outcome.artifact, "artifact_id", "") or "",
                principal=getattr(session, "principal_id", "") or "",
                final_url=outcome.final_url or "", response_body=outcome.body,
                restore_ref=getattr(request, "restore_ref", "") or "")
        handoff = getattr(rc, "handoff", None)
        if handoff is not None:
            handoff.note_send(method=method, url=url, executed=executed,
                              outcome=outcome.outcome, reason=outcome.error or "",
                              capability=capability)
    except Exception:  # boundary: logged at debug
        log.debug("observe_execution failed", exc_info=True)


def mark_restore(run_context, artifact_ids, *, ok: bool, detail: str = "") -> int:
    """Record the result of a cleanup that undoes the writes made by `artifact_ids`."""
    total = 0
    log_ = getattr(run_context, "change_log", None)
    if log_ is not None:
        try:
            total += log_.mark_restore(artifact_ids, ok=ok, detail=detail)
        except Exception:  # boundary: logged at debug
            log.debug("mark_restore failed", exc_info=True)
    handoff = getattr(run_context, "handoff", None)
    if handoff is not None and total:
        handoff.persist()
    return total


def note_object(run_context, artifact_ids, *, object_ref: str = "", detail: str = "") -> int:
    """Name what the writes made by `artifact_ids` created, or why they stay."""
    total = 0
    log_ = getattr(run_context, "change_log", None)
    if log_ is not None:
        try:
            total += log_.note_object(artifact_ids, object_ref=object_ref, detail=detail)
        except Exception:  # boundary: logged at debug
            log.debug("note_object failed", exc_info=True)
    handoff = getattr(run_context, "handoff", None)
    if handoff is not None and total:
        handoff.persist()
    return total
