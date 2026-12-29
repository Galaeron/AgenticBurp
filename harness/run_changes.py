"""The run's target change log: every non-read send (POST/PUT/PATCH/DELETE/...)
whose exchange ended 2xx, with method, path, object ref, capability, case, and its
restore status. A read the discovery steps sent to a state-changing-looking address
(destructive_urls; engagement.discovery_state_changing) is a change as well: it is
logged unless the target refused it (4xx).

`TargetTransport.execute` records into the run's log (`RunContext.change_log`, always
on, in memory); the workflow engine and the write legs mark a write `restored` or
`restore_failed` when the cleanup step that undoes it runs. A failed restore is an
error-level entry: it is logged at ERROR, published on the activity feed at level
error, and listed first in the handoff and the report section (run_handoff).

The log also holds the run's foreign-object cap (`ForeignObjects`): per finding, the
distinct objects another identity owns that the validators' checks touched, reads and
writes alike. A finding's checks touch at most FOREIGN_OBJECT_CAP of them; a send to
one more is refused before it goes out (`FindingObjects.admit`), and the result names
the refusal (FOREIGN_OBJECT_CAP_REASON) and the ids it touched.

Pure bookkeeping: nothing here sends a request. When run_handoff.attach gives the
run an output directory the log is rewritten atomically to <run_id>.changes.json.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger("harness.run_changes")

__all__ = ["ChangeLog", "FOREIGN_OBJECT_CAP", "FOREIGN_OBJECT_CAP_REASON", "FindingObjects",
           "ForeignObjects", "READ_METHODS", "finding_objects", "foreign_object_id", "RESTORED", "RESTORE_FAILED", "RESTORE_NONE",
           "RESTORE_SEND", "mark_restore", "note_object", "object_ref", "observe_execution"]

SCHEMA_VERSION = 1

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

RESTORE_NONE = "none_declared"      # the write has no registered cleanup
RESTORED = "restored"
RESTORE_FAILED = "restore_failed"   # error level
RESTORE_SEND = "restore_send"       # this send IS a cleanup step

# Per finding, at most this many distinct objects owned by another identity are touched.
FOREIGN_OBJECT_CAP = 3
FOREIGN_OBJECT_CAP_REASON = "foreign_object_cap"

_DIGEST_KEY = secrets.token_bytes(16)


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
        self.foreign_objects = ForeignObjects()

    def record_send(self, *, method: str, url: str, status: int | None, capability: str = "",
                    case_ref: str = "", artifact_id: str = "", principal: str = "",
                    final_url: str = "", response_body: str | None = None,
                    restore_ref: str = "", state_changing: str = "") -> dict | None:
        """Record one answered send if it is a non-read method that ended 2xx, or a read
        of an address whose word `state_changing` names a change, unless refused (4xx).
        A non-empty `restore_ref` marks it a cleanup send (`restore_send`)."""
        method = (method or "GET").upper()
        if status is None:
            return None
        if method in READ_METHODS:
            if not state_changing or 400 <= int(status) < 500:
                return None
        elif not 200 <= int(status) < 300:
            return None
        path = redacted_path(url)
        restoring = restore_ref
        entry = {
            "ts": time.time(), "run_id": self.run_id, "method": method, "path": path,
            "host": url_netloc(url), "object_ref": object_ref(path, response_body),
            "capability": capability or "", "case_ref": case_ref or "",
            "artifact_id": artifact_id or "", "principal": principal or "", "status": int(status),
            "restore_status": RESTORE_SEND if restoring else RESTORE_NONE,
            "restore_detail": restoring or (f"{method} of a state-changing address ({state_changing})"
                                            if state_changing and method in READ_METHODS else ""),
            "level": "info",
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


# The steps that request addresses nobody captured: their reads can be changes.
_DISCOVERY_CAPABILITIES = frozenset({"crawler", "surface_discovery", "surface_discovery_ffuf",
                                     "role_crawl", "feature_workflow", "hidden_params"})


def _state_changing_read(ctx, method: str, url: str, final_url: str, capability: str) -> str:
    """The word that makes a discovery read look state-changing, at its own address or the
    one it was redirected to; "" for any other send. With engagement.discovery_state_changing
    on, discovery's guesses are judged as guesses."""
    if method not in READ_METHODS or capability not in _DISCOVERY_CAPABILITIES:
        return ""
    from harness import config_model, destructive_urls
    found = destructive_urls.state_change(url) or destructive_urls.state_change(final_url)
    if found is None and destructive_urls.state_change(url, guessed=True) and config_model.section_of(
            getattr(ctx, "config", None), "engagement").discovery_state_changing:
        found = destructive_urls.state_change(url, guessed=True)
    return found.word if found is not None else ""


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
                final_url=outcome.final_url or "",
                response_body=outcome.body if getattr(request, "answer_note", None) is None else "",
                restore_ref=getattr(request, "restore_ref", "") or "",
                state_changing=_state_changing_read(rc, method, url, outcome.final_url or "",
                                                    capability))
        handoff = getattr(rc, "handoff", None)
        if handoff is not None:
            handoff.note_send(method=method, url=url, executed=executed,
                              outcome=outcome.outcome, reason=outcome.error or "",
                              capability=capability,
                              guardrail=getattr(outcome, "guardrail", None))
    except Exception:  # boundary: logged at debug
        log.debug("observe_execution failed", exc_info=True)


def note_guardrail(run_context, *, method: str, url: str, capability: str,
                   guardrail: dict | None, reason: str = "") -> None:
    """A refusal made outside the run transport (a leg's own gate call, e.g.
    authorize_burst), noted in the run's handoff. Never raises."""
    if not guardrail:
        return
    try:
        handoff = getattr(run_context, "handoff", None)
        if handoff is not None:
            handoff.note_send(method=method, url=url, executed=False, outcome="blocked",
                              reason=reason or guardrail.get("reason", ""), capability=capability,
                              guardrail=guardrail)
    except Exception:  # boundary: handoff bookkeeping; never decides a result
        log.debug("note_guardrail failed", exc_info=True)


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


# ---------------------------------------------------------------------------
# Foreign-object cap
# ---------------------------------------------------------------------------

class ForeignObjects:
    """The distinct objects another identity owns that each finding's checks touched
    in one run, keyed by the finding's issue key (`issue_key_of`). Reads and writes
    share one cap; a re-touch of an object already counted is free. Thread-safe."""

    def __init__(self, cap: int = FOREIGN_OBJECT_CAP):
        self.cap = cap
        self._by_key: dict[str, list[str]] = {}
        self._lock = threading.Lock()

    def claim(self, key: str, object_id: str) -> bool:
        """True when `object_id` may be touched for finding `key` (already counted,
        or under the cap, and then counted); False when the cap is spent."""
        with self._lock:
            ids = self._by_key.setdefault(key, [])
            if object_id in ids:
                return True
            if len(ids) >= self.cap:
                return False
            ids.append(object_id)
            return True

    def touched(self, key: str) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._by_key.get(key, ()))


def foreign_object_id(url: str) -> str:
    """The object a send to `url` names: its path and query, secrets redacted. Two objects that differ
    only in a redacted value stay two: a digest, keyed for this process, tells them apart."""
    mark = ""
    try:
        from harness import security
        shown = security.redact_secrets_in_url(url or "")
        if shown != url:
            mark = " #" + hmac.new(_DIGEST_KEY, (url or "").encode("utf-8", "replace"), "sha256").hexdigest()[:8]
        url = shown
    except Exception:  # boundary: bookkeeping; the raw URL still names the object
        pass
    try:
        parts = urlsplit(url or "")
    except Exception:  # boundary: bookkeeping; the raw URL still names the object
        return url or ""
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "") + mark


def issue_key_of(finding, url: str, method: str = "") -> str:
    """The issue a finding names, for the cap: its class, method, origin and endpoint
    family (object ids collapsed), the coordinates issues.issue_key groups on, so the
    findings of one issue share one cap."""
    import hashlib
    try:
        from harness.categories import finding_class
        from harness.path_keys import template_object_ids
        cls = finding_class(getattr(finding, "vulnerability_class", "") or "")
        parts = urlsplit(url or "")
        family = template_object_ids(parts.path or "/")
        origin = f"{parts.scheme}://{(parts.netloc or '').lower()}"
    except Exception:  # boundary: an unparsable finding keys on its own id
        cls, family, origin = getattr(finding, "vulnerability_class", "") or "", url or "", ""
    parts_ = (cls, (method or "").upper(), origin, family)
    return hashlib.sha256("\x1f".join(parts_).encode("utf-8")).hexdigest()[:16]


class FindingObjects:
    """One validator's view of one finding's cap: `admit` before each send that
    touches a foreign object; `stamp` the result with the ids touched and, when a
    send was refused, the named reason."""

    def __init__(self, tracker: ForeignObjects, key: str):
        self.tracker = tracker
        self.key = key
        self.ids: list[str] = []
        self.refused: list[str] = []

    def admit(self, object_id: str) -> bool:
        if not object_id:
            return True
        if self.tracker.claim(self.key, object_id):
            if object_id not in self.ids:
                self.ids.append(object_id)
            return True
        if object_id not in self.refused:
            self.refused.append(object_id)
            log.info("foreign-object cap: %s not sent for finding %s (%d objects owned by "
                     "another identity already touched)", object_id, self.key, self.tracker.cap)
        return False

    def refusal_text(self) -> str:
        if not self.refused:
            return ""
        return (f"Not sent ({FOREIGN_OBJECT_CAP_REASON}): {', '.join(self.refused)}; this finding's "
                f"checks already touched {self.tracker.cap} objects owned by another identity "
                f"({', '.join(self.tracker.touched(self.key))}), the per-finding cap.")

    def stamp(self, result):
        """Put the ids touched on `result` and name any refusal in its evidence and
        limitation. Returns `result`."""
        if result is None:
            return result
        earlier = tuple(getattr(result, "foreign_object_ids", ()) or ())
        result.foreign_object_ids = tuple(dict.fromkeys(earlier + tuple(self.ids)))
        text = self.refusal_text()
        if text:
            result.evidence = f"{result.evidence} {text}".strip() if result.evidence else text
            if not result.limitation:
                result.limitation = text
        return result


def finding_objects(run_context, finding, url: str, method: str = "") -> FindingObjects:
    """The cap view for `finding` (exchange `url`, `method`): the run's tracker on its
    change log, else a tracker of this one call (a context with no change log)."""
    log_ = getattr(run_context, "change_log", None)
    tracker = getattr(log_, "foreign_objects", None)
    if not isinstance(tracker, ForeignObjects):
        tracker = ForeignObjects()
    return FindingObjects(tracker, issue_key_of(finding, url, method))
