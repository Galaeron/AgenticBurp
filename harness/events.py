"""One structured event record and one emitter for the harness's event streams (review item 19).

Before this module the harness had about ten separate streams, each with its own record
shape and its own write call: the audit log, the activity feed, the telemetry counters, the
evidence ledger, the run journal, the run manifest ledger, and so on. Each writer now builds
one `Event` (time, run id, source, kind, payload) and hands it to `emit`, which sends it to
the sink registered for its kind family (the part of `kind` before the first dot):

    audit.<type>         harness.audit_logger: the hash-chained audit file
    activity.<kind>      harness.activity_feed: the /activity ring buffer
    telemetry.<what>     harness.telemetry: the /telemetry counters

A sink keeps its own storage and formats, so every reader (the /activity and /telemetry
routes, the Burp panel, the audit verifier) sees exactly what it saw before.

`tap(fn)` adds an observer that sees every emitted event, whatever its sink: one place to
watch the whole harness. A tap only ever gets a redacted copy of the payload (the audit
log's key and value redaction), so no credential leaves through a tap. Neither a tap nor a
missing sink can raise into the writer; a sink's own errors are the sink's business (the
activity and telemetry sinks swallow theirs, as they always did).

The run id defaults to the run bound in this asyncio Task or thread (`bind_run`, which
`telemetry.bind_current_run` calls), so concurrent runs never share a bucket.
"""
from __future__ import annotations

import contextvars
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

log = logging.getLogger("harness.events")

_current_run: contextvars.ContextVar[str] = contextvars.ContextVar("telemetry_run_id", default="")


def bind_run(run_id: str | None) -> None:
    """Bind events emitted from this Task/thread to `run_id` ("" when None)."""
    _current_run.set(run_id or "")


def current_run_id() -> str:
    return _current_run.get()


@dataclass(frozen=True)
class Event:
    time: float
    run_id: str
    source: str
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)

    @property
    def family(self) -> str:
        return family_of(self.kind)

    def to_dict(self) -> dict[str, Any]:
        return {"time": self.time, "run_id": self.run_id, "source": self.source,
                "kind": self.kind, "payload": self.payload}


def family_of(kind: str) -> str:
    return kind.split(".", 1)[0]


_LOCK = threading.Lock()
_sinks: dict[str, Callable[[Event], Any]] = {}
_taps: list[Callable[[Event], None]] = []


def register_sink(family: str, sink: Callable[[Event], Any]) -> None:
    """Route every event of `family` to `sink` (replaces any earlier sink for it)."""
    with _LOCK:
        _sinks[family] = sink


def sink_for(family: str) -> Callable[[Event], Any] | None:
    with _LOCK:
        return _sinks.get(family)


def tap(fn: Callable[[Event], None]) -> Callable[[], None]:
    """Observe every emitted event (a redacted copy). Returns the function that removes it."""
    with _LOCK:
        _taps.append(fn)

    def remove() -> None:
        with _LOCK:
            if fn in _taps:
                _taps.remove(fn)
    return remove


def _redacted(event: Event) -> Event:
    from harness.audit_logger import sanitize
    try:
        payload = sanitize(event.payload)
    except Exception:  # boundary: fails closed: the payload is replaced by a redaction_failed marker
        payload = {"redaction_failed": True}
    return Event(event.time, event.run_id, event.source, event.kind, payload)


def emit(source: str, kind: str, payload: dict[str, Any] | None = None, *, run_id: str | None = None,
         sink: Callable[[Event], Any] | None = None) -> Any:
    """Build one Event and send it to `sink`, or else to the sink registered for its family.

    Returns what the sink returned (None when no sink is registered)."""
    event = Event(time=time.time(), run_id=current_run_id() if run_id is None else (run_id or ""),
                  source=source or "", kind=kind, payload=dict(payload or {}))
    target = sink if sink is not None else sink_for(event.family)
    result = target(event) if target is not None else None
    with _LOCK:
        taps = list(_taps)
    if taps:
        copy = _redacted(event)
        for fn in taps:
            try:
                fn(copy)
            except Exception:  # boundary: an observer never breaks the writer
                log.debug("event tap failed", exc_info=True)
    return result
