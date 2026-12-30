"""The team's audit log: every change and every refused try, with name, role, action, object and time.

It is a file of its own in the harness's hash-chained format (harness.events_audit_chain), beside
the state store: `team-audit/audit.log`. Nothing is deleted from it by age or size, and no route
changes it. The owner reads it on the Team page or as an export; on the machine,
`python -m harness.events_audit_chain <file>` checks the chain.

A change is written before it is made (`begun`) and again with how it ended, and one that cannot be
written is not made. An entry holds the route's own path, ids and hosts in plain form, and never a
body, a token, a query or text of the target: any other text is replaced by "(not shown)".
"""
from __future__ import annotations

import os
import re
import threading
import time
from collections import deque
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from harness import events, events_audit_chain, store
from harness.audit_logger import AuditEvent, AuditEventType, AuditLogLevel

NOT_SHOWN = "(not shown)"
FOLDER, FILE = "team-audit", "audit.log"
REFUSED_A_MINUTE = 60
_PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\[\]-]{0,99}")
_LOCK = threading.Lock()


class AuditUnavailable(OSError):
    """The entry could not be written; the change it is about must not be made."""


def path() -> Path:
    return Path(store.legacy_store_path()).with_name(FOLDER) / FILE


def plain(value: object) -> str:
    """An id, a host or a name as it may stand in the log."""
    text = str(value)
    return text if _PLAIN.fullmatch(text) and "avt_" not in text else NOT_SHOWN


def _append(record: dict) -> None:
    place = path()
    try:
        with _LOCK:
            place.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            events_audit_chain.ChainedAuditFile(place, max_archives=None).append(record)
            if os.name != "nt":
                place.chmod(0o600)
    except OSError as e:
        raise AuditUnavailable(f"the team's audit log cannot be written ({type(e).__name__})") from None


def record(kind: AuditEventType, *, name: str, account: str, role: str, action: str, about: dict[str, object],
           outcome: str, request: str = "", **more: int) -> None:
    """One entry; AuditUnavailable when it could not be written."""
    event = AuditEvent(event_type=kind, level=AuditLogLevel.INFO if kind is AuditEventType.TEAM_CHANGE else AuditLogLevel.WARNING,
                       user_id=plain(name), service="team", request_id=request or None, success=outcome != "refused",
                       data={"account": plain(account) if account else "", "role": role, "action": action,
                             "object": {str(k): plain(v) for k, v in about.items() if v not in (None, "")}, "outcome": outcome, **more})
    events.emit("team", f"audit.{kind.value}", event.to_dict(), sink=lambda _event: _append(event.to_dict()))


def change(**entry: Any) -> None:
    record(AuditEventType.TEAM_CHANGE, **entry)


class RefusedTries:
    """Refused tries, REFUSED_A_MINUTE of one name written; the next one written says how many were not."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._times: dict[str, deque[float]] = {}
        self._left_out: dict[str, int] = {}

    def add(self, *, at: float | None = None, **entry: Any) -> None:
        now, key = time.monotonic() if at is None else at, str(entry["account"] or entry["name"])
        with self._lock:
            times = self._times.setdefault(key, deque())
            while times and now - times[0] >= 60:
                times.popleft()
            if len(times) >= REFUSED_A_MINUTE:
                self._left_out[key] = self._left_out.get(key, 0) + 1
                return
            times.append(now)
            left_out = self._left_out.pop(key, 0)
        if left_out:
            entry["not_written_before"] = left_out
        record(AuditEventType.TEAM_REFUSED, outcome="refused", **entry)


REFUSED = RefusedTries()


# --- reading, for the owner -----------------------------------------------------------

def _files() -> list[Path]:
    """The log's files, oldest first."""
    place = path()
    manifest = events_audit_chain.collapse_manifest(
        events_audit_chain.read_manifest(Path(str(place) + ".manifest.jsonl")))
    kept = [place.parent / str(entry.get("file") or "") for entry in manifest if entry.get("status") == "archived"]
    return [p for p in [*kept, place] if p.is_file()]


def _records() -> Iterator[dict]:
    for one in _files():
        with one.open(encoding="utf-8", errors="replace") as lines:
            for line in lines:
                if (row := events_audit_chain.parse_line(line)) is not None:
                    yield row


def _row(entry: dict) -> dict:
    data = entry.get("data") or {}
    return {"at": entry.get("timestamp"), "name": entry.get("user_id"), "request": entry.get("request_id") or "",
            "refused": entry.get("event_type") == AuditEventType.TEAM_REFUSED.value,
            **{k: data[k] for k in ("account", "role", "action", "object", "outcome", "status", "not_written_before") if k in data}}


def newest(limit: int = 200) -> dict:
    """The newest entries first, a change and its end as one row, and whether the chain holds."""
    kept: deque[dict] = deque(maxlen=limit * 2)
    total = 0
    for entry in _records():
        kept.append(_row(entry))
        total += 1
    rows: list[dict] = []
    open_rows: dict[str, dict] = {}
    for row in kept:
        began = open_rows.pop(row["request"], None) if row["request"] and row["outcome"] != "begun" else None
        if began is not None:
            began.update(outcome=row["outcome"], status=row.get("status"), object=row.get("object"))
            continue
        rows.append(row)
        if row["outcome"] == "begun" and row["request"]:
            open_rows[row["request"]] = row
    checked = events_audit_chain.verify(path())
    return {"entries": rows[::-1][:limit], "total": total, "chain_ok": checked["ok"], "chain_errors": checked["errors"][:20]}


def export() -> bytes:
    """Every line as it is stored, oldest first, so that the chain can be checked elsewhere."""
    return b"".join(one.read_bytes() for one in _files())
