"""The web UI for autonomous runs, served by the harness's own app at /ui.

Three static files (harness/ui/: index.html, app.js, app.css, no build step) and the
read routes the page needs beside the existing API:

    GET  /ui, /ui/app.js, /ui/app.css     the page; public (it holds no data), served
                                          with a strict Content-Security-Policy
    GET  /ui/api/overview                 scope, operating profiles, run limits, master switch,
                                          the unsafe-mode status (read-only), and for the
                                          Unsafe agent page its limit caps and the server's
                                          unsafe agent runs
    GET  /ui/api/runs                     the run manager: every investigation job (all hosts)
                                          with progress and counts, plus the past runs known
                                          only by their run manifest in runs.output_dir
    GET  /ui/api/runs/{job_id}            one run, its progress and (once terminal) result
    GET  /ui/api/runs/{job_id}/findings   the findings stored for the run's attempts, each with
                                          the lifecycle state the store gives it and its bound
                                          proof's assessment; the run's explored leads (proof
                                          tiers) and what was tested clean
    GET  /ui/api/runs/{job_id}/reports    the report outputs for the run: links to the existing
                                          /report, /report/sarif, leads and write-up routes, the
                                          run result, and the run's own artifact files
    GET  /ui/api/runs/{job_id}/artifacts/{kind}
                                          one of the run's files (manifest, handoff, changes)
    GET  /ui/api/runs/{job_id}/events     the run's event log (every harness.events kind)
    GET  /ui/api/agents                   the agent roster and what each agent did last
    GET  /ui/api/catalog                  every API route, marked active/mutating, for the Tools tab
    POST /ui/api/engagement/{host}/investigate
                                          start a run under another operating profile

The page authenticates as any other client: the operator pastes the bearer token, and
every request goes through build_app's middleware (token on every read and write, the
cross-site and Origin checks). Starting with the server's own profile and stopping a
run use the existing routes (POST /engagement/{host}/investigate and its /cancel).
Reports are the existing generators behind their existing routes; this module only lists
them and reads the files a run already wrote. It never decides a finding's state: the
findings rows carry the lifecycle_state the store (confirmation_gate) gave them.

A per-run profile (owner decision 2026-12-15) runs the existing investigate handler with
an orchestrator built for that profile from the startup config (config.local.yaml keys
still win over an enabling profile, as at startup). It needs the server's master switch
(the shared admission dependency) AND the profile's own validators.active_enabled: a
profile narrows or selects behaviour, it never bypasses the live switch.

Unsafe mode is read-only here: only config.local.yaml turns the switch on and holds the
acknowledgement (unsafe_mode.py). The overview carries the switch's status, the
acknowledgement and whether a run may ask for it now, so the page can offer or disable its
toggle; the run start's own gate (server_admission.admit_unsafe_mode) still decides. Each
run row says whether it ran in unsafe mode, from its run manifest's `unsafe_mode` block or
the unsafe-run index beside the manifests.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import re
import threading
import time as _time
import types
from collections import Counter, OrderedDict, deque
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import Response
from fastapi.routing import APIRoute

from harness import server_admission, server_routes_exports, server_team_views, team_access
from harness.scope_lock import scope_problems
from harness.telemetry import record_error
from harness.server_admission import _ACTIVE_TRAFFIC, _admit_active_traffic
from harness.server_routes_investigate import InvestigateRequest

if TYPE_CHECKING:
    from harness.server_app import HarnessServer

log = logging.getLogger("harness.server")

UI_DIR = Path(__file__).resolve().parent / "ui"
# Served path -> (file in UI_DIR, media type). server_app._PUBLIC_READS lists these paths.
# The scripts load in this order (index.html): app.js defines the shared helpers, each
# view file adds its tab, boot.js starts the page.
UI_SCRIPTS = ("app.js", "refresh.js", "runs.js", "run_reports.js", "start_import.js", "start.js", "agents.js", "settings.js", "tools.js",
              "unsafe_limits.js", "unsafe_agent.js", "team.js", "boot.js")
UI_FILES: dict[str, tuple[str, str]] = {
    "/ui": ("index.html", "text/html; charset=utf-8"),
    **{f"/ui/{name}": (name, "text/javascript; charset=utf-8") for name in UI_SCRIPTS},
    "/ui/app.css": ("app.css", "text/css; charset=utf-8"),
}
# The page loads only its own script and style and talks only to this origin; it can
# not be framed. Every value it shows is set as text (app.js never parses HTML).
UI_HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; "
                                "connect-src 'self'; img-src 'self'; base-uri 'none'; "
                                "form-action 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
}
PROFILE_RUN_PATH = "/ui/api/engagement/{host}/investigate"
_EVENT_PAYLOAD_CAP = 4000
_RUN_BOUNDS = {"max_nodes": [1, 100], "step_budget": [1, 64], "max_chain_rounds": [0, 10],
               "discovery_max_probes": [1, 20000], "discovery_max_endpoints": [0, 100000]}


class ProfileRunRequest(InvestigateRequest):
    """POST /engagement/{host}/investigate's body plus the run's operating profile."""
    operating_profile: str


# --- the run event log (a harness.events tap) -----------------------------------

class RunEventLog:
    """The last events of each recent run, from a harness.events tap (redacted copies).

    Bounded: `max_runs` runs (least recently written dropped first), `per_run` events
    each. Events with no run id are not kept (the process-wide /activity feed has them)."""

    def __init__(self, *, max_runs: int = 64, per_run: int = 2000):
        self._lock = threading.Lock()
        self._runs: OrderedDict[str, deque] = OrderedDict()
        self._seq = 0
        self.max_runs = max_runs
        self.per_run = per_run

    def record(self, event: Any) -> None:
        run_id = getattr(event, "run_id", "")
        if not run_id:
            return
        row = event.to_dict()
        try:
            text = json.dumps(row["payload"], default=str)
        except (TypeError, ValueError):
            text = ""
            row["payload"] = {"unserializable": True}
        if len(text) > _EVENT_PAYLOAD_CAP:
            row["payload"] = {"truncated": True, "preview": text[:_EVENT_PAYLOAD_CAP]}
        with self._lock:
            self._seq += 1
            row["seq"] = self._seq
            buf = self._runs.get(run_id)
            if buf is None:
                buf = self._runs[run_id] = deque(maxlen=self.per_run)
            self._runs.move_to_end(run_id)
            buf.append(row)
            while len(self._runs) > self.max_runs:
                self._runs.popitem(last=False)

    def since(self, run_id: str, seq: int = 0, limit: int = 500) -> dict:
        with self._lock:
            rows = list(self._runs.get(run_id) or ())
            latest = self._seq
        newer = [r for r in rows if r["seq"] > seq]
        return {"run_id": run_id, "latest_seq": latest, "total": len(rows), "events": newer[-limit:]}

    def counts(self, run_id: str) -> dict:
        with self._lock:
            rows = list(self._runs.get(run_id) or ())
        out: dict[str, int] = {}
        for r in rows:
            family = str(r.get("kind", "")).split(".", 1)[0]
            out[family] = out.get(family, 0) + 1
        return out


EVENT_LOG = RunEventLog()
_TAP_LOCK = threading.Lock()
_TAP_INSTALLED = False


def ensure_event_tap() -> None:
    """Install the run event log's tap once per process."""
    global _TAP_INSTALLED
    with _TAP_LOCK:
        if not _TAP_INSTALLED:
            from harness import events
            events.tap(EVENT_LOG.record)
            _TAP_INSTALLED = True


# --- per-run operating profile --------------------------------------------------

class _ProfileServer:
    """`srv` seen with another orchestrator and that orchestrator's resolved config.

    Every other name reads through to `srv`: the job table, the job store and the
    run limits are the server's own, so a profile run is listed, polled, capped and
    cancelled exactly like any other. HarnessServer methods are re-bound to this view
    so the ones that read `self.orchestrator`, `self.config` or the typed
    `self.settings` see the profile's."""

    def __init__(self, srv: Any, orchestrator: Any):
        object.__setattr__(self, "_srv", srv)
        object.__setattr__(self, "orchestrator", orchestrator)
        object.__setattr__(self, "config", orchestrator.config)
        object.__setattr__(self, "settings", orchestrator.settings)

    def __getattr__(self, name: str) -> Any:
        srv = object.__getattribute__(self, "_srv")
        if name not in vars(srv):
            static = inspect.getattr_static(type(srv), name, None)
            if isinstance(static, types.FunctionType):
                return types.MethodType(static, self)
        return getattr(srv, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(object.__getattribute__(self, "_srv"), name, value)


def _build_profile_orchestrator(srv: Any, profile: str) -> Any:
    """A new Orchestrator over the server's startup config under `profile`."""
    from harness.orchestrator import Orchestrator
    config = dict(srv.config)
    config["operating_profile"] = profile
    return Orchestrator(config, explicit_keys=set(srv.explicit_keys))


def _profile_catalogue(srv: Any) -> dict:
    from harness.config_schema import _PASSIVE_FORCE_OFF_KNOBS, OPERATING_PROFILES
    explicit = set(srv.explicit_keys)
    profiles = {}
    for name, preset in OPERATING_PROFILES.items():
        profiles[name] = {
            "knobs": dict(preset),
            # Keys config.local.yaml sets: an enabling profile leaves these as the operator wrote them.
            "operator_overrides": sorted(k for k in preset if k in explicit),
            "turns_on": sorted(k for k, v in preset.items() if v is True and k not in explicit),
        }
    return {"server_profile": str(srv.config.get("operating_profile") or "none"),
            "profiles": profiles, "passive_force_off": list(_PASSIVE_FORCE_OFF_KNOBS)}


# --- job views ------------------------------------------------------------------

def _resume_view(srv: Any, job: dict, *, exact: bool = False) -> dict | None:
    """Whether a stopped job can be resumed: {possible, note}, None while it runs. An
    interrupted job resumes from its run journal, any other from the coverage checkpoint in
    its result; `exact` also compares the checkpoint with this server's source and
    configuration (it reads the source files). The run start checks again. Blocking."""
    if job.get("status") in srv._RUNNING_STATUSES:
        return None
    key = (job.get("result_summary") or {}).get("checkpoint_key")
    if key:
        if not exact:
            return {"possible": True, "note": "from its saved coverage"}
        from harness.coverage_tracker import resume_context_key
        if key == resume_context_key(srv.config):
            return {"possible": True, "note": "from its saved coverage"}
        return {"possible": False, "note": "the harness source or configuration changed since it ran"}
    if job.get("result_available"):
        return {"possible": False, "note": "its result holds no coverage to continue from"}
    if not srv.settings.runs.journal:
        return {"possible": False, "note": "it left no result, and the run journal is off (runs.journal)"}
    from harness.run_journal import RunJournal
    root = job.get("journal_root") or job["job_id"]
    if RunJournal(srv._run_journal_path(), root, "").has_any(any_context=True):
        return {"possible": True, "note": "from its journal, with the same roles, settings and configuration"}
    return {"possible": False, "note": "it stopped before any unit of work was saved"}


def _progress(srv: Any, job: dict) -> dict:
    """Live progress of an in-process job: request ceiling, phases, elapsed time."""
    started = job.get("started_at") or _time.time()
    out: dict[str, Any] = {"elapsed_seconds": round((job.get("finished_at") or _time.time()) - started, 1),
                           "events": EVENT_LOG.counts(job["job_id"])}
    context = job.get("run_context")
    if context is not None:
        try:
            out["requests"] = context.budget.state()
        except Exception as exc:  # boundary: display only; the view shows no count, error recorded
            record_error("web_ui.run_view.requests", exc, detail=str(job.get("job_id", "")))
            out["requests"] = None
        out["cancel_requested"] = bool(getattr(getattr(context, "cancel", None), "cancelled", False))
        try:
            from harness import run_handoff
            handoff = run_handoff.for_run(context)
            if handoff is not None:
                out.update(_handoff_view(handoff.snapshot()))
        except Exception as exc:  # boundary: display only; the view names the error
            out["handoff_error"] = type(exc).__name__
    return out


def _handoff_view(snap: Any) -> dict:
    """Phases and untested counts of a run handoff snapshot (live or from its file)."""
    if not isinstance(snap, dict):
        return {}
    untested = snap.get("untested")
    untested = untested if isinstance(untested, dict) else {}
    return {"phases": snap.get("phases"),
            "untested": {k: (v.get("count") if isinstance(v, dict) else len(v or []))
                         for k, v in untested.items()}}


def _run_row(srv: Any, job: dict, profiles: dict, record: dict | None = None) -> dict:
    """The run-manager row of a job of this server, from its stored summary (never its
    result); `record` is its manifest summary."""
    row = srv._job_listed(job)
    row["source"] = "job"
    row["profile"] = profiles.get(job["job_id"]) or (record or {}).get("profile") or "server"
    live = srv._INVESTIGATE_JOBS.get(job["job_id"])
    row["progress"] = _progress(srv, live) if live is not None else {
        "elapsed_seconds": round((job.get("finished_at") or _time.time()) - (job.get("started_at") or _time.time()), 1),
        "events": EVENT_LOG.counts(job["job_id"])}
    sent = (row.get("result_summary") or {}).get("request_count")
    if "requests" not in row["progress"] and isinstance(sent, int):
        # A finished run's transport is closed: report what it sent, from its result.
        row["progress"]["requests"] = {"used": sent, "max_requests": None, "final": True}
    row["counts"] = _counts(row.get("result_summary"), record)
    row["model_review"] = (row.get("result_summary") or {}).get("model_review") or (record or {}).get("model_review")
    return row


# --- the run manager's past runs: the run manifests in runs.output_dir ---------------

_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
# The files the harness writes for each run in runs.output_dir (run_manifest, run_handoff).
RUN_ARTIFACTS: dict[str, tuple[str, str]] = {
    "manifest": (".json", "Run manifest"),
    "handoff": (".handoff.json", "Run handoff: what was not tested"),
    "changes": (".changes.json", "Target change log"),
}
_SIDE_FILES = tuple(suffix for suffix, _ in RUN_ARTIFACTS.values() if suffix != ".json")
RECORD_LIMIT = 300


def _output_dir(srv: Any) -> Path:
    from harness import run_handoff
    return run_handoff.output_dir_for(srv.config)


def _artifact_path(srv: Any, run_id: str, kind: str) -> Path | None:
    """The path of one of a run's files; None for an unknown kind or a malformed id."""
    if kind not in RUN_ARTIFACTS or not _RUN_ID.fullmatch(run_id or ""):
        return None
    return _output_dir(srv) / f"{run_id}{RUN_ARTIFACTS[kind][0]}"


def _read_json(path: Path | None) -> Any:
    if path is None:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _record_summary(doc: Any) -> dict | None:
    """The run-manager summary of one run manifest; None for a file that is not one."""
    if not isinstance(doc, dict) or not isinstance(doc.get("run_id"), str) \
            or not _RUN_ID.fullmatch(doc["run_id"]) or "target_identifier" not in doc:
        return None
    config = doc.get("config")
    config = config if isinstance(config, dict) else {}
    findings = doc.get("finding_summary")
    findings = findings if isinstance(findings, dict) else {}
    finished = doc.get("finished_at")
    return {"run_id": doc["run_id"], "target": doc.get("target_identifier"),
            "status": doc.get("completion_status") or ("unfinished" if finished is None else "unknown"),
            "started_at": doc.get("started_at"), "finished_at": finished,
            "profile": config.get("operating_profile") if isinstance(config.get("operating_profile"), str) else None,
            "request_count": _int(doc.get("request_count")),
            "confirmed_issues": _int(doc.get("confirmed_issues")),
            "records": _int(findings.get("records")),
            "unproven_records": _int(findings.get("unproven_records")),
            "stop_reason": doc.get("stop_reason"), "degraded": doc.get("degraded"),
            "model_review": doc.get("model_review") if isinstance(doc.get("model_review"), dict) else None,
            "unsafe_acknowledgement": _manifest_unsafe(doc)}


def _manifest_unsafe(doc: dict) -> dict | None:
    """The acknowledgement of a manifest that records an unsafe-mode run; None for a
    safe run (or a manifest written before the field existed)."""
    block = doc.get("unsafe_mode")
    if not isinstance(block, dict) or block.get("enabled") is not True:
        return None
    ack = block.get("acknowledgement")
    return dict(ack) if isinstance(ack, dict) else {}


# --- unsafe mode: the switch's status and each run's mark ---------------------------

UNSAFE_OFF_REASON = "off: set unsafe_mode.enabled and engagement_terms in config.local.yaml"


def unsafe_mode_view(settings: Any) -> dict:
    """The unsafe-mode status /health/details gives (unsafe_mode.status), plus whether
    a run may ask for unsafe mode now (`available`) and, when not, why (`reason`).
    The run start's own gate checks the same rule again."""
    from harness import unsafe_mode
    view = unsafe_mode.status(settings)
    if not view.get("enabled"):
        return {**view, "available": False, "reason": UNSAFE_OFF_REASON}
    refusal = unsafe_mode.run_start_refusal(settings)
    return {**view, "available": not refusal, "reason": refusal}


def unsafe_agent_view(srv: Any, unsafe: dict) -> dict:
    """What the Unsafe agent page needs beside the /unsafe-agent routes and GET /settings
    (which carries the limits): the modes and the server's unsafe agent runs (id, status,
    target, times; listed only while unsafe mode is available, as every /unsafe-agent
    route refuses otherwise)."""
    from harness import server_routes_unsafe_agent as agent_routes
    from harness.unsafe_agent.run import MODES
    runs = []
    if unsafe.get("available"):
        held = agent_routes.runs_of(srv).values()
        runs = [{"run_id": r.run_id, "status": r.status, "target": r.target_url, "mode": r.mode,
                 "started_at": r.started_at, "finished_at": r.finished_at}
                for r in sorted(held, key=lambda r: r.started_at, reverse=True)]
    return {"modes": list(MODES), "runs": runs}


def shell_tools_view(srv: Any, unsafe: dict) -> dict | None:
    """The unsafe agent's bash and browser tools for a run against the acknowledged target
    now (shell.status: on, or the first unmet condition), None while unsafe mode is not
    available. A bare acknowledged host is checked as plain http, the only scheme the tools
    take. Read-only; it may ask Docker, so the route calls it off the event loop."""
    from harness.unsafe_agent import shell
    if not unsafe.get("available"):
        return None
    target = str((unsafe.get("acknowledgement") or {}).get("target") or "")
    if target and not re.match(r"(?i)^https?://", target):
        target = f"http://{target}/"
    return shell.status(srv.loaded_config, target)


class UnsafeRunIndex:
    """The unsafe-run index (unsafe_mode.INDEX_NAME) by run id, re-read only when the
    file's size or mtime changes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._key: tuple[str, int, int] | None = None
        self._runs: dict[str, dict] = {}

    def runs(self, output_dir: Path) -> dict[str, dict]:
        from harness import unsafe_mode
        path = Path(output_dir) / unsafe_mode.INDEX_NAME
        try:
            stat = path.stat()
        except OSError:
            return {}
        key = (str(path), stat.st_mtime_ns, stat.st_size)
        with self._lock:
            if key == self._key:
                return self._runs
        runs: dict[str, dict] = {}
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return {}
        for raw in text.splitlines():
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            if isinstance(entry, dict) and isinstance(entry.get("run_id"), str):
                runs[entry["run_id"]] = entry
        with self._lock:
            self._key, self._runs = key, runs
        return runs


def _mark_unsafe(row: dict, attempts: list[str], record: dict | None, index: dict[str, dict]) -> dict:
    """Set the row's unsafe mark: `unsafe_mode` true when the run's manifest records an
    unsafe run or the index lists any of its attempts, with the acknowledgement."""
    ack = (record or {}).get("unsafe_acknowledgement")
    if ack is None:
        listed = next((index[a] for a in attempts if a in index), None)
        if listed is not None:
            ack = listed.get("acknowledgement") if isinstance(listed.get("acknowledgement"), dict) else {}
    row["unsafe_mode"] = ack is not None
    row["unsafe_acknowledgement"] = ack
    return row


def _counts(result_summary: dict | None, record: dict | None) -> dict:
    """A run's counts as the run's own result and manifest recorded them (never recomputed)."""
    summary, record = result_summary or {}, record or {}

    def first(*values: Any) -> int | None:
        return next((v for v in map(_int, values) if v is not None), None)
    return {"findings": first(record.get("records"), summary.get("findings")),
            "unproven": first(record.get("unproven_records")),
            "confirmed_issues": first(summary.get("confirmed_issues"), record.get("confirmed_issues")),
            "requests": first(summary.get("request_count"), record.get("request_count"))}


class RunRecords:
    """Summaries of the run manifests in runs.output_dir, newest first. A file is re-read
    only when its size or mtime changes: the run list polls every 2 s."""

    def __init__(self, limit: int = RECORD_LIMIT):
        self.limit = limit
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[tuple[int, int], dict | None]] = {}

    def list(self, output_dir: Path) -> list[dict]:
        entries = []
        try:
            with os.scandir(output_dir) as found:
                for entry in found:
                    if not entry.name.endswith(".json") or entry.name.endswith(_SIDE_FILES):
                        continue
                    try:
                        stat = entry.stat()
                    except OSError:
                        continue
                    entries.append((stat.st_mtime_ns, entry.name, stat.st_size))
        except OSError:
            return []
        entries.sort(reverse=True)
        out, keep = [], set()
        for mtime, name, size in entries[: self.limit]:
            path = Path(output_dir) / name
            keep.add(str(path))
            with self._lock:
                hit = self._cache.get(str(path))
            if hit is not None and hit[0] == (mtime, size):
                summary = hit[1]
            else:
                summary = _record_summary(_read_json(path))
                with self._lock:
                    self._cache[str(path)] = ((mtime, size), summary)
            if summary is not None:
                out.append(summary)
        with self._lock:
            for key in [k for k in self._cache if k not in keep]:
                del self._cache[key]
        return out


def _record_row(record: dict, base_url: str | None = None) -> dict:
    """The run-manager row of a past run known only by its manifest."""
    started, finished = record.get("started_at"), record.get("finished_at")
    status = record.get("status")
    if status in ("running", "cancelling"):
        # Its manifest was never closed and no job of this store runs it.
        status = "unfinished"
    elapsed = (round(finished - started, 1)
               if isinstance(started, (int, float)) and isinstance(finished, (int, float)) else None)
    progress: dict[str, Any] = {"elapsed_seconds": elapsed,
                                "events": EVENT_LOG.counts(record["run_id"])}
    if record.get("request_count") is not None:
        progress["requests"] = {"used": record["request_count"], "max_requests": None, "final": True}
    return {"job_id": record["run_id"], "host": record.get("target"), "base_url": base_url,
            "status": status, "started_at": started, "finished_at": finished,
            "profile": record.get("profile") or "unknown", "source": "record",
            "stop_reason": record.get("stop_reason"), "degraded": record.get("degraded"),
            "model_review": record.get("model_review"),
            "counts": _counts(None, record), "progress": progress}


def _record_run(srv: Any, run_id: str) -> dict | None:
    """A past run known only by its manifest, shaped like a job (host, base_url, attempts)."""
    record = _record_summary(_read_json(_artifact_path(srv, run_id, "manifest")))
    if record is None or record["run_id"] != run_id or team_access.hidden(record.get("target")):
        return None
    handoff = _read_json(_artifact_path(srv, run_id, "handoff"))
    target = str(record.get("target") or "")
    base_url = (handoff.get("base_url") if isinstance(handoff, dict) else None) \
        or (target if "//" in target else f"http://{target}/")
    return {"job_id": run_id, "host": target, "base_url": base_url, "status": record["status"],
            "started_at": record.get("started_at"), "finished_at": record.get("finished_at"),
            "attempt_run_ids": [run_id], "record": record}


async def _find_run(srv: Any, job_id: str) -> tuple[dict, bool]:
    """(run summary, is_job): a job of this server (live or in the durable job store), else
    a past run known by its manifest. 404 when neither knows the id."""
    from harness.job_status import JobStatusStore
    srv._evict_memory_jobs()

    def stored() -> dict | None:
        srv._maintain_job_store()
        return srv._job_store().get_summary(job_id)
    kept = await asyncio.to_thread(stored)
    live = srv._INVESTIGATE_JOBS.get(job_id)
    if live is not None and team_access.hidden(live["host"]):
        live = None
    if live is not None and (kept is None or kept["status"] != live["status"] or live.get("persistence_error")
                             or live["status"] in srv._RUNNING_STATUSES):
        return {**JobStatusStore.summary(live), "persistence_error": live.get("persistence_error")}, True
    if kept:
        return kept, True
    record = await asyncio.to_thread(_record_run, srv, job_id)
    if record is None:
        raise HTTPException(status_code=404, detail="unknown run")
    return record, False


def _attempts(run: dict) -> list[str]:
    return [a for a in (run.get("attempt_run_ids") or [run["job_id"]]) if isinstance(a, str) and a]


# A bound proof's assessment fields, copied as the store recorded them (never re-derived
# here; proven_by of a record written before the field reads as evidence.proven_by_of_dict says).
_ASSESSMENT_KEYS = ("counterevidence", "confidence_rationale", "impact_hits", "impact_trials",
                    "impact_unit", "measured_impact")


def _proofs_by_case(rows: list[dict]) -> dict[str, list[dict]]:
    from harness import store
    cases = sorted({str(r["case_id"]) for r in rows if r.get("case_id")})
    return {case: store.proofs_for_case(case) for case in cases}


def _proof_view(row: dict, proofs_by_case: dict[str, list[dict]]) -> dict | None:
    """The proof a finding is bound to (same proof_id in its case): verdict, validator,
    proven_by and the assessment fields it has; None when the finding has no stored proof."""
    from harness.evidence import proven_by_of_dict
    wanted = row.get("proof_id")
    proof = next((p for p in reversed(proofs_by_case.get(str(row.get("case_id") or ""), []))
                  if wanted and p.get("proof_id") == wanted), None)
    if proof is None:
        return None
    view = {"proof_id": wanted, "verdict": proof.get("verdict") or "",
            "validator": proof.get("validator") or "", "proven_by": proven_by_of_dict(proof)}
    view.update({k: proof[k] for k in _ASSESSMENT_KEYS if proof.get(k) not in (None, "", [])})
    return view


def _run_leads(srv: Any, attempts: list[str]) -> list[dict]:
    """The leads the harness proof recorded for this run's attempts (lead_tiers' index
    beside the run manifests), newest record per lead, ordered by tier."""
    from harness import lead_tiers
    from harness.confirmation_gate import tier_rank
    try:
        text = (_output_dir(srv) / lead_tiers.INDEX_NAME).read_text(encoding="utf-8")
    except OSError:
        return []
    wanted = set(attempts)
    latest: dict[str, dict] = {}
    for raw in text.splitlines():
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        lead = entry.get("lead") if isinstance(entry, dict) else None
        if isinstance(lead, dict) and entry.get("run_id") in wanted:
            latest[str(lead.get("lead_id") or len(latest))] = lead
    return sorted(latest.values(), key=lambda d: (tier_rank(str(d.get("state") or "lead")), str(d.get("url") or "")))


def _artifact_kinds() -> dict[str, tuple[str, str]]:
    """The run files whoever asks may read: the manifest holds the owner's configuration."""
    return {k: v for k, v in RUN_ARTIFACTS.items() if k != "manifest" or team_access.limited() is None}


def _reports(srv: Any, run: dict, is_job: bool) -> list[dict]:
    """The report outputs for a run, each with the existing route that serves it."""
    job_id, host, base_url = run["job_id"], str(run.get("host") or ""), run.get("base_url") or ""
    on_host = "/engagement/" + quote(host, safe="")
    safe_host = re.sub(r"[^A-Za-z0-9_.-]", "_", host) or "host"
    run_path = "/ui/api/runs/" + quote(job_id, safe="")
    host_note = "Every stored finding on this host (the shared site history), not only this run."
    out = [
        {"key": "report", "title": "Assessment report", "format": "markdown", "scope": "host",
         "path": "/report?" + urlencode({"url": base_url}), "filename": f"report-{safe_host}.md",
         "note": host_note},
        {"key": "sarif", "title": "SARIF 2.1.0", "format": "json", "scope": "host",
         "path": "/report/sarif?" + urlencode({"url": base_url}), "filename": f"report-{safe_host}.sarif",
         "note": "The assessment report's findings for SARIF-consuming tools. " + host_note},
        {"key": "findings", "title": "This run's findings", "format": "json", "scope": "run",
         "path": run_path + "/findings", "filename": f"findings-{job_id}.json",
         "note": "The stored finding records of this run's attempts, with their lifecycle state."},
        {"key": "leads", "title": "Unproven leads", "format": "json", "scope": "host",
         "path": on_host + "/leads" + ("?" + urlencode({"job_id": job_id}) if is_job else ""),
         "filename": f"leads-{safe_host}.json",
         "note": "Ranked leads with the one change to make for each; sends nothing."},
        {"key": "writeups", "title": "Write-ups", "format": "json", "scope": "host",
         "path": on_host + "/writeups", "filename": f"writeups-{safe_host}.json",
         "note": "One write-up per proof-bound issue; empty unless writeups.export_markdown is on."},
        *server_routes_exports.report_rows(base_url, host, host_note),
    ]
    if is_job:
        out.append({"key": "result", "title": "Run result", "format": "json", "scope": "run",
                    "path": f"{on_host}/investigate/{quote(job_id, safe='')}", "filename": f"result-{job_id}.json",
                    "note": "The job record; its full result is included once the run is terminal."})
    attempts = _attempts(run)
    for run_id in attempts:
        for kind, (suffix, title) in _artifact_kinds().items():
            path = _artifact_path(srv, run_id, kind)
            if path is not None and path.is_file():
                out.append({"key": f"{kind}:{run_id}", "format": "json", "scope": "run",
                            "title": title + (f" (attempt {run_id})" if len(attempts) > 1 else ""),
                            "path": f"{run_path}/artifacts/{kind}?" + urlencode({"run_id": run_id}),
                            "filename": f"{run_id}{suffix}", "note": "Written by the run in runs.output_dir."})
    return out


def _route_summary(route: APIRoute) -> str:
    doc = inspect.getdoc(route.endpoint) or ""
    return doc.strip().split("\n\n", 1)[0].replace("\n", " ")


def build_router(srv: Any, router: APIRouter | None = None) -> APIRouter:
    """The web UI routes, bound to the HarnessServer `srv`, added to `router`, in this order:
    the static files, the overview, the run views, the run's reports, artifacts and events,
    the roster and route catalogue, and the per-profile run start."""
    router = APIRouter() if router is None else router
    ensure_event_tap()
    run_profiles: dict[str, str] = {}   # job_id -> operating profile of a per-run-profile job
    _add_static_routes(router)
    _add_overview_route(srv, router)
    _add_run_routes(srv, router, RunRecords(), UnsafeRunIndex(), run_profiles)
    _add_run_output_routes(srv, router)
    _add_roster_routes(srv, router)
    _add_profile_run_route(srv, router, run_profiles)
    return router


def _add_static_routes(router: APIRouter) -> None:
    """The page's files (UI_FILES), public and outside the schema."""
    def _static(path: str):
        filename, media_type = UI_FILES[path]

        async def serve() -> Response:
            try:
                body = (UI_DIR / filename).read_bytes()
            except OSError:
                raise HTTPException(status_code=404, detail="web UI file missing") from None
            return Response(content=body, media_type=media_type, headers=UI_HEADERS)
        serve.__name__ = "ui_" + filename.replace(".", "_")
        serve.__doc__ = f"The web UI's {filename} (public: it holds no data)."
        return serve

    for ui_path in UI_FILES:
        router.add_api_route(ui_path, _static(ui_path), methods=["GET"], include_in_schema=False)


def _add_overview_route(srv: Any, router: APIRouter) -> None:
    @router.get("/ui/api/overview")
    async def ui_overview(authorization: str | None = Header(default=None)):
        """Scope, the operating profiles, run limits and the live master switch.

        `unsafe_agent.shell_tools` (null while unsafe mode is not available): whether a run
        against the acknowledged target would get the bash and browser tools now, {on, setting,
        target, reason}, `reason` being the first unmet condition a run checks (setting off,
        no live egress proof record, an https target, Docker down, an image not built).
        Read-only."""
        srv._require_read_auth(authorization)
        defaults = {name: f.default for name, f in InvestigateRequest.model_fields.items()
                    if isinstance(f.default, (int, bool, str, type(None)))}
        if team_access.limited() is not None:
            return {**server_team_views.overview(srv), "run_defaults": defaults, "run_bounds": _RUN_BOUNDS}
        unsafe = unsafe_mode_view(srv.settings)
        return {
            **server_team_views.owner_of_team(srv),
            "allowed_hosts": list(srv.orchestrator.allowed_hosts or []),
            "scope_problems": scope_problems(srv.orchestrator.allowed_hosts),
            "active_enabled": bool(srv.orchestrator.validator_registry.active_enabled),
            "operating_profiles": _profile_catalogue(srv),
            "max_running_jobs": srv._MAX_RUNNING_JOBS,
            "job_retention_seconds": srv._JOB_RETENTION_SECONDS,
            "max_retained_jobs": srv._MAX_RETAINED_TERMINAL_JOBS,
            "max_requests": srv.settings.runs.max_requests,
            "run_defaults": defaults, "run_bounds": _RUN_BOUNDS,
            # Read-only: no UI route can turn the switch on or change the acknowledgement.
            "alerts": srv.alerts.status(),
            "unsafe_mode": unsafe,
            "unsafe_agent": {**unsafe_agent_view(srv, unsafe),
                             "shell_tools": await asyncio.to_thread(shell_tools_view, srv, unsafe)},
        }


def _add_run_routes(srv: Any, router: APIRouter, run_records: RunRecords, unsafe_index: UnsafeRunIndex,
                    run_profiles: dict[str, str]) -> None:
    """The run manager list, one run, and its findings."""
    @router.get("/ui/api/runs")
    async def ui_runs(authorization: str | None = Header(default=None)):
        """The run manager: every investigation job, running and finished, newest first,
        with progress and counts; then the past runs known only by their run manifest."""
        srv._require_read_auth(authorization)
        srv._evict_memory_jobs()
        stored, stored_error = [], None
        try:
            stored = await asyncio.to_thread(srv._stored_job_summaries)
        except Exception as exc:  # boundary: the list falls back to this process's jobs, logged
            log.warning("web UI: durable job list unavailable (%s)", type(exc).__name__)
            stored_error = "the job store cannot be read: only this process's jobs are listed"
        jobs = srv._listed_jobs(stored)
        listed = {j["job_id"] for j in jobs}
        interrupted = [j for j in jobs if j["status"] == "interrupted"]
        resume = await asyncio.to_thread(lambda: {j["job_id"]: _resume_view(srv, j) for j in interrupted})
        output_dir = _output_dir(srv)
        records = [r for r in await asyncio.to_thread(run_records.list, output_dir)
                   if not team_access.hidden(r.get("target"))]
        index = await asyncio.to_thread(unsafe_index.runs, output_dir)
        by_id = {r["run_id"]: r for r in records}
        return {"jobs": [_mark_unsafe({**_run_row(srv, j, run_profiles, by_id.get(j["job_id"])),
                                       "resume": resume.get(j["job_id"])}, _attempts(j),
                                      by_id.get(j["job_id"]), index) for j in jobs],
                "store_error": stored_error,
                "records": [_mark_unsafe(_record_row(r), [r["run_id"]], r, index)
                            for r in records if r["run_id"] not in listed],
                "records_dir": "" if team_access.limited() else str(output_dir), "record_limit": run_records.limit}

    @router.get("/ui/api/runs/{job_id}")
    async def ui_run(job_id: str, result: bool = True, authorization: str | None = Header(default=None)):
        """One run, its live progress, whether it can be resumed, and once it is terminal
        its result (left out with result=false, as the page's refresh asks)."""
        srv._require_read_auth(authorization)
        run, is_job = await _find_run(srv, job_id)
        index = await asyncio.to_thread(unsafe_index.runs, _output_dir(srv))
        if is_job:
            manifest = await asyncio.to_thread(_read_json, _artifact_path(srv, job_id, "manifest"))
            record = _record_summary(manifest)
            row = _run_row(srv, run, run_profiles, record)
            if result:
                full = srv._INVESTIGATE_JOBS.get(job_id) \
                    or await asyncio.to_thread(srv._job_store().get, job_id)
                if full:
                    row.update(await asyncio.to_thread(srv._job_public, full, include_result=True))
            row["resume"] = await asyncio.to_thread(_resume_view, srv, run, exact=True)
        else:
            record = run["record"]
            row = _record_row(record, run["base_url"])
        _mark_unsafe(row, _attempts(run), record, index)
        if "phases" not in row["progress"]:
            # A finished run: what its handoff file says was not tested.
            handoff = await asyncio.to_thread(_read_json, _artifact_path(srv, _attempts(run)[-1], "handoff"))
            row["progress"].update(_handoff_view(handoff))
        return row

    @router.get("/ui/api/runs/{job_id}/findings")
    async def ui_run_findings(job_id: str, authorization: str | None = Header(default=None)):
        """The findings stored for this run's attempts so far (also while it runs), each
        with the lifecycle_state and proof_status the store gives it and its bound proof's
        assessment (`proof`), their counts, the run's explored leads (by proof tier) and the
        precise negatives tested clean and the checks left open (`partly_tested`), both as
        the host's report lists them (report_negatives)."""
        srv._require_read_auth(authorization)
        from harness import report_negatives, security, store
        run, _ = await _find_run(srv, job_id)
        attempts = _attempts(run)
        rows = await asyncio.to_thread(srv._attempt_findings, run["base_url"], attempts)
        proofs = await asyncio.to_thread(_proofs_by_case, rows)
        rows = [{**r, "proof": _proof_view(r, proofs)} for r in rows]
        host = str(run.get("host") or "")
        coverage = await asyncio.to_thread(store.coverage_report, host) if host else []
        clean = report_negatives.tested_clean_entries(rows, proofs, coverage)
        leads = await asyncio.to_thread(_run_leads, srv, attempts)
        counts = {"by_state": dict(Counter(str(r.get("lifecycle_state") or "unstated") for r in rows)),
                  "by_proof_status": dict(Counter(str(r.get("proof_status") or "unstated") for r in rows)),
                  "lead_reasons": dict(Counter(str(r.get("lead_reason")) for r in rows if r.get("lead_reason"))),
                  "by_lead_tier": dict(Counter(str(d.get("state") or "lead") for d in leads))}
        review = (run.get("result_summary") or run.get("record") or {}).get("model_review")
        return {"job_id": job_id, "attempt_run_ids": attempts, "counts": counts,
                "status": run.get("status"), "model_review": review,
                "findings": security.sanitize_data(rows), "explored_leads": security.sanitize_data(leads),
                "tested_clean": security.sanitize_data(clean),
                "partly_tested": security.sanitize_data(report_negatives.partly_tested_entries(coverage))}


def _add_run_output_routes(srv: Any, router: APIRouter) -> None:
    """A run's reports, the files it wrote and its event log."""
    @router.get("/ui/api/runs/{job_id}/reports")
    async def ui_run_reports(job_id: str, authorization: str | None = Header(default=None)):
        """The report outputs for this run and the existing route that serves each one."""
        srv._require_read_auth(authorization)
        run, is_job = await _find_run(srv, job_id)
        reports = await asyncio.to_thread(_reports, srv, run, is_job)
        return {"job_id": job_id, "host": run.get("host"), "base_url": run.get("base_url"),
                "html_report": False, "reports": reports}

    @router.get("/ui/api/runs/{job_id}/artifacts/{kind}")
    async def ui_run_artifact(job_id: str, kind: str, run_id: str = Query(default="", max_length=64),
                              authorization: str | None = Header(default=None)):
        """One file the run wrote in runs.output_dir (manifest, handoff or change log),
        redacted. `run_id` picks an attempt of a resumed run; default: the run itself."""
        srv._require_read_auth(authorization)
        from harness import security
        if kind not in _artifact_kinds():
            raise HTTPException(status_code=404, detail="unknown artifact")
        run, _ = await _find_run(srv, job_id)
        attempts = _attempts(run)
        chosen = run_id or (job_id if job_id in attempts else attempts[-1])
        if chosen not in attempts:
            raise HTTPException(status_code=404, detail="not an attempt of this run")
        doc = await asyncio.to_thread(_read_json, _artifact_path(srv, chosen, kind))
        if doc is None:
            raise HTTPException(status_code=404, detail="artifact not written")
        # The manifest redacts secret keys when it is written; redact again, and never
        # serve this server's own bearer token whatever key holds it.
        tokens = tuple(t for t in (getattr(srv, "_BEARER_TOKEN", None), getattr(srv, "_EPHEMERAL_TOKEN", None))
                       if isinstance(t, str) and t)
        return security.sanitize_data(doc, known_values=tokens)

    @router.get("/ui/api/runs/{job_id}/events")
    async def ui_run_events(job_id: str, since: int = Query(default=0, ge=0),
                            limit: int = Query(default=500, ge=1, le=2000),
                            authorization: str | None = Header(default=None)):
        """The run's event log since `since` (this process; redacted)."""
        srv._require_read_auth(authorization)
        if team_access.limited() is not None:
            await _find_run(srv, job_id)   # 404 for a run of another client
        return EVENT_LOG.since(job_id, since, limit)


def _add_roster_routes(srv: Any, router: APIRouter) -> None:
    """The agent roster and the API route catalogue."""
    @router.get("/ui/api/agents")
    async def ui_agents(authorization: str | None = Header(default=None)):
        """The agent roster (name, model, specialty) and each agent's last activity."""
        srv._require_read_auth(authorization)
        from harness import activity_feed
        roster = []
        manager = getattr(srv.orchestrator, "agent_manager", None)
        for name, agent in sorted((getattr(manager, "agents", None) or {}).items()):
            roster.append({"name": name, "model": str(getattr(agent, "model", "") or ""),
                           "specialty": str(getattr(agent, "specialty", "") or getattr(agent, "vuln_class", "") or ""),
                           "description": str(getattr(agent, "description", "") or "")[:300]})
        latest: dict[str, dict] = {}
        for ev in server_team_views.activity(activity_feed.snapshot(limit=500)).get("events", []):
            if ev.get("agent"):
                latest[ev["agent"]] = ev
        return {"coordinator_model": str(getattr(srv.orchestrator, "coordinator_model", "") or ""),
                "agents": roster, "last_activity": latest}

    @router.get("/ui/api/catalog")
    async def ui_catalog(authorization: str | None = Header(default=None)):
        """Every API route with whether it sends live target traffic or changes state."""
        srv._require_read_auth(authorization)
        rows = []
        for route in (srv.app.routes if srv.app is not None else []):
            if not isinstance(route, APIRoute) or not route.include_in_schema:
                continue
            for method in sorted(route.methods or ()):
                key = (method, route.path)
                if not server_team_views.may_use(*key):
                    continue
                rows.append({"method": method, "path": route.path, "name": route.endpoint.__name__,
                             "summary": _route_summary(route),
                             "active": key in server_admission.ACTIVE_TRAFFIC_ROUTES,
                             "active_when": server_admission.ACTIVE_TRAFFIC_WHEN.get(key),
                             "passive_run": key in server_admission.PASSIVE_RUN_ROUTES,
                             "mutating": method in {"POST", "PUT", "PATCH", "DELETE"}})
        rows.sort(key=lambda r: (r["path"], r["method"]))
        return {"routes": rows}


def _add_profile_run_route(srv: Any, router: APIRouter, run_profiles: dict[str, str]) -> None:
    """Start an investigation under another operating profile; each profile's orchestrator
    is built once, on first use, and kept for this router."""
    profile_orchestrators: dict[str, Any] = {}

    @router.post(PROFILE_RUN_PATH, dependencies=_ACTIVE_TRAFFIC)
    async def ui_profile_investigate(host: str, req: ProfileRunRequest,
                                     authorization: str | None = Header(default=None)):
        """Start an investigation job under another operating profile (owner decision
        2026-12-15). The server's master switch is checked first (the shared admission
        dependency), then the profile's own validators.active_enabled."""
        from harness import server_routes_investigate
        from harness.config_schema import OPERATING_PROFILES
        srv._require_auth(authorization)
        name = req.operating_profile.strip().lower()
        if name not in OPERATING_PROFILES:
            raise HTTPException(status_code=422, detail=f"unknown operating_profile {req.operating_profile!r}; "
                                                        f"valid: {sorted(OPERATING_PROFILES)}")
        orchestrator = profile_orchestrators.get(name)
        if orchestrator is None:
            try:
                orchestrator = _build_profile_orchestrator(srv, name)
            except Exception as exc:
                raise HTTPException(status_code=409,
                                    detail=f"operating profile {name!r} could not be built "
                                           f"({type(exc).__name__})") from None
            profile_orchestrators[name] = orchestrator
        _admit_active_traffic(orchestrator)
        # The view stands in for the server: it reads everything else through to `srv`.
        view = cast("HarnessServer", _ProfileServer(srv, orchestrator))
        start = next(r.endpoint for r in server_routes_investigate.build_router(view).routes
                     if isinstance(r, APIRoute) and r.endpoint.__name__ == "engagement_investigate")
        base = InvestigateRequest.model_validate(req.model_dump(exclude={"operating_profile"}))
        reply = await start(host=host, req=base, authorization=authorization)
        run_profiles[reply["job_id"]] = name
        reply["profile"] = name
        return reply
