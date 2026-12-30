"""The end-of-run handoff: what the run did NOT test.

Pure bookkeeping: nothing here sends a request. The run's target change log is
run_changes.ChangeLog; the handoff holds it and lists its failed restores first.

`RunHandoff` -- what the run did NOT test, ranked by value, written to disk at
  every phase boundary so a cancelled or timed-out run still leaves one:
  the checks a guardrail held back (not tested, never a negative), grouped by the
  setting that would allow them (harness.guardrails), unreviewed captures (by review tier), untouched worklist nodes (worklist rank),
  legs skipped with the reason (count), and the phases that never ran (run order).
  `lead_recommendations` is a named slot for the manual checks the run's leads give;
  this module fills nothing there itself.

Artifacts (beside the run manifest, in `runs.output_dir`):
  <run_id>.handoff.json   rewritten atomically on each update
  <run_id>.changes.json   the change log, rewritten atomically on each change

Defaults: recording is always on (no traffic, small). Persisting needs an output
directory, which the server attaches per investigation job. The Markdown report
section is OFF unless `reporting.handoff_section` is true, so a default report is
unchanged.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path

from harness import backup_models
from harness.guardrails import Groups, render_lines
from harness.run_changes import (READ_METHODS, RESTORE_FAILED, RESTORE_NONE, SCHEMA_VERSION, ChangeLog,
                                  atomic_write, redacted_path, url_netloc)

log = logging.getLogger("harness.run_handoff")

__all__ = ["RunHandoff", "RUN_PHASES", "attach", "finish", "for_run", "report_section",
           "latest_for_host", "guardrail_report_section"]


# The phases investigate_engagement opens with `_instr.phases.begin(...)`, in run
# order (test_run_handoff checks this list against orchestrator_chain's source).
RUN_PHASES = ("discovery", "header_audit", "business_context", "experiments", "worklist",
              "recrawl", "capture_review", "chain_rounds", "second_order", "coverage_drive",
              "retry_rounds", "late_hours_cells", "final_pass", "experiments_final", "finalise")
# Opened only when their feature is on (engagement.recrawl / engagement.retry_rounds /
# engagement.final_pass; late_hours_cells when engagement.late_hours.unconfirmed_streak
# tripped and time is left before the retry rounds' stop point), or, for
# experiments_final, only while its deadline (the coverage deadline, and the
# investigation deadline less the finalise reserve) has not passed; otherwise it is recorded as skipped, with why.
CONDITIONAL_PHASES = frozenset({"recrawl", "retry_rounds", "late_hours_cells", "final_pass",
                                "experiments_final"})
TERMINAL_PHASE = "finalise"
# Sends after this phase begins count as testing a worklist node.
_TESTING_FROM = "worklist"

_LIST_CAP = 200          # per untested category kept in the handoff file
_SAMPLE_PATHS = 5

# ---------------------------------------------------------------------------
# Handoff
# ---------------------------------------------------------------------------

class RunHandoff:
    """The untested surface of one run, persisted as it changes."""

    def __init__(self, run_id: str, *, host: str = "", base_url: str = "",
                 output_dir: Path | str | None = None, change_log: ChangeLog | None = None,
                 clock=time.time):
        self.run_id = run_id
        self.host = (host or "").lower()
        self.base_url = base_url or ""
        self.netloc = url_netloc(base_url)
        self.change_log = change_log if change_log is not None else ChangeLog(run_id)
        self.path = Path(output_dir) / f"{run_id}.handoff.json" if output_dir else None
        self._clock = clock
        self._lock = threading.RLock()
        self.started_at = clock()
        self.status = "running"
        self._phases_begun: list[str] = []
        self._phases_ended: set[str] = set()
        self._phases_aborted: set[str] = set()
        self._phases_skipped: dict[str, str] = {}   # phase -> why it was passed over
        self._captures: dict[str, dict] = {}     # observation key -> pending capture
        self._captures_enumerated = False
        self._state = None
        self._touched: set[tuple[str, str]] = set()
        self._answered = 0                       # sends of the run's transport that got an answer
        self._requests_sent: int | None = None   # the run's request budget spent, at finish
        self._skipped: dict[tuple[str, str], dict] = {}
        self._worklist_skipped: list[dict] = []
        self._gap_feedback: dict | None = None   # the result's coverage gap feed, at finish
        # Checks a guardrail held back, grouped by setting (harness.guardrails):
        # refused sends as they happen, the ledger's cells and the preflight at finish.
        self._guardrail_sends = Groups()
        self._guardrail_ledger: list[dict] = []
        self._guardrail_preflight: dict | None = None
        self.lead_recommendations: dict = {
            "status": "not_provided",
            "note": "Slot for the manual checks HU-2's leads recommend "
                    "(GET /engagement/{host}/leads); not filled by this run.",
            "items": []}
        self._model_review: dict | None = None
        self._last_write = 0.0

    # -- events -------------------------------------------------------------

    def phase_event(self, event: str, name: str, reason: str | None = None) -> None:
        with self._lock:
            if event == "skip":
                self._phases_skipped[name] = reason or ""
            elif event == "begin":
                if name not in self._phases_begun:
                    self._phases_begun.append(name)
            elif event == "end":
                self._phases_ended.add(name)
                self._phases_aborted.discard(name)
            elif event == "abort":
                self._phases_aborted.add(name)
        self.persist()

    def attach_state(self, state) -> None:
        """The engagement state whose worklist the untouched nodes are read from."""
        self._state = state

    def note_captures(self, captured, seen=None) -> None:
        """Captures not yet reviewed: every capture of `captured` that review_frontier
        would still offer, minus those in `seen` (reviewed or covered)."""
        try:
            from harness.assessment_health import capture_tier, observation_key, review_frontier, TIER_NAMES
            from harness.models import HttpExchange
        except ImportError:
            return
        seen_set = set(seen or ())
        pending: dict[str, dict] = {}
        for cap in review_frontier(list(captured or []), seen=set(seen_set)):
            try:
                ex = cap if isinstance(cap, HttpExchange) else HttpExchange(**cap)
            except (TypeError, ValueError):
                continue
            tier = capture_tier(ex)
            pending[observation_key(ex)] = {
                "method": (ex.method or "GET").upper(), "path": redacted_path(ex.url),
                "status": ex.response_status, "tier": tier, "tier_name": TIER_NAMES[tier]}
        with self._lock:
            for key in seen_set:
                self._captures.pop(key, None)
            self._captures.update(pending)
            self._captures_enumerated = True
        self.persist()

    def note_send(self, *, method: str, url: str, executed: bool, outcome: str = "",
                  reason: str = "", capability: str = "", guardrail: dict | None = None) -> None:
        method = (method or "GET").upper()
        if guardrail and not executed:
            with self._lock:
                self._guardrail_sends.add(guardrail, check=capability or "unknown", sends=1,
                                     example=f"{method} {redacted_path(url)}")
        if executed:
            with self._lock:
                self._answered += outcome != "error"
                testing = _TESTING_FROM in self._phases_begun
            if testing:
                try:
                    from harness.engagement import normalize_path
                    key = (method, normalize_path(url))
                except Exception:  # boundary: handoff bookkeeping; never decides a result
                    return
                with self._lock:
                    self._touched.add(key)
            return
        why = (reason or outcome or "not sent").strip()[:200]
        key = (capability or "unknown", why)
        with self._lock:
            row = self._skipped.setdefault(key, {"capability": key[0], "reason": why,
                                                 "outcome": outcome, "count": 0, "examples": []})
            row["count"] += 1
            example = f"{method} {redacted_path(url)}"
            if len(row["examples"]) < _SAMPLE_PATHS and example not in row["examples"]:
                row["examples"].append(example)
        self.persist(throttle=1.0)

    def set_guardrail_preflight(self, preflight: dict | None) -> None:
        """The run-start preflight (what the configuration keeps from running)."""
        with self._lock:
            self._guardrail_preflight = dict(preflight) if isinstance(preflight, dict) else None
        self.persist()

    def send_guardrails(self) -> list[dict]:
        """The sends a guardrail refused so far, grouped by setting."""
        with self._lock:
            return self._guardrail_sends.as_list()

    def guardrail_groups(self) -> list[dict]:
        """Refused sends, the ledger's held cells and the preflight, merged by setting."""
        merged = Groups()
        with self._lock:
            merged.merge(self._guardrail_sends.as_list())
            merged.merge(self._guardrail_ledger)
            merged.merge((self._guardrail_preflight or {}).get("groups"))
        return merged.as_list()

    def finish(self, status: str, result: dict | None = None, *, requests_sent: int | None = None) -> None:
        with self._lock:
            self.status = status
            self._model_review = (result or {}).get("model_review") or None
            self._requests_sent = requests_sent
            summary = (result or {}).get("worklist_summary") or {}
            self._worklist_skipped = [
                {"method": (s.get("method") or "GET").upper(), "path": s.get("path") or "",
                 "reason": s.get("reason") or ""}
                for s in (summary.get("skipped") or []) if isinstance(s, dict)][:_LIST_CAP]
            gap_feedback = ((result or {}).get("coverage") or {}).get("gap_feedback")
            self._gap_feedback = gap_feedback if isinstance(gap_feedback, dict) else None
            ledger = (((result or {}).get("coverage") or {}).get("phase_ledger") or {})
            if isinstance(ledger, dict) and isinstance(ledger.get("guardrails"), list):
                self._guardrail_ledger = list(ledger["guardrails"])
        self.persist()

    # -- views --------------------------------------------------------------

    @property
    def completed(self) -> bool:
        return TERMINAL_PHASE in self._phases_ended

    def _phases(self) -> dict:
        begun = list(self._phases_begun)
        ended = set(self._phases_ended)
        known = [p for p in begun if p in RUN_PHASES]
        interrupted = [p for p in begun if p not in ended or p in self._phases_aborted]
        skipped = {p: why for p, why in self._phases_skipped.items() if p not in begun}
        passed = set(begun) | set(skipped)
        if self.completed:
            not_run: list[dict] = []
            not_applicable = [p for p in RUN_PHASES if p not in passed]
        else:
            last = max((RUN_PHASES.index(p) for p in [*known, *skipped] if p in RUN_PHASES),
                       default=-1)
            not_run = [{"phase": p, "conditional": p in CONDITIONAL_PHASES}
                       for p in RUN_PHASES[last + 1:]]
            not_applicable = [p for p in RUN_PHASES[:last + 1] if p not in passed]
        return {"begun": begun, "completed": sorted(ended & set(begun), key=begun.index),
                "interrupted": interrupted, "not_run": not_run,
                "not_applicable": not_applicable,
                # Passed over, with why (experiments_final past its deadline).
                "skipped": [{"phase": p, "reason": why} for p, why in skipped.items()],
                "run_completed": self.completed}

    def _untouched_nodes(self) -> list[dict]:
        state = self._state
        if state is None:
            return []
        try:
            nodes = state.worklist(max(1, len(getattr(state, "endpoints", {}) or {})))
        except Exception:  # boundary: handoff bookkeeping; never decides a result
            return []
        with self._lock:
            touched = set(self._touched)
        out = []
        for rank, node in enumerate(nodes, 1):
            key = ((node.get("method") or "GET").upper(), node.get("path") or "/")
            if key in touched or node.get("status") == "validated":
                continue
            out.append({"method": key[0], "path": key[1], "worklist_rank": rank,
                        "status": node.get("status"),
                        "findings": len(node.get("findings") or [])})
        return out[:_LIST_CAP]

    def snapshot(self) -> dict:
        with self._lock:
            captures = sorted(self._captures.values(),
                              key=lambda c: (c["tier"], c["method"] in READ_METHODS, c["path"]))
            skipped = sorted(self._skipped.values(), key=lambda r: (-r["count"], r["capability"]))
            phases = self._phases()
            enumerated = self._captures_enumerated
            worklist_skipped = list(self._worklist_skipped)
            gap_feedback = self._gap_feedback
            preflight = dict(self._guardrail_preflight) if self._guardrail_preflight else None
            model_review = self._model_review
        changes = self.change_log.summary()
        failed = self.change_log.failed_restores()
        guardrails = self.guardrail_groups()
        return {
            "schema_version": SCHEMA_VERSION, "run_id": self.run_id, "host": self.host,
            "netloc": self.netloc, "base_url": self.base_url, "status": self.status,
            "started_at": self.started_at, "updated_at": self._clock(),
            # requests sent: null until the run ends (or when its budget is unknown).
            "requests_sent": self._requests_sent, "requests_answered": self._answered,
            "phases": phases,
            # Whether the model reviewed the run's exchanges (review_outcome.summary).
            "model_review": model_review,
            # Ranked by value, highest first within each list; the lists themselves are
            # in the order a tester should pick up the work.
            "untested": {
                # First, because a held check is the cheapest to unlock; never a negative.
                "guardrails": guardrails,
                "guardrail_preflight": preflight,
                "unreviewed_captures": {"enumerated": enumerated, "count": len(captures),
                                        "items": captures[:_LIST_CAP]},
                "untouched_worklist_nodes": self._untouched_nodes(),
                "skipped_legs": skipped[:_LIST_CAP],
                "worklist_skipped": worklist_skipped,
                "phases_not_run": phases["not_run"],
            },
            "lead_recommendations": self.lead_recommendations,
            # coverage_tracker_gaps.report: what the coverage gap feed fed, and why not.
            "coverage_gap_feedback": gap_feedback,
            # Calls a backup model answered in the place of a role's own (backup_models); absent without any.
            **({"model_switches": switches} if (switches := backup_models.for_run(self.run_id)) else {}),
            "changes": {**changes, "failed_restores": failed,
                        "log": str(self.change_log.path) if self.change_log.path else None},
        }

    def persist(self, *, throttle: float = 0.0) -> None:
        if self.path is None:
            return
        now = time.monotonic()
        if throttle and now - self._last_write < throttle:
            return
        self._last_write = now
        try:
            atomic_write(self.path, self.snapshot())
        except Exception as exc:  # boundary: logged
            log.warning("handoff persistence failed (%s)", type(exc).__name__)


# ---------------------------------------------------------------------------
# Run wiring (RunContext attributes: change_log, handoff)
# ---------------------------------------------------------------------------

def for_run(run_context=None) -> RunHandoff | None:
    return getattr(run_context, "handoff", None)


def attach(run_context, *, host: str = "", base_url: str = "",
           output_dir: Path | str | None = None) -> RunHandoff:
    """Give `run_context` a persisted handoff (and persist its change log)."""
    log_ = getattr(run_context, "change_log", None)
    if log_ is None:
        log_ = ChangeLog(run_context.run_id)
        run_context.change_log = log_
    log_.run_id = run_context.run_id
    if output_dir:
        log_.path = Path(output_dir) / f"{run_context.run_id}.changes.json"
        log_._persist()
    handoff = RunHandoff(run_context.run_id, host=host, base_url=base_url,
                         output_dir=output_dir, change_log=log_)
    run_context.handoff = handoff
    handoff.persist()
    return handoff


def finish(run_context, status: str, result: dict | None = None) -> None:
    handoff = for_run(run_context)
    if handoff is None:
        return
    try:
        used = getattr(getattr(run_context, "budget", None), "used", None)
        handoff.finish(status, result, requests_sent=used if isinstance(used, int) else None)
    except Exception as exc:  # boundary: logged
        log.warning("handoff finish failed (%s)", type(exc).__name__)


# ---------------------------------------------------------------------------
# Reading persisted runs (report section, server route)
# ---------------------------------------------------------------------------

def output_dir_for(config) -> Path:
    """runs.output_dir of `config` (typed settings, a LoadedConfig or a config dict),
    else harness/run-output."""
    from harness import config_model
    output_dir = config_model.section_of(config, "runs").output_dir
    return Path(output_dir or Path(__file__).parent / "run-output")


def _matches(doc: dict, host: str) -> bool:
    host = (host or "").lower()
    return bool(host) and host in {doc.get("host") or "", doc.get("netloc") or "",
                                   (doc.get("netloc") or "").split(":")[0]}


def handoffs_for_host(host: str, output_dir: Path | str) -> list[dict]:
    """Every persisted handoff for `host` (host or host:port), newest first."""
    out = []
    for path in Path(output_dir).glob("*.handoff.json"):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # boundary: handoff bookkeeping; never decides a result
            continue
        if isinstance(doc, dict) and _matches(doc, host):
            out.append(doc)
    out.sort(key=lambda d: d.get("started_at") or 0, reverse=True)
    return out


def changes_for_run(run_id: str, output_dir: Path | str) -> list[dict]:
    path = Path(output_dir) / f"{run_id}.changes.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # boundary: handoff bookkeeping; never decides a result
        return []
    return list(doc.get("entries") or []) if isinstance(doc, dict) else []


def latest_for_host(host: str, output_dir: Path | str) -> dict:
    """{handoff, changes} for the newest run on `host`, plus every run's changes."""
    docs = handoffs_for_host(host, output_dir)
    changes = []
    for doc in docs:
        changes.extend(changes_for_run(doc.get("run_id") or "", output_dir))
    return {"host": host, "handoff": docs[0] if docs else None, "runs": len(docs),
            "changes": changes}


def _review_lines(handoff: dict) -> list[str]:
    """What the run's model review left out; [] when it was complete or is not recorded."""
    from harness import review_outcome
    review = review_outcome.line(handoff.get("model_review"))
    return [f"**{_md_escape(review)}**", ""] if review else []


def run_state_line(handoff: dict | None) -> str:
    """What the newest run on a host did, when it is not a completed run that got
    answers: never ran, stopped after N of M phases, still open, or sent nothing. ""
    when it completed and its requests were answered."""
    if not handoff:
        return "No engagement run is recorded for this host: no active testing was run."
    name, status = f"The latest run on this host (`{_md_escape(handoff.get('run_id'))}`)", str(handoff.get("status") or "")
    phases = handoff.get("phases") or {}
    done, not_run = len(phases.get("completed") or []), len(phases.get("not_run") or [])
    begun = len(phases.get("begun") or [])
    sent, answered = handoff.get("requests_sent"), handoff.get("requests_answered")
    parts = []
    if not phases.get("run_completed") or status != "done":
        how = {"incomplete": "ended with its model review incomplete", "cancelled": "was cancelled", "error": "ended with an error",
               "running": "has not finished (it is running, or it was interrupted without a final record)",
               "done": "ended early"}.get(status, f"ended with status {_md_escape(status or 'unknown')}")
        parts.append(f"{how} before its first phase" if not begun
                     else f"{how} after {done} of {begun + not_run} phases")
    if sent == 0:
        parts.append("sent no request, so it tested nothing on the target")
    elif isinstance(sent, int) and answered == 0:
        parts.append(f"got no answer to its own requests ({sent} counted)")
    return f"{name} {' and '.join(parts)}." if parts else ""


def _md_escape(text) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _restore_cell(change: dict):
    """A write's restore status in the change table; for one left in place, also why."""
    status, detail = change.get("restore_status"), change.get("restore_detail")
    if status == RESTORE_FAILED:
        return "**" + RESTORE_FAILED.upper() + "**"
    return f"{status}: {detail}" if status == RESTORE_NONE and detail else status


def render_markdown(bundle: dict, *, limit: int = 25) -> str:
    handoff = bundle.get("handoff")
    changes = bundle.get("changes") or []
    lines = ["", "## Run handoff: what was not tested and what changed", ""]
    failed = [c for c in changes if c.get("restore_status") == RESTORE_FAILED]
    if failed:
        lines.append(f"> **ERROR: {len(failed)} write(s) on the target were NOT restored.** "
                     "Clean these up by hand before handing the target back.")
        lines.append("")
        for c in failed:
            lines.append(f"> - `{_md_escape(c.get('method'))} {_md_escape(c.get('path'))}` "
                         f"object `{_md_escape(c.get('object_ref') or '?')}` "
                         f"({_md_escape(c.get('capability'))}, run {_md_escape(c.get('run_id'))}): "
                         f"{_md_escape(c.get('restore_detail') or 'cleanup did not complete')}")
        lines.append("")
    if handoff:
        phases = handoff.get("phases") or {}
        untested = handoff.get("untested") or {}
        lines.extend(render_lines(untested.get("guardrails") or [], limit=limit))
        lines.append(f"Latest run `{_md_escape(handoff.get('run_id'))}`: status "
                     f"**{_md_escape(handoff.get('status'))}**, "
                     f"{'completed every phase' if phases.get('run_completed') else 'did not complete'}.")
        lines.extend(["", *_review_lines(handoff)])
        lines.extend(backup_models.report_lines(handoff.get("model_switches"), limit=limit))
        not_run = phases.get("not_run") or []
        if not_run:
            lines.append("**Phases not run:** " + ", ".join(
                f"{p['phase']}{' (if enabled)' if p.get('conditional') else ''}" for p in not_run))
            lines.append("")
        if phases.get("interrupted"):
            lines.append("**Phases interrupted:** " + ", ".join(phases["interrupted"]))
            lines.append("")
        caps = untested.get("unreviewed_captures") or {}
        if caps.get("count"):
            lines.append(f"**Unreviewed captures ({caps['count']}), highest value first:**")
            for c in (caps.get("items") or [])[:limit]:
                lines.append(f"- `{_md_escape(c['method'])} {_md_escape(c['path'])}` ({c['tier_name']})")
            lines.append("")
        nodes = untested.get("untouched_worklist_nodes") or []
        if nodes:
            lines.append(f"**Untouched worklist nodes ({len(nodes)}), by worklist rank:**")
            for n in nodes[:limit]:
                lines.append(f"- `{_md_escape(n['method'])} {_md_escape(n['path'])}` (rank {n['worklist_rank']})")
            lines.append("")
        legs = untested.get("skipped_legs") or []
        if legs:
            lines.append("**Legs skipped (capability, reason, count):**")
            for r in legs[:limit]:
                lines.append(f"- {_md_escape(r['capability'])}: {_md_escape(r['reason'])} x{r['count']}")
            lines.append("")
    if changes:
        lines.append(f"### Target change log ({len(changes)} write(s))")
        lines.append("")
        lines.append("| Run | Method | Path | Object | Capability | Status | Restore |")
        lines.append("|---|---|---|---|---|---|---|")
        for c in changes[:500]:
            lines.append("| " + " | ".join(_md_escape(v) for v in (
                c.get("run_id"), c.get("method"), c.get("path"), c.get("object_ref"),
                c.get("capability"), c.get("status"),
                _restore_cell(c))) + " |")
        lines.append("")
    elif handoff is not None:
        lines.append("_No writes recorded on the target._")
        lines.append("")
    if handoff is None and not changes:
        lines.append("_No run handoff recorded for this host._")
        lines.append("")
    return "\n".join(lines)


def report_section(host: str, config) -> str:
    """The report's handoff section, or "" unless `reporting.handoff_section` is on.
    `config`: typed settings, a LoadedConfig or a config dict (its reporting section
    parsed strictly: a quoted "true" raises ConfigError)."""
    from harness import config_model
    if not config_model.section_of(config, "reporting").handoff_section:
        return ""
    try:
        text = render_markdown(latest_for_host(host, output_dir_for(config)))
        from harness import security
        return security.sanitize_text(text)
    except Exception as exc:  # boundary: logged
        log.warning("handoff report section failed (%s)", type(exc).__name__)
        return ""


def guardrail_report_section(host: str, config) -> str:
    """The report's "Not tested because of guardrails" section, from the newest
    run recorded for `host`. On by default (`reporting.guardrail_section`); it adds
    report text only. "" when the key is false."""
    from harness import config_model
    if not config_model.section_of(config, "reporting").guardrail_section:
        return ""
    try:
        docs = handoffs_for_host(host, output_dir_for(config))
        if not docs:
            text = "\n".join(["", *render_lines(None, heading_level="##")[:2],
                               "_No run recorded for this host, so nothing to report here._", ""])
        else:
            groups = (docs[0].get("untested") or {}).get("guardrails") or []
            text = "\n".join(["", *render_lines(groups, heading_level="##"),
                               f"_From run `{_md_escape(docs[0].get('run_id'))}`._", ""])
        from harness import security
        return security.sanitize_text(text)
    except Exception as exc:  # boundary: logged
        log.warning("guardrail report section failed (%s)", type(exc).__name__)
        return ""
