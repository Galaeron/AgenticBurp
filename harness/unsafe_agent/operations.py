"""The operator's run controls: the steer box, shared traces, pause and resume.

Steer box. The operator queues a note between turns (`SteerBox.put`, or a line
appended to the file the CLI watches with `--steer FILE`). The next turn of the
agent it names (or of whichever agent turns next) shows it fenced as operator
text. A note is prompt text only: the host, scope, phase and budgets are held
by the harness, and no note changes them.

Shared traces. Every step an agent takes is recorded by the harness in the
run's TraceBook (tool, a short argument and result summary); `search_traces`
lets an agent read its siblings' steps. The agents cannot write to it.

Pause. An environment failure (the target unreachable, the model unreachable,
the tool sandbox or its egress proxy not set up) pauses the run with a named
cause instead of spending its budget: every agent stops at its next turn, no
lead is proved, and the run's state is saved to `<dir>/<run id>.unsafe_pause.json`.
`run_unsafe_agent(resume=load_pause(path))` (CLI `--resume FILE`) continues
from it: the same target and limits, the spent budget carried over, the
exchanges, leads (unproven), notes, coverage, plan and phase restored; sub-agents and
adopted sessions are not (the agent's earlier steps tell it what they did). The start condition is
checked again, and the active phase is re-entered only through the phase gate.
The operator may pause a run the same way (`RunHandle.request_pause`, cause
operator_paused): the run stops at its next step, saved and resumable alike.

Run handle. A program that drives a run (the server route) passes a
`RunHandle`; the run attaches its executor and run context to it, so the
program reads the phase, spend, pause and leads while the run goes on, and
cancels it through its run context. The handle reads and pauses only.
"""
from __future__ import annotations

import json
import re
import secrets
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TARGET_UNREACHABLE = "target_unreachable"
MODEL_UNREACHABLE = "model_unreachable"
SANDBOX_UNAVAILABLE = "sandbox_unavailable"
OPERATOR_PAUSED = "operator_paused"
CAUSES = (TARGET_UNREACHABLE, MODEL_UNREACHABLE, SANDBOX_UNAVAILABLE, OPERATOR_PAUSED)

# Consecutive transport errors (nothing answered) before the target counts as down.
TARGET_FAILURES = 3
PAUSE_SUFFIX = ".unsafe_pause.json"
STATE_VERSION = 1

_NOTE_LIMIT = 2000
_NOTE_FENCE_SHAPE = re.compile(r"<{2,}\s*(UNTRUSTED|OPERATOR)-[A-Z-]*[0-9a-f]*\s*>{2,}", re.I)
_TRACE_LIMIT = 20
_SUMMARY = 300


# -- the steer box -----------------------------------------------------------

@dataclass
class SteerBox:
    """Operator notes waiting for a turn. `path`, when set, is a text file the
    operator appends lines to; each new non-empty line is a note for any agent."""
    path: Path | None = None
    _queue: list[tuple[str, str]] = field(default_factory=list)
    _offset: int = 0
    delivered: list[dict] = field(default_factory=list)

    def put(self, note: str, *, agent: str = "") -> None:
        text = str(note or "").strip()
        if text:
            self._queue.append((agent, text[:_NOTE_LIMIT]))

    def _poll_file(self) -> None:
        if self.path is None:
            return
        try:
            data = Path(self.path).read_bytes()
        except OSError:
            return
        if len(data) < self._offset:      # truncated: read it again from the start
            self._offset = 0
        new, self._offset = data[self._offset:], len(data)
        for line in new.decode("utf-8", errors="replace").splitlines():
            self.put(line)

    def take(self, agent: str) -> list[str]:
        """The notes for `agent`'s turn now (each note is delivered once)."""
        self._poll_file()
        mine = [t for a, t in self._queue if a in ("", agent)]
        self._queue = [(a, t) for a, t in self._queue if a not in ("", agent)]
        for text in mine:
            self.delivered.append({"agent": agent, "note": text, "at": time.time()})
        return mine

    def pending(self) -> list[dict]:
        return [{"agent": a, "note": t} for a, t in self._queue]


def fenced_note(text: str) -> str:
    """An operator note inside its own nonce fence, fence-shaped tokens defanged."""
    fence = f"<<<OPERATOR-NOTE-{secrets.token_hex(8)}>>>"
    body = _NOTE_FENCE_SHAPE.sub(lambda m: "[fence-marker]" + m.group(0).strip("<>"), text or "")
    return f"{fence}\n{body}\n{fence}"


# -- shared traces -----------------------------------------------------------

def _short(value: Any) -> str:
    text = json.dumps(value, default=str, sort_keys=True) if not isinstance(value, str) else value
    return text if len(text) <= _SUMMARY else text[:_SUMMARY] + "..."


def _result_summary(result: dict) -> dict:
    if result.get("refused"):
        return {"refused": _short(result["refused"])}
    keep = {k: result[k] for k in ("ref", "status", "fingerprint", "lead_id", "phase",
                                   "accepted", "wave", "finished") if k in result}
    if "hits" in result:
        keep["hits"] = len(result.get("hits") or [])
    return keep


@dataclass
class TraceBook:
    """Every agent's steps, written by the harness; read by `search`."""
    rows: list[dict] = field(default_factory=list)
    _steps: dict[str, int] = field(default_factory=dict)

    def record(self, agent: str, tool: str, args: dict, result: dict) -> None:
        self._steps[agent] = self._steps.get(agent, 0) + 1
        self.rows.append({"agent": agent, "step": self._steps[agent], "tool": tool,
                          "args": _short(args), "result": _result_summary(result)})

    def search(self, pattern: str, *, reader: str, agent: str = "") -> dict:
        """Steps of agents other than `reader` (one `agent` when named) whose
        row matches `pattern` (a case-insensitive regex, or text)."""
        try:
            rx = re.compile(pattern or "", re.I)
        except re.error:
            rx = re.compile(re.escape(pattern or ""), re.I)
        rows = [r for r in self.rows if r["agent"] != reader and (not agent or r["agent"] == agent)]
        hits = [dict(r) for r in rows if rx.search(json.dumps(r, default=str))]
        return {"hits": hits[-_TRACE_LIMIT:], "searched": len(rows),
                "agents": sorted({r["agent"] for r in rows})}


# -- pause and resume ----------------------------------------------------------

class EnvironmentPause(RuntimeError):
    """The run's environment failed; the run pauses with `cause`."""

    def __init__(self, cause: str, detail: str = ""):
        super().__init__(f"{cause}: {detail}" if detail else cause)
        self.cause, self.detail = cause, detail


def model_unreachable(exc: BaseException) -> bool:
    """True when a model call failed because the model service could not be
    reached (a connection error or a transient client error), not because of
    what the model answered."""
    from harness.ollama_client_errors import OllamaRateLimitedError, OllamaTransientError
    if isinstance(exc, OllamaRateLimitedError):
        return False
    return isinstance(exc, (OllamaTransientError, ConnectionError, TimeoutError))


def sandbox_unavailable(exc: BaseException) -> bool:
    from harness.tool_runner_sandbox import EgressProxyUnavailable
    return isinstance(exc, EgressProxyUnavailable)


@dataclass
class RunHandle:
    """A live view of one run for the program that drives it. `run_unsafe_agent`
    attaches its executor and run context (`attach`); `request_pause` pauses the
    run at its next step (cause operator_paused); `snapshot` reads phase, spend,
    pause and leads by tier. Host, scope, phase and budgets stay with the harness."""
    executor: Any = None
    run_context: Any = None
    pause_detail: str | None = None

    def attach(self, executor: Any, run_context: Any) -> None:
        self.executor, self.run_context = executor, run_context
        if self.pause_detail is not None:
            executor.pause(OPERATOR_PAUSED, self.pause_detail)

    def request_pause(self, detail: str = "the operator paused the run") -> None:
        self.pause_detail = detail
        if self.executor is not None:
            self.executor.pause(OPERATOR_PAUSED, detail)

    @property
    def run_id(self) -> str:
        return str(getattr(self.run_context, "run_id", "") or "")

    def snapshot(self) -> dict:
        """{} before the run attached; else its phase, budgets, pause, leads and (mode
        auto) sub-agents."""
        ex = self.executor
        if ex is None:
            return {}
        paused = ex.paused
        tiers: dict[str, int] = {}
        for lead in ex.leads:
            tiers[lead.state] = tiers.get(lead.state, 0) + 1
        return {"agent_run_id": self.run_id, "phase": ex.phase.phase,
                "budgets": ex.budgets.snapshot(),
                "pause": {"cause": paused.cause, "detail": paused.detail} if paused else None,
                "leads_by_tier": tiers, "agents": ex.pool.view()["agents"] if ex.pool else []}


@dataclass
class PauseState:
    cause: str
    detail: str
    run_id: str
    target_url: str
    mode: str
    model: str
    limits: dict
    spent: dict
    phase: str
    plan: dict | None
    recon_used: int
    exchanges: list[dict]
    leads: list[dict]
    notes: list[str]
    steer: list[dict]
    waves_run: int = 0
    resumed_from: str = ""
    # The notebook, the endpoints found and the top agent's steps as lines
    # ({} in a state saved before these were kept).
    workspace: dict = field(default_factory=dict)
    paused_at: float = field(default_factory=time.time)
    version: int = STATE_VERSION

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}

    @classmethod
    def from_dict(cls, raw: Any) -> "PauseState":
        if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION:
            raise ValueError("not an unsafe agent pause state (or another version)")
        if raw.get("cause") not in CAUSES:
            raise ValueError(f"unknown pause cause {raw.get('cause')!r}")
        raw = {"workspace": {}, **raw}
        if not isinstance(raw["workspace"], dict):
            raise ValueError("pause state workspace is not a mapping")
        missing = [k for k in cls.__dataclass_fields__ if k not in raw]
        if missing:
            raise ValueError(f"pause state lacks {missing}")
        return cls(**{k: raw[k] for k in cls.__dataclass_fields__})


def save_pause(directory: Path | str, state: PauseState) -> Path:
    path = Path(directory) / f"{state.run_id}{PAUSE_SUFFIX}"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state.to_dict(), indent=1, default=str), encoding="utf-8")
    tmp.replace(path)
    return path


def load_pause(path: Path | str) -> PauseState:
    return PauseState.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def exchanges_of(traffic: Any) -> list[dict]:
    """The run's exchanges in order, as their stored documents (refs re-hash
    to the same values when re-added)."""
    return [doc for doc in (traffic.get(r) for r in traffic.refs()) if doc is not None]


_CLAIM_KEYS = ("vulnerability_class", "url", "method", "parameter_location", "parameter_name",
               "baseline_ref", "proof_ref", "control_ref", "claimed_oracle", "impact_hits",
               "impact_trials", "impact_unit", "explanation")


def lead_claim(lead: Any) -> dict:
    """A lead's claim only (what `Lead.from_model` reads back): no state, proof,
    attempts or counterevidence, so a restored lead starts unproven."""
    claim = {k: getattr(lead, k) for k in _CLAIM_KEYS}
    claim["quotes"] = list(lead.quotes)
    return claim


def restore_leads(target: Any, claims: Iterable[Any]) -> list:
    from harness import leads
    out = []
    for raw in claims:
        if isinstance(raw, dict):
            lead = leads.Lead.from_model(raw)
            if lead.vulnerability_class and target.owns(lead.url):
                out.append(lead)
    return out


def restore_traffic(target: Any, docs: Iterable[Any]) -> Any:
    from harness.unsafe_agent.traffic import TrafficLog
    traffic = TrafficLog()
    for doc in docs:
        if isinstance(doc, dict) and target.owns(str(doc.get("url") or "")):
            traffic.add(doc)
    return traffic
