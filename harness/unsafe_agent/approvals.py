"""The operator's approvals for the unsafe agent: rules, approvers, the ledger.

What a question shows. Every request that a yes lets out, as it would be sent: method
(the one an override asks for), whole address, headers and body, or the whole command
(request_view.py: long bodies are cut in the middle with the length left out, credentials
are masked and named, disguising characters are written out).

Rules. An approvals file (`--approvals FILE`, YAML or JSON) lists rules:

    rules:
      - tool: http_send          # required; "*" for any tool
        method: POST             # optional; "*" or omitted for any
        path_prefix: /api/cart   # optional; matched against the request path
        argv_prefix: [sqlmap]    # optional; for tools that take an argv list, and
                                 # bash (its command split on whitespace)
        decision: confirm        # allow | confirm | deny

The first rule that matches a request applies. A rule only tightens: the
gate's state is the stricter of the rule's decision and the state the
built-in classification gives (ToolGate.classify), so DENY refuses a call
without asking, CONFIRM asks the operator for a call that would otherwise run,
and ALLOW never skips a confirmation the gate requires (it lets an earlier,
broader rule be narrowed). An http_send rule also holds for the tools that send
such requests themselves (fuzz, run_check, crawl, browse), and for each page a crawl
or a browser reads and each path a fuzz builds (`ToolGate.sends_under`). A path
prefix is compared with the path as a server reads it (request_meaning.plain_path), so
another spelling of a denied path is denied, and a method override counts as its method. No rule can change the host, the scope, the phase
or the budgets: those checks run before and after this one.

Approvers. An approver answers a CONFIRM: True (yes), False (no) or None (no
answer, a refusal). `CliApprover` asks on the terminal and treats no answer
within its timeout as None; `QueueApprover` holds the requests for a program
(a future server route) to answer. Each request carries the agent that made
it, and an answer applies to that request alone. A lead proof that would
send writes asks once per lead (`proof_question`), naming the lead, the
requests and how many writing sends the proof may make.

Ledger. Every decision the gate records (actor, rule, tool, agent, a request
summary of method and path only, answer, time) can be written to the run's
evidence ledger by `ledger_sink`, as an AUTHORIZATION_DECISION event.
"""
from __future__ import annotations

import asyncio
import itertools
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlsplit

from harness import request_meaning
from harness.request_meaning import plain_path  # noqa: F401  (named here for its callers)
from harness.unsafe_agent.request_view import CommandView, SentRequest, request_lines, shorten, visible


class ToolDecision(str, Enum):
    ALLOW = "allow"
    CONFIRM = "confirm"
    DENY = "deny"


_STRICTNESS = {ToolDecision.ALLOW: 0, ToolDecision.CONFIRM: 1, ToolDecision.DENY: 2}
_RULE_KEYS = frozenset({"tool", "method", "path_prefix", "argv_prefix", "decision", "name"})


class ApprovalsError(ValueError):
    """The approvals file is not a valid rule list."""


def stricter(a: ToolDecision, b: ToolDecision) -> ToolDecision:
    return a if _STRICTNESS[a] >= _STRICTNESS[b] else b


@dataclass(frozen=True)
class ApprovalRequest:
    """One gate question: who asks, for which tool, and the requests or the command that
    a yes lets out. `summary` is its one line and `detail` the whole of it; `ledger_line`
    is what the ledger keeps: method and path only, no query, headers or body."""
    agent: str
    tool: str
    method: str = ""
    path: str = ""
    argv: tuple[str, ...] = ()
    request_id: int = 0
    # A lead-proof replay: the lead, the first writing request's URL (no query)
    # and how many writing sends the whole proof may make.
    lead_id: str = ""
    url: str = ""
    sends: int = 0
    # The tool whose rules also apply: a fuzz or a coded check sends requests as
    # http_send does, so an http_send rule holds for it too.
    acts_as: str = ""
    # What would be sent, and every method and path those requests ask for.
    requests: tuple[SentRequest, ...] = ()
    methods: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    command: str = ""
    check: str = ""          # the coded check that sends
    values: bool = False     # the check picks further values for the same place

    @property
    def ledger_line(self) -> str:
        path, url = visible(self.path), visible(self.url)
        if self.lead_id:
            return (f"{self.tool} {self.method} {url}: proof replay of lead {self.lead_id}, "
                    f"{self.sends} writing send{'s' if self.sends != 1 else ''}")[:300]
        if self.acts_as:
            count = f": up to {self.sends} sends" if self.sends else ""
            return f"{self.tool} {self.method} {path}{count}".strip()[:200]
        if self.tool == "bash" and self.argv:
            return f"bash {CommandView.of(' '.join(self.argv)).shown}"[:300]
        if self.argv:
            return f"{self.tool} {visible(' '.join(self.argv[:3]))}"[:200]
        if self.method or path:
            return f"{self.tool} {self.method} {path}".strip()[:200]
        return self.tool

    @property
    def summary(self) -> str:
        """The question on one line. What does not fit is cut in its middle, and said."""
        if self.command:
            return shorten(f"{self.tool} {CommandView.of(self.command).shown}", 2_000)[0]
        if not self.requests:
            return self.ledger_line
        first = self.requests[0].view()
        parts = urlsplit(first["url"])
        address = f"{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
        line = f"{self.tool} {first['method']} {first['url'] if self.lead_id else address}"
        if first["body_length"]:
            line += f" with a body of {first['body_length']} characters"
        if self.lead_id:
            line += (f": proof replay of lead {self.lead_id}, {self.sends} writing "
                     f"send{'s' if self.sends != 1 else ''}")
        elif self.sends > 1 or self.tool == "fuzz":
            line += f": up to {self.sends} sends"
        return shorten(line, 600)[0]

    def detail(self, *, full: bool = False) -> str:
        """Everything a yes lets out, as lines. `full` leaves nothing out."""
        lines = [f"{self.agent} asks to run {self.tool}"
                 + (f", check {visible(self.check)}" if self.check else "")
                 + (f", lead {self.lead_id}" if self.lead_id else "") + ":"]
        if self.command:
            shown = CommandView.of(self.command)
            lines.append(shown.shown)
            if shown.masked:
                lines.append("  masked here, run as they are: credentials in the command")
        distinct = self._distinct()
        for request, copies in distinct if full else distinct[:MAX_SHOWN]:
            view = request_lines(request.view(full=full))
            lines += [view[0] + (f"   ({copies} times)" if copies > 1 else ""), *view[1:]]
        if len(distinct) > MAX_SHOWN and not full:
            lines.append(f"... and {len(distinct) - MAX_SHOWN} more requests: open the whole "
                         "question to read them")
        if self.values:
            lines.append("The check sends other values too, to this method, origin and path only: "
                         f"at most {self.sends} writing send{'s' if self.sends != 1 else ''}. "
                         "Another method, origin or path asks again.")
        elif self.check:
            lines.append(f"Only this request, at most {self.sends} "
                         f"time{'s' if self.sends != 1 else ''}. Any other write asks again.")
        if self.check:
            lines.append("The check may also send the clean-up that restores what it changed.")
        return "\n".join(lines)

    def _distinct(self) -> list[tuple[SentRequest, int]]:
        """The requests that differ, writes first, each with its number of copies."""
        found: dict = {}
        for request in self.requests:
            known = found.setdefault(request.key, [request, 0])
            known[1] += 1
        rows = [(r, n) for r, n in found.values()]
        return sorted(rows, key=lambda row: not row[0].writes)

    def to_dict(self, *, full: bool = False) -> dict:
        out: dict = {"request_id": self.request_id, "agent": self.agent, "tool": self.tool,
                     "summary": self.summary, "detail": self.detail(full=full)}
        if self.requests:
            distinct = self._distinct()
            views = [r.view(full=full) for r, _ in (distinct if full else distinct[:MAX_SHOWN])]
            out.update(self.requests[0].view(full=full))
            out.update(sends=self.sends, requests=views, requests_total=len(distinct))
        if self.command:
            shown = CommandView.of(self.command)
            out.update(command=shown.shown, masked=list(shown.masked))
        if self.lead_id:
            out.update(lead_id=self.lead_id, sends=self.sends)
            if not self.requests:
                out.update(method=self.method, url=visible(self.url))
        if self.check:
            out["check"] = visible(self.check)
        return out


# Requests one question lists before it says how many more there are.
MAX_SHOWN = 5
_IDS = itertools.count(1)
# Tools whose call names a request (a base exchange, a method, a path).
SENDS_REQUESTS = frozenset({"http_send", "fuzz", "run_check"})
# Tools that read pages from a path on (GET only).
READS_PAGES = frozenset({"crawl", "browse"})
# The agent name a lead proof's approval request carries.
PROOF_AGENT = "harness:proof"


def request_of(tool: str, args: dict, *, agent: str, base_method: str = "",
               base_url: str = "") -> ApprovalRequest:
    """The request summary for a tool call; `base_*` fill what an http_send
    replay leaves unchanged."""
    args = args if isinstance(args, dict) else {}
    sending = tool in SENDS_REQUESTS
    method = str(args.get("method") or base_method or "").upper() if sending else ""
    path, sends = "", 0
    if tool == "fuzz":
        from harness.unsafe_agent.fuzz_values import MAX_VALUES, fuzz_values
        sends = min(len(fuzz_values(args)), MAX_VALUES)
    if sending:
        raw = args.get("path")
        path = str(raw) if isinstance(raw, str) and raw else (urlsplit(base_url).path or "")
        path = path.split("?", 1)[0]
    elif tool in READS_PAGES:
        method, path = "GET", str(args.get("path") or "/").split("?", 1)[0]
    elif tool == "browser":
        raw = args.get("path")
        path = str(raw).split("?", 1)[0] if isinstance(raw, str) else ""
    argv = args.get("argv")
    argv_t = tuple(str(a) for a in argv) if isinstance(argv, list) else ()
    if tool == "bash" and isinstance(args.get("command"), str):
        argv_t = tuple(args["command"].split())
    return ApprovalRequest(agent=agent, tool=tool, method=method, path=path, argv=argv_t,
                           request_id=next(_IDS), sends=sends, acts_as=_acts_as(tool),
                           command=args["command"] if tool == "bash"
                           and isinstance(args.get("command"), str) else "")


def _acts_as(tool: str) -> str:
    return "http_send" if tool in (SENDS_REQUESTS | READS_PAGES) - {"http_send"} else ""


def send_request_of(tool: str, method: str, url: str, *, agent: str) -> ApprovalRequest:
    """One request a tool is about to send on its own, for the operator's rules."""
    return ApprovalRequest(agent=agent, tool=tool, method=method.upper(),
                           path=urlsplit(url).path or "/", acts_as=_acts_as(tool))


def request_shown(tool: str, requests: list[SentRequest], *, agent: str, sends: int = 0,
                  check: str = "", **fields: Any) -> ApprovalRequest:
    """The question about `requests`, which are shown as they would be sent. The first
    write among them leads."""
    ordered = sorted(requests, key=lambda r: not r.writes)
    first = ordered[0]
    return ApprovalRequest(
        agent=agent, tool=tool, method=first.meant, path=first.paths[0], acts_as=_acts_as(tool),
        request_id=next(_IDS), requests=tuple(ordered), sends=sends, check=check,
        methods=tuple(dict.fromkeys(m for r in ordered for m in r.methods)),
        paths=tuple(dict.fromkeys(p for r in ordered for p in r.paths)), **fields)


def proof_question(requests: list[SentRequest], *, lead_id: str, sends: int,
                   values: bool = False, check: str = "",
                   agent: str = PROOF_AGENT) -> ApprovalRequest:
    """The question a lead proof asks before it sends writes: the lead, the requests, and
    the most writing sends the proof may make. The tool is http_send, so the operator's
    http_send rules apply to it."""
    question = request_shown("http_send", requests, agent=agent, sends=sends, check=check,
                             lead_id=lead_id, values=values)
    parts = urlsplit(question.requests[0].url)
    return replace(question, url=f"{parts.scheme}://{parts.netloc}{parts.path or '/'}")


@dataclass(frozen=True)
class Rule:
    tool: str
    decision: ToolDecision
    method: str = "*"
    path_prefix: str = ""
    argv_prefix: tuple[str, ...] = ()
    name: str = ""

    @property
    def label(self) -> str:
        if self.name:
            return self.name
        parts = [self.tool, self.method]
        if self.path_prefix:
            parts.append(self.path_prefix + "*")
        if self.argv_prefix:
            parts.append("argv:" + " ".join(self.argv_prefix))
        return " ".join(parts) + f" -> {self.decision.value}"

    def matches(self, request: ApprovalRequest) -> bool:
        if self.tool not in ("*", request.tool, request.acts_as or request.tool):
            return False
        if self.method not in ("*", request.method):
            return False
        if not request_meaning.prefix_covers(self.path_prefix, request.path,
                                             allows=self.decision is ToolDecision.ALLOW):
            return False
        if self.argv_prefix and tuple(request.argv[:len(self.argv_prefix)]) != self.argv_prefix:
            return False
        return True

    @classmethod
    def from_mapping(cls, raw: Any, index: int) -> "Rule":
        where = f"approvals rule {index + 1}"
        if not isinstance(raw, dict):
            raise ApprovalsError(f"{where} is not a mapping")
        unknown = set(raw) - _RULE_KEYS
        if unknown:
            raise ApprovalsError(f"{where}: unknown keys {sorted(unknown)}")
        tool = raw.get("tool")
        if not isinstance(tool, str) or not tool:
            raise ApprovalsError(f"{where}: 'tool' is required")
        try:
            decision = ToolDecision(str(raw.get("decision") or "").lower())
        except ValueError:
            raise ApprovalsError(f"{where}: 'decision' is one of allow, confirm, deny") from None
        path_prefix = raw.get("path_prefix") or ""
        if not isinstance(path_prefix, str) or (path_prefix and not path_prefix.startswith("/")):
            raise ApprovalsError(f"{where}: 'path_prefix' is a path starting with '/'")
        argv = raw.get("argv_prefix") or []
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise ApprovalsError(f"{where}: 'argv_prefix' is a list of strings")
        return cls(tool=tool, decision=decision, method=str(raw.get("method") or "*").upper(),
                   path_prefix=path_prefix, argv_prefix=tuple(argv),
                   name=str(raw.get("name") or ""))


@dataclass(frozen=True)
class RuleSet:
    rules: tuple[Rule, ...] = ()

    def match(self, request: ApprovalRequest) -> Rule | None:
        """The rule that decides `request`: the first that matches, or for a request that
        asks for several methods or paths (an override) the strictest of those."""
        found = [next((r for r in self.rules if r.matches(replace(request, method=m, path=p))),
                      None)
                 for m in request.methods or (request.method,)
                 for p in request.paths or (request.path,)]
        return max((r for r in found if r is not None),
                   key=lambda r: _STRICTNESS[r.decision], default=None)

    def for_proxy(self) -> list[dict]:
        """The path rules the egress proxy applies to a shell command's requests: those for
        bash or browser, for http_send and for every tool."""
        return [{"method": r.method, "path_prefix": r.path_prefix, "decision": r.decision.value}
                for r in self.rules
                if r.tool in ("*", "bash", "browser", "http_send") and not r.argv_prefix]

    @classmethod
    def from_mapping(cls, raw: Any) -> "RuleSet":
        rows = raw.get("rules") if isinstance(raw, dict) else raw
        if rows is None:
            rows = []
        if not isinstance(rows, list):
            raise ApprovalsError("approvals: 'rules' is a list")
        return cls(tuple(Rule.from_mapping(r, i) for i, r in enumerate(rows)))

    @classmethod
    def load(cls, path: Path | str) -> "RuleSet":
        import yaml

        from harness import config_yaml
        try:
            raw = config_yaml.load(Path(path).read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            raise ApprovalsError(f"approvals file {path} is not YAML or JSON: {e}") from e
        return cls.from_mapping(raw)


# -- approvers ---------------------------------------------------------------

def _yes_no(line: str | None) -> bool | None:
    word = (line or "").strip().lower()
    if word in ("y", "yes"):
        return True
    if word in ("n", "no"):
        return False
    return None


class CliApprover:
    """Asks on the terminal, one question at a time; only "y"/"yes" approves,
    "n"/"no" declines, anything else, end of input or no answer within
    `timeout` seconds is no answer (a refusal)."""
    actor = "operator:cli"

    def __init__(self, *, stdin: TextIO | None = None, stdout: TextIO | None = None,
                 timeout: float = 120.0):
        self.stdin, self.stdout = stdin or sys.stdin, stdout or sys.stderr
        self.timeout = timeout
        self._lock = asyncio.Lock()
        self._lines: asyncio.Queue[str | None] | None = None

    def _start_reader(self) -> asyncio.Queue[str | None]:
        if self._lines is None:
            loop = asyncio.get_running_loop()
            lines: asyncio.Queue[str | None] = asyncio.Queue()
            stdin = self.stdin

            def read() -> None:
                while True:
                    line = stdin.readline()
                    loop.call_soon_threadsafe(lines.put_nowait, line if line else None)
                    if not line:
                        return
            # A daemon thread: a pending read never holds the process open.
            threading.Thread(target=read, name="unsafe-agent-approver", daemon=True).start()
            self._lines = lines
        return self._lines

    async def ask(self, request: ApprovalRequest) -> bool | None:
        async with self._lock:
            lines = self._start_reader()
            while not lines.empty():        # a stale answer never answers a new question
                if lines.get_nowait() is None:
                    lines.put_nowait(None)
                    break
            self.stdout.write(request.detail(full=True) + "\n")
            self.stdout.write(f"[unsafe agent] {request.agent} asks: {request.summary}. "
                              f"Approve? [y/N] (no answer in {self.timeout:.0f}s = refused): ")
            self.stdout.flush()
            try:
                line = await asyncio.wait_for(lines.get(), self.timeout)
            except asyncio.TimeoutError:
                self.stdout.write("\n[unsafe agent] no answer: refused\n")
                return None
            if line is None:
                lines.put_nowait(None)
            return _yes_no(line)


@dataclass
class _Pending:
    request: ApprovalRequest
    future: asyncio.Future
    asked_at: float


class QueueApprover:
    """Holds each request until a program answers it (`answer`), or `timeout`
    seconds pass (no answer, a refusal). `pending(agent)` lists one agent's
    open requests; an answer names the request it answers."""

    def __init__(self, *, timeout: float = 300.0, actor: str = "operator:api"):
        self.timeout, self.actor = timeout, actor
        self._pending: dict[int, _Pending] = {}
        self.answered_by: dict[int, str] = {}

    def pending(self, agent: str | None = None) -> list[dict]:
        return [p.request.to_dict() for p in self._pending.values()
                if agent is None or p.request.agent == agent]

    def shown(self, request_id: int) -> dict | None:
        """One open request with nothing left out, or None."""
        item = self._pending.get(request_id)
        return item.request.to_dict(full=True) if item is not None else None

    def withdraw(self) -> None:
        """End every open question without an answer (the run was paused or cancelled)."""
        for item in list(self._pending.values()):
            if not item.future.done():
                item.future.set_result(None)

    def answer(self, request_id: int, approved: bool | None, *, actor: str = "") -> bool:
        """Answer one open request; False when there is none by that id."""
        item = self._pending.get(request_id)
        if item is None or item.future.done():
            return False
        self.answered_by[request_id] = actor or self.actor
        item.future.set_result(approved if isinstance(approved, bool) else None)
        return True

    async def ask(self, request: ApprovalRequest) -> bool | None:
        future = asyncio.get_running_loop().create_future()
        self._pending[request.request_id] = _Pending(request, future, time.time())
        try:
            return await asyncio.wait_for(future, self.timeout)
        except asyncio.TimeoutError:
            return None
        finally:
            self._pending.pop(request.request_id, None)


# -- the ledger --------------------------------------------------------------

def ledger_sink(run_id: str, entry: dict) -> None:
    """Write one gate decision to the run's evidence ledger (AUTHORIZATION_DECISION),
    keyed by the run so its decisions read back together. A review of the supervisor comes
    the same way and is an OBSERVATION: once with its answer, once with the next step."""
    from harness import evidence_ledger
    if entry.get("kind") == "supervisor_review":
        evidence_ledger.emit(
            evidence_ledger.EventType.OBSERVATION, f"unsafe-agent:{run_id}",
            f"unsafe agent {entry.get('agent')} reviewed: {entry.get('decision')} "
            f"({entry.get('reason')})"[:500], data=dict(entry), run_id=run_id)
        return
    data = {k: entry.get(k) for k in ("agent", "tool", "state", "actor", "rule", "request",
                                      "answer", "approved", "at")}
    evidence_ledger.emit(
        evidence_ledger.EventType.AUTHORIZATION_DECISION, f"unsafe-agent:{run_id}",
        f"unsafe agent {entry.get('state')}: {entry.get('request') or entry.get('tool')} -> "
        f"{entry.get('answer')} ({entry.get('actor')})"[:500],
        data=data, run_id=run_id)


@dataclass
class DecisionSink:
    """The gate's decision sink bound to one run: `sink(run_id, entry)` per
    decision. A failing sink never changes the decision."""
    sink: Any
    run_id: str = ""
    failures: list[str] = field(default_factory=list)

    def __call__(self, entry: dict) -> None:
        try:
            self.sink(self.run_id, entry)
        except Exception as e:  # boundary: ledger bookkeeping never changes a gate decision
            self.failures.append(type(e).__name__)
