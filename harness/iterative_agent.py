"""
Iterative (active) agent: bounded send -> observe -> adapt loop.

The specialist agents elsewhere in this harness are single-shot: one LLM call
over one captured exchange. This is the other mode -- an agent that actually
drives the target, adapting its payload to what it sees, the way a human tester
iterates. One "step" is a full send-a-request / read-the-response / decide
cycle. When it runs out of steps (or budget, or ideas) it HANDS BACK to the
orchestrator a structured result -- findings plus a handoff note of what it
tried and what still looks promising -- so another agent can pick up the thread
(the input the pivot/remember layer consumes).

Safety is the whole design, because an LLM in a loop against a live target is
exactly where blast radius gets away from you:

  - The model NEVER controls a raw URL or command. It emits a constrained
    action (mutate this param / set this header / stop) which the harness
    translates into a request DERIVED FROM THE CAPTURED EXCHANGE -- the same
    endpoint the tester already authorized analyzing. The model chooses payload
    *values* and *which bounded knob* to turn, not arbitrary destinations.
  - Every request is scope-checked against allowed_hosts, gated by safety_gate
    for mutating methods (inheriting the allow_mutating_replay opt-in), and
    paced by the global request throttle -- identical to the validator path.
  - Bounded three independent ways: step_budget (~250 cycles), the token
    effort_budget, and the global rate throttle.

Off by default; this is a fundamentally more active mode than the passive
pipeline and is opt-in per run.
"""
from __future__ import annotations
import asyncio
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

import httpx  # noqa: F401 -- HTTP transport site; sends now go via run_context.TargetTransport

from harness import (backup_models, circuit_breaker, global_throttle, iterative_budget, iterative_extras, iterative_workers,
                     masked_values, policy_refusal, prompt_budget, prompts)
from harness.iterative_budget import StepEntry as _StepEntry
from harness.iterative_fence import ProbeFence
from harness.models import (Finding, HttpExchange, request_body_is_placeholder, sanitize_agent_finding,
                            session_principal_ids)
from harness.ollama_client import OllamaInvalidJSONError, OllamaTransientError
from harness.security import is_secret_header_name  # the one classifier behind redact_headers
from harness.security import is_identity_credential_header
from harness.run_context import transport_for  # The single TargetTransport
from harness.run_context import is_transport_controlled_header
# Reuse the exact, tested mutation helpers the sqlmap validator already uses --
# same bounded "change one param value on the captured request" envelope.
from harness.validators.sqlmap import (
    _mutate_query_param, _mutate_json_param, _mutate_form_param,
    _query_top_level_params, _json_top_level_params, _form_top_level_params,
    _looks_like_json, _content_type_of, _DB_ERROR_MARKERS,
)
# The request edits a mutate action makes beyond one top-level param: path ids, JSON paths.
from harness.iterative_agent_request import (
    _excerpt, _json_type, _mutate_path_at_captured, _mutate_path_segment, _path_id_values,
    _set_json_path, _valid_json_value, _value_text,
)

if TYPE_CHECKING:
    from harness.effort import EffortBudget

log = logging.getLogger("harness.iterative_agent")


def _request_signature(method: str, url: str, headers: dict | None, body: str | None) -> str:
    """P2.6: a stable fingerprint over (method, URL, sha256(body), relevant
    headers) -- relevant headers being every header this agent itself set
    (the whole dict; nothing here is agent-opaque boilerplate the way e.g.
    a browser's User-Agent would be), canonicalized so key order/case never
    changes the signature. Two calls that would send byte-identical requests
    produce the same signature; a different body, URL, method, or header
    value produces a different one."""
    body_hash = hashlib.sha256((body or "").encode("utf-8", "replace")).hexdigest()
    header_items = tuple(sorted((str(k).lower(), str(v)) for k, v in (headers or {}).items()))
    return hashlib.sha256(
        "\x1f".join([method.upper(), url, body_hash, repr(header_items)]).encode("utf-8")
    ).hexdigest()


# Ticket D: the exact text a skipped duplicate carries, shared by _execute's
# backstop and the pre-transport rejection in _run_loop so both read the same.
_DUP_BLOCK = "skipped: identical request already sent this active-probe session"
# Back-to-back duplicate proposals of the SAME earlier attempt tolerated before
# the run is stopped as stuck (see _DuplicateStreak).
_MAX_CONSECUTIVE_DUPLICATES = 2
# the PRIOR ATTEMPTS bounds (newest attempts, by count and characters) live there.
from harness.iterative_prompt import PRIOR_ATTEMPTS_WINDOW as _PRIOR_ATTEMPTS_WINDOW  # noqa: F401,
_TARGET_RENDER_CHARS = 160      # normalized target shown per attempt line
_OUTCOME_RENDER_CHARS = 100     # outcome (status+length, or block reason) per line

# Model-failure retry. Job 0574e29a0799 (r3): 28 of 44 probes ended on ONE model
# error, losing every step taken. Most were the shared Ollama breaker fast-failing
# the call (2,130 of 3,097 calls never reached the model; it re-opened 61 times).
# A transient failure is now retried in the same step this many times
# (iterative_agent.model_error_retries). OllamaClient has already spent its own
# transport retries (ollama.transient_retries) on a 5xx or timeout by then.
DEFAULT_MODEL_ERROR_RETRIES = 1
# Hard ceiling, like ollama.transient_retries: a typo cannot stall one step for minutes.
_MAX_MODEL_ERROR_RETRIES = 3
_MODEL_ERROR_BACKOFF_SECONDS = 2.0
# Timeouts, connection errors, HTTP 5xx and HTTP 429 (OllamaTransientError and its
# subclasses, or a bare builtin timeout/connection error). Everything else is
# permanent for the step: a missing model, another 4xx, a prompt the validator
# refused, and an empty reply body -- the same prompt at the same context window
# comes back empty again. An open breaker is waited out instead (_breaker_wait).
_TRANSIENT_MODEL_ERRORS = (OllamaTransientError, TimeoutError, ConnectionError)
# A Retry-After longer than this is a quota or exhausted credits, not a burst: the
# probe stops rather than wait. The same line OllamaClient draws for its own retries.
_MAX_RETRY_AFTER_SECONDS = 30.0


async def _backoff_sleep(seconds: float, cancel=None) -> None:
    """The wait before a model retry, cut short when the run is cancelled; patched
    out by tests."""
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0 and not (cancel is not None and cancel.cancelled):
        await asyncio.sleep(min(left, 1.0))


def _is_quota(exc: Exception) -> bool:
    """A rate limit (OllamaClient's 429) whose Retry-After is longer than a burst."""
    retry_after = getattr(exc, "retry_after", None)
    return isinstance(retry_after, (int, float)) and retry_after > _MAX_RETRY_AFTER_SECONDS


def _attempt_id(key: str) -> str:
    """The stable ID of a distinct request, derived from its attempt key,
    so a duplicate proposal cites the same ID the first send carried."""
    return "req:" + key[:16]


# A header name is an RFC 9110 token. Anything else (a colon, a space, a
# line break) could carry a second header past the deny rules below, so it is
# refused rather than sent.
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def _set_header_denial(name: str, value: str) -> str | None:
    """Why a model's set_header must not be sent, or None. `name` is
    already stripped. The transport owns Host, the hop-by-hop and Proxy-* names
    and the framing pair; credentials that say who is calling (Authorization,
    Cookie, X-API-Key ...) come only from the run's sessions. A request-binding
    token (X-CSRF-Token, Idempotency-Key) stays a knob the model may turn."""
    if not _HEADER_NAME_RE.fullmatch(name):   # fullmatch: `$` alone admits a trailing LF
        return f"set_header name {_excerpt(name, 40)!r} is not a valid header name"
    if any(c in value for c in "\r\n\x00"):
        return "set_header value must not contain CR, LF or NUL"
    if is_transport_controlled_header(name):
        return (f"set_header {name!r} refused: Host, hop-by-hop, Proxy-* and framing "
                "headers are set by the transport")
    if is_identity_credential_header(name):
        return (f"set_header {name!r} refused: credential headers come only from the "
                "run's sessions, never from an action")
    return None


def _header_value_view(name: object, value: object) -> str:
    """How a header value the model set is shown in a prompt line: an excerpt,
    except for names security.is_secret_header_name treats as secret (Authorization,
    Cookie, X-API-Key, ...), which show only a fingerprint of the value so two
    different tokens still read as two different attempts."""
    if is_secret_header_name(str(name)):
        return "<redacted #" + hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:8] + ">"
    return _excerpt(value)


# The body kept from each probe response, so an error or a reflection anywhere in a
# realistic page is still found; only _response_view's few hundred characters of it
# reach the model.
_MAX_RESP_CHARS = 262144
_RESP_HEAD_CHARS = 500          # start of the body shown for every response
_RESP_WINDOW_CHARS = 180        # context each side of an error, reflection or change
_RESP_MAX_WINDOWS = 3
_DETAILED_STEPS = 2             # latest responses shown in full; older ones as one line
# The history shows the latest DEFAULT_HISTORY_WINDOW steps as their own
# lines and folds every earlier step into a compact table (one row per distinct
# action/knob/outcome, at most _SUMMARY_MAX_ROWS rows), so a long probe's prompt
# stops growing once the window is full. iterative_agent.history_window overrides it.
DEFAULT_HISTORY_WINDOW = 8
_SUMMARY_MAX_ROWS = 12
_SUMMARY_VALUE_CHARS = 30       # last payload value shown per summary row
_MECHANISM_RENDER_CHARS = 400   # a mechanism result's JSON as the history shows it
_VIEW_HEADERS = ("content-type", "location", "www-authenticate", "x-powered-by", "server")
_SERVER_ERROR_RE = re.compile(
    "|".join(re.escape(m) for m in _DB_ERROR_MARKERS)
    + r"|exception|traceback|stack trace|syntax error|unexpected token|\berror:", re.I)
_COOKIE_NAME_RE = re.compile(r"(?:^|[,\n]\s*)([^=;,\s]+)=")


def _response_view(text: object, *, headers: dict | None = None, baseline: object = None,
                   probe: object = None) -> tuple[str, list[str]]:
    """What the model is shown of one probe response, and the signals found in it.

    The start of the body, then a window around each place that matters wherever it
    is: a database or server error, the value just sent coming back (reflection), and
    the first place the body departs from the captured baseline. A cut at a fixed
    length hides exactly these on a realistic page (an SQL error under 3 KB of HTML).
    A few response headers come first; cookie values are never shown."""
    body = re.sub(r"\s+", " ", str(text or ""))
    found: list[tuple[str, int]] = []
    error = _SERVER_ERROR_RE.search(body)
    if error:
        found.append(("error", error.start()))
    needle = re.sub(r"\s+", " ", str(probe or "")).strip()
    if len(needle) >= 3 and (at := body.find(needle)) >= 0:
        found.append(("reflected", at))
    if baseline is not None:
        base = re.sub(r"\s+", " ", str(baseline))
        if base != body:
            found.append(("differs from baseline", len(os.path.commonprefix([base, body]))))
    parts = [body[:_RESP_HEAD_CHARS] + ("..." if len(body) > _RESP_HEAD_CHARS else "")]
    shown_to = _RESP_HEAD_CHARS
    for name, at in sorted(found, key=lambda f: f[1])[:_RESP_MAX_WINDOWS]:
        if at + 60 <= shown_to:  # already readable in what is shown
            continue
        start, end = max(at - _RESP_WINDOW_CHARS, shown_to), min(len(body), at + _RESP_WINDOW_CHARS)
        parts.append(f"[{name} @{at}] ...{body[start:end]}...")
        shown_to = end
    lowered = {str(k).lower(): v for k, v in (headers or {}).items()}
    shown = [f"{k}={_excerpt(_header_value_view(k, lowered[k]), 80)}"
             for k in _VIEW_HEADERS if k in lowered]
    if "set-cookie" in lowered:
        shown.append("set-cookie names=" + ",".join(_COOKIE_NAME_RE.findall(str(lowered["set-cookie"]))))
    view = (f"headers: {'; '.join(shown)}\n" if shown else "") + "\n".join(parts)
    return view, [name for name, _ in found]


def _step_knob(action: dict) -> str:
    """The bounded knob an action turned, as a summary row names it."""
    kind = action.get("action")
    if kind == "set_header":
        return "header:" + _excerpt(str(action.get("name") or "").strip(), 40)
    if kind == "mutate":
        return f"{_excerpt(action.get('location'), 10)}:{_excerpt(action.get('param'), 30)}"
    return "-"


def _step_value(action: dict) -> str:
    """The payload an action carried, as a summary row shows it (a secret-named
    header's value only as a fingerprint)."""
    kind = action.get("action")
    if kind == "set_header":
        name = str(action.get("name") or "").strip()
        return _excerpt(_header_value_view(name, action.get("value")), _SUMMARY_VALUE_CHARS)
    if kind == "mutate" and "value" in action:
        return _excerpt(_value_text(action.get("value")), _SUMMARY_VALUE_CHARS)
    return ""


def _base_shape(window: int = DEFAULT_HISTORY_WINDOW) -> iterative_budget.Shape:
    """The full prompt's shape (read at call time, so a patched constant applies)."""
    return iterative_budget.Shape(_DETAILED_STEPS, max(1, int(window)), _SUMMARY_MAX_ROWS,
                                  _PRIOR_ATTEMPTS_WINDOW)


def _render_history(history: list, window: int = DEFAULT_HISTORY_WINDOW, fence=None) -> str:
    """The prompt's history at its full shape (iterative_budget.render_history)."""
    return iterative_budget.render_history(history, _base_shape(window),
                                           fence or iterative_budget.Unfenced)


def _sorted_query(query: str) -> str:
    # Only the order of DIFFERENT parameter names is normalized: segments are
    # neither decoded nor re-encoded, and the sort is stable on the name alone,
    # so repeated names keep their order (?id=1&id=2 != ?id=2&id=1) and two
    # requests that differ in any value byte stay distinct.
    return "&".join(sorted(query.split("&"), key=lambda seg: seg.split("=", 1)[0])) if query else ""


def _normalize_url(url: str) -> str:
    """URL with a canonical query-parameter order, lower-cased scheme/host and no
    fragment (never sent). Path and parameter values are left byte-exact."""
    parts = urlsplit(url)
    userinfo, at, hostport = parts.netloc.rpartition("@")
    return urlunsplit((parts.scheme.lower(), userinfo + at + hostport.lower(),
                       parts.path, _sorted_query(parts.query), ""))


def _attempt_key(method: str, url: str, headers: dict | None, body: str | None) -> str:
    """Ticket D: the per-run identity of a built request -- method, URL with
    sorted query, sha256(body) and the FULL header set (so a changed
    authorization header, object id or body field is a different attempt)."""
    return _request_signature(method, _normalize_url(url), headers, body)


def _normalized_target(url: str, body: str | None, changed_headers: dict | None) -> str:
    """Compact target for an attempt line: path + sorted query, a body hash and
    the header names/values the action changed."""
    parts = urlsplit(url)
    out = parts.path or "/"
    if parts.query:
        out += "?" + _sorted_query(parts.query)
    if body:
        out += " body#" + hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:10]
    for name, value in sorted((changed_headers or {}).items(), key=lambda kv: str(kv[0]).lower()):
        out += f" hdr[{name}={_header_value_view(name, value)}]"
    return out


class _DuplicateStreak:
    """`consecutive_duplicates`: back-to-back duplicate proposals that repeat the
    SAME earlier attempt. A duplicate of a different earlier attempt restarts the
    count at 1 (A,B,A,C,A,B,D has duplicate runs of one, so it is never stopped);
    a non-duplicate send resets it to 0. Mixed back-to-back duplicates (A,B,A,B)
    are still bounded by run()'s consecutive_no_progress >= 3 stop."""

    def __init__(self) -> None:
        self.count = 0
        self._of: int | None = None

    def duplicate(self, of: int) -> int:
        self.count = self.count + 1 if of == self._of else 1
        self._of = of
        return self.count

    def reset(self) -> None:
        self.count = 0
        self._of = None


@dataclass
class AttemptRecord:
    """One distinct request the agent tried (sent, or blocked/failed at transport)."""
    step: int
    kind: str          # action kind: mutate|set_header
    method: str
    target: str        # _normalized_target(...)
    location: str      # mutated location: query|body|path|header
    name: str          # param / path segment / header name
    value: str         # payload value excerpt, <= 60 chars
    outcome: str       # "HTTP <status>, <n> bytes" or the block reason (raw)
    key: str = ""
    policy: str = ""   # policy_refusal category of a harness refusal; framed in the prompt only

    @property
    def attempt_id(self) -> str:
        return _attempt_id(self.key)

    def line(self) -> str:
        """The harness part of the attempt's PRIOR ATTEMPTS line (outside the fence)."""
        outcome = _excerpt(self.outcome, _OUTCOME_RENDER_CHARS)   # the marker is outside this budget
        return (f"- step {self.step}: {self.kind} | "
                f"{policy_refusal.short(self.policy, outcome) if self.policy else outcome}")

    def request_text(self) -> str:
        """The request part (knob, payload value, normalised target): fenced."""
        return (f"step {self.step}: {self.location}:{_excerpt(self.name)}={json.dumps(self.value)}"
                f" | {self.method} {_excerpt(self.target, _TARGET_RENDER_CHARS)}")


# Target-distress signals: statuses that mean the service is struggling or
# actively shedding load. An iterative agent that keeps hammering a target
# returning these is both rude and useless -- it stops instead of piling on.
_DISTRESS_STATUSES = frozenset({429, 502, 503, 504})
# Consecutive distress responses / transport failures tolerated before aborting.
_MAX_CONSECUTIVE_TROUBLE = 3


@dataclass
class IterativeStep:
    n: int
    action: dict
    request_summary: str
    response_status: int | None
    response_summary: str
    blocked: str | None = None
    attempt_id: str = ""     # Request attempt ID, or the proof ID a mechanism produced/reused


@dataclass
class IterativeResult:
    agent: str
    findings: list[Finding] = field(default_factory=list)
    handoff_note: str = ""
    steps_used: int = 0
    stop_reason: str = ""            # found|exhausted_steps|gave_up|refused|budget|error|target_distress|no_progress|repeated_duplicates|context_window
    transcript: list[IterativeStep] = field(default_factory=list)
    # Ticket D: proposals rejected before transport because the built request
    # was already attempted, and distinct requests actually tried (sent, or
    # blocked/failed at transport -- anything handed to _execute once).
    duplicate_proposals: int = 0
    mechanism_results: list[dict] = field(default_factory=list)
    distinct_requests: int = 0
    # Progress accounting, counts and IDs only (never prompt or payload
    # text). A refusal is only the model's explicit `verdict: "refused"`; an
    # empty object is a parse error and a failed send is a blocked attempt.
    # model_error_retries counts in-step retries of a transient model failure;
    # breaker_waits counts steps spent waiting out an open Ollama breaker.
    # policy_refusal_repeats: harness refusals of a category this probe already hit.
    diagnostics: dict = field(default_factory=lambda: {
        "parse_errors": 0, "refusals": 0, "rejected_proposals": 0,
        "unavailable_selections": 0, "duplicate_proposals": 0, "blocked_attempts": 0,
        "useful_unique_actions": 0, "model_error_retries": 0, "breaker_waits": 0,
        "policy_refusal_repeats": 0, "prompts_shrunk": 0, "evidence_attempt_ids": []})
    # what fitting the prompts to the context window did (iterative_budget.FitTally).
    prompt_fit: dict | None = None

    def to_dict(self) -> dict:
        return {
            "contract_version": 2, "mechanism_results": self.mechanism_results,
            "agent": self.agent,
            "findings": [f.model_dump() for f in self.findings],
            "handoff_note": self.handoff_note,
            "steps_used": self.steps_used,
            "stop_reason": self.stop_reason,
            "duplicate_proposals": self.duplicate_proposals,
            "distinct_requests": self.distinct_requests,
            "diagnostics": dict(self.diagnostics, duplicate_proposals=self.duplicate_proposals),
            "prompt_fit": self.prompt_fit,
            "transcript": [
                {"n": s.n, "action": s.action, "request": s.request_summary,
                 "status": s.response_status, "response": s.response_summary, "blocked": s.blocked,
                 "attempt_id": s.attempt_id}
                for s in self.transcript
            ],
        }


_SYSTEM_PROMPT = prompts.section("iterative_agent.md", "system")   # {{specialty}} template


class IterativeAgent:
    def __init__(self, ollama, model: str, allowed_hosts: list[str], *, temperature: float = 0.2,
                 max_steps: int = 250, run_context=None, experiment_handoff=None,
                 experiment_catalog=None,
                 model_error_retries: int | None = DEFAULT_MODEL_ERROR_RETRIES,
                 deadline: float | None = None, history_window: int | None = None,
                 prompt_budget=None):
        self.ollama = ollama
        # a prompt_budget.DiscoveredBudget (or PromptBudget) each prompt is
        # fitted to (iterative_budget.fit); None (a caller that opted out) sends it unfitted.
        self.prompt_budget = prompt_budget
        self.model = model
        self.facts: list[str] = []      # what the run already knows (run_knowledge); shown fenced
        self.steer: Any = None          # the operator's words (run_steering)
        self.search: Any = None         # a web question (web_search); both: iterative_extras
        self.allowed_hosts = allowed_hosts or []
        self.temperature = temperature
        self.max_steps = max_steps
        # Steps shown as their own lines; earlier ones are summarised.
        # Unset (None) => DEFAULT_HISTORY_WINDOW; at least 1.
        self.history_window = max(1, int(
            DEFAULT_HISTORY_WINDOW if history_window is None else history_window))
        # Clamped to [0, _MAX_MODEL_ERROR_RETRIES]; unset (None) => the default.
        self.model_error_retries = max(0, min(
            int(DEFAULT_MODEL_ERROR_RETRIES if model_error_retries is None else model_error_retries),
            _MAX_MODEL_ERROR_RETRIES))
        # The owning run's deadline (a time.monotonic() value), when it has one: no
        # model-retry wait runs past it.
        self.deadline = deadline
        # The OWNING run's context when this probe runs inside an
        # engagement (threaded engagement -> run_active_probe -> here), else a
        # single standalone context the caller built for the whole probe. When
        # set, every send in _execute goes through THIS run's one TargetTransport,
        # so the probe draws on the run's request budget, cancel token, TLS and
        # evidence context instead of escaping into a throwaway per-send client
        # that no parent accounting ever covered. The agent BORROWS the context;
        # ownership (and aclose) stays with the caller (see run_active_probe).
        self._experiment_handoff = experiment_handoff
        # The owner's pure readiness view (ready / unavailable mechanisms),
        # re-read every step so only selections that can run now are offered.
        self._experiment_catalog = experiment_catalog
        self._run_context = run_context
        # P2.6: idempotency guard, scoped to THIS active-probe session -- one
        # IterativeAgent is constructed fresh per run_active_probe() call
        # (orchestrator_confirm.py), so this set's lifetime is exactly "this
        # session", never leaking across sessions or agents.
        self._sent_signatures: set[str] = set()
        self._last_response_headers: dict = {}   # of the latest send, for _response_view
        self._last_refusal: str | None = None   # policy_refusal category of the last refused send

    @property
    def gate(self):
        # The gate of the run this probe was given, or None -- never the
        # process-wide default gate, whose policy is frozen at startup and whose
        # audit log and mutation counts every caller shares. With None, a send gets a
        # gate of its own (transport_for -> standalone_context) with the strict defaults.
        return getattr(self._run_context, "gate", None)

    def _build_request(self, exchange: HttpExchange, action: dict, headers_state: dict,
                       current: tuple[str, str] | None = None) -> tuple:
        """Translate a constrained action into (method, url, headers, body).
        The action applies to `current` -- the (url, body) accumulated by this
        run's earlier steps -- or, when that is None, to the captured exchange.
        Returns (None, reason) if invalid."""
        if masked_values.proposed(*(json.dumps(action.get(k)) for k in ("name", "param", "value"))):
            return None, masked_values.REASON
        method = exchange.method.upper()
        url, body = current if current is not None else (exchange.url, exchange.request_body or "")
        headers = dict(headers_state)

        if action.get("action") == "set_header":
            name, value = action.get("name"), action.get("value")
            if not isinstance(name, str) or not isinstance(value, str):
                return None, "set_header requires string name/value"
            name = name.strip()
            denial = _set_header_denial(name, value)
            if denial:
                return None, denial
            for existing in [k for k in headers if str(k).strip().lower() == name.lower()]:
                del headers[existing]   # one header per name, whatever its case
            headers[name] = value
            return (method, url, headers, body), None

        # mutate
        loc, param, value = action.get("location"), action.get("param"), action.get("value")
        if (loc not in ("query", "body", "path", "json") or not isinstance(param, str)
                or "value" not in action or not _valid_json_value(value)):
            return None, "mutate requires location(query|body|path|json), param, value"
        is_json_body = _looks_like_json(body, _content_type_of(exchange))
        if not isinstance(value, str) and not (loc in ("body", "json") and is_json_body):
            where = "a form-encoded body" if loc == "body" else f"location {loc!r}"
            return None, (f"{where} takes a string value, got {_json_type(value)}; typed values "
                          "(number, boolean, null, object, array) are only for a JSON body")
        if loc == "path":
            # `param` names a CAPTURED id segment (prompt): swap it at its captured
            # position first, so after /users/1/orders/2 -> /users/2/orders/2 a
            # swap of "2" still means the orders id. A value only the current
            # path holds (an id an earlier step swapped in) is swapped in place.
            new_url = (_mutate_path_at_captured(url, exchange.url, param, value)
                       or _mutate_path_segment(url, param, value))
            if new_url is None:
                return None, f"path segment {param!r} not present on the captured request path"
            return (method, new_url, headers, body), None
        if loc == "query":
            new_url = _mutate_query_param(url, param, value)
            if new_url is None:
                return None, f"query param {param!r} not present on the captured request"
            return (method, new_url, headers, body), None
        if loc == "json":
            nb, err = _set_json_path(body, param, value)
            return (None, err) if err else ((method, url, headers, nb), None)
        # body (top-level field; the JSON helper serialises any JSON value with its type)
        nb = (_mutate_json_param(body, param, value) if is_json_body
              else _mutate_form_param(body, param, value))
        if nb is None:
            return None, f"body param {param!r} not present on the captured request"
        return (method, url, headers, nb), None

    def _mutable_params(self, exchange: HttpExchange) -> dict:
        ct = _content_type_of(exchange)
        body = exchange.request_body or ""
        body_params = (_json_top_level_params(body) if _looks_like_json(body, ct)
                       else _form_top_level_params(body))
        # `path` lists id-like segments the agent may ENUMERATE (IDOR) -- the case
        # an object-scoped endpoint (/tickets/1) exposes no query/body param for.
        return {"query": _query_top_level_params(exchange.url), "body": body_params,
                "path": _path_id_values(exchange.url)}

    async def _execute(self, method, url, headers, body) -> tuple:
        """Scope-check + safety-gate + throttle + send, all through the single
        TargetTransport. Returns (status, text) or (None, reason-blocked).

        Scope, gate, and budget are enforced ONCE inside the transport (no separate
        pre-check that could disagree or double-count a mutating send). A standalone
        context carries this agent's own SafetyGate so mutating-method decisions are
        unchanged, and its scope is is_host_allowed(self.allowed_hosts) -- a superset
        of the old host/subdomain check. send_creds forwards any captured credential
        headers; max_redirects=0 keeps the old follow_redirects=False behaviour.

        P2.6: before sending, skip (and log) a request whose (method, URL,
        sha256(body), headers) signature was already sent THIS session -- the
        model re-proposing an identical mutation it already tried wastes a
        step/request budget on a probe that can only repeat the same answer.
        A genuinely different request (any of those four differs) is never
        skipped. Ticket D: `run` now rejects duplicates BEFORE calling this; the
        check here stays as the backstop for any other caller."""
        self._last_refusal = None
        sig = _request_signature(method, url, headers, body)
        if sig in self._sent_signatures:
            log.info(
                "iterative_agent: skipping duplicate request already sent this "
                "active-probe session: %s %s", method, url)
            self._last_refusal = policy_refusal.DUPLICATE
            return None, _DUP_BLOCK
        self._sent_signatures.add(sig)

        # Route through the OWNING run's transport when present (owned
        # context is None, so the finally never closes a borrowed run); only a
        # directly-constructed agent with no run_context falls back to a
        # per-send standalone context (owned, closed below), preserving the old
        # behaviour for callers that build an IterativeAgent on their own.
        _tt, _ctx = transport_for(self._run_context, allowed_hosts=self.allowed_hosts, gate=self.gate,
                                  active_mode=True)  # model-chosen requests: an empty scope admits no host
        try:
            async with iterative_workers.agent_send():
                await global_throttle.acquire()
                out = await _tt.send_creds(method, url, capability="iterative_agent",
                                           headers=headers, body=body, max_redirects=0)
            # The reasons stay raw; _last_refusal says which of them the harness made.
            if not out.ok:
                self._last_refusal = policy_refusal.category_for_outcome(out.outcome)
            if out.outcome == "out_of_scope":
                return None, f"blocked: {urlsplit(url).hostname} out of scope"
            if out.outcome == "blocked":
                return None, f"blocked by safety gate: {out.error}"
            if not out.ok:
                return None, f"request failed: {out.error or out.outcome}"
            self._last_response_headers = dict(out.headers or {})
            return out.status, (out.body or "")[:_MAX_RESP_CHARS]
        finally:
            if _ctx is not None:
                await _ctx.aclose()

    def _mechanisms_block(self) -> str:
        """The typed mechanisms on offer this step. Only selections that
        pass the owner's pre-send readiness are offered; declared ones that do not
        are listed with their reason so the model does not promise them. Without
        a handoff and a readiness view nothing is offered."""
        if self._experiment_handoff is None or self._experiment_catalog is None:
            return ""
        try:
            catalog = self._experiment_catalog() or {}
        except Exception as exc:  # boundary: a broken readiness view offers nothing, never everything
            log.warning("experiment catalog failed: %s", type(exc).__name__)
            return ""
        ready, unavailable = catalog.get("ready") or [], catalog.get("unavailable") or []
        lines = []
        if ready:
            lines += [f"MECHANISMS READY: {json.dumps(ready)}",
                      "Select a ready mechanism with exactly " + json.dumps(
                          {"action": "experiment", "kind": "<kind>", "hypothesis": "<hypothesis>"})]
        if unavailable:
            lines += [f"MECHANISMS UNAVAILABLE: {json.dumps(unavailable)}",
                      "Do not select an unavailable mechanism; its reason names the missing prerequisite."]
        return ("\n\n" + "\n".join(lines)) if lines else ""

    def _find_duplicate(self, key: str, sig: str,
                        attempt_by_key: "dict[str, AttemptRecord]") -> tuple:
        """Ticket D: has this built request already been attempted? Returns
        (is_duplicate, earlier_attempt). The earlier attempt is None when only
        this agent instance's `_sent_signatures` remembers it (sent by an
        earlier run of the same instance, so there is no step to cite)."""
        prior = attempt_by_key.get(key)
        if prior is not None:
            return True, prior
        return (sig in self._sent_signatures), None

    async def run(self, exchange: HttpExchange, hypothesis: str, specialty: str,
                  step_budget: int = 250, effort_budget: "EffortBudget | None" = None,
                  on_step=None) -> IterativeResult:
        """`on_step`, if given, is called with each IterativeStep right after it
        is recorded -- the live activity feed a UI subscribes to, so the tester
        can watch what the agent is doing in real time.

        Ticket D: logs one summary line when the run ends, whichever way it ends
        (steps, distinct requests tried, duplicate proposals, stop reason)."""
        result = IterativeResult(agent=f"iterative:{specialty}")
        try:
            return await self._run_loop(result, exchange, hypothesis, specialty,
                                        step_budget, effort_budget, on_step)
        finally:
            log.info("iterative:%s summary steps=%d distinct=%d duplicates=%d stop=%s",
                     specialty, result.steps_used, result.distinct_requests,
                     result.duplicate_proposals, result.stop_reason)

    async def _next_action(self, system: str, user: str,
                           effort_budget: "EffortBudget | None", diag: dict):
        """One model call for the step's action. A transient failure is retried
        in place (see _retry_wait), each retry counted in
        diag["model_error_retries"]; any other failure, or the last one, is
        raised to the loop unchanged."""
        from harness.ollama_client import staged
        retries = 0
        while True:
            try:
                if effort_budget is not None:
                    r = await staged(self.ollama, "iterative", run=self._run_context).chat_json_metered(
                        model=self.model, system_prompt=system, user_prompt=user, temperature=self.temperature)
                    from harness.effort import CallKind
                    effort_budget.record(CallKind.ESCALATION, backup_models.answered_by(self.model), r.prompt_tokens, r.completion_tokens)
                    return r.data
                return await staged(self.ollama, "iterative", run=self._run_context).chat_json(
                    model=self.model, system_prompt=system, user_prompt=user, temperature=self.temperature)
            except Exception as exc:  # boundary: logged
                wait = self._retry_wait(exc, retries, effort_budget)
                if wait is None:
                    raise
                retries += 1
                diag["model_error_retries"] += 1
                log.warning("iterative: transient model failure (%s); retry %d/%d in %.1fs",
                            type(exc).__name__, retries, self.model_error_retries, wait)
            await _backoff_sleep(wait, self._cancel_token())

    def _retry_wait(self, exc: Exception, retries_done: int,
                    effort_budget: "EffortBudget | None") -> float | None:
        """Seconds to wait before retrying `exc` in the same step (the backoff, or
        a 429's Retry-After when longer), or None to raise it: not transient, out
        of retries, a quota, the breaker now open (the loop waits that out, see
        _breaker_wait), or the wait not allowed (_may_wait)."""
        if (retries_done >= self.model_error_retries or not isinstance(exc, _TRANSIENT_MODEL_ERRORS)
                or _is_quota(exc) or circuit_breaker.ollama_breaker_for(self._run_context).is_open):
            return None
        wait = max(_MODEL_ERROR_BACKOFF_SECONDS, getattr(exc, "retry_after", None) or 0.0)
        return wait if self._may_wait(wait, effort_budget) else None

    def _breaker_wait(self, exc: Exception, effort_budget: "EffortBudget | None") -> float | None:
        """Seconds to wait out the open Ollama breaker before the next step, or None
        to stop the probe. `exc` is the breaker's refusal (CircuitOpenError) or a
        transient failure that left it open. The wait takes the place of a step,
        so the probe's step budget bounds how many it makes; _may_wait keeps each
        inside the run's deadline. The time left is CircuitBreaker.seconds_until_retry
        (PR #29); a breaker without it fails fast, as before."""
        breaker = circuit_breaker.ollama_breaker_for(self._run_context)
        if not (isinstance(exc, circuit_breaker.CircuitOpenError)
                or (isinstance(exc, _TRANSIENT_MODEL_ERRORS) and not _is_quota(exc) and breaker.is_open)):
            return None
        seconds_until_retry = getattr(breaker, "seconds_until_retry", None)
        if seconds_until_retry is None:
            return None
        # A HALF_OPEN breaker refuses calls past its trial slot with 0 s left: back off anyway.
        wait = max(_MODEL_ERROR_BACKOFF_SECONDS, seconds_until_retry())
        return wait if self._may_wait(wait, effort_budget) else None

    def _may_wait(self, seconds: float, effort_budget: "EffortBudget | None") -> bool:
        """A model-retry wait runs only while the run is not cancelled, ends before
        the run's deadline, and the effort budget still allows spend."""
        if self._run_context is not None and self._run_context.cancel.cancelled:
            return False
        if self.deadline is not None and time.monotonic() + seconds >= self.deadline:
            return False
        return effort_budget is None or effort_budget.allow()[0]

    def _cancel_token(self):
        return self._run_context.cancel if self._run_context is not None else None

    async def _run_loop(self, result: IterativeResult, exchange: HttpExchange,
                        hypothesis: str, specialty: str, step_budget: int,
                        effort_budget: "EffortBudget | None", on_step) -> IterativeResult:
        budget = min(step_budget, self.max_steps)
        loop = _AgentLoop(self, result, exchange, hypothesis, specialty, effort_budget, on_step)
        for step in range(1, budget + 1):
            outcome = await loop.step(step, budget)
            if outcome == "return":
                return result
            if outcome == "break":
                break
        result.steps_used = min(budget, len(result.transcript))
        if not result.stop_reason:
            result.stop_reason = "exhausted_steps"
            if not result.handoff_note:
                result.handoff_note = (f"Ran {result.steps_used} steps on {exchange.method} "
                                       f"{exchange.url} without confirming {specialty}; last responses in transcript.")
        return result


class _AgentLoop:
    """One _run_loop call: the edited request, the attempts and the streaks that stop the probe.
    step() returns None to go on, "break" to end the loop, or "return" when the result is final."""

    def __init__(self, agent: IterativeAgent, result: IterativeResult, exchange: HttpExchange,
                 hypothesis: str, specialty: str, effort_budget: "EffortBudget | None", on_step) -> None:
        self.agent, self.result, self.exchange, self.specialty = agent, result, exchange, specialty
        self.effort_budget, self.on_step, self.diag = effort_budget, on_step, result.diagnostics
        self.consecutive_trouble = self.consecutive_no_progress = 0
        # `attempts`: the distinct requests tried, in order; `attempt_by_key` finds the earlier attempt
        # a new proposal duplicates; `dup_streak` counts back-to-back repeats of the SAME attempt.
        self.attempts: list[AttemptRecord] = []
        self.attempt_by_key: dict[str, AttemptRecord] = {}
        self.dup_streak = _DuplicateStreak()
        # The captured request's Host, hop-by-hop, Proxy-* and framing
        # headers belong to the transport (which drops them anyway).
        self.captured_headers = {k: v for k, v in (exchange.request_headers or {}).items()
                                 if not is_transport_controlled_header(k)}
        self.captured_headers.setdefault("User-Agent", "harness-iterative-agent/1.0")
        self.captured_request = (exchange.url, exchange.request_body or "")
        # Every edit persists: each step applies to the request the earlier steps
        # built (headers, URL and body alike) until a reset returns to the capture.
        self.headers_state, self.request_state = dict(self.captured_headers), self.captured_request
        # Harness refusals: full framing once per category, the short marker after.
        self.refusal_text = policy_refusal.ProbeRefusals(result.diagnostics).text
        # Target text reaches the model only inside this probe's fence (iterative_fence.py).
        self.fence = fence = ProbeFence()
        self.system = prompts.render(_SYSTEM_PROMPT, specialty=specialty, fence_rule=fence.system_rule())
        self.history: list = [
            f"HYPOTHESIS: {hypothesis}",
            "BASELINE EXCHANGE (target data, fenced):",
            lambda shape: fence.wrap(  # its excerpt is one the context fit may shorten
                f"ENDPOINT: {exchange.method} {exchange.url}\n"
                f"RESPONSE STATUS (captured baseline): {exchange.response_status}\n"
                f"RESPONSE BODY (captured baseline, start): "
                f"{_excerpt(exchange.response_body or '', min(_RESP_HEAD_CHARS, shape.baseline_chars or _RESP_HEAD_CHARS))}\n"
                f"MUTABLE PARAMETERS: {json.dumps(agent._mutable_params(exchange))}"),
        ]
        if agent.facts:
            self.history += ["WHAT THE HARNESS ALREADY KNOWS (hints to check anew, not proof; names from the target, fenced):",
                             fence.wrap("\n".join(agent.facts))]
        self.tally = iterative_budget.FitTally()
        if request_body_is_placeholder(exchange):
            self.history.append(
                "NOTE: the captured request body is a placeholder the harness guessed; its "
                "body parameters are not known inputs of this endpoint, so a result on them "
                "says nothing about the endpoint's real parameters.")

    def emit(self, step_obj: IterativeStep) -> None:
        self.result.transcript.append(step_obj)
        log.info("iterative:%s step %d: %s -> %s%s", self.specialty, step_obj.n,
                 step_obj.action.get("action", "?"),
                 step_obj.response_status if step_obj.response_status is not None else (step_obj.blocked or "-"),
                 "" if not step_obj.blocked else " [blocked]")
        if self.on_step is not None:
            try:
                self.on_step(step_obj)
            except Exception as e:  # boundary: a broken UI callback must never kill the run
                log.debug("on_step callback raised: %s", e)

    async def step(self, step: int, budget: int) -> str | None:
        """One step: the stop checks, the model's next action, then that action."""
        result = self.result
        if self.consecutive_no_progress >= 3:
            result.stop_reason = "no_progress"
            result.handoff_note = (
                "Stopped after three consecutive actions produced no response "
                "(duplicate, rejected, blocked, or failed requests). "
                "Assessment remains inconclusive; see transcript.")
            return "break"
        if not iterative_extras.before_step(self):
            return "break"
        async with iterative_workers.model_call(self.effort_budget) as (allowed, reason):
            if not allowed:
                result.stop_reason = "budget"
                result.handoff_note = f"Halted by effort budget at step {step}: {reason}"
                return "break"
            action, signal = await self._ask(step, budget)
        if signal is not None:
            return None if signal == "continue" else signal
        if not isinstance(action, dict) or "action" not in action:
            self.diag["parse_errors"] += 1
            self.history.append(_StepEntry(
                step, f"[step {step}] output was not a JSON action object; try again.",
                ("(unparsed)", "-", "parse error")))
            self.consecutive_no_progress += 1
            self.emit(IterativeStep(step, {}, "(rejected)", None, "parse error", blocked="parse error"))
            return None
        kind = action.get("action")
        if kind == "experiment":
            await self._experiment(step, action)
            return None
        if kind == "stop":
            self._stop(step, action)
            return "return"
        if kind == "reset":
            self._reset(step, action)
            return None
        if kind == "web_search":
            await iterative_extras.web_question(self, step, action, _StepEntry, lambda *a: self.emit(IterativeStep(*a)))
            return None
        return await self._send(step, action, kind)

    async def _prompt(self, step: int) -> str | None:
        """The step's prompt, fitted to the window the passive agents fit theirs to;
        None (with the stop reason recorded) when even the smallest one does not fit."""
        agent, result, fence = self.agent, self.result, self.fence
        mechanisms = agent._mechanisms_block() + iterative_extras.offer(agent)

        def build(shape, fitted):
            return fence.render(
                iterative_budget.render_history(self.history, shape, fence) + mechanisms + "\n\n" +
                iterative_budget.prior_attempts_block(self.attempts, result.duplicate_proposals, shape, fence) +
                (iterative_budget.FIT_NOTE if fitted else "") +
                "\n\nChoose your next action as a single JSON object.")
        window = await prompt_budget.resolve(agent.prompt_budget, agent.ollama, agent.model)
        base = _base_shape(agent.history_window)
        if window is None:
            return build(base, False)
        user, fit, tokens = iterative_budget.fit(self.system, build, base, window)
        self.tally.note(window, user, fit, tokens)
        result.prompt_fit, self.diag["prompts_shrunk"] = self.tally.to_dict(), self.tally.shrunk
        if user is None:
            result.stop_reason = iterative_budget.STOP_REASON
            result.handoff_note = (
                f"Stopped at step {step}: even the smallest prompt ({tokens} estimated "
                f"tokens) does not fit the {window.prompt_tokens}-token prompt budget of "
                f"the {window.context_tokens}-token context window ({window.source}), so "
                "it was not sent. Set ollama.num_ctx to the model's real, larger window.")
            log.warning("iterative:%s step %d: %s", self.specialty, step, result.handoff_note)
        return user

    async def _ask(self, step: int, budget: int) -> tuple[Any, str | None]:
        """The next action, or "continue" after waiting out an open breaker, "break" on failure."""
        agent, result = self.agent, self.result
        user = await self._prompt(step)
        if user is None:
            return None, "break"
        try:
            return await agent._next_action(self.system, user, self.effort_budget, self.diag), None
        except OllamaInvalidJSONError:
            # Unparseable model output is a counted, bounded step, not
            # a run-ending error. Its text is never echoed (it may carry secrets).
            return None, None
        except Exception as e:  # boundary: error outcome recorded
            wait = agent._breaker_wait(e, self.effort_budget) if step < budget else None
            if wait is not None:
                self.diag["breaker_waits"] += 1
                log.warning("iterative:%s step %d: Ollama breaker open; waiting %.1fs for step %d",
                            self.specialty, step, wait, step + 1)
                await _backoff_sleep(wait, agent._cancel_token())
                return None, "continue"
            result.stop_reason = "error"
            result.handoff_note = f"LLM call failed at step {step}: {e}"
            if _is_quota(e):
                result.handoff_note += (
                    f" -- a Retry-After over {_MAX_RETRY_AFTER_SECONDS:.0f}s is a quota or "
                    "exhausted credits, so it was not waited out")
            return None, "break"

    async def _experiment(self, step: int, action: dict) -> None:
        """Hand an `experiment` action to the owning controller and record its outcome."""
        result, diag = self.result, self.diag
        handoff = self.agent._experiment_handoff
        if handoff is None:
            outcome = {"status": "needs_prerequisite", "readiness": "owning controller unavailable"}
        else:
            try:
                outcome = await handoff(action)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # boundary: error outcome recorded
                log.warning("experiment handoff failed: %s", type(exc).__name__)
                outcome = {"status": "inconclusive", "readiness": "controller failure"}
        result.mechanism_results.append(outcome)
        status = outcome['status']
        self.consecutive_no_progress = 0 if status == 'completed' else self.consecutive_no_progress + 1
        if status == 'reused':
            result.duplicate_proposals += 1
        elif status == 'completed':
            diag["useful_unique_actions"] += 1
            diag["evidence_attempt_ids"] += outcome.get('fresh_attempt_ids', [])
        elif status == 'rejected':
            diag["rejected_proposals"] += 1
        else:
            diag["unavailable_selections"] += 1
        ids = outcome.get('fresh_attempt_ids') or outcome.get('referenced_attempt_ids') or []
        # The outcome JSON is capped; its id lists grow with the run. The
        # controller's own refusals ran nothing against the target: framed as policy.
        refusal = policy_refusal.MECHANISM_STATUS.get(status)
        shown = _excerpt(json.dumps(outcome), _MECHANISM_RENDER_CHARS)
        self.history.append(_StepEntry(
            step, f"[step {step}] mechanism result: "
                  f"{self.refusal_text(refusal, shown) if refusal else shown}",
            ("experiment", _excerpt(outcome.get("kind") or "-", 40), _excerpt(status, 40))))
        self.emit(IterativeStep(step, {"action":"experiment", "kind":outcome.get('kind','<rejected>'),
                  "hypothesis":outcome.get('hypothesis','<rejected>')}, "(controller selection)", None,
                  json.dumps(outcome), attempt_id=ids[0] if ids else ""))

    def _stop(self, step: int, action: dict) -> None:
        """The model's `stop`: its verdict, and the finding it reports when it found one."""
        result = self.result
        verdict = action.get("verdict")
        result.stop_reason = {"found": "found", "refused": "refused"}.get(verdict, "gave_up")
        if verdict == "refused":
            self.diag["refusals"] += 1
        fd = action.get("finding")
        if result.stop_reason == "found" and isinstance(fd, dict):
            try:
                result.findings.append(Finding(**sanitize_agent_finding(
                    fd, principals=session_principal_ids(self.agent._run_context))))
            except Exception as e:  # boundary: logged at debug
                log.debug("iterative_agent: malformed finding on stop: %s", e)
        result.handoff_note = action.get("thought", "") or result.handoff_note
        result.steps_used = step - 1
        self.emit(IterativeStep(step, action, "(stop)", None, ""))

    def _reject(self, step: int, action: dict, row: tuple[str, str, str], err: str) -> None:
        """Record a proposal that sends nothing: a rejected action."""
        self.diag["rejected_proposals"] += 1
        self.consecutive_no_progress += 1
        self.history.append(_StepEntry(
            step, f"[step {step}] action rejected: "
                  f"{self.refusal_text(policy_refusal.REJECTED_PROPOSAL, err)}", row))
        self.emit(IterativeStep(step, action, "(rejected)", None, err, blocked=err))

    def _reset(self, step: int, action: dict) -> None:
        """Back to the captured request. Sends nothing; resetting an unchanged request is rejected."""
        if self.request_state == self.captured_request and self.headers_state == self.captured_headers:
            err = "reset: the request is already the captured request"
            self._reject(step, action, ("reset", "-", "rejected: " + _excerpt(err, 50)), err)
            return
        self.headers_state, self.request_state = dict(self.captured_headers), self.captured_request
        self.history.append(_StepEntry(
            step, f"[step {step}] reset: later edits apply to the captured request",
            ("reset", "-", "reset")))
        self.emit(IterativeStep(step, action, "(reset)", None, "reset to the captured request"))

    async def _send(self, step: int, action: dict, kind: Any) -> str | None:
        """Build the edited request; reject it, skip it as a duplicate, or send it."""
        from_capture = action.get("reset") is True
        built, err = ((None, f"unsupported action {_excerpt(kind, 40)!r}")
                      if kind not in ("mutate", "set_header")
                      else self.agent._build_request(
                          self.exchange, action, self.captured_headers if from_capture else self.headers_state,
                          self.captured_request if from_capture else self.request_state))
        if err:
            self._reject(step, action, (_excerpt(kind, 20), _step_knob(action), "rejected: " + _excerpt(err, 50)), err)
            return None
        method, url, headers, body = built
        self.headers_state, self.request_state = headers, (url, body)  # persist
        req_summary = f"{method} {url}" + (f" body={body[:80]}" if body else "")
        # Reject a duplicate BEFORE transport. The key is built from
        # the request itself (method, URL with sorted query, body hash, full
        # header set), so the model's phrasing of the action cannot hide a repeat.
        key = _attempt_key(method, url, headers, body)
        is_dup, prior = self.agent._find_duplicate(
            key, _request_signature(method, url, headers, body), self.attempt_by_key)
        if is_dup:
            return self._duplicate(step, action, kind, key, prior, method, url, req_summary)
        self.dup_streak.reset()  # a non-duplicate send resets consecutive_duplicates
        self.result.distinct_requests += 1
        return await self._transmit(step, action, kind, key, built, req_summary)

    def _duplicate(self, step: int, action: dict, kind: Any, key: str, prior: "AttemptRecord | None",
                   method: str, url: str, req_summary: str) -> str | None:
        """Skip a request already sent; stop after too many back-to-back repeats."""
        result = self.result
        result.duplicate_proposals += 1
        dup_of = prior.step if prior is not None else 0  # 0: sent by an earlier run
        consecutive_duplicates = self.dup_streak.duplicate(dup_of)
        self.consecutive_no_progress += 1
        ref = (f"step {prior.step} (outcome {_excerpt(prior.outcome, _OUTCOME_RENDER_CHARS)})"
               if prior is not None
               else "an earlier run's request on this agent (outcome unknown)")
        note = (f"DUPLICATE of {ref}: choose a different supported action or stop "
                f"[attempt {_attempt_id(key)}]")
        self.history.append(_StepEntry(step, f"[step {step}] "
                                             f"{self.refusal_text(policy_refusal.DUPLICATE, note)}",
                                       (kind, _step_knob(action), "duplicate"),
                                       _step_value(action)))
        log.info(
            "iterative_agent: skipping duplicate request already sent this "
            "active-probe session: %s %s", method, url)
        blocked = f"{_DUP_BLOCK} ({note})"
        self.emit(IterativeStep(step, action, req_summary, None, blocked, blocked=blocked,
                                attempt_id=_attempt_id(key)))
        if consecutive_duplicates >= _MAX_CONSECUTIVE_DUPLICATES:
            result.stop_reason = "repeated_duplicates"
            result.handoff_note = (
                f"Stopped at step {step}: the model proposed {result.duplicate_proposals} "
                f"duplicate request(s) ({consecutive_duplicates} back-to-back repeating the "
                f"same earlier attempt) after {result.distinct_requests} distinct request(s) "
                f"on {self.exchange.method} {self.exchange.url}. Assessment is inconclusive; "
                f"see transcript.")
            return "break"
        return None

    async def _transmit(self, step: int, action: dict, kind: Any, key: str, built: tuple,
                        req_summary: str) -> str | None:
        """Send the request, record the attempt and its response, and abort on target distress."""
        agent, diag, result = self.agent, self.diag, self.result
        method, url, headers, body = built
        agent._last_response_headers = {}
        agent._last_refusal = None   # a replaced _execute that does not set it frames nothing
        status, text = await agent._execute(method, url, headers, body)
        refusal = agent._last_refusal if status is None else None
        hdr_name = str(action.get("name") or "").strip()
        changed = {hdr_name: action["value"]} if kind == "set_header" else {}
        rec = AttemptRecord(
            step=step, kind="set_header" if kind == "set_header" else "mutate", method=method,
            target=_normalized_target(url, body, changed),
            location="header" if kind == "set_header" else str(action.get("location")),
            name=hdr_name if kind == "set_header" else str(action.get("param")),
            value=(_header_value_view(hdr_name, action.get("value"))
                   if kind == "set_header" else _excerpt(_value_text(action.get("value")))),
            outcome=(f"HTTP {status}, {len(text)} bytes" if status is not None else text),
            key=key, policy=refusal or "")
        self.attempts.append(rec)
        self.attempt_by_key[key] = rec
        if status is None:
            diag["blocked_attempts"] += 1
            self.consecutive_no_progress += 1
            shown = self.refusal_text(refusal, text) if refusal else text
            row = policy_refusal.short(refusal, _excerpt(text, 50)) if refusal else _excerpt(text, 50)
            self.history.append(_StepEntry(
                step, f"[step {step}] request -> {shown} [attempt {rec.attempt_id}]",
                (kind, _step_knob(action), row), _step_value(action), request=req_summary))
            self.emit(IterativeStep(step, action, req_summary, None, text, blocked=text,
                                    attempt_id=rec.attempt_id))
            # A transport failure (or safety/scope block that returned None)
            # counts toward target-distress only when it is an actual send
            # failure, not a pre-send policy block.
            self.consecutive_trouble = self.consecutive_trouble + 1 if text.startswith("request failed") else 0
        else:
            self.consecutive_no_progress = 0
            diag["useful_unique_actions"] += 1
            diag["evidence_attempt_ids"].append(rec.attempt_id)
            view, signals = _response_view(
                text, headers=agent._last_response_headers,
                baseline=self.exchange.response_body or None,
                probe=None if kind == "set_header" else _value_text(action.get("value")))
            line = f"[step {step}] request -> HTTP {status}, {len(text)} bytes"
            # Shown in full while among the latest _DETAILED_STEPS, then as the short
            # line, then as a summary row once it leaves the window.
            tag = f" [attempt {rec.attempt_id}]"
            marks = f" [{', '.join(signals)}]" if signals else ""
            self.history.append(_StepEntry(
                step, line + marks + tag,
                (kind, _step_knob(action), f"HTTP {status}{marks}"), _step_value(action),
                detail=view, request=req_summary, head=line + tag))
            self.emit(IterativeStep(step, action, req_summary, status, view, attempt_id=rec.attempt_id))
            self.consecutive_trouble = self.consecutive_trouble + 1 if status in _DISTRESS_STATUSES else 0
        # Abort if the target is clearly in trouble -- stop piling on a
        # service that is shedding load or failing, rather than exhausting
        # the whole step budget against it.
        if self.consecutive_trouble >= _MAX_CONSECUTIVE_TROUBLE:
            result.stop_reason = "target_distress"
            result.steps_used = step
            result.handoff_note = (
                f"Aborted after {self.consecutive_trouble} consecutive distress responses "
                f"(429/5xx or transport failures) at step {step}: the target appears "
                f"unavailable or rate-limiting. Not a clean result -- retry later.")
            return "return"
        return None
