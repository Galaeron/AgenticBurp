"""Typed request/outcome records and the per-dispatch case view (CaseRun, bind_case),
split from run_context.py. Import these names from harness.run_context. This module
never imports that facade at import time.
"""
from __future__ import annotations
from typing import TYPE_CHECKING, Callable, cast


import contextlib
import re
from dataclasses import dataclass, field, replace

import httpx

from harness import answer_limits, grpc_web

if TYPE_CHECKING:
    from harness import evidence
    from harness.run_context import RunContext, TargetTransport


# A ", " that starts another cookie ("name=") -- never the one inside an Expires
# date ("Wed, 21 Oct 2026 07:28:00 GMT"), which a digit follows.
_NEXT_COOKIE = re.compile(r",\s*(?=[^\s;,=]+=)")


def split_set_cookie(value: str) -> list[str]:
    """The Set-Cookie lines a ", "-joined header value holds."""
    return [part.strip() for part in _NEXT_COOKIE.split(value or "") if part.strip()]


# ---------------------------------------------------------------------------
# Typed request + outcome
# ---------------------------------------------------------------------------

WITHHOLDING_CAPABILITIES = frozenset({
    "public_backends", "oauth_flow", "reset_flow", "session_puzzling", "parallel_sessions", "computable_ids",
    "lookalike_name", "captcha_bypass", "passkey", "password_checks",
    "browser_storage", "platform_packs", "service_exposure", "reach_metadata", "reach_services", "reach_protocols", "reach_filter"})


@dataclass
class TypedRequest:
    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: str | None = None
    # Non-empty when this send IS a cleanup step: the change log records it as a
    # restore_send with this reference (the cleanup it belongs to).
    restore_ref: str = ""
    # The bytes of a body that is no text (an uploaded picture or archive). `body` is then their
    # reading as text, which policy and evidence see; make one with `binary_request`.
    raw_body: bytes | None = field(default=None, repr=False)
    # Set for a proof by delay (validators/timing_case.py): the seconds the target is asked
    # to wait, 0 for none. The time is then taken at the socket (run_context_send.timed_send),
    # the read may last that much longer, a cancel of the run ends it, nothing is resent.
    wait_seconds: float | None = None
    # Ask the URL's address for the site of this name (virtual_hosts): the Host header sent,
    # checked by run_context_send.host_name_refusal. No session, no redirect is followed.
    # `random_name` marks the random name such an answer is compared with.
    host_name: str = ""
    random_name: bool = False
    # The answer may hold the data of people who are no part of the test (a database asked as
    # nobody), or a token the check was given (oauth_flow). `answer_note(status, body)` is then the only thing kept of it: evidence stores
    # that text and says that the body was withheld, no observer of the run is shown the body,
    # nothing is resent. Everything else of the send is recorded as ever. Only the
    # capabilities in WITHHOLDING_CAPABILITIES may ask for it: for others it is ignored.
    answer_note: "Callable[[int, str], str] | None" = field(default=None, compare=False, repr=False)
    # Set when only the start of the answer matters (a memory dump is known by its first bytes): the body is
    # read up to this many bytes and the connection is closed there (run_context_send.first_bytes_send).
    first_bytes: int | None = None


def binary_request(method: str, url: str, headers: dict, data: bytes, **kw) -> "TypedRequest":
    """A request with a body that is no text."""
    return TypedRequest(method, url, headers=headers, body=data.decode("utf-8", "replace"), raw_body=data, **kw)


def wire_content(request: "TypedRequest", body: object) -> "str | bytes | None":
    """What goes on the wire for `body`, the text the gate admitted for this hop."""
    raw = request.raw_body
    if raw is None or not isinstance(body, str):
        return body if isinstance(body, str) else None
    if body != raw.decode("utf-8", "replace"):
        raise ValueError("the bytes of a request are not the text its policy read")
    return raw


def without_unearned_note(request: "TypedRequest", capability: str) -> "TypedRequest":
    """`request`, its answer_note taken off unless `capability` may withhold an answer."""
    if getattr(request, "answer_note", None) is None or capability in WITHHOLDING_CAPABILITIES:
        return request
    return replace(request, answer_note=None)


@dataclass
class ExecutionOutcome:
    # ok | out_of_scope | blocked | budget_exhausted | cancelled | error, plus
    # session_expired | route_unavailable (E5a) | host_paused (transport_politeness):
    # refused unsent, like blocked.
    outcome: str
    status: int | None = None
    body: str = ""
    headers: dict = field(default_factory=dict)
    final_url: str = ""
    error: str = ""
    artifact: "evidence.ExchangeArtifact | None" = None
    # G1 (harness/guardrails.py): a refusal a guardrail made (scope, target policy,
    # the gate, a special-purpose destination, the run's request ceiling) carries
    # Guardrail.to_dict(); None for a send or a refusal that is not a guardrail.
    guardrail: dict | None = None
    # The response's own bytes (the decoded body as httpx holds it, no copy), or
    # None for a stub client's response that carries only `.text`.
    body_bytes: bytes | None = field(default=None, repr=False, compare=False)
    # How long the target took over the final hop (the harness's own pacing excluded).
    elapsed_ms: float | None = field(default=None, repr=False, compare=False)
    # Why this answer is not known to be whole ("" for a whole one): a stream or a socket that
    # was read for a while. An answer past a limit of answer_limits is an `error` instead.
    cut: str = ""

    @property
    def ok(self) -> bool:
        return self.outcome == "ok"

    @property
    def executed(self) -> bool:
        """A real network send happened. A denied/blocked/out-of-scope attempt did
        NOT execute (and did not consume budget)."""
        return self.outcome in ("ok", "error")

    @property
    def artifact_id(self) -> str:
        """The exchange artifact this send recorded ("" when none was built)."""
        return getattr(self.artifact, "artifact_id", "") or ""

    # Response contract: `body` is the DECODED text (the transport already
    # undid Content-Encoding) and `body_bytes` the same body before text
    # decoding; `headers` are the ORIGINAL wire headers, kept as-is for evidence.
    _FRAMING_HEADERS = ("content-encoding", "content-length", "transfer-encoding")

    def to_httpx_response(self, method: str, url: str) -> "httpx.Response":
        """Consumer view of an ok outcome: the decoded body with the framing
        headers that describe the wire bytes dropped, so httpx does not decode
        or length-check it a second time. Evidence keeps the original headers."""
        import httpx
        headers = []
        for k, v in (self.headers or {}).items():
            if k.lower() in self._FRAMING_HEADERS:
                continue
            # The outcome's header dict joins repeated headers with ", "; Set-Cookie
            # lines are split back so a consumer (a client's cookie jar, a session
            # check) sees each cookie, not one cookie with the rest as attributes.
            values = split_set_cookie(v) if k.lower() == "set-cookie" else [v]
            headers.extend((k, value) for value in values)
        return httpx.Response(self.status or 0, headers=headers,
                              content=(self.body or "").encode("utf-8"),
                              request=httpx.Request(method, url),
                              extensions={"harness_artifact_id": self.artifact_id})


class CaseRun:
    """One validator dispatch's view of its run.

    The orchestrator binds the dispatched validator to this view (`bind_case`), so
    every send that job makes through its run's transport is recorded as a
    case-bound EXECUTION event under `case_ref` and counted in `send_counters` --
    passed explicitly with the run, not through a context variable. The view binds
    the record's case only: the record's finding_ref and the gate's per-finding
    mutating ceiling stay keyed on the caller's own case_ref. Every other read
    and write goes to the run itself. Nested views keep the outer counters, so each
    enclosing count sees the sends made inside it."""

    def __init__(self, run, case_ref: str, counter: list | None = None):
        base = run._run if isinstance(run, CaseRun) else run
        counters = tuple(getattr(run, "send_counters", ()))
        object.__setattr__(self, "_run", base)
        object.__setattr__(self, "case_ref", case_ref or "")
        object.__setattr__(self, "send_counters",
                           counters + ((counter,) if counter is not None else ()))
        # The answers of this dispatch that were cut (answer_limits.note); the last list is this view's own.
        object.__setattr__(self, "cut_answers", (*getattr(run, "cut_answers", ()), []))

    @property
    def run(self):
        """The run this view sends through."""
        return self._run

    def __getattr__(self, name):
        return getattr(self._run, name)

    def __setattr__(self, name, value) -> None:
        setattr(self._run, name, value)

    def target_transport(self) -> "TargetTransport":
        from harness.run_context import TargetTransport   # run_context imports this module
        return TargetTransport(cast("RunContext", self))

    def executor(self) -> "TargetTransport":
        return self.target_transport()


_CASE_BOUND: dict = {}


def _case_bound_class(cls):
    """`cls` with `run_context` read from a per-instance slot (the dispatch's view)."""
    sub = _CASE_BOUND.get(cls)
    if sub is None:
        def _get(self):
            return self._case_view

        def _set(self, value) -> None:
            self._case_view = value
        members: dict = {}
        if callable(getattr(cls, "validate", None)):
            async def validate(self, *args, **kw):
                result = await cls.validate(self, *map(grpc_web.as_read, args), **{k: grpc_web.as_read(v) for k, v in kw.items()})
                return answer_limits.judged(result, self._case_view.cut_answers[-1])
            members["validate"] = validate
        sub = type(cls.__name__, (cls,), {
            **members,
            "__slots__": ("_case_view",), "__module__": cls.__module__,
            "__qualname__": cls.__qualname__, "run_context": property(_get, _set)})
        _CASE_BOUND[cls] = sub
    return sub


def bind_case(validator, case_ref: str, counter: list | None = None):
    """`validator` for one dispatch: it sends under `case_ref` (and counts its answered
    sends in `counter`) through a CaseRun of its run. The returned object shares the
    validator's own attributes (its __dict__), so state the leg keeps on itself is the
    same as if it ran unbound; only `run_context` is the dispatch's. A validator with
    no run, or one without an instance __dict__, is returned as it is."""
    run = getattr(validator, "run_context", None)
    if run is None or not hasattr(validator, "__dict__"):
        return validator
    bound = object.__new__(_case_bound_class(type(validator)))
    bound.__dict__ = validator.__dict__
    bound._case_view = CaseRun(run, case_ref, counter)
    return bound


def case_ref_of(run) -> str:
    """The case a run view sends under (CaseRun), or "" for a plain run."""
    return getattr(run, "case_ref", "") if isinstance(run, CaseRun) else ""

