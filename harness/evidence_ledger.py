"""Append-only evidence ledger.

The review's strongest-differentiator proposal: a finding should be a complete,
audit-grade reconstruction of the causal chain that produced it -- answerable
WITHOUT reading server logs. Five questions: why was this tested, what was sent,
what came back, why was it concluded vulnerable (or not), and what was never
tested.

This is the ledger those events live in. It composes the provenance slices that
already exist -- store.finding_fingerprint (the structural finding identity)
and config_schema.config_fingerprint (which configuration produced the run)
-- plus code/model/prompt versions, onto every event.

Design invariants:
  - APPEND-ONLY: events are never mutated or deleted. A correction is a NEW
    FINDING_REVISION event, so the record of what was believed, and when, is
    preserved. append() enforces this.
  - Every event carries a Provenance envelope, so a re-run is comparable and a
    silent model/config swap is not mistaken for a target change.
  - reconstruct(finding_ref) answers the five audit questions from the events
    alone; reproduction_recipe(finding_ref) is the minimal "how to see it again".

Scope of this slice: the ledger + reconstruction are complete and tested. The
record_* API is the integration seam; wiring each pipeline stage to emit its
event (agent hypothesis -> PLANNED_ACTION from the validator plan -> the gate's
AUTHORIZATION_DECISION -> EXECUTION -> VALIDATION_DECISION -> FINDING_REVISION)
and persisting the stream are the follow-on that makes every live finding
answer the five questions.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from harness.source_identity import SourceSnapshot, process_source_snapshot
from harness.model_key_env import without_model_keys

EVIDENCE_SCHEMA_VERSION = "1.0"


class EventType(str, Enum):
    OBSERVATION = "observation"                        # something noticed in an exchange
    HYPOTHESIS = "hypothesis"                          # an agent's vuln claim (why we suspect)
    PLANNED_ACTION = "planned_action"                  # a validator plan (what we intend to send)
    AUTHORIZATION_DECISION = "authorization_decision"  # the gate / scope decision
    EXECUTION = "execution"                            # the actual send: request/response/tool io
    VALIDATION_DECISION = "validation_decision"        # confirmed / refuted / inconclusive
    FINDING_REVISION = "finding_revision"              # a lifecycle/severity change to the finding
    RUN_SUMMARY = "run_summary"                        # One canonical per-run trace summary
    PERSISTENCE_FAILURE = "persistence_failure"


# Canonical order for reconstructing a chain when timestamps tie.
_ORDER = {t: i for i, t in enumerate(EventType)}


@functools.lru_cache(maxsize=1)
def _code_version() -> str:
    """Short git commit of the running code, or 'unknown' outside a checkout."""
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5, cwd=here,
                             env=without_model_keys())
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except Exception:  # boundary: provenance: git revision unknown
        pass
    return "unknown"


def take_run_snapshot() -> None:
    """Take the provenance snapshot (git revision + source identity, git
    subprocesses: 0.3-0.8 s) now. Called once at run start (RunContext.__aenter__,
    on a worker thread) so the run's first analysis no longer pays for it. Both
    halves are process-cached, so later runs return at once."""
    _code_version()
    process_source_snapshot()


@dataclass(frozen=True)
class Provenance:
    code_version: str = ""
    config_fingerprint: str = ""
    model: str = ""
    prompt_version: str = ""
    evidence_schema_version: str = EVIDENCE_SCHEMA_VERSION
    source_identity: dict = field(default_factory=dict)

    @classmethod
    def capture(cls, *, config: dict | None = None, model: str = "",
                prompt_version: str = "", config_fingerprint: str = "",
                source_snapshot: SourceSnapshot | None = None) -> "Provenance":
        fp = config_fingerprint
        if not fp and config is not None:
            try:
                from harness import config_fingerprint as _cfp
                fp = _cfp.config_fingerprint(config)
            except Exception:  # boundary: provenance: config fingerprint unknown
                fp = ""
        return cls(code_version=_code_version(), config_fingerprint=fp,
                   model=model, prompt_version=prompt_version,
                   source_identity=(source_snapshot or process_source_snapshot()).to_dict())

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class LedgerEvent:
    event_type: EventType
    finding_ref: str
    summary: str
    data: dict = field(default_factory=dict)
    provenance: Provenance = field(default_factory=Provenance)
    case_ref: str = ""
    event_id: str = ""
    created_at: float = 0.0

    def __post_init__(self) -> None:
        if isinstance(self.event_type, str) and not isinstance(self.event_type, EventType):
            object.__setattr__(self, "event_type", EventType(self.event_type))
        if not self.event_id:
            object.__setattr__(self, "event_id", uuid.uuid4().hex)
        if not self.created_at:
            object.__setattr__(self, "created_at", time.time())

    def to_dict(self) -> dict:
        d = asdict(self)
        d["event_type"] = self.event_type.value
        return d


def _nonempty(s) -> bool:
    return bool((s or "").strip()) if isinstance(s, str) else bool(s)


def _resolved_blob_hash(executions: list, field: str, *, resolver=None) -> str | None:
    """The first hash under `field` (``request_blob``/``response_blob``) on any
    EXECUTION event that actually STORAGE-RESOLVES (harness.store.
    evidence_blob_resolves): present in the blob store AND its bytes still
    hash to that value. Returns None if no such hash resolves -- whether
    because no hash was ever recorded, or because the one recorded is
    missing/corrupted. Imported lazily (like the rest of this module's store
    access) to avoid a hard import-time dependency on store.py.

    `resolver`: optional ``hash -> bool`` override for the default
    ``store.evidence_blob_resolves`` lookup (for batched reports). A
    caller reconstructing many findings in one report can pass a memoizing
    resolver so the SAME hash is only ever checked once across the whole
    batch, instead of once per finding that happens to reference it. Omitted
    (the default, and what every existing caller gets) preserves the exact
    prior behavior: one fresh `store.evidence_blob_resolves` call per hash."""
    if resolver is None:
        try:
            from harness import store
        except ImportError:
            return None
        resolver = store.evidence_blob_resolves
    for e in executions:
        h = e.data.get(field)
        if _nonempty(h):
            try:
                if resolver(h):
                    return h
            except Exception:  # boundary: store error = unresolved blob, so evidence counts as incomplete (fails closed)
                pass
    return None


def _resolvable_execution(executions: list, *, resolver=None) -> "LedgerEvent | None":
    """The first EXECUTION event whose OWN ``request_blob`` AND ``response_blob``
    BOTH storage-resolve (see ``_blob_resolves`` / ``store.evidence_blob_resolves``)
    -- i.e. a SINGLE execution that alone supports replay.

    This guards against the cross-execution "blob pooling" over-claim:
    ``_resolved_blob_hash`` resolves ``request_blob``/``response_blob``
    INDEPENDENTLY across ALL executions, so a request-only execution A plus an
    unrelated response-only execution B could together satisfy
    ``request_blob_hash and response_blob_hash`` despite no single send being
    replayable -- an assurance no single execution actually supports. This
    helper requires the pair to resolve off the SAME execution's own data.

    Returns the resolving execution event itself (not just a bool) so a
    caller that wants the actual hashes can read them straight off it, or
    None if no execution's own pair resolves.

    `resolver`: same optional ``hash -> bool`` override as `_resolved_blob_hash`
    / `_blob_resolves` (batched-report memoization); omitted resolves via
    a fresh `harness.store.evidence_blob_resolves()` call per hash checked."""
    if resolver is None:
        try:
            from harness import store
        except ImportError:
            return None
        resolver = store.evidence_blob_resolves
    for e in executions:
        req_h = e.data.get("request_blob")
        resp_h = e.data.get("response_blob")
        if not (_nonempty(req_h) and _nonempty(resp_h)):
            continue
        try:
            if resolver(req_h) and resolver(resp_h):
                return e
        except Exception:  # boundary: store error = unresolved blob, so evidence counts as incomplete (fails closed)
            pass
    return None


def _blob_resolves(h) -> bool:
    """True iff a single hash `h` is present and storage-resolves (harness.
    store.evidence_blob_resolves). Same semantics/try-except-swallow pattern
    as `_resolved_blob_hash` above, but checked against ONE specific hash
    (e.g. one EXECUTION step's own request_blob/response_blob) rather than
    "the first resolving hash across every EXECUTION" -- reproduction_recipe
    needs PER-STEP replayability, not the pooled-across-executions check
    `_assess_completeness` uses for its own resolvable flag. Imported lazily
    to avoid a hard import-time dependency on store.py; any store error
    (including no store available) is treated as unresolved."""
    if not _nonempty(h):
        return False
    try:
        from harness import store
    except ImportError:
        return False
    try:
        return bool(store.evidence_blob_resolves(h))
    except Exception:  # boundary: store error = unresolved blob, so evidence counts as incomplete (fails closed)
        return False


_REHYDRATION_NOTE = (
    "stored request/response blobs are REDACTED (secrets/session/credentials "
    "stripped before hashing, per run_context.TargetTransport._artifact) -- "
    "authenticated replay needs session/credential/input rehydration; the "
    "blob alone is not a literal replay.")


def _assess_completeness(by_type: "dict[EventType, list[LedgerEvent]]", *, resolver=None,
                         persistence_degraded=False) -> dict:
    """Honest reproducibility assessment for a finding.

    `complete` (elsewhere) only says a verdict was reached. That is NOT the same
    as a tester being able to reproduce the finding. This goes further:
    a nonempty `request`/`response` STRING (e.g. a bare URL, or ``HTTP 200``) is
    a human-readable reference, not reproducible evidence -- it proves nothing
    was hashed or stored, only that someone wrote a label. `resolvable` now
    requires a REAL, content-addressed, hash-verified blob for BOTH the request
    and the response (see run_context.TargetTransport._artifact, which stores
    them, already redacted, only at the successful-send call site). A blob hash
    that was recorded but no longer resolves (deleted/corrupted) is reported
    exactly like one that was never recorded -- resolvability is storage-backed,
    never a nonempty-string illusion. Computed only from the events on hand, so
    a durable record whose EXECUTION event failed to persist reconstructs as NOT
    resolvable (never a silent ``complete`` durable record for un-persisted
    evidence).

    `resolvable` requires the request+response pair to resolve off ONE
    SINGLE execution's own data (`_resolvable_execution`), never a request
    blob resolving on execution A pooled with a response blob resolving on a
    DIFFERENT execution B -- that pooled check (still used below for the
    `has_request_blob`/`has_response_blob` diagnostic fields, which answer
    "does a resolving blob of this kind exist anywhere for this finding", not
    "is this finding replayable") was an over-claim no single execution
    actually supported. A resolvable finding also carries `rehydration_required`
    -- stored blobs are redacted, so a resolvable recipe is not a literal
    replay without session/credential/input rehydration.
    """
    facts = _completeness_facts(by_type, resolver=resolver,
                                persistence_degraded=persistence_degraded)
    persistence_degraded = facts.persistence_degraded

    missing: list[str] = []
    if persistence_degraded:
        missing.append("ledger persistence failed; durable evidence is incomplete")
    if not facts.has_conclusion:
        missing.append("no verdict (validation decision / finding revision) recorded")
    if facts.has_execution:
        resolvable = _execution_gaps(facts, missing, resolver=resolver)
    else:
        if not facts.has_captured_observation:
            missing.append("no execution and no captured observation to reproduce from")
        # No active send was recorded: nothing independently re-runnable exists in
        # the ledger (a passive finding's evidence is the original captured
        # exchange, re-read, not a step this ledger can replay).
        resolvable = False

    return {
        "resolvable": resolvable and not persistence_degraded,
        "persistence_degraded": persistence_degraded,
        "has_conclusion": facts.has_conclusion,
        "has_execution": facts.has_execution,
        "has_request": facts.has_request,
        "has_response": facts.has_response,
        "has_captured_observation": facts.has_captured_observation,
        "has_request_blob": bool(facts.request_blob_hash),
        "has_response_blob": bool(facts.response_blob_hash),
        "evidence_blob_degraded": facts.evidence_blob_degraded,
        # C: a resolvable finding's stored blobs are still REDACTED (secrets/
        # session stripped at capture, run_context.TargetTransport._artifact)
        # -- declare that a resolvable recipe is not itself a literal replay.
        "rehydration_required": resolvable and not persistence_degraded,
        "rehydration_note": _REHYDRATION_NOTE if resolvable and not persistence_degraded else None,
        "missing": missing,
    }


@dataclass(frozen=True)
class _CompletenessFacts:
    """What one finding's ledger events hold, for _assess_completeness."""
    executions: list
    has_conclusion: bool
    has_execution: bool
    has_request: bool
    has_response: bool
    has_captured_observation: bool
    has_request_blob_ref: bool
    has_response_blob_ref: bool
    request_blob_hash: str | None
    response_blob_hash: str | None
    evidence_blob_degraded: bool
    persistence_degraded: bool


def _completeness_facts(by_type: "dict[EventType, list[LedgerEvent]]", *, resolver,
                        persistence_degraded) -> _CompletenessFacts:
    executions = by_type.get(EventType.EXECUTION, [])
    observations = by_type.get(EventType.OBSERVATION, []) + by_type.get(EventType.HYPOTHESIS, [])
    # Pooled (across-all-executions) resolution: kept ONLY for the diagnostic
    # has_request_blob/has_response_blob fields ("does a resolving blob
    # of this kind exist anywhere for this finding") and the per-field
    # `missing` messages -- never for `resolvable` itself (see the split-pair note in
    # _assess_completeness).
    request_blob_hash = _resolved_blob_hash(executions, "request_blob", resolver=resolver)
    response_blob_hash = _resolved_blob_hash(executions, "response_blob", resolver=resolver)
    return _CompletenessFacts(
        executions=executions,
        has_conclusion=bool(by_type.get(EventType.VALIDATION_DECISION)
                            or by_type.get(EventType.FINDING_REVISION)),
        has_execution=bool(executions),
        has_request=any(_nonempty(e.data.get("request")) for e in executions),
        has_response=any(_nonempty(e.data.get("response")) for e in executions),
        has_captured_observation=any(_nonempty(e.summary) for e in observations),
        has_request_blob_ref=any(_nonempty(e.data.get("request_blob")) for e in executions),
        has_response_blob_ref=any(_nonempty(e.data.get("response_blob")) for e in executions),
        request_blob_hash=request_blob_hash,
        response_blob_hash=response_blob_hash,
        evidence_blob_degraded=any(e.data.get("evidence_blob_degraded") for e in executions),
        persistence_degraded=bool(persistence_degraded
            or by_type.get(EventType.PERSISTENCE_FAILURE)
            or any(e.data.get("ledger_persistence_degraded")
                   for events in by_type.values() for e in events)),
    )


def _execution_gaps(facts: _CompletenessFacts, missing: list[str], *, resolver) -> bool:
    """Whether one execution resolves; appends to `missing` what keeps the sends from
    being replayable."""
    if not facts.has_request:
        missing.append("execution recorded but the request reference is empty")
    if not facts.has_response:
        missing.append("execution recorded but the response capture is empty")
    # An independently re-runnable step needs a STORED,
    # HASH-VERIFIED blob for both the request and the response -- the
    # legacy `request`/`response` strings above are display-only
    # references and are never, by themselves, sufficient -- AND that
    # pair must resolve off ONE SINGLE execution's own data, never a
    # request blob from execution A pooled with a response blob from a
    # different execution B (no single send supports that "resolvable").
    resolvable = _resolvable_execution(facts.executions, resolver=resolver) is not None
    if resolvable:
        return True
    if not facts.has_request_blob_ref and not facts.has_response_blob_ref:
        missing.append(
            "request/response recorded only as a reference (e.g. 'HTTP 200'), "
            "not a stored hash-verified artifact")
    else:
        if facts.has_request_blob_ref and not facts.request_blob_hash:
            missing.append("referenced request blob is missing or failed hash verification")
        elif not facts.has_request_blob_ref:
            missing.append("no request blob recorded -- reference only")
        if facts.has_response_blob_ref and not facts.response_blob_hash:
            missing.append("referenced response blob is missing or failed hash verification")
        elif not facts.has_response_blob_ref:
            missing.append("no response blob recorded -- reference only")
        if facts.request_blob_hash and facts.response_blob_hash:
            # Both fields resolve SOMEWHERE, but never on the SAME
            # execution -- the split-pair case.
            missing.append(
                "request and response blobs each resolve, but never both on the "
                "SAME execution -- no single send is independently replayable")
    if facts.evidence_blob_degraded:
        missing.append(
            "evidence blob store failed durably at capture time; the request/response "
            "were not archived (evidence health degraded)")
    return False


class AppendOnlyViolation(Exception):
    """Raised on any attempt to re-append or otherwise mutate a ledger event."""


DEFAULT_MAX_EVENTS = 5000


class EvidenceLedger:
    """An append-only stream of LedgerEvents, queryable per finding.

    The in-memory stream is bounded to `max_events`: once the cap is
    exceeded, the oldest events are evicted (FIFO). This is purely a
    memory-footprint guard on the process-local copy -- the durable record
    lives in store.py's ledger_events table (see persist_ledger_event /
    ledger_events_for / reconstruct_persisted below), which is never
    truncated and is what report_generator.py / server.py actually read for
    a finding's evidence. Evicting an old in-memory event therefore never
    changes what reconstruct_persisted() can answer.
    """

    def __init__(self, max_events: int = DEFAULT_MAX_EVENTS) -> None:
        self._events: list[LedgerEvent] = []
        self._ids: set[str] = set()
        self.max_events = max_events
        self._persistence_degraded = False

    def append(self, event: LedgerEvent) -> LedgerEvent:
        if event.event_id in self._ids:
            raise AppendOnlyViolation(
                f"event {event.event_id} is already in the ledger; the ledger is "
                f"append-only -- record a new FINDING_REVISION instead of editing.")
        self._ids.add(event.event_id)
        self._events.append(event)
        while self.max_events > 0 and len(self._events) > self.max_events:
            evicted = self._events.pop(0)
            self._ids.discard(evicted.event_id)
        return event

    def record(self, event_type, finding_ref: str, summary: str, *,
               data: dict | None = None, provenance: Provenance | None = None,
               case_ref: str = "") -> LedgerEvent:
        return self.append(LedgerEvent(
            event_type=event_type, finding_ref=finding_ref, summary=summary,
            data=dict(data or {}), provenance=provenance or Provenance(), case_ref=case_ref))

    def events_for(self, finding_ref: str) -> list[LedgerEvent]:
        return sorted(
            [e for e in self._events if e.finding_ref == finding_ref],
            key=lambda e: (e.created_at, _ORDER.get(e.event_type, 99)))

    def reconstruct(self, finding_ref: str, *, resolver=None) -> dict:
        """Answer the five audit questions for one finding from its events alone.

        `resolver`: optional override threaded straight through to
        _assess_completeness's blob-hash resolution (batched-report
        memoization) -- see _resolved_blob_hash's docstring. Omitted (the
        default, and what every existing caller gets) resolves each blob
        hash via a fresh harness.store.evidence_blob_resolves() call, exactly
        as before this parameter existed."""
        evs = self.events_for(finding_ref)
        by_type: dict[EventType, list[LedgerEvent]] = {}
        for e in evs:
            by_type.setdefault(e.event_type, []).append(e)

        def summaries(t):
            return [e.summary for e in by_type.get(t, [])]

        executions = by_type.get(EventType.EXECUTION, [])
        completeness = _assess_completeness(by_type, resolver=resolver,
                                            persistence_degraded=self._persistence_degraded)
        return {
            "finding_ref": finding_ref,
            "why_tested": summaries(EventType.OBSERVATION) + summaries(EventType.HYPOTHESIS),
            "what_sent": summaries(EventType.PLANNED_ACTION)
            + [e.data.get("request", "") for e in executions if e.data.get("request")],
            "what_came_back": [e.data.get("response", "") or e.summary for e in executions],
            "why_concluded": summaries(EventType.VALIDATION_DECISION)
            + summaries(EventType.FINDING_REVISION),
            "authorization": summaries(EventType.AUTHORIZATION_DECISION),
            "what_was_never_tested": [e.data["not_tested"] for e in evs if e.data.get("not_tested")],
            "event_count": len(evs),
            "provenance": evs[0].provenance.to_dict() if evs else {},
            # A verdict is still separately reported as has_conclusion. A
            # known durable-write loss must not advertise complete evidence.
            "complete": bool(by_type.get(EventType.VALIDATION_DECISION)
                             or by_type.get(EventType.FINDING_REVISION))
                        and not completeness["persistence_degraded"],
            "completeness": completeness,
        }

    def reproduction_recipe(self, finding_ref: str) -> dict:
        """The minimal, provenance-stamped recipe to reproduce a finding.

        The old shape only ever surfaced `request`/`expected` -- the
        human-readable reference strings -- and `expected` is never even set
        by the live EXECUTION producer (run_context.TargetTransport._artifact).
        That let a recipe claim to be a "reproducible finding" while pointing
        at none of the actual replayable evidence, even when `completeness.
        resolvable` (see _assess_completeness) was True beside it. Each
        EXECUTION step now also surfaces `method` and the request/response
        blob HASHES -- but only when they storage-resolve (_blob_resolves,
        same check `_resolved_blob_hash` uses, applied per-step rather than
        pooled across executions) -- plus a `replayable` flag so a caller
        never has to re-derive resolvability itself. The legacy `request`/
        `expected` keys are kept for back-compat; nothing existing is removed.

        top-level `resolvable` (and each step's `replayable`) requires
        the request+response pair to resolve off ONE SINGLE execution's own
        data (`_resolvable_execution` -- the exact same per-execution-pair
        check `_assess_completeness` now uses), never a request blob
        resolving on execution A pooled with a response blob resolving on a
        DIFFERENT execution B. A resolvable step/recipe also carries
        `rehydration_required` -- stored blobs are redacted, so resolvable
        is not itself a literal replay.
        """
        evs = self.events_for(finding_ref)
        executions = [e for e in evs if e.event_type == EventType.EXECUTION]
        prov = evs[0].provenance if evs else Provenance()

        steps = []
        for e in executions:
            request_blob = e.data.get("request_blob")
            response_blob = e.data.get("response_blob")
            request_resolves = _blob_resolves(request_blob)
            response_resolves = _blob_resolves(response_blob)
            replayable = request_resolves and response_resolves
            step = {
                "request": e.data.get("request", ""),
                "expected": e.data.get("expected", ""),
                "method": e.data.get("method"),
                "response": e.data.get("response", ""),
                "status": e.data.get("response", ""),
                "request_blob": request_blob if request_resolves else None,
                "response_blob": response_blob if response_resolves else None,
                "replayable": replayable,
            }
            if replayable:
                step["rehydration_required"] = True
                step["rehydration_note"] = _REHYDRATION_NOTE
            else:
                step["note"] = "reference-only, not replayable"
            steps.append(step)

        # Top-level `resolvable`: reuse `_resolvable_execution` -- the EXACT
        # same per-execution-pair helper `_assess_completeness` now calls to
        # compute `completeness.resolvable` -- over the SAME `executions`
        # list. This (not the old pooled `_resolved_blob_hash` check) is what
        # GUARANTEES this recipe's resolvability never drifts from
        # `reconstruct(...)["completeness"]["resolvable"]` for the same
        # finding, and it now agrees with the per-step `replayable` flags
        # above too (both require one execution's own pair to resolve).
        degraded = self.reconstruct(finding_ref)["completeness"]["persistence_degraded"]
        resolvable = _resolvable_execution(executions) is not None and not degraded
        if degraded:
            for step in steps:
                step["replayable"] = False
                step.pop("rehydration_required", None)
                step.pop("rehydration_note", None)
                step["note"] = "ledger persistence failed; durable evidence is incomplete"

        return {
            "finding_ref": finding_ref,
            "code_version": prov.code_version,
            "config_fingerprint": prov.config_fingerprint,
            "evidence_schema_version": prov.evidence_schema_version,
            "source_identity": prov.source_identity,
            "persistence_degraded": degraded,
            "resolvable": resolvable,
            "rehydration_required": resolvable,
            "rehydration_note": _REHYDRATION_NOTE if resolvable else None,
            "steps": steps,
        }

    def to_dicts(self) -> list[dict]:
        return [e.to_dict() for e in self._events]

    def __len__(self) -> int:
        return len(self._events)


# ---------------------------------------------------------------------------
# Wiring seam: a process-wide default ledger every pipeline stage
# emits onto, plus a persistence bridge to store.py so the stream survives a
# process restart and the findings API / report can reconstruct a finding
# without needing the in-memory singleton. INSTRUMENTATION ONLY: emit()
# store failure is recorded as degraded evidence and a sanitized warning;
# the finding's verdict/severity and any producer decision remain unchanged.
# ---------------------------------------------------------------------------

import logging as _logging

_log = _logging.getLogger("harness.evidence_ledger")

_DEFAULT_LEDGER = EvidenceLedger(max_events=DEFAULT_MAX_EVENTS)
_PERSISTENCE_FAILURES = 0


def evidence_write_status() -> dict:
    """Sticky bounded process status; no finding identifiers or exception text.

    A total storage outage cannot durably record its own failure. This status
    survives ledger eviction/reset, but requires external monitoring to survive
    process loss when even the failure marker could not be stored.
    """
    return {"persistence_degraded": bool(_PERSISTENCE_FAILURES),
            "failure_count": _PERSISTENCE_FAILURES, "lifetime": "process"}


def get_default_ledger() -> EvidenceLedger:
    """The process-wide ledger every live pipeline stage emits onto."""
    return _DEFAULT_LEDGER


def reset_default_ledger(max_events: int = DEFAULT_MAX_EVENTS) -> EvidenceLedger:
    """Replace the process-wide default ledger with a fresh, empty one.

    A seam for callers/tests that need to clear accumulated in-memory state
    between runs; it never touches the durable store, so anything already
    persisted via emit() remains reconstructable through reconstruct_persisted().
    """
    global _DEFAULT_LEDGER
    _DEFAULT_LEDGER = EvidenceLedger(max_events=max_events)
    return _DEFAULT_LEDGER


@dataclass(frozen=True)
class LedgerAttribution:
    """Who a durable ledger row belongs to: the engagement partition and the
    captured principal of the ONE analyze() call that emitted it. Built in
    DetectMixin._analyze_inner and passed down by argument (agents, validation,
    the confirmation gate) or looked up by case ref on the run (the transport).
    Concurrent analyze() calls of one engagement share their RunContext, so the
    principal cannot live on the run itself."""
    engagement_id: str = ""
    principal: str = ""


def emit(event_type, finding_ref: str, summary: str, *, data: dict | None = None,
          provenance: Provenance | None = None, case_ref: str = "",
          ledger: "EvidenceLedger | None" = None, run_id: str = "",
          attribution: LedgerAttribution | None = None) -> LedgerEvent | None:
    """Record one event onto `ledger` (default: the process-wide default
    ledger) AND best-effort persist it to store.py's ledger_events table.

    Returns None (recording nothing) when `finding_ref` is empty -- an event
    with no finding to attach to is not useful and would only pollute the
    stream. `run_id` is the run the event belongs to ("" outside one), named by
    the caller; `attribution` the analysis it belongs to (None outside one, stored
    as ""). This is the single seam every pipeline stage (agents, transport,
    confirmation, the suppression gate) calls through; it is read/record-only
    and never influences the caller's own decision.
    """
    global _PERSISTENCE_FAILURES
    if not finding_ref:
        return None
    led = ledger if ledger is not None else _DEFAULT_LEDGER
    payload = dict(data or {})
    if _PERSISTENCE_FAILURES:
        payload["ledger_persistence_degraded"] = True

    def sink(_event) -> LedgerEvent:
        ev = led.record(event_type, finding_ref, summary, data=payload,
                        provenance=provenance or Provenance.capture(), case_ref=case_ref)
        # Emit is synchronous but is called from inside coroutines. There the
        # durable write is queued on the store writer thread (in order, carrying
        # its attribution as an argument) instead of blocking the event loop.
        from harness import store
        store.write_or_defer(_persist_event, ev, led, finding_ref, attribution)
        return ev

    # The evidence stream goes through the one emitter (harness.events);
    # the ledger and its chained store table stay the sink, unchanged.
    from harness import events
    return events.emit("evidence_ledger", f"evidence.{getattr(event_type, 'value', event_type)}",
                       {"finding_ref": finding_ref, "case_ref": case_ref, "summary": summary,
                        "data": payload}, sink=sink, run_id=run_id)


def _persist_event(ev: "LedgerEvent", led: "EvidenceLedger", finding_ref: str,
                   attribution: LedgerAttribution | None = None) -> None:
    """Persist one recorded event; on failure count it and record a durable marker."""
    global _PERSISTENCE_FAILURES
    from harness import store
    owner = attribution or LedgerAttribution()
    owned = {"engagement_id": owner.engagement_id, "captured_principal_id": owner.principal}
    try:
        store.persist_ledger_event(ev.to_dict(), **owned)
    except Exception as e:  # boundary: never change a passive verdict on a storage failure
        _PERSISTENCE_FAILURES += 1
        _log.warning("evidence persistence failed (%s); durable evidence incomplete", type(e).__name__)
        led._persistence_degraded = True
        # Each lost event needs its own best-effort durable marker. A marker
        # attached only to the first failed finding cannot protect another
        # finding after process loss clears the process-wide status. The
        # existing FIFO cap bounds memory even during a sustained outage.
        marker = led.record(EventType.PERSISTENCE_FAILURE, finding_ref,
                            "Durable evidence incomplete: ledger write failed",
                            data={"failure_type": type(e).__name__}, provenance=ev.provenance)
        try:
            store.persist_ledger_event(marker.to_dict(), **owned)
        except Exception:  # boundary: best-effort marker after a recorded persistence failure
            pass


def _ledger_from_rows(finding_ref: str, rows: "list[dict]") -> EvidenceLedger:
    """Replay already-fetched persisted-event rows (each shaped like one of
    store.ledger_events_for's row dicts) into a fresh, unbounded ledger for
    one finding_ref. The shared per-row construction ledger_from_store (one
    ref, one query) and reconstruct_persisted_many (many refs, one
    batched query) both build on -- so there is exactly one place that turns
    a persisted row back into a LedgerEvent.

    Unbounded (max_events=0): the durable read path must never evict a
    finding's own persisted events, even in the pathological case of a
    single finding with more than DEFAULT_MAX_EVENTS records. The cap is
    only a memory guard on the long-lived in-memory singleton, not on a
    fresh per-finding replay."""
    led = EvidenceLedger(max_events=0)
    led._persistence_degraded = bool(_PERSISTENCE_FAILURES)
    for row in rows:
        try:
            prov = Provenance(**row.get("provenance", {}))
            event = LedgerEvent(
                event_type=EventType(row["event_type"]), finding_ref=row["finding_ref"],
                summary=row.get("summary", ""), data=row.get("data", {}),
                provenance=prov, case_ref=row.get("case_ref", ""),
                event_id=row.get("event_id", ""), created_at=row.get("created_at", 0.0))
            led.append(event)
        except AppendOnlyViolation:
            pass  # duplicate row (e.g. re-persisted); the first copy already holds
        except Exception as e:  # boundary: logged at debug
            _log.debug("skipping malformed persisted ledger event for %s: %s", finding_ref, e)
    return led


def ledger_from_store(finding_ref: str, *, engagement_id: str | None = None,
                       captured_principal: str | None = None) -> EvidenceLedger:
    """Replay this finding's persisted events (store.py) into a fresh ledger.

    Lets the findings API / report reconstruct a finding independent of the
    in-memory singleton (e.g. after a restart, or from a different process),
    while reconstruct()/reproduction_recipe() themselves stay pure functions
    of whatever events a ledger holds."""
    try:
        from harness import store
        ownership = {"engagement_id": engagement_id} if engagement_id is not None else {}
        if captured_principal is not None:
            ownership["captured_principal"] = captured_principal
        rows = store.ledger_events_for(finding_ref, **ownership)
    except Exception as e:  # boundary: logged at debug
        _log.debug("failed to load persisted ledger events for %s: %s", finding_ref, e)
        return EvidenceLedger(max_events=0)
    return _ledger_from_rows(finding_ref, rows)


def reconstruct_persisted(finding_ref: str, *, engagement_id: str | None = None,
                           captured_principal: str | None = None) -> dict:
    """reconstruct(), reading from the durable store instead of memory."""
    return ledger_from_store(finding_ref, engagement_id=engagement_id,
                             captured_principal=captured_principal).reconstruct(finding_ref)


def reconstruct_persisted_many(finding_refs: "list[str]", *, engagement_id: str | None = None,
                               captured_principal: str | None = None, conn=None) -> "dict[str, dict]":
    """Batched form of reconstruct_persisted (one query for many refs).

    The report generator used to call reconstruct_persisted(ref) once PER
    FINDING. Each of those calls did its own ledger_events_for(ref) fresh
    connection+query, plus one MORE fresh connection per blob field
    (evidence_blob_resolves) on every EXECUTION event it found -- an
    N findings x E events-per-finding pile of serial SQLite connections for
    one report. This does ONE batched events fetch for every ref
    (store.ledger_events_for_many), builds each ref's EvidenceLedger from its
    own slice of that single fetch (never re-querying per ref), and resolves
    each blob hash AT MOST ONCE across the whole report via a shared
    {hash: bool} memo -- so a report over many findings still does a small,
    bounded number of store reads, not one per finding times its event count.

    Returns a dict keyed by finding_ref. Every ref passed in (after dropping
    empty/duplicate entries) is present in the result -- including a ref with
    zero persisted events, which reconstructs to the same all-defaults dict
    reconstruct_persisted would give it -- and each value is IDENTICAL, field
    for field, to what reconstruct_persisted(ref) returns today. This
    function only changes HOW MANY TIMES the store is read, never what is
    computed; reconstruct_persisted itself is untouched and still what
    server.py's per-finding endpoint calls.

    `conn`, when given, is the store connection the blob lookups share; the
    caller owns it (it is not closed here). Otherwise one is opened and closed."""
    refs = [r for r in dict.fromkeys(finding_refs) if r]
    if not refs:
        return {}
    try:
        from harness import store
    except ImportError:
        return {}
    try:
        ownership = {"engagement_id": engagement_id} if engagement_id is not None else {}
        if captured_principal is not None:
            ownership["captured_principal"] = captured_principal
        events_by_ref = store.ledger_events_for_many(refs, **ownership)
    except Exception as e:  # boundary: logged at debug
        _log.debug("failed to batch-load persisted ledger events for %d ref(s): %s", len(refs), e)
        return {}

    blob_cache: "dict[str, bool]" = {}
    # One shared connection for EVERY blob-hash resolution in this batch,
    # instead of evidence_blob_resolves' own default of a fresh _connect()
    # per call -- this is what keeps the connection count bounded even when
    # every finding's execution carries its OWN distinct request/response
    # hashes (so the {hash: bool} memo above alone wouldn't help): the memo
    # avoids re-resolving the SAME hash twice, this shared connection avoids
    # a new connection for each DIFFERENT hash. Best-effort: if opening it
    # fails, fall back to evidence_blob_resolves' own per-call connection
    # (correct, just not batched) rather than losing resolvability entirely.
    owns_conn = conn is None
    try:
        shared_conn = store._connect() if owns_conn else conn
    except Exception:  # boundary: falls back to a connection per lookup
        shared_conn = None

    def _memoized_resolver(h: str) -> bool:
        cached = blob_cache.get(h)
        if cached is None:
            try:
                cached = bool(store.evidence_blob_resolves(h, conn=shared_conn))
            except Exception:  # boundary: store error = unresolved blob, so evidence counts as incomplete (fails closed)
                cached = False
            blob_cache[h] = cached
        return cached

    try:
        out: "dict[str, dict]" = {}
        for ref in refs:
            led = _ledger_from_rows(ref, events_by_ref.get(ref, []))
            out[ref] = led.reconstruct(ref, resolver=_memoized_resolver)
        return out
    finally:
        if owns_conn and shared_conn is not None:
            shared_conn.close()


def reproduction_recipe_persisted(finding_ref: str, *, engagement_id: str | None = None,
                                  captured_principal: str | None = None) -> dict:
    """reproduction_recipe(), reading from the durable store instead of memory."""
    return ledger_from_store(finding_ref, engagement_id=engagement_id,
                             captured_principal=captured_principal).reproduction_recipe(finding_ref)


# ---------------------------------------------------------------------------
# Tamper evidence. store.persist_ledger_event chains every durable row
# (prev_hash -> row_hash, per finding_ref); verify_ledger_rows / verify_ledger
# below recompute that chain. What this can and cannot show:
#   - It detects an edited, deleted, inserted or reordered row anywhere BEFORE
#     the newest row of a finding's chain, and names the first row that fails.
#   - It does NOT detect removal of the newest rows of a chain, a deleted whole
#     finding, or a rewrite that recomputes every later hash: the hashes are
#     unkeyed, so someone with write access to the file can forge a consistent
#     chain. `digest` is the anchor for that: record it when a ledger is handed
#     over and pass it back as expect_digest to detect any later change.
# ---------------------------------------------------------------------------

_MAX_REPORTED_PROBLEMS = 50


def _chain_digest(heads: "dict[str, tuple]") -> str:
    entries = [[ref, head, count] for ref, (head, count) in sorted(heads.items())]
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode("ascii")).hexdigest()


def verify_ledger_rows(rows) -> dict:
    """Verify an iterable of ledger rows, given in append order (`seq`, then
    insertion order) as dicts of store._LEDGER_CHAIN_COLUMNS.

    A row with an empty `row_hash` is an unchained LEGACY row (written before
    rows were hash-chained): it is counted, never failed -- unless it belongs after the start of
    its finding's chain, which new code never writes: an unchained row whose
    `created_at` is later than the finding's first chained row is flagged. A
    legacy row cannot be verified at all, and a forger who back-dates an
    unchained row is indistinguishable from real legacy data, so treat the
    legacy count as unverified and use `strict` for a store that has none.
    Every chained row must (1) name
    the previous chained row of its finding as `prev_hash` ('' for the first),
    (2) have a larger `seq`, and (3) hash to its own `row_hash`. One edited row
    yields one problem (the chain links on the stored hash, so later rows still
    verify); a deleted or inserted row shows as a prev mismatch on the row after
    the gap.

    Returns a JSON-able dict: `ok`, `rows`, `chained`, `legacy_unchained`,
    `findings`, `problem_count`, `problems` (first 50, in append order),
    `first_bad` (the first problem or None) and `digest` (see the section note).
    The digest covers chained rows only: an edit to a legacy row changes no digest."""
    from harness import store
    heads: "dict[str, list]" = {}      # finding_ref -> [head row_hash, chained count, last seq]
    chain_start: "dict[str, float]" = {}    # finding_ref -> created_at of its first chained row
    latest_legacy: "dict[str, dict]" = {}   # finding_ref -> its newest unchained row
    total = chained = legacy = problem_count = 0
    problems: list = []

    def as_float(value):
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0.0

    def flag(row, reasons):
        nonlocal problem_count
        problem_count += 1
        if len(problems) < _MAX_REPORTED_PROBLEMS:
            problems.append({"event_id": row["event_id"], "finding_ref": row["finding_ref"],
                             "seq": row["seq"], "reasons": reasons})

    for row in rows:
        total += 1
        ref = row["finding_ref"]
        if not row["row_hash"]:
            legacy += 1
            if ref in heads:
                flag(row, ["unchained-after-chain"])
            elif ref not in latest_legacy or (as_float(row["created_at"])
                                              > as_float(latest_legacy[ref]["created_at"])):
                latest_legacy[ref] = row
            continue
        chained += 1
        chain_start.setdefault(ref, as_float(row["created_at"]))
        head, count, last_seq = heads.get(ref, ["", 0, 0])
        reasons = []
        if row["prev_hash"] != head:
            reasons.append("missing-predecessor" if not head else "prev-mismatch")
        try:
            seq = int(row["seq"])
            if seq <= last_seq:
                reasons.append("seq-not-increasing")
            recomputed = store.ledger_row_hash(
                prev_hash=row["prev_hash"], seq=seq, event_id=row["event_id"],
                event_type=row["event_type"], finding_ref=ref, case_ref=row["case_ref"],
                summary=row["summary"], data_json=row["data_json"],
                provenance_json=row["provenance_json"], engagement_id=row["engagement_id"],
                captured_principal_id=row["captured_principal_id"], created_at=row["created_at"])
            if recomputed != row["row_hash"]:
                reasons.append("hash-mismatch")
        except (TypeError, ValueError):       # a value of the wrong type is itself an edit
            seq = last_seq
            reasons.append("malformed-row")
        if reasons:
            flag(row, reasons)
        heads[ref] = [row["row_hash"], count + 1, seq]
    # Unchained rows sort before every chained row (seq 0), so their position says
    # nothing; their timestamp against the finding's chain start is all there is.
    late = [row for ref, row in latest_legacy.items()
            if ref in chain_start and as_float(row["created_at"]) > chain_start[ref]]
    for row in late:
        flag(row, ["unchained-after-chain"])
    problems.sort(key=lambda p: as_float(p["seq"]))
    return {
        "ok": problem_count == 0, "rows": total, "chained": chained, "legacy_unchained": legacy,
        "findings": len(heads), "problem_count": problem_count, "problems": problems,
        "first_bad": problems[0] if problems else None,
        "digest": _chain_digest({ref: (v[0], v[1]) for ref, v in heads.items()}),
    }


def scan_evidence_blobs(blobs) -> dict:
    """Check `(sha256, bytes)` pairs: a blob whose bytes no longer hash to its key was
    altered (`corrupt`); one the redactors would still change is `unredacted`
    (kinds only -- never a value)."""
    from harness.evidence_redaction import redaction_findings
    checked = 0
    corrupt: list = []
    unredacted: list = []
    for digest, data in blobs:
        checked += 1
        if hashlib.sha256(data).hexdigest() != digest:
            corrupt.append(digest)
            continue
        findings = redaction_findings(data)
        if findings:
            unredacted.append({"sha256": digest, "kinds": sorted({kind for kind, _ in findings})})
    return {"checked": checked, "corrupt": corrupt[:_MAX_REPORTED_PROBLEMS],
            "corrupt_count": len(corrupt), "unredacted": unredacted[:_MAX_REPORTED_PROBLEMS],
            "unredacted_count": len(unredacted),
            "ok": not corrupt and not unredacted}


def verify_ledger(db_path=None, *, strict: bool = False, check_blobs: bool = False,
                  expect_digest: str | None = None) -> dict:
    """Verify the durable ledger in the store file at `db_path` (default: the live
    store), read-only. `verify_ledger_rows` plus three optional tightenings, each of
    which can only turn `ok` to False:
      strict         -- unchained legacy rows are a failure, not a note.
      expect_digest  -- the chain `digest` recorded earlier must match now (detects
                        removed newest rows and wholesale rewrites).
      check_blobs    -- also scan every evidence blob (see scan_evidence_blobs)."""
    from harness import store
    report = verify_ledger_rows(store.iter_ledger_chain_rows(db_path))
    if strict and report["legacy_unchained"]:
        report["ok"] = False
        report["strict_failure"] = f"{report['legacy_unchained']} unchained legacy row(s)"
    if expect_digest is not None:
        report["digest_matches"] = report["digest"] == expect_digest
        report["ok"] = report["ok"] and report["digest_matches"]
    if check_blobs:
        report["blobs"] = scan_evidence_blobs(store.iter_evidence_blobs(db_path))
        report["ok"] = report["ok"] and report["blobs"]["ok"]
    return report
