"""
evidence.py -- case-bound structured proof.

The confirmation layer already produces a per-validator `ValidationResult`
(status + boolean + confidence + mostly free-text evidence) and a
`ValidationReport` compatibility view. What it lacks is a stable binding between
*which concrete test scenario* was run and *what was proved*, so:

  - two same-class hypotheses on the same endpoint both inherit one class-keyed
    confirmation, and
  - "confirmed" mixes a leg that actually executed a controlled comparison with a
    leg that merely errored, skipped, or was gate-blocked.

This module adds the missing records WITHOUT replacing the existing result types
(they stay as compatibility views during migration):

  - `TestCaseRef`  -- identifies ONE concrete scenario within a run: run + request
    template + check + principal + optional input location/name + optional
    workflow state. Its `case_id` is a deterministic hash of those parts, so a
    different parameter or principal is a different case (two same-class findings
    no longer share one proof), while the same scenario re-tested is the same case.
  - `ExchangeArtifact` -- a reference to one request/response actually sent, with
    its transport outcome and a redacted export view (credentials never live in an
    id or an export).
  - `ProofRecord` -- one attempt: the validator + version, the baseline/attack/
    control artifacts, the expected invariant, the observed result, and a `Verdict`
    that is honest about execution. A proof is immutable (frozen); an ERROR can
    never become a CONTROLLED_NEGATIVE, because you cannot mutate it and the
    constructor rejects an executed-verdict with `executed=False`.
  - `Verdict` -- confirmed | controlled_negative | inconclusive | blocked | error.
    A not-applicable capability is an *applicability* decision (coverage), never a
    negative security verdict, so it is deliberately NOT a Verdict here.

`ProofLedger` groups attempts by case and answers "the strongest proof for this
case," append-only: a later INCONCLUSIVE attempt never erases an earlier CONFIRMED
one. Persistence (store.py) mirrors these semantics in SQLite.

Issue identity is deliberately OUT of scope here: proof ids identify attempts, case
ids identify scenarios, and issue ids (issues.py) are separate so retesting a case
never spawns a new issue. Pure/deterministic; no network, no model call.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum


def _short(*parts: object) -> str:
    """A stable 16-hex-char id from the given parts (order-significant)."""
    joined = "\x1f".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# The one rule for "confirmed".
#
# The source of truth for an attempt is its `Verdict` (below), built from the
# validator's `status` word. Every other "confirmed" is derived from these two,
# read-only, never set on its own:
#   - ValidationResult.confirmed / ValidationReport.confirmed: status_confirms(status)
#     (validators/base.py, models.py refuse a contradicting flag);
#   - ProofRecord.confirmed: verdict.confirms;
#   - identity_compare.Evidence.confirmed (the Burp plane's verdict vocabulary):
#     verdict_of_plane(verdict).confirms;
#   - a plane submission's confirmed flag must agree with its status
#     (store_plans refuses either contradiction);
#   - Finding.confirmed is set only when a confirming proof is persisted
#     (orchestrator_confirm), and the lifecycle state, triage maturity, SARIF level
#     and coverage cell status are computed from it (confirmation_gate,
#     sarif_adapter, coverage_tracker_*).
# --------------------------------------------------------------------------- #
CONFIRMED_STATUS = "confirmed"


def status_confirms(status: str | None) -> bool:
    """True only for the validator status word "confirmed" (any case/spacing).

    "supported", "observed", "not_confirmed", "safe", "skipped", "error",
    "inconclusive" and "blocked" never confirm."""
    return (status or "").strip().lower() == CONFIRMED_STATUS


class Verdict(str, Enum):
    """The outcome of one confirmation attempt, honest about execution.

    Maps onto the existing `ValidationResult.status` vocabulary (confirmed /
    not_confirmed / skipped / error) plus a gate BLOCKED state, so the rest of the
    harness keeps using that vocabulary while proofs record the richer meaning.
    """
    CONFIRMED = "confirmed"                     # a leg executed and proved the invariant
    CONTROLLED_NEGATIVE = "controlled_negative"  # a leg executed and the invariant held (no bug)
    INCONCLUSIVE = "inconclusive"               # no verdict produced (skipped / not run / unsupported)
    BLOCKED = "blocked"                         # the safety gate denied the send
    ERROR = "error"                             # the leg ran but failed (transport/exception)

    @classmethod
    def from_validation(cls, status: str, confirmed: bool, *, blocked: bool = False,
                        controlled: bool = False, executed: bool = False) -> "Verdict":
        """Classify a ValidationResult (status, confirmed) into a Verdict.

        An `error` status is ALWAYS `ERROR` and can never be read as a controlled
        negative -- a failed leg is not evidence that the boundary held."""
        if blocked:
            return cls.BLOCKED
        s = (status or "").strip().lower()
        if confirmed and status_confirms(s):
            return cls.CONFIRMED
        if s == "error":
            return cls.ERROR
        if s == "not_confirmed":
            return cls.CONTROLLED_NEGATIVE if controlled and executed else cls.INCONCLUSIVE
        # "skipped", "", or anything else without a real verdict.
        return cls.INCONCLUSIVE

    @property
    def confirms(self) -> bool:
        """The derived `confirmed` flag of this verdict."""
        return self is Verdict.CONFIRMED

    def rank(self) -> int:
        """Strength ordering for best-proof selection (higher = stronger)."""
        return {
            Verdict.CONFIRMED: 4,
            Verdict.CONTROLLED_NEGATIVE: 3,
            Verdict.INCONCLUSIVE: 1,
            Verdict.BLOCKED: 1,
            Verdict.ERROR: 0,
        }[self]


def verdict_of_plane(plane_verdict: str | None) -> Verdict:
    """The proof Verdict of a Burp-plane / identity_compare verdict word
    (CONFIRMED / SUPPORTED / REJECTED / INCONCLUSIVE / INVALID, any case).

    Only CONFIRMED confirms. A plane REJECTED is not a controlled negative by
    itself: that needs the executed control artifacts a ProofRecord checks, so
    every non-confirming plane word is INCONCLUSIVE here."""
    return (Verdict.CONFIRMED if status_confirms(plane_verdict) else Verdict.INCONCLUSIVE)


# Verdicts that assert a leg actually executed its comparison. Constructing one of
# these with executed=False is a contradiction the ProofRecord constructor rejects.
_EXECUTED_VERDICTS = frozenset({Verdict.CONFIRMED, Verdict.CONTROLLED_NEGATIVE})


@dataclass(frozen=True)
class TestCaseRef:
    """A reference to one concrete test scenario within a run.

    `case_id` is derived from the identity-bearing fields, so it is stable across
    re-tests of the same scenario and distinct across parameters/principals. Empty
    optional fields collapse to the endpoint/parameter-agnostic case (the input
    location/name and workflow_state_id are filled when known)."""
    run_id: str
    request_template_id: str
    check_id: str
    principal_id: str = ""
    parameter_location: str = ""   # "query" | "body_json" | "header" | ... ("" = whole request)
    parameter_name: str = ""       # param name or JSON pointer
    workflow_state_id: str = ""
    finding_ref: str = ""
    case_id: str = ""

    def __post_init__(self) -> None:
        if not self.case_id:
            object.__setattr__(self, "case_id", self.recompute_id())

    def recompute_id(self) -> str:
        parts = (self.run_id, self.request_template_id, self.check_id,
                 self.principal_id, self.parameter_location, self.parameter_name,
                 self.workflow_state_id)
        # Old persisted cases predate finding_ref; retain their original hash so
        # additive migration does not make their case_id look forged.
        return _short(*parts, self.finding_ref) if self.finding_ref else _short(*parts)

    @property
    def consistent(self) -> bool:
        """Whether case_id matches its identity-bearing fields (a forged/unknown
        case ref -- e.g. a proof pointing at a case that was never built -- fails
        this and is rejected by the store)."""
        return bool(self.run_id) and bool(self.check_id) and self.case_id == self.recompute_id()

    @classmethod
    def make(cls, *, run_id: str, request_template_id: str, check_id: str,
             principal_id: str = "", parameter_location: str = "", parameter_name: str = "",
             workflow_state_id: str = "", finding_ref: str = "") -> "TestCaseRef":
        return cls(run_id=run_id, request_template_id=request_template_id, check_id=check_id,
                   principal_id=principal_id, parameter_location=parameter_location,
                   parameter_name=parameter_name, workflow_state_id=workflow_state_id,
                   finding_ref=finding_ref)

    def to_dict(self) -> dict:
        return {"run_id": self.run_id, "request_template_id": self.request_template_id,
                "check_id": self.check_id, "principal_id": self.principal_id,
                "parameter_location": self.parameter_location, "parameter_name": self.parameter_name,
                "workflow_state_id": self.workflow_state_id, "finding_ref": self.finding_ref,
                "case_id": self.case_id}

    @classmethod
    def from_dict(cls, d: dict) -> "TestCaseRef":
        return cls(run_id=d.get("run_id", ""), request_template_id=d.get("request_template_id", ""),
                   check_id=d.get("check_id", ""), principal_id=d.get("principal_id", ""),
                   parameter_location=d.get("parameter_location", ""),
                   parameter_name=d.get("parameter_name", ""),
                   workflow_state_id=d.get("workflow_state_id", ""),
                   finding_ref=d.get("finding_ref", ""),
                   case_id=d.get("case_id", ""))


@dataclass(frozen=True)
class ExchangeArtifact:
    """A reference to one request/response actually sent during a proof attempt.

    Raw local-replay references are kept distinct from the redacted export view: a
    reader of an export never needs (and never sees) live credentials, and the
    artifact id is a hash of non-secret coordinates, never of a header value."""
    artifact_id: str
    request_ref: str = ""          # pointer/hash into a raw exchange store (not the bytes)
    response_ref: str = ""
    actual_destination: str = ""   # the origin actually hit (post-redirect), for scope audit
    transport_outcome: str = ""    # "ok" | "blocked" | "timeout" | "error:<detail>"
    session_ref: str = ""          # reference to the session used (never the cookie value)
    timestamp: float = 0.0

    @classmethod
    def make(cls, *, request_ref: str = "", response_ref: str = "", actual_destination: str = "",
             transport_outcome: str = "ok", session_ref: str = "",
             timestamp: float | None = None) -> "ExchangeArtifact":
        ts = time.time() if timestamp is None else timestamp
        aid = _short(request_ref, response_ref, actual_destination, session_ref, ts)
        return cls(artifact_id=aid, request_ref=request_ref, response_ref=response_ref,
                   actual_destination=actual_destination, transport_outcome=transport_outcome,
                   session_ref=session_ref, timestamp=ts)

    def redacted_view(self) -> dict:
        """The export-safe view: coordinates + outcome, never raw refs/session."""
        return {"artifact_id": self.artifact_id, "actual_destination": self.actual_destination,
                "transport_outcome": self.transport_outcome, "timestamp": self.timestamp}

    def to_dict(self) -> dict:
        return {"artifact_id": self.artifact_id, "request_ref": self.request_ref,
                "response_ref": self.response_ref, "actual_destination": self.actual_destination,
                "transport_outcome": self.transport_outcome, "session_ref": self.session_ref,
                "timestamp": self.timestamp}

    @classmethod
    def from_dict(cls, d: dict) -> "ExchangeArtifact":
        return cls(artifact_id=d.get("artifact_id", ""), request_ref=d.get("request_ref", ""),
                   response_ref=d.get("response_ref", ""),
                   actual_destination=d.get("actual_destination", ""),
                   transport_outcome=d.get("transport_outcome", ""),
                   session_ref=d.get("session_ref", ""), timestamp=d.get("timestamp", 0.0))


@dataclass(frozen=True)
class ProofRecord:
    """One immutable confirmation attempt bound to a concrete case.

    Immutability is the point: a proof cannot be relabelled after the fact, so an
    ERROR can never become a CONTROLLED_NEGATIVE, and a confirmed proof cannot be
    silently downgraded. `executed` records whether the leg actually sent its
    probe; an executed-verdict (confirmed/controlled_negative) with executed=False
    is a contradiction the constructor rejects.

    `legacy=True` marks a confirmation that predates this schema: it is retained
    with explicit provenance and NO fabricated baseline/attack/control artifacts --
    the review's rule that a legacy unstructured result must not acquire a
    fabricated proof, and an existing confirmed record must not be downgraded merely
    because it is old."""
    proof_id: str
    case: TestCaseRef
    validator: str
    verdict: Verdict
    validator_version: str = ""
    baseline_artifact_id: str = ""
    attack_artifact_id: str = ""
    control_artifact_ids: tuple[str, ...] = ()
    expected_invariant: str = ""
    observed_result: str = ""
    limitation: str = ""
    executed: bool = False
    legacy: bool = False
    created_at: float = 0.0
    # The verification/header policy the validator judged this attempt under
    # (ValidationResult.header_fingerprint). Persisted beside the record (store's
    # proof_identity table) so proofs read back from the store group like in-run
    # ones; "" means unknown, which never merges routes.
    policy_fingerprint: str = ""
    # ValidationResult.evidence_source: "tool_reported" when the verdict is an
    # external tool's detection the harness did not reproduce. Persisted beside the
    # record (store's proof_evidence_source table); such a proof is never counted as
    # confirmed or proof-bound (assessment_health). "" = the validator's own exchanges.
    evidence_source: str = ""
    # The harness's own assessment (harness.proof_assessment), derived from the
    # structured facts above and never from model text. Persisted beside the record
    # (store's proof_assessment table); a record written before these fields reads
    # back with the defaults, which to_dict leaves out, so it reads unchanged.
    counterevidence: tuple[str, ...] = ()
    confidence_rationale: str = ""
    impact_hits: int = 0
    impact_trials: int = 0
    impact_unit: str = ""
    proven_by: str = ""
    # The objects owned by another identity the leg read or wrote (at most
    # run_changes.FOREIGN_OBJECT_CAP per finding); () when it touched none.
    foreign_object_ids: tuple[str, ...] = ()
    # ValidationResult.impact_facts (owner answer 2026-12-02, q42): the structured impact
    # the leg recorded ({records, field_classes, token_leak, data_read,
    # boolean_differential, code_execution}), persisted with the assessment (store's
    # proof_assessment table) and read by report-time CVSS before the result wording.
    # None: the leg recorded none. Report metadata only; no verdict reads it.
    impact_facts: dict | None = field(default=None, hash=False, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.verdict, str) and not isinstance(self.verdict, Verdict):
            object.__setattr__(self, "verdict", Verdict(self.verdict))
        object.__setattr__(self, "counterevidence", tuple(self.counterevidence))
        object.__setattr__(self, "foreign_object_ids", tuple(self.foreign_object_ids))
        if self.proven_by or self.impact_hits or self.impact_trials:
            self._check_assessment()
        if self.verdict in _EXECUTED_VERDICTS and not self.executed:
            raise ValueError(
                f"verdict {self.verdict.value!r} asserts an executed comparison but "
                f"executed=False -- a non-executed leg cannot confirm or controlled-negate")
        if self.verdict == Verdict.CONTROLLED_NEGATIVE and not self.control_artifact_ids:
            raise ValueError(
                "controlled_negative requires control artifact references; a bare "
                "not_confirmed observation is inconclusive")
        if not self.proof_id:
            object.__setattr__(self, "proof_id", uuid.uuid4().hex)
        if not self.created_at:
            object.__setattr__(self, "created_at", time.time())

    def _check_assessment(self) -> None:
        from harness.proof_assessment import PROVEN_BY_VALUES, PROVEN_LAB, PROVEN_LIVE, check_impact
        if self.proven_by and self.proven_by not in PROVEN_BY_VALUES:
            raise ValueError(f"proven_by must be one of {sorted(PROVEN_BY_VALUES)}, "
                             f"got {self.proven_by!r}")
        if self.proven_by in (PROVEN_LIVE, PROVEN_LAB) and not self.executed:
            raise ValueError(f"proven_by {self.proven_by!r} asserts an execution but executed=False")
        check_impact(self.impact_hits, self.impact_trials)

    @property
    def confirmed(self) -> bool:
        return self.verdict.confirms

    @property
    def measured_impact(self) -> str:
        """'3 of 20 payloads returned rows', or '' when nothing was measured."""
        from harness.proof_assessment import measured_impact_text
        return measured_impact_text(self.impact_hits, self.impact_trials, self.impact_unit)

    def assessment(self) -> dict:
        """The assessment fields that are set (to_dict and the store's side table)."""
        out: dict = {}
        if self.counterevidence:
            out["counterevidence"] = list(self.counterevidence)
        if self.confidence_rationale:
            out["confidence_rationale"] = self.confidence_rationale
        if self.impact_trials:
            out.update(impact_hits=self.impact_hits, impact_trials=self.impact_trials,
                       impact_unit=self.impact_unit, measured_impact=self.measured_impact)
        if self.proven_by:
            out["proven_by"] = self.proven_by
        if self.foreign_object_ids:
            out["foreign_object_ids"] = list(self.foreign_object_ids)
        if self.impact_facts is not None:
            out["impact_facts"] = dict(self.impact_facts)
        return out

    @classmethod
    def from_validation_result(cls, *, case: TestCaseRef, validator: str, status: str,
                               confirmed: bool, validator_version: str = "",
                               observed_result: str = "", expected_invariant: str = "",
                               limitation: str = "", blocked: bool = False,
                               executed: bool | None = None, controlled: bool = False,
                               baseline_artifact_id: str = "", attack_artifact_id: str = "",
                               control_artifact_ids: tuple[str, ...] = (),
                               policy_fingerprint: str = "",
                               evidence_source: str = "", control_outcome: str = "",
                               confidence: float | None = None, impact_hits: int = 0,
                               impact_trials: int = 0, impact_unit: str = "",
                               target_url: str = "",
                               foreign_object_ids: tuple[str, ...] = (),
                               impact_facts: dict | None = None) -> "ProofRecord":
        """Build a proof from a validator compatibility result.

        Legacy validators did not report whether the comparison and its controls
        actually executed.  Their bare ``not_confirmed`` therefore remains
        inconclusive.  A controlled negative requires an explicit ``executed=True``
        contract *and* at least one control artifact.  Artifact-free results remain
        readable, but are labelled legacy/unstructured instead of being presented as
        migrated structured proof.

        The assessment fields (counterevidence, confidence_rationale, proven_by)
        are derived here from the same structured inputs plus the validator's
        `control_outcome` / numeric `confidence`, the measured `impact_*` counts
        and the `target_url` the leg sent to (a lab address proves "lab").
        """
        control_artifact_ids = tuple(control_artifact_ids)
        has_artifacts = bool(baseline_artifact_id or attack_artifact_id or control_artifact_ids)
        explicit_execution = executed is True
        controlled_negative = controlled and explicit_execution and bool(control_artifact_ids)
        verdict = Verdict.from_validation(
            status, confirmed, blocked=blocked,
            controlled=controlled_negative, executed=explicit_execution,
        )
        # Confirmed legacy results are retained rather than downgraded merely because
        # the old validator could not emit the new execution/artifact contract.
        record_executed = explicit_execution or (
            not blocked and confirmed and status_confirms(status)
        )
        legacy = not has_artifacts
        if legacy:
            legacy_note = "legacy/unstructured result: no resolvable exchange artifacts were captured"
            limitation = f"{limitation}; {legacy_note}" if limitation else legacy_note
        from harness.proof_assessment import (
            confidence_rationale_of, counterevidence_of, proven_by_of)
        proven_by = proven_by_of(executed=record_executed, evidence_source=evidence_source,
                                 legacy=legacy, target_url=target_url)
        counterevidence = counterevidence_of(
            confirms=verdict.confirms, executed=record_executed, controls=len(control_artifact_ids),
            control_outcome=control_outcome, evidence_source=evidence_source,
            impact_hits=impact_hits, impact_trials=impact_trials)
        rationale = confidence_rationale_of(
            verdict=verdict.value, executed=record_executed, legacy=legacy,
            baseline=bool(baseline_artifact_id), attack=bool(attack_artifact_id),
            controls=len(control_artifact_ids), control_outcome=control_outcome,
            evidence_source=evidence_source, confidence=confidence,
            impact_hits=impact_hits, impact_trials=impact_trials, proven_by=proven_by)
        return cls(proof_id="", case=case, validator=validator, verdict=verdict,
                   validator_version=validator_version, observed_result=observed_result,
                   expected_invariant=expected_invariant, limitation=limitation,
                   baseline_artifact_id=baseline_artifact_id, attack_artifact_id=attack_artifact_id,
                   control_artifact_ids=control_artifact_ids, executed=record_executed,
                   legacy=legacy, policy_fingerprint=policy_fingerprint,
                   evidence_source=evidence_source, counterevidence=counterevidence,
                   confidence_rationale=rationale, impact_hits=impact_hits,
                   impact_trials=impact_trials, impact_unit=impact_unit, proven_by=proven_by,
                   foreign_object_ids=tuple(foreign_object_ids),
                   impact_facts=dict(impact_facts) if isinstance(impact_facts, dict) else None)

    @classmethod
    def legacy_confirmed(cls, *, case: TestCaseRef, validator: str, observed_result: str = "",
                         validator_version: str = "") -> "ProofRecord":
        """Retain a pre-schema confirmation with explicit legacy provenance and no
        fabricated artifacts. Used by the migration so an old confirmed record is
        neither dropped nor dressed up as a structured proof it never had."""
        return cls(proof_id="", case=case, validator=validator, verdict=Verdict.CONFIRMED,
                   validator_version=validator_version, observed_result=observed_result,
                   expected_invariant="", executed=True, legacy=True,
                   limitation="legacy pre-schema confirmation: structured baseline/attack/"
                              "control artifacts were not captured under the proof contract")

    def to_dict(self) -> dict:
        return {"proof_id": self.proof_id, "case": self.case.to_dict(), "validator": self.validator,
                "verdict": self.verdict.value, "validator_version": self.validator_version,
                "baseline_artifact_id": self.baseline_artifact_id,
                "attack_artifact_id": self.attack_artifact_id,
                "control_artifact_ids": list(self.control_artifact_ids),
                "expected_invariant": self.expected_invariant, "observed_result": self.observed_result,
                "limitation": self.limitation, "executed": self.executed, "legacy": self.legacy,
                "created_at": self.created_at, "policy_fingerprint": self.policy_fingerprint,
                **({"evidence_source": self.evidence_source} if self.evidence_source else {}),
                **self.assessment()}

    @classmethod
    def from_dict(cls, d: dict) -> "ProofRecord":
        return cls(proof_id=d.get("proof_id", ""), case=TestCaseRef.from_dict(d.get("case", {}) or {}),
                   validator=d.get("validator", ""), verdict=Verdict(d.get("verdict", "inconclusive")),
                   validator_version=d.get("validator_version", ""),
                   baseline_artifact_id=d.get("baseline_artifact_id", ""),
                   attack_artifact_id=d.get("attack_artifact_id", ""),
                   control_artifact_ids=tuple(d.get("control_artifact_ids", []) or []),
                   expected_invariant=d.get("expected_invariant", ""),
                   observed_result=d.get("observed_result", ""), limitation=d.get("limitation", ""),
                   executed=bool(d.get("executed", False)), legacy=bool(d.get("legacy", False)),
                   created_at=d.get("created_at", 0.0),
                   policy_fingerprint=d.get("policy_fingerprint", "") or "",
                   evidence_source=d.get("evidence_source", "") or "",
                   counterevidence=tuple(d.get("counterevidence", ()) or ()),
                   confidence_rationale=d.get("confidence_rationale", "") or "",
                   impact_hits=int(d.get("impact_hits", 0) or 0),
                   impact_trials=int(d.get("impact_trials", 0) or 0),
                   impact_unit=d.get("impact_unit", "") or "",
                   proven_by=d.get("proven_by", "") or "",
                   foreign_object_ids=tuple(d.get("foreign_object_ids", ()) or ()),
                   impact_facts=impact_facts_of(d))


def impact_facts_of(proof: dict | None) -> dict | None:
    """A proof dict's (to_dict or store shape) structured impact facts; None when the
    leg recorded none or the stored value is not an object."""
    value = (proof or {}).get("impact_facts")
    return dict(value) if isinstance(value, dict) else None


def proven_by_of_dict(proof: dict | None) -> str:
    """How a proof (to_dict/store shape) was proven: its recorded `proven_by`, or,
    for a record written before the field, the same rule applied to what it did
    record (a lab target cannot be told apart then, so an executed one reads "live")."""
    if not proof:
        return ""
    from harness.proof_assessment import proven_by_of
    return proof.get("proven_by") or proven_by_of(
        executed=bool(proof.get("executed")), evidence_source=proof.get("evidence_source", "") or "",
        legacy=bool(proof.get("legacy")))


class ProofLedger:
    """In-memory, append-only collection of proofs grouped by case.

    `best_proof` returns the strongest attempt for a case; a later weaker attempt
    (e.g. a skipped re-run) never erases a stronger earlier one. Rejects a proof
    whose case ref is inconsistent (a forged/unknown case)."""

    def __init__(self) -> None:
        self._by_case: dict[str, list[ProofRecord]] = {}

    def record(self, proof: ProofRecord) -> ProofRecord:
        if not proof.case.consistent:
            raise ValueError(f"proof references an unknown/forged case {proof.case.case_id!r}")
        self._by_case.setdefault(proof.case.case_id, []).append(proof)
        return proof

    def proofs_for(self, case_id: str) -> list[ProofRecord]:
        return list(self._by_case.get(case_id, ()))

    def best_proof(self, case_id: str) -> ProofRecord | None:
        proofs = self._by_case.get(case_id)
        if not proofs:
            return None
        # Strongest verdict wins; ties break to the most recent attempt.
        return max(proofs, key=lambda p: (p.verdict.rank(), p.created_at))

    def all(self) -> list[ProofRecord]:
        return [p for proofs in self._by_case.values() for p in proofs]

    def to_dicts(self) -> list[dict]:
        return [p.to_dict() for p in self.all()]


def absolute_finding_url(url: str, target_origin: str) -> str:
    """A finding URL as an absolute URL. A path-only URL ("/Metrics", as an
    engagement endpoint keys its routes) is resolved against the run's target
    origin (scheme://host:port of `target_origin`); any URL that names a host, and
    anything that is not a path, is returned unchanged. Called once, where a run
    collects its findings, so report-time grouping never guesses a host."""
    from urllib.parse import urlsplit
    url = url or ""
    parts = urlsplit(url)
    if parts.scheme or parts.netloc or not url.startswith("/") or url.startswith("//"):
        return url
    origin = urlsplit(target_origin or "")
    if not (origin.scheme and origin.netloc):
        return url
    return f"{origin.scheme}://{origin.netloc}{url}"


def is_tool_reported(proof: dict | None) -> bool:
    """True for a proof (to_dict/store shape) whose verdict is an external tool's
    detection the harness did not reproduce (ProofRecord.evidence_source)."""
    return bool(proof) and (proof.get("evidence_source") or "") == "tool_reported"


def confirm_finding(finding, proof=None, *, leg: str) -> None:
    """The one writer of a finding's confirmation: sets `confirmed`,
    `confirmed_by_leg` and, from `proof`, `proof_id`/`case_id` together.

    `finding` is a Finding or a finding dict. `proof` is a ProofRecord, its
    to_dict() shape, or a proven finding row carrying proof_id/case_id; a proof
    whose verdict is given and does not confirm is refused. `proof=None` records a
    leg's confirmation whose proof is bound later (the graph loop's legs persist
    it after deciding). Review verdicts and notes stay with the caller."""
    if proof is not None and not isinstance(proof, dict):
        proof = proof.to_dict()
    proof = proof or {}
    verdict = proof.get("verdict")
    if verdict and not Verdict(verdict).confirms:
        raise ValueError(f"proof {proof.get('proof_id', '')!r} has verdict {verdict!r}; "
                         "only a confirming proof confirms a finding")
    updates: dict[str, object] = {"confirmed": True}
    if leg:
        updates["confirmed_by_leg"] = leg
    if proof.get("proof_id"):
        updates["proof_id"] = proof["proof_id"]
        updates["case_id"] = (proof.get("case_id")
                              or (proof.get("case") or {}).get("case_id", "") or "")
    for key, value in updates.items():
        if isinstance(finding, dict):
            finding[key] = value
        else:
            setattr(finding, key, value)
