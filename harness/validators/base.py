from __future__ import annotations
import hashlib
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from harness.models import Finding, HttpExchange, TestPlan
from harness.categories import canonicalize, distinctive_token
from harness.evidence import status_confirms

# ValidationResult.evidence_source / ProofRecord.evidence_source: an external tool's
# detection that the harness did not reproduce with its own exchanges.
TOOL_REPORTED = "tool_reported"

# ValidationResult.impact_unit of a concurrent burst: clean successes of the copies fired.
IMPACT_CONCURRENT_CLEAN = "concurrent copies returned a clean success"

_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def capped_severity(severity: str, cap: str) -> str:
    """`severity` lowered to `cap` when it is more severe; otherwise unchanged
    (also when either is not a known severity name)."""
    sev, top = (severity or "").lower(), (cap or "").lower()
    if sev not in _SEVERITY_ORDER or top not in _SEVERITY_ORDER:
        return severity
    return top if _SEVERITY_ORDER.index(sev) > _SEVERITY_ORDER.index(top) else severity


@dataclass
class ValidationResult:
    validator: str
    status: str  # confirmed | not_confirmed | skipped | error
    finding_class: str
    confidence: float = 0.0
    # Derived from `status` (evidence.status_confirms), never set on its own (batch
    # H): not a constructor argument, and assigning it is refused unless it agrees.
    confirmed: bool = field(init=False, default=False)
    summary: str = ""
    evidence: str = ""
    raw_output: str = ""
    command: list[str] = field(default_factory=list)
    # harness/control_outcome.py: what the leg's control said about a
    # not_confirmed. ONLY "control_held" (the attack reached the case and the
    # defence was observed working against a reference the leg also observed)
    # is a controlled negative the confirmation gate may count as a refutation.
    # "control_failed", "not_run", the reason markers and the default "" (the
    # validator did not say) all leave the finding unverified. Trailing +
    # defaulted so existing positional/keyword construction stays valid.
    control_outcome: str = ""
    # Operator guidance when a check cannot confirm automatically but the
    # shape stays worth a human look (e.g. CSRF). Never confirmation authority.
    manual_verification: str = ""
    # Ticket 6: the run-transport exchanges this verdict rests on. The
    # orchestrator copies them onto the case's ProofRecord; strict accounting
    # counts a vulnerability only when all three roles name distinct, case-bound,
    # successfully executed exchanges with intact evidence blobs. Empty on a
    # legacy result (its proof stays a candidate).
    baseline_artifact_id: str = ""
    attack_artifact_id: str = ""
    control_artifact_ids: tuple[str, ...] = ()
    # Ticket 2B: the injection points a tool reported (sqlmap), one dict per
    # (parameter, type): {"place", "parameter", "type", "title", "payload"}, where
    # place is the harness's parameter location (query, body_form, body_json, path,
    # cookie, header). Empty for every other validator.
    injection_points: tuple[dict, ...] = ()
    # E2: sha256 of the normalized response-header policy a header check decided from
    # (header_fingerprint below), so findings of one host-wide policy group as one
    # issue. "" when the validator is not a header check or saw no response.
    header_fingerprint: str = ""
    # Why this attempt did not reach a decision, in the validator's own words (e.g.
    # sqlmap's verdict lines). Copied onto the ProofRecord's `limitation` by
    # proof_limitation_of; "" lets the summary stand in.
    limitation: str = ""
    # The severity a coverage-driven confirmation is ingested at, for a validator
    # whose verdict is a hardening fact (a missing header, a disclosed stack
    # trace). "" keeps the coverage path's default.
    severity: str = ""
    # VG-7 (owner decision 2026-12-08): the most severe a finding confirmed by this
    # result may be; "" = no cap. A callback-only SSRF or XXE proof sets "medium".
    severity_cap: str = ""
    # Per-parameter dispatch: the (parameter_location, parameter_name) inputs this
    # leg restricted its sends to, in the coverage case vocabulary (query,
    # body_form, body_json). The case driver binds a verdict to a parameter case
    # only when this names exactly that input; empty means the leg did not say.
    tested_parameters: tuple[tuple[str, str], ...] = ()
    # Where the verdict's evidence comes from, when it is not the harness's own
    # exchanges: TOOL_REPORTED is an external tool's detection the harness did not
    # reproduce (sqlmap's unreproduced injection). Copied onto the ProofRecord;
    # accounting never counts such a proof as confirmed or proof-bound. "" = the
    # validator's own observation.
    evidence_source: str = ""
    # An incomplete result whose cause may clear by itself (the identity's session
    # expired mid-scan, the route was paused after 5xx answers). The execution
    # registry keeps a retry for it however many requests the attempt was answered.
    transient_stop: bool = False
    # The classes THIS result proves, for a leg routed by exchange shape or
    # evidence rather than by the finding's class (the exposure oracle, the
    # .well-known probe). The dispatcher binds a confirmation to the finding only
    # when the validator claims the finding's class (Validator.claims_class) or the
    # finding's issue class is one of these; otherwise the proof is filed as a
    # finding of the first class named here. Empty: the validator's own classes.
    mechanism_classes: tuple[str, ...] = ()
    # An observation ("not a vulnerability", severity info) never
    # confirms a vulnerability-class finding, whatever routed it.
    observation: bool = False
    # BN-1: the proof is about something other than the request under test (a secret
    # inside the caller's own session token), so every endpoint would show it. It is
    # never a routed finding's proof, whatever its class: only a finding of its own.
    own_subject: bool = False
    # The measured impact with its denominator, counted by the leg from its own
    # sends ("3 of 20 payloads returned rows": hits 3, trials 20, unit "payloads
    # returned rows"). Trials 0 means not measured. Copied onto the ProofRecord.
    impact_hits: int = 0
    impact_trials: int = 0
    impact_unit: str = ""
    # The objects owned by another identity this leg read or wrote for the finding
    # (run_changes.FindingObjects; at most FOREIGN_OBJECT_CAP per finding). Copied
    # onto the ProofRecord.
    foreign_object_ids: tuple[str, ...] = ()
    # A `skipped` result a guardrail held back (a setting that is off, a ceiling, a
    # policy) carries Guardrail.to_dict() here (harness/guardrails.py), so the
    # ledger reports it as "not tested because of a guardrail", never a negative.
    # None: not a guardrail refusal (or the leg did not say). Build with guardrails.skip.
    guardrail: dict | None = None
    # Owner answer 2026-12-02 (q42): the impact this verdict proved, as structured facts
    # severity calibration reads before the summary wording (cvss_profiles.proof_facts).
    # Keys, all optional: records (int, other-owner records read), field_classes (list
    # of str, sensitive field classes exposed), token_leak, data_read,
    # boolean_differential, code_execution (bool). None: the leg recorded none, so the
    # wording decides. Copied onto the ProofRecord. Report metadata only: no verdict,
    # gate or budget reads it.
    impact_facts: dict | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "confirmed", status_confirms(self.status))

    def __setattr__(self, name, value) -> None:
        if name == "confirmed" and "confirmed" in self.__dict__:
            if bool(value) != status_confirms(self.status):
                raise AttributeError(
                    "ValidationResult.confirmed is derived from status; use "
                    "unconfirmed_copy() or dataclasses.replace(status=...)")
            return
        object.__setattr__(self, name, value)
        if name == "status" and "confirmed" in self.__dict__:
            object.__setattr__(self, "confirmed", status_confirms(value))

    def unconfirmed_copy(self) -> "ValidationResult":
        """A shallow copy that confirms nothing: a confirmed status becomes
        "inconclusive" (the copy is not this case's proof), any other status stays."""
        import copy as _copy
        dup = _copy.copy(self)
        if dup.confirmed:
            dup.status = "inconclusive"
        return dup

    def with_artifacts(self, *, baseline=None, attack=None, controls=()) -> "ValidationResult":
        """Name the sends behind this verdict; each is an ExecutionOutcome, a
        run-transport httpx.Response, an artifact id, or None. Returns self."""
        self.baseline_artifact_id = artifact_id_of(baseline)
        self.attack_artifact_id = artifact_id_of(attack)
        self.control_artifact_ids = tuple(i for i in map(artifact_id_of, controls) if i)
        return self


def artifact_id_of(sent) -> str:
    """The run's exchange artifact id behind one send: an ExecutionOutcome, an
    httpx.Response built by the run transport (GatedAsyncClient), a SentAnswer,
    or an id.
    "" for a send that never went through a run (plain client, Burp, fakes), and
    for an outcome that was refused or errored: nothing was sent and answered."""
    if sent is None:
        return ""
    if isinstance(sent, str):
        return sent
    if not getattr(sent, "ok", True):
        return ""
    artifact_id = getattr(sent, "artifact_id", None)
    if isinstance(artifact_id, str):
        return artifact_id
    extensions = getattr(sent, "extensions", None)
    if isinstance(extensions, dict):
        return extensions.get("harness_artifact_id", "") or ""
    return ""


class SentAnswer(tuple):
    """A probe seam's plain tuple answer (e.g. (status, body)) that also carries
    the run's exchange artifact id. Unpacks exactly like the tuple, so a test
    stub returning a bare tuple keeps working (its artifact id is just "")."""
    artifact_id = ""

    def __new__(cls, values, artifact_id: str = ""):
        answer = super().__new__(cls, values)
        answer.artifact_id = artifact_id or ""
        return answer


def proof_artifact_kwargs(result, target_url: str = "") -> dict:
    """ProofRecord.from_validation_result keyword arguments for the exchanges a
    result names. Only a reached verdict (confirmed / not_confirmed) that names
    at least one exchange declares executed=True; anything else stays legacy.

    Also carries the structured inputs of the proof's assessment: the control
    outcome, numeric confidence, measured impact counts, the ids of the objects
    owned by another identity it touched, and the URL the leg sent to
    (`target_url`; a lab address makes the proof "proven lab")."""
    if (getattr(result, "status", "") or "").lower() not in ("confirmed", "not_confirmed"):
        return {}
    return {**_artifact_kwargs(result), **_assessment_kwargs(result, target_url)}


def _assessment_kwargs(result, target_url: str) -> dict:
    out: dict = {}
    control = getattr(result, "control_outcome", "") or ""
    if control:
        out["control_outcome"] = control
    confidence = getattr(result, "confidence", None)
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool) and confidence > 0:
        out["confidence"] = float(confidence)
    trials = getattr(result, "impact_trials", 0) or 0
    if isinstance(trials, int) and trials > 0:
        out.update(impact_hits=int(getattr(result, "impact_hits", 0) or 0), impact_trials=trials,
                   impact_unit=getattr(result, "impact_unit", "") or "")
    foreign = tuple(getattr(result, "foreign_object_ids", ()) or ())
    if foreign:
        out["foreign_object_ids"] = foreign
    facts = getattr(result, "impact_facts", None)
    if isinstance(facts, dict):
        out["impact_facts"] = dict(facts)
    if target_url:
        out["target_url"] = target_url
    return out


def _artifact_kwargs(result) -> dict:
    # A tool-reported verdict names no exchanges of its own; its marker still
    # travels so the proof is accounted as tool-reported, not as a bare legacy one.
    source = getattr(result, "evidence_source", "") or ""
    baseline = getattr(result, "baseline_artifact_id", "") or ""
    attack = getattr(result, "attack_artifact_id", "") or ""
    controls = tuple(getattr(result, "control_artifact_ids", ()) or ())
    if not (baseline or attack or controls):
        return {"evidence_source": source} if source else {}
    kwargs = {"executed": True, "baseline_artifact_id": baseline,
              "attack_artifact_id": attack, "control_artifact_ids": controls}
    # The policy the verdict was decided under travels on the proof itself.
    policy = getattr(result, "header_fingerprint", "") or ""
    if policy:
        kwargs["policy_fingerprint"] = policy
    if source:
        kwargs["evidence_source"] = source
    return kwargs


# The one limitation a CONFIRMED result carries onto its proof -- its baseline
# and control sends are behind validators.structured_proof_controls (default off),
# so it names only its attack exchange and stays a candidate.
PROOF_CONTROLS_OFF = ("proof controls are off (validators.structured_proof_controls): no baseline or "
                      "control exchange was sent, so this proof stays a candidate")


def proof_limitation_of(result, limit: int = 500) -> str:
    """ProofRecord.limitation for a result that is not a confirmation: the
    validator's own `limitation`, else its summary, else its evidence's first line,
    with the status and any control outcome. Before this every inconclusive proof
    of the 8h juice-shop run carried only the generic legacy note, and the real
    reason was left in the VALIDATION_DECISION ledger."""
    status = (getattr(result, "status", "") or "").lower()
    if getattr(result, "confirmed", False) or status == "confirmed":
        return PROOF_CONTROLS_OFF if getattr(result, "limitation", "") == PROOF_CONTROLS_OFF else ""
    reason = (getattr(result, "limitation", "") or getattr(result, "summary", "") or
              next(iter((getattr(result, "evidence", "") or "").strip().splitlines()), "") or
              "the validator gave no reason")
    control = getattr(result, "control_outcome", "") or ""
    head = f"{status or 'unknown'}" + (f" [{control}]" if control else "")
    return f"{head}: {' '.join(str(reason).split())}"[:limit]


def header_fingerprint(*values: str | None) -> str:
    """sha256 of the normalized values of the response headers a policy is made of;
    None is a header that was absent. Case and whitespace are folded and a CSP nonce
    (new on every response) is dropped, so one policy has one fingerprint however
    often it is fetched."""
    parts = ["-" if v is None else re.sub(r"'nonce-[^']*'", "'nonce-'", " ".join(str(v).split()).lower())
             for v in values]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", errors="replace")).hexdigest()


def observed_result_of(result, limit: int = 500) -> str:
    """ProofRecord.observed_result for a result: its summary (else evidence), and
    for a tool that reported injection points the "<location>:<parameter> <type>"
    list, so a proof names what was tested even when the summary is long."""
    base = getattr(result, "summary", "") or getattr(result, "evidence", "") or ""
    points = getattr(result, "injection_points", ()) or ()
    if not points:
        return base[:limit]
    listed = "; ".join(f"{p.get('place', '')}:{p.get('parameter', '')} {p.get('type', '')}".strip()
                       for p in points)[:limit // 2]
    tail = f" [injection points: {listed}]"
    return base[:max(0, limit - len(tail))] + tail


NO_RUN_SKIP = "skipped: no run"


def no_run_result(validator, finding) -> ValidationResult:
    """The result of an active leg asked to validate with no run: nothing sent."""
    return ValidationResult(
        validator=getattr(validator, "name", "") or type(validator).__name__,
        status="skipped", finding_class=getattr(finding, "vulnerability_class", "") or "",
        summary=f"{NO_RUN_SKIP}: an active leg sends only through a run's transport "
                "(bind one with the validator factory or enter a RunContext)",
        control_outcome="not_run")


def class_key(label: str | None) -> str:
    """The key a free-text class label is matched under: stripped, lowercased,
    spaces and hyphens turned into underscores ("Stack Trace" -> "stack_trace"),
    the form validators declare in finding_classes."""
    return (label or "").strip().lower().replace(" ", "_").replace("-", "_")


class Validator(ABC):
    name: str = "base"
    finding_classes: set[str] = set()
    # Set by a leg with several checks whose confirmed results name the one that proved it.
    results_name_mechanism: bool = False
    active: bool = False
    # Batch 04: bump when the oracle or executor changes what a verdict means; a
    # result from another version is never reused.
    mechanism_version: str = "1"
    # VG-2: what this validator may do to the target (harness/validators/effects.py).
    # Every concrete validator overrides it; harness/test_validator_effects.py checks it.
    effects: frozenset[str] = frozenset()
    # VG-9 (owner decision 2026-12-08): resend a GET/HEAD/OPTIONS once after a
    # 429/503 park. Read-only checks only; test_validator_effects enforces it.
    resend_after_park: bool = False
    _bound_run = None
    # What the registry reads from the class, never from its name.
    # polling_excluded: the leg mutates a parameter or body (injection) or replays a
    # state-changing request (CSRF), so an Engine.IO long-poll (framing, not input)
    # is no target (volatile_params.is_polling_transport; planner's
    # POLLING_EXCLUDED_CAPABILITIES is the planning-side list).
    polling_excluded: bool = False
    # header_audit: run on every captured exchange by the universal header audit.
    header_audit: bool = False
    # takes_ownership: the leg consults the declared-ownership ledger before it
    # confirms (ValidatorRegistry.set_ownership injects it).
    takes_ownership: bool = False
    # unbound_checks: catalog check id -> why this class has no exact procedure for it.
    unbound_checks: dict[str, str] = {}

    @classmethod
    def check_precondition(cls, q):
        """Readiness before availability (the capture may be None): a Refusal or None.
        See validators/readiness.py."""
        reason = cls.unbound_checks.get(q.check_id)
        if reason:
            from .readiness import Refusal
            return Refusal("unsupported", "check_adapter_missing", reason)
        return None

    @classmethod
    def readiness(cls, q):
        """The class's shape and permission gates for a catalog check on a capture:
        a readiness.Refusal, a readiness.Ready, or None (no objection). Performs no
        I/O; may set q.mechanism / q.finding_class."""
        return None

    @property
    def run_context(self):
        """The run this validator sends under: the one bound to it (the validator
        factory, ValidatorRegistry.bind_run_context, or a caller's assignment), else
        None. An entered run never binds a validator implicitly."""
        return self._bound_run

    @run_context.setter
    def run_context(self, value) -> None:
        self._bound_run = value

    def __init_subclass__(cls, **kwargs):
        """An active leg sends only through its run's transport.
        Each subclass's own validate() is wrapped so that an active validator with
        no run (none bound, none entered) returns NO_RUN_SKIP and sends nothing --
        there is no plain-client path to fall back to."""
        super().__init_subclass__(**kwargs)
        validate = cls.__dict__.get("validate")
        if validate is None or getattr(validate, "_requires_run", False) \
                or getattr(validate, "__isabstractmethod__", False):
            return
        import functools

        @functools.wraps(validate)
        async def validate_under_run(self, finding, exchange, *args, **kw):
            if getattr(self, "active", False) and self.run_context is None:
                return no_run_result(self, finding)
            return await validate(self, finding, exchange, *args, **kw)
        validate_under_run._requires_run = True
        cls.validate = validate_under_run

    def plan(self, finding: Finding, exchange: HttpExchange) -> TestPlan | None:
        """Return a declarative plan when this capability can be executed by Burp."""
        return None

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        # The model writes free text ("Stack Trace", "SQL Injection") while
        # validators declare underscore keys: try the lowercased raw label and its
        # class_key() form, each matched raw, canonically and by embedded token.
        raw = finding.vulnerability_class.lower()
        return any(self._applies_label(label) for label in dict.fromkeys((raw, class_key(raw))))

    def _applies_label(self, raw: str) -> bool:
        # The raw lowercase string matches too, so a validator whose
        # finding_classes set happens to contain a phrase not yet in
        # categories.py's synonym table (e.g. "sql injection" itself) still works.
        category = canonicalize(raw)
        fcs = self.finding_classes
        if raw in fcs or (category is not None and category in fcs):
            return True
        # Declared classes are keyed the same way, so a validator declaring a
        # spaced or hyphenated phrase ("client-side cross-site scripting") matches
        # the underscore, spaced and hyphenated label forms alike.
        if class_key(raw) in {class_key(fc) for fc in fcs}:
            return True
        # Synonym/canonical spelling mismatch: a validator may declare a SYNONYM
        # in finding_classes (e.g. verbose_error lists "information_disclosure")
        # while the agent writes the CANONICAL class ("info_disclosure"), or
        # vice-versa. Compare on canonical identity so the two spellings of the
        # same class never silently fail to route.
        canon_fcs = {canonicalize(fc) or fc for fc in fcs}
        if category is not None and category in canon_fcs:
            return True
        # Embedded-title token: the model often writes a specific finding TITLE
        # that embeds an unambiguous class token ("Missing CSRF Token", "JWT None
        # Algorithm") which canonicalize() deliberately leaves unmapped. Route on
        # that token only when it maps to one of THIS validator's own classes --
        # never a global guess.
        if category is None:
            tok = distinctive_token(raw)
            if tok is not None and tok in canon_fcs:
                return True
        return False

    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        """Whether a confirmation from this validator can be the finding's
        own class's proof -- decided by the finding's class only, never by the
        exchange's shape or evidence. Defaults to applies(): a validator that
        routes by class alone claims exactly what it routes. A validator whose
        applies() also routes by path, parameters or response evidence overrides
        this with its class test; its proof for another class is filed as its own
        finding (see proves_finding_class)."""
        return self.applies(finding, exchange)

    @abstractmethod
    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        raise NotImplementedError


# Classes an observation may stand for -- reconnaissance, not a flaw.
_OBSERVATION_CLASSES = frozenset({"recon"})


def is_observation(result) -> bool:
    """An informational result that says it is not a vulnerability."""
    if getattr(result, "observation", False):
        return True
    return ((getattr(result, "severity", "") or "").lower() == "info"
            and "not a vulnerability" in (getattr(result, "summary", "") or "").lower())


def _validator_classes(validator) -> list[str]:
    fcs = sorted(getattr(validator, "finding_classes", ()) or ())
    canon = [c for c in (canonicalize(fc) for fc in fcs) if c]
    return canon or fcs


def mechanism_class_of(validator, result) -> str:
    """The class a result proves when it does not prove the routed finding's:
    the result's own mechanism, else the validator's declared primary class
    (`mechanism_class`), else its first canonical class."""
    named = [c for c in (getattr(result, "mechanism_classes", ()) or ()) if c]
    if named:
        return named[0]
    primary = getattr(validator, "mechanism_class", "")
    if isinstance(primary, str) and primary:
        return primary
    own = _validator_classes(validator)
    return own[0] if own else (getattr(validator, "name", "") or getattr(result, "validator", ""))


def answers_for_own_class(validator, finding) -> bool:
    """Whether a result for `finding`, reached through the producing agent's label, is
    judged against the finding's own class: its label is a class this taxonomy knows, and the
    validator says which classes it proves. A label that is free text, or a stub without
    claims_class, leaves the routing as the only class there is."""
    from harness.categories import finding_class, is_known_class
    from harness.mechanism_labels import mechanism_of
    label = finding.vulnerability_class or ""
    return getattr(validator, "claims_class", None) is not None and (
        is_known_class(finding_class(label)) or bool(mechanism_of(label)))


def _declares_mechanism(validator, result, mechanism: str) -> bool | None:
    """Whether the validator (or this result) names `mechanism` itself; None when the
    validator declares no labels, so only its own test can say."""
    own = set(getattr(result, "mechanism_classes", ()) or ())
    if own and getattr(validator, "results_name_mechanism", False):
        return mechanism in {class_key(n) for n in own}   # one leg, several checks: which one proved it
    named = set(getattr(validator, "finding_classes", ()) or ())
    if not named:
        return None
    named |= set(getattr(result, "mechanism_classes", ()) or ())
    named |= set(getattr(getattr(validator, "engagement_labels", None), "phrases", ()) or ())
    return mechanism in {class_key(n) for n in named}


def proves_finding_class(validator, result, finding, exchange=None) -> bool:
    """A confirmed result is the finding's proof only when the validator's
    mechanism is the finding's class -- the validator claims that class
    (claims_class), or the result names it among the classes it proves. An
    observation never stands for a vulnerability class (b). A validator without
    claims_class (a duck-typed stub) keeps the applies() routing as its claim.
    Classes are read by categories.finding_class, as proof binding reads them; a label
    that names one mechanism (mechanism_labels) needs a validator that declares it.
    A proof with a subject of its own (`own_subject`) is no routed finding's proof."""
    if getattr(result, "own_subject", False):
        return False
    from harness.categories import finding_class
    from harness.mechanism_labels import mechanism_of
    label = finding.vulnerability_class or ""
    cls = finding_class(label)
    claims = getattr(validator, "claims_class", None)
    if claims is not None:
        bound = bool(claims(finding, exchange))
    else:
        applies = getattr(validator, "applies", None)
        bound = applies is None or bool(applies(finding, exchange))
    mechanism = mechanism_of(label)
    if mechanism and (declared := _declares_mechanism(validator, result, mechanism)) is not None:
        return declared   # a class in common is not enough: the label names one mechanism
    if not bound:
        bound = cls in {finding_class(m) for m in (getattr(result, "mechanism_classes", ()) or ()) if m}
    if bound and is_observation(result):
        from harness.categories import CANONICAL_CATEGORIES
        if cls in CANONICAL_CATEGORIES and cls not in _OBSERVATION_CLASSES:
            return False
    return bound


def binds_routed_class(validator, result, finding, exchange=None, *,
                       routed_class: str = "", catalog_bound: bool = False) -> bool:
    """The proof-class gate for the dispatchers that pick a leg by check or
    by label substring rather than by applies(): the engagement graph's _confirm,
    its shape-precondition legs and its coverage drive (all through
    orchestrator_chain._ConfirmationCache). A confirmed result counts for `finding`
    when it proves the finding's class (proves_finding_class), and otherwise only
    when nothing says it proved another class.

    Readings beyond PASS1, which reaches a validator only through applies():
    - A label this taxonomy cannot read (categories.is_known_class) names no class
      the proof could be against, so the dispatcher's routing stands.
    - An observation never stands for a vulnerability class (as in PASS1).
    - `catalog_bound`: the check catalog chose this validator for the check's class
      (coverage drive), so only the result's own contradiction refuses.
    - A result naming mechanism_classes proved those classes and no other.
    - `routed_class`: the branch's own class; the dispatcher already matched the
      finding to this leg, so the leg stands for it unless the validator's
      class-only claims_class (or its declared finding_classes, for a validator
      whose claims_class is the shape-dependent default) excludes the class."""
    if not getattr(result, "confirmed", False):
        return True
    if getattr(result, "own_subject", False):
        return False
    from harness.categories import CANONICAL_CATEGORIES, finding_class, is_known_class
    from harness.mechanism_labels import mechanism_of
    cls = finding_class(getattr(finding, "vulnerability_class", "") or "")
    mechanism = mechanism_of(getattr(finding, "vulnerability_class", ""))
    if not is_known_class(cls) and not mechanism:
        return True
    if proves_finding_class(validator, result, finding, exchange):
        return True
    if is_observation(result) and cls in CANONICAL_CATEGORIES and cls not in _OBSERVATION_CLASSES:
        return False
    if catalog_bound:
        return True
    if mechanism:
        return False
    named = {finding_class(m) for m in (getattr(result, "mechanism_classes", ()) or ()) if m}
    if named:
        return False   # the result says which classes it proved; this is not one
    if not isinstance(validator, Validator):
        return False   # a duck-typed stub has no claim to stand on
    if type(validator).claims_class is not Validator.claims_class:
        return False   # a class-only claims_class already said no
    declared = {finding_class(fc) for fc in (getattr(validator, "finding_classes", ()) or ())}
    if routed_class and finding_class(routed_class) == cls:
        return not declared or cls in declared
    return cls in declared
