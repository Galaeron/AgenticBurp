"""orchestrator_chain_stages.py -- the typed inputs and outputs of the engagement stages.

`investigate_engagement` runs six stages (discovery, legs, worklist,
rounds, coverage, finish). They used to share one untyped namespace (`EngagementRun`,
`ns`) that every stage read and wrote. Now each stage takes the outputs it reads as
parameters and returns its own output object:

    args = EngagementArgs(...)                                  # the call, frozen
    disc = discovery(args)                         -> DiscoveryOut
    legs = legs(args, disc)                        -> LegsOut (+ .validators)
    wl   = worklist(args, disc, legs)              -> WorklistOut, or the objective result
    rnds = rounds(args, disc, wl)                  -> RoundsOut
    cov  = coverage(args, disc, legs, wl)          -> CoverageOut
    result = finish(args, disc, legs, wl, rnds, cov) -> dict

A stage writes only its own output. A value a later stage replaces (`workflow_results`,
`chains`, `coverage`, `coverage_checkpoint`, `_final_report`, the resolved
`objective_task` and `discovery_max_endpoints`) is copied into that stage's output at its
start, so each value has one writer per stage and the producer is visible in the code
(`disc.state`, `legs._confirm`, `cov.coverage`). `test_engagement_stage_contracts`
checks that no stage writes a field its own output does not declare.

Objects inside the outputs (the EngagementState, the instrumentation, ledgers) are still
shared and mutated in place by later stages; the contract is about which stage binds which
name, not deep immutability.

Fields keep the old local names (leading underscores included) so the stage bodies moved
mechanically. A field a stage never set raises UnboundLocalError on read, exactly as the
local did in the original single function: `except NameError` guards depend on it
(`feature_caps` is set only when the feature crawl runs).
"""
from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any, Callable

# A field no stage has set yet. Reading one raises UnboundLocalError (a NameError).
UNSET: Any = type("Unset", (), {"__repr__": lambda self: "UNSET"})()


class _StageOutput:
    """Base for the stage outputs: reading an unset field raises UnboundLocalError."""

    def __getattribute__(self, name):
        value = object.__getattribute__(self, name)
        if value is UNSET:
            raise UnboundLocalError(
                f"cannot access local variable {name!r} where it is not associated with a value")
        return value

    def __setattr__(self, name, value):
        if name not in _declared(type(self)):
            raise AttributeError(f"{type(self).__name__} declares no field {name!r}")
        object.__setattr__(self, name, value)


def _declared(cls) -> frozenset:
    cached = cls.__dict__.get("_field_names")
    if cached is None:
        cached = frozenset(f.name for f in fields(cls))
        type.__setattr__(cls, "_field_names", cached)
    return cached


def carry(source: _StageOutput, name: str) -> Any:
    """The raw value of `name` on an earlier stage's output (UNSET included), for a stage
    that takes the value over and may replace it."""
    return object.__getattribute__(source, name)


@dataclass(frozen=True)
class EngagementArgs:
    """The arguments of one investigate_engagement call. Never written by a stage."""
    base_url: str
    roles: list
    max_nodes: int = 8
    step_budget: int = 16
    discovery_max_probes: int = 6000
    discovery_max_endpoints: int | None = None
    discovery_max_pages: int = 40
    active_discovery: bool = True
    max_chain_rounds: int = 1
    run_context: Any = None
    stop_on_confirm: bool = False
    objective_class: str | None = None
    objective_task: Any = None
    objective_provider: Any = None
    seed_exchanges: Any = None
    coverage_checkpoint: Any = None
    protected_paths: Any = None
    owners: Any = None
    review_jobs: Any = None     # the engagement's review jobs, reaped at its end
    identity_lease: Any = None  # identity_headers.Lease owning its registered roles


@dataclass(eq=False, repr=False)
class DiscoveryOut(_StageOutput):
    """Setup and discovery: clocks, instrumentation, journal, the discovered state and its
    capture, the retry/final-pass/recrawl configuration and ledgers, review seeds."""
    state: Any = UNSET                         # engagement.EngagementState
    rc: Any = UNSET                            # role_crawl result: endpoints, captured, errors
    feature_caps: list = UNSET                 # set only when the feature crawl ran
    hidden_inputs: Any = UNSET                 # hidden_inputs' report; None when it is off
    source: Any = UNSET                        # source_stage.SourceRun; None without engagement.source
    workflow_results: list = UNSET
    objective_task: Any = UNSET                # args.objective_task, else the run's
    discovery_max_endpoints: int | None = UNSET  # resolved from config when the call gave None
    _errors: list = UNSET
    _instr: Any = UNSET                        # instrumentation.RunInstrumentation
    _exec_registry: Any = UNSET
    _queue: Any = UNSET                        # the run's work queue (harness/run_queue.py)
    _run_budget: Any = UNSET
    _budget_left: Callable = UNSET
    _investigation_deadline: float | None = UNSET
    _coverage_hold: Any = UNSET
    _per_principal: bool = UNSET
    _max_precondition_legs: int = UNSET
    _truncated_before: Any = UNSET
    _journal: Any = UNSET
    _journal_phase: Callable = UNSET
    _journal_put: Callable = UNSET
    _journal_read: Callable = UNSET
    _resuming: bool = UNSET
    _resumed_units: dict = UNSET
    _retry_cfg: dict = UNSET
    _retry_ledger: Any = UNSET
    _retry_report: Any = UNSET
    _final_cfg: dict = UNSET
    _final_ledger: Any = UNSET
    _final_report: Any = UNSET
    _recrawl_cfg: dict = UNSET
    _worklist_kwargs: dict = UNSET
    _knowledge: Any = UNSET     # run_knowledge.RunKnowledge, None while it is off
    _review_kwargs: dict = UNSET
    _review_stats: dict = UNSET
    _review_summary: Any = UNSET
    _reviewed_captures: Any = UNSET
    _iterative_guard: Any = UNSET              # late_hours.IterativeGuard, or None
    _guardrail_preflight: dict | None = UNSET  # what the configuration keeps from running


@dataclass(eq=False, repr=False)
class EngagementValidators(_StageOutput):
    """Every engagement leg, built by the validator factory and bound to the run."""
    _xval: Any = UNSET
    _idor_read: Any = UNSET
    _bxss: Any = UNSET
    _jwt: Any = UNSET
    _ssrf: Any = UNSET
    _xxe: Any = UNSET
    _cmdi: Any = UNSET
    _ssti: Any = UNSET
    _path: Any = UNSET
    _redir: Any = UNSET
    _seq: Any = UNSET
    _deser: Any = UNSET
    _auth: Any = UNSET
    _ct: Any = UNSET
    _wi_cfg: Any = UNSET
    _wi: Any = UNSET
    _sxss: Any = UNSET
    _rate: Any = UNSET
    _reset: Any = UNSET
    _domxss: Any = UNSET
    _toctou: Any = UNSET
    _csrf: Any = UNSET
    _nosql: Any = UNSET
    _race: Any = UNSET
    _sqlmap: Any = UNSET
    _inband: Any = UNSET
    _abypass: Any = UNSET
    _graphql: Any = UNSET
    _query_matrix: Any = UNSET                 # the record-set matrix; None when it is off
    _xid_held: bool = UNSET                    # cross_identity.auto_arm false, enabled not true


@dataclass(eq=False, repr=False)
class LegsOut(_StageOutput):
    """Header audit and the confirmation legs, with the closures later stages drive."""
    validators: EngagementValidators = UNSET
    ownership: Any = UNSET
    workflow_results: list = UNSET             # discovery's, replaced by declared workflows
    platform_packs: Any = UNSET                # its report; None when it is off
    public_backends: Any = UNSET               # its report; None when it is off
    engagement_extras: Any = UNSET             # {check: report}, and their findings; None when all are off
    outside_tools: Any = UNSET                 # the tools' reports; None when they are off
    source: Any = UNSET                        # the map's report and its leads; None without engagement.source
    _all_captured: list = UNSET
    _as_finding: Callable = UNSET
    _bind_stored: Callable = UNSET
    _cached_validate: Callable = UNSET
    _confirm: Callable = UNSET
    _confirm_leg: Callable = UNSET
    _precondition: Callable = UNSET
    _probe: Callable = UNSET


@dataclass(eq=False, repr=False)
class WorklistOut(_StageOutput):
    """Business context, experiments, the worklist sweep and the capture review."""
    outcomes: list = UNSET
    all_findings: list = UNSET
    worklist_summary: Any = UNSET
    _asm: Any = UNSET
    _experiments: Any = UNSET
    _idle_review: Any = UNSET
    _investigate: Callable = UNSET
    _overlap: Any = UNSET
    _recrawl_report: Any = UNSET
    _resume_report: Any = UNSET
    _review_deadline: float | None = UNSET
    _responses: dict = UNSET
    _responses_from: Callable = UNSET


@dataclass(eq=False, repr=False)
class RoundsOut(_StageOutput):
    """Chain rounds and second-order auto-confirmation."""
    chains: list = UNSET
    rounds: list = UNSET


@dataclass(eq=False, repr=False)
class CoverageOut(_StageOutput):
    """The coverage drive."""
    coverage: Any = UNSET
    coverage_checkpoint: Any = UNSET           # args', else the journal's stored checkpoint
    investigated_keys: set = UNSET
    _coverage_deadline: float | None = UNSET
    _coverage_rollover: Any = UNSET
    _coverage_trackers: Any = UNSET
    _drive_hooks: Any = UNSET
    _held_pass: Any = UNSET
    _prerequisite_blocks: Any = UNSET
    _requests_before_coverage: int | None = UNSET
    _run_leg_core: Callable = UNSET


@dataclass(eq=False, repr=False)
class FinishOut(_StageOutput):
    """The finish stage's own bindings: the values it replaces before assembling the result."""
    chains: list = UNSET
    coverage: Any = UNSET
    _final_report: Any = UNSET
