"""Task/run-local usage views with one unchanged aggregate admission budget."""
from copy import copy

from harness.effort import EffortBudget


class RunEffortBudget:
    """A distinct receipt ledger; all admission and UI settings stay aggregate.

    Recording once in each ledger is intentional: the parent is the cumulative
    operator budget, while this view owns only this run's provider receipts.
    """
    def __init__(self, parent):
        self.parent = parent
        self.local = EffortBudget(parent.mode)
        self.run_id = ''
        # The run this budget meters (set by bind): its model calls go through the
        # run's own circuit breaker and fail-open counters (passive_inference,
        # coordinator), named explicitly instead of read from ambient state.
        self.run = None

    @property
    def ledger(self):
        return self.local.ledger

    @property
    def spent(self):
        return self.local.spent

    @property
    def remaining(self):
        return self.parent.remaining

    @property
    def _reserved(self):
        return self.local._reserved

    def __getattr__(self, name):
        return getattr(self.parent, name)

    def allow(self):
        return self.parent.allow()

    def reserve(self, estimated_tokens):
        allowed, reason = self.parent.reserve(estimated_tokens)
        if allowed:
            self.local.reserve(estimated_tokens)
        return allowed, reason

    def commit(self, kind, model, prompt_tokens, completion_tokens, reserved=0, **meta):
        meta['run_id'] = self.run_id
        self.parent.commit(kind, model, prompt_tokens, completion_tokens, reserved=reserved, **meta)
        return self.local.commit(kind, model, prompt_tokens, completion_tokens, reserved=reserved, **meta)

    def record(self, kind, model, prompt_tokens, completion_tokens, **meta):
        meta['run_id'] = self.run_id
        self.parent.record(kind, model, prompt_tokens, completion_tokens, **meta)
        return self.local.record(kind, model, prompt_tokens, completion_tokens, **meta)

    def release(self, reserved):
        self.parent.release(reserved)
        self.local.release(reserved)

    def accounting(self):
        return {**self.local.accounting(), 'remaining_admission_tokens': self.parent.remaining}


class InferenceView:
    def __init__(self, owner):
        self.budget = RunEffortBudget(owner._aggregate_effort_budget)
        self.pipeline = copy(owner._analysis_pipeline_template)
        self.pipeline.effort_budget = self.budget


class AggregateView:
    """The owner's own aggregate budget and pipeline: what a call outside any
    analyze run (or a legacy mixin test double) reads."""
    def __init__(self, owner):
        self._owner = owner

    @property
    def budget(self):
        return self._owner.effort_budget

    @property
    def pipeline(self):
        return self._owner.analysis_pipeline


def aggregate(owner):
    return AggregateView(owner)


def bind(owner, run_context):
    """The owner's inference view for this run, created on first use and kept on
    the run context, so repeated calls with one context share one view."""
    # Legacy mixin test doubles have no production ownership assembly.
    if not hasattr(owner, '_aggregate_effort_budget'):
        return AggregateView(owner)
    owners = getattr(run_context, '_inference_owners', None)
    if owners is None:
        owners = run_context._inference_owners = {}
    view = owners.get(owner._inference_owner_id)
    if view is None:
        view = owners[owner._inference_owner_id] = InferenceView(owner)
    view.budget.run_id = run_context.run_id
    view.budget.run = run_context
    return view
