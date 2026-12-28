"""The usage counters of OllamaClient by stage, and their snapshot for the job result and
run manifest (E9). Split from ollama_client.py; OllamaClient inherits it.
"""
from __future__ import annotations

from collections.abc import Callable

from harness.ollama_client_wire import think_setting

# The stage label of a call made without one (see ollama_client.staged).
UNLABELLED = "unlabelled"

# Per-stage counters; the ms fields are floats, the rest ints. The max field is a
# high-water mark (the largest prompt the stage sent), not a counter.
_STAGE_COUNT_FIELDS = ("calls", "completed", "failed", "cancelled", "retried",
                       "prompt_tokens", "completion_tokens", "context_truncated")
_STAGE_MS_FIELDS = ("prompt_eval_ms", "eval_ms", "load_ms", "wall_ms")
_STAGE_MAX_FIELDS = ("max_prompt_tokens",)


class _ClientMetrics:
    """Mixin: the snapshot over the counters OllamaClient.__init__ creates."""

    allow_cloud_models: bool
    api: str
    max_output_tokens: int | None
    model_attempted_count: int
    model_call_count: int
    model_cancelled_count: int
    model_cloud_call_count: int
    model_cloud_redacted_count: int
    model_cloud_redacted_by_kind: dict[str, int]
    model_cloud_refused_count: int
    model_completed_count: int
    model_context_truncated_by_kind: dict[str, int]
    model_context_truncated_count: int
    model_error_count: int
    model_output_capped_count: int
    model_output_capped_recovered_count: int
    model_output_capped_retry_count: int
    model_retry_count: int
    model_retry_recovered_count: int
    model_think_call_count: int
    model_thinking_trace_chars: int
    model_thinking_trace_count: int
    model_unknown_usage_count: int
    reasoning_effort: str | None
    stage_metrics: dict[str, dict]
    think: bool | frozenset[str]
    _context_window_rows: Callable[[], list[dict]]

    def _stage_row(self, label: str = UNLABELLED) -> dict:
        """The counters for the stage `label`, created on first use."""
        row = self.stage_metrics.get(label)
        if row is None:
            row = self.stage_metrics[label] = {
                **dict.fromkeys(_STAGE_COUNT_FIELDS, 0), **dict.fromkeys(_STAGE_MS_FIELDS, 0.0),
                **dict.fromkeys(_STAGE_MAX_FIELDS, 0)}
        return row

    def metrics_snapshot(self) -> dict:
        """Plain-data copy of the per-stage usage plus the client-wide counters,
        for the job result and run manifest (E9)."""
        stages = {label: {k: (round(v, 1) if isinstance(v, float) else v) for k, v in row.items()}
                  for label, row in self.stage_metrics.items()}
        totals = {k: sum(row[k] for row in stages.values())
                  for k in (*_STAGE_COUNT_FIELDS, *_STAGE_MS_FIELDS)}
        totals.update({k: round(totals[k], 1) for k in _STAGE_MS_FIELDS})
        totals.update({k: max((row[k] for row in stages.values()), default=0)
                       for k in _STAGE_MAX_FIELDS})
        return {"stages": stages, "totals": totals,
                "client": {"attempted": self.model_attempted_count,
                           "completed": self.model_completed_count,
                           "usable": self.model_call_count,
                           "errors": self.model_error_count,
                           "cancelled": self.model_cancelled_count,
                           "retries": self.model_retry_count,
                           "retry_recovered": self.model_retry_recovered_count,
                           "unknown_usage": self.model_unknown_usage_count,
                           "context_truncated": self.model_context_truncated_count,
                           "output_capped": self.model_output_capped_count,
                           "output_capped_retried": self.model_output_capped_retry_count,
                           "output_capped_recovered": self.model_output_capped_recovered_count,
                           "cloud_refused": self.model_cloud_refused_count,
                           "cloud_calls": self.model_cloud_call_count,
                           "cloud_redacted": self.model_cloud_redacted_count,
                           # Masked values by placeholder kind ("RANDOM": unlabelled secrets).
                           "cloud_redacted_by_kind": dict(self.model_cloud_redacted_by_kind)},
                # Which wire protocol served the run, and its output cap.
                "backend": {"api": self.api, "max_output_tokens": self.max_output_tokens,
                            "reasoning_effort": self.reasoning_effort,
                            "allow_cloud_models": self.allow_cloud_models,
                            "cloud_redaction": True},
                # Whether this run measured reasoning mode: the configured
                # setting plus the calls that actually sent think on.
                "think": {**think_setting(self.think),
                          "think_calls": self.model_think_call_count,
                          "traces": self.model_thinking_trace_count,
                          "trace_chars": self.model_thinking_trace_chars},
                # Calls that did not fit the context window, and the windows the
                # guard checked them against (a list, so it is not delta'd).
                "context": {"truncated": dict(self.model_context_truncated_by_kind),
                            "windows": self._context_window_rows()}}
