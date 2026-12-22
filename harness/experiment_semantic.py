"""The inputs that turn an Application Semantic Model's IDOR/BOLA hypotheses into
cross-account experiments: EngagementState.apply_semantic_model takes a
SemanticExperiments and calls its supports/evaluate, so the engagement state never
imports harness.experiment itself."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SemanticExperiments:
    """The inputs that turn an Application Semantic Model's IDOR/BOLA hypotheses
    into cross-account experiments (EngagementState.apply_semantic_model): the
    declared access expectations, the (principal_id, session) pairs, optional
    known values and the target's base URL."""
    expectations: list = field(default_factory=list)
    sessions: list = field(default_factory=list)
    values: dict | None = None
    base_url: str = ""

    def supports(self, hypothesis) -> bool:
        """True when `hypothesis` is one an experiment is built for."""
        from harness import experiment
        return experiment.supports(hypothesis)

    def evaluate(self, state, asm) -> dict:
        """evaluate_experiments for `asm`'s hypotheses on `state` with these inputs."""
        from harness import experiment
        return experiment.evaluate_experiments(state, asm, self.expectations, self.sessions, self.values,
                                               base_url=self.base_url)
