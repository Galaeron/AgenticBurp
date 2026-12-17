"""
Analysis pipeline module.

This module orchestrates the complete analysis workflow, including:
- Agent dispatching
- Validation
- Chain detection

Known-vulnerability resolution (GitHub Advisories + KEV) is NOT done
here despite earlier versions of this module doing so -- see the
comment in AnalysisPipeline._init_clients for why that was removed as a
confirmed, live-reproduced duplication bug. orchestrator.analyze() is
the single place that runs it now.
"""
from __future__ import annotations
import asyncio
import logging
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from harness.models import HttpExchange, AnalysisResponse, AgentReport, Finding, ValidationReport
    from harness.agent_manager import AgentManager
    from harness.effort import EffortBudget
    from harness.store import Store

log = logging.getLogger("harness.analysis_pipeline")


class AnalysisPipeline:
    """
    Orchestrates the complete analysis workflow.
    
    This class coordinates all the steps in analyzing an HTTP exchange,
    from initial agent dispatching through to final finding delivery.
    """
    
    def __init__(
        self,
        agent_manager: AgentManager,
        effort_budget: any,
        store: any,
        config: dict,
        ollama_client: any = None,
        settings: any = None,
    ):
        """
        Initialize the analysis pipeline.
        
        Args:
            agent_manager: Agent manager for dispatching agents
            effort_budget: Effort budget tracker
            store: Data store for persistence
            config: Configuration dictionary (the validator registry reads it)
            ollama_client: The orchestrator's shared OllamaClient, kept for
                callers that pass it. Since batch I2 removed the critique
                pass, nothing in this pipeline makes its own model call.
            settings: The typed config; None parses `config` strictly
                (config_model.settings_from: a misspelt or wrong-typed key
                raises ConfigError).
        """
        self.agent_manager = agent_manager
        self.effort_budget = effort_budget
        self.store = store
        self.config = config
        from harness import config_model
        self.settings = settings if settings is not None else config_model.settings_from(config)
        self.ollama_client = ollama_client
        
        # Initialize external clients
        self._init_clients()
        
        # Initialize validator registry
        from harness.validators import ValidatorRegistry
        self.validator_registry = ValidatorRegistry(config)
    
    def _init_clients(self) -> None:
        """Initialize external service clients."""
        if self.ollama_client is None:
            # Fallback for callers (tests, standalone use) that don't
            # inject a shared client. Deliberately logged: this path's
            # circuit breaker will NOT be shared with the orchestrator's,
            # which is exactly the bug this parameter was added to avoid
            # in the normal (orchestrator-constructed) case.
            log.debug(
                "AnalysisPipeline constructed without an injected ollama_client; "
                "building a standalone one whose circuit breaker will not be "
                "shared with any other client."
            )
            from harness.ollama_client import OllamaClient, backend_options
            ollama_cfg = self.settings.ollama
            self.ollama_client = OllamaClient(
                base_url=ollama_cfg.base_url,
                timeout_seconds=ollama_cfg.timeout_seconds,
                num_ctx=ollama_cfg.num_ctx,  # opt-in; None => unchanged
                seed=ollama_cfg.seed,  # run-level reproducibility seed; None => omit
                transient_retries=ollama_cfg.transient_retries,  # bounded; 0 => off
                think=ollama_cfg.think,  # AR-10 P2 opt-in; unset => think off
                # ollama.api / max_output_tokens / reasoning_effort; unset => Ollama, unchanged
                **backend_options(ollama_cfg),
            )

        # Known-vulnerability resolution (GitHub Advisories + KEV) and the
        # registry-age check used to also be constructed and run here --
        # removed as a confirmed, live-reproduced bug: this method only
        # ever sees ONE dispatch batch's agent reports (early-termination
        # splits dispatch into first_batch/remaining, each a separate
        # run_full_analysis call), so its own resolution was structurally
        # partial on top of being redundant. orchestrator.analyze() runs
        # its own equivalent pass exactly once, after the agents, over the
        # complete final reports list across every batch -- see its
        # _resolve_known_vulnerabilities and the comment above its call
        # site explaining why that's the correct single place for it.
        # Confirmed live: both implementations independently called
        # GitHub's Advisory API for the same components in the same
        # request, each logging its own "Known vulnerability lookup
        # errors" line -- wasted calls against a 60/hour unauthenticated
        # rate limit this project's own config already documents as easy
        # to exhaust, and (whenever a real advisory match exists, not
        # just the error case observed live) duplicate
        # known-vulnerable-dependency findings in the same report.

    async def run_full_analysis(
        self,
        exchange: HttpExchange,
        dispatch: list[str],
        prior_context: str,
        max_body_chars: int,
        *,
        attribution=None,
    ) -> list[AgentReport]:
        """
        Run the full analysis pipeline.

        Args:
            exchange: HTTP exchange to analyze
            dispatch: List of agent names to dispatch
            prior_context: Prior findings context
            max_body_chars: Maximum body characters to process
            attribution: the analysis' evidence_ledger.LedgerAttribution (None outside one)

        Returns:
            The agent reports after the deterministic precision gates. (The
            adversarial critique pass that used to run here was removed in
            refactor batch I2: the item-13 ablation measured it as no better
            for TP/FP at -32% wall time and -8% tokens without it.)
        """
        # Run agents
        reports = await self.agent_manager.run_multiple_agents(
            dispatch, exchange, max_body_chars, prior_context, self.effort_budget,
            attribution=attribution)

        # Deterministic access-control precision gate (see
        # access_control_gate.py): cap IDOR/authz findings the response status
        # itself refutes (a cross-user request answered 401/403/405 proves the
        # control worked).
        from harness import access_control_gate
        n_gated = access_control_gate.apply_access_control_response_gate(exchange, reports)
        if n_gated:
            log.debug("Access-control response gate capped %d finding(s)", n_gated)

        # Deterministic header/config noise gate (review rec #4): cap CORS/CSP/
        # clickjacking/missing-header observer findings to at most `low`, below the
        # medium operating point. These fire on any response and manufacture
        # false positives on secure endpoints; the observation is kept, its
        # severity demoted so it stops competing with exploitable findings.
        from harness import header_noise_gate
        n_hdr = header_noise_gate.apply_header_noise_gate(exchange, reports)
        if n_hdr:
            log.debug("Header-noise gate capped %d header/config finding(s)", n_hdr)

        # r7: cleartext-transport findings on a plain-HTTP loopback target
        # are environment (hardening) observations, not vulnerabilities.
        n_env = header_noise_gate.apply_local_cleartext_gate(exchange, reports)
        if n_env:
            log.debug("Local cleartext gate classified %d finding(s) as environment", n_env)

        # Known-vulnerability resolution deliberately does NOT happen
        # here -- see the comment in _init_clients for why. It runs
        # exactly once, in orchestrator.analyze(), over the complete
        # final reports list across every dispatch batch.
        return reports
