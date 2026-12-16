"""
Agent management module.

This module handles agent lifecycle, registration, and dispatching.
It separates agent-related concerns from the main orchestrator.

The AgentManager uses the plugin system to discover and load agents dynamically.
"""
from __future__ import annotations
import asyncio
import logging
import weakref
from typing import TYPE_CHECKING, Type

if TYPE_CHECKING:
    from harness.ollama_client import OllamaClient
    from harness.models import HttpExchange, AgentReport
    from harness.agents.base_agent import BaseAgent

log = logging.getLogger("harness.agent_manager")


class AgentManager:
    """
    Manages the lifecycle of security testing agents.
    
    Responsibilities:
    - Discover and load agents via the plugin system
    - Initialize agents with proper configuration
    - Dispatch agents to analyze exchanges
    - Track agent health and performance
    - Provide agent metadata and capabilities
    - Support dynamic agent registration
    """
    
    def __init__(self, config: dict, ollama: OllamaClient):
        """
        Initialize the agent manager.
        
        Args:
            config: Full application configuration
            ollama: Ollama client for LLM access
        """
        self.config = config
        self.ollama = ollama
        self.agents: dict[str, BaseAgent] = {}
        self._agent_configs = config.get("agents", {})
        self._plugin_system = None

        # AR-1 (LOOP half): opt-in agent-family routing. SHIPS OFF -- absent
        # or "agents" (the default) is today's per-agent fan-out, unchanged.
        # "families" collapses the model-call FAN-OUT in run_multiple_agents
        # below; it never touches _choose_agents/dispatch (agent SELECTION
        # stays byte-for-byte identical in both modes -- see
        # harness/agent_families.py's module docstring). Schema-validated by
        # config_schema._VALID_ROUTING_MODES; read here defensively (falls
        # back to "agents") so a config assembled ad hoc in a test/caller
        # that skips validate_config() still gets the safe default.
        self.routing_mode = (config.get("coordinator", {}) or {}).get("routing_mode", "families")

        # Bound how many agents run concurrently against Ollama through THIS
        # AgentManager instance.  The application orchestrator owns one manager,
        # so its semaphore is shared by overlapping exchanges/jobs routed through
        # that orchestrator.  Separately constructed managers have independent
        # ceilings: this is not a process-global or Ollama-server-wide guarantee.
        # Unbounded concurrency (the old behavior) means every dispatched
        # agent -- up to all 36 if the coordinator fails open -- fires an
        # inference request simultaneously. On memory-constrained GPUs
        # this can exceed available VRAM for concurrent KV-cache
        # allocations, forcing Ollama/the OS to fall back to slow CPU or
        # disk-backed memory rather than actually running in parallel.
        # None or 0 means unbounded (the old behavior), for anyone who
        # knows their hardware can genuinely handle it.
        max_parallel = config.get("concurrency", {}).get("max_parallel_agents")
        self._max_parallel = max_parallel if max_parallel and max_parallel > 0 else 0
        self._agent_semaphore = (
            asyncio.Semaphore(max_parallel) if self._max_parallel else None
        )
        # (event loop weakref, semaphore) the bound was last used under: see _loop_semaphore.
        self._semaphore_binding: tuple[weakref.ref, asyncio.Semaphore] | None = None

        # Initialize agents
        self._initialize_agents()

    def _loop_semaphore(self) -> asyncio.Semaphore | None:
        """The max_parallel_agents bound for the running event loop.

        An asyncio.Semaphore binds to the first loop it makes a coroutine wait
        on and then fails on any other. The manager outlives event loops (the
        API test client and asyncio.run callers start one per call), so a new
        loop gets a fresh semaphore with the configured limit. Within one loop
        every dispatch shares one semaphore, so the bound is manager-wide there."""
        sem = self._agent_semaphore
        if sem is None:
            return None
        loop = asyncio.get_running_loop()
        binding = self._semaphore_binding
        if binding is not None and binding[1] is sem and binding[0]() is not loop:
            sem = self._agent_semaphore = asyncio.Semaphore(self._max_parallel or 1)
        self._semaphore_binding = (weakref.ref(loop), sem)
        return sem
    
    def _get_plugin_system(self):
        """Get the plugin system instance."""
        if self._plugin_system is None:
            from harness.agents.plugin import get_plugin_system
            self._plugin_system = get_plugin_system()
        return self._plugin_system
    
    def _initialize_agents(self) -> None:
        """Initialize all enabled agents using the plugin system."""
        plugin_system = self._get_plugin_system()
        
        # Discover all available agents
        agent_names = plugin_system.list_agents()
        
        if not agent_names:
            raise RuntimeError("No agents discovered; check plugin sources before starting analysis")
        
        # Initialize enabled agents
        for name in agent_names:
            # Check if agent is enabled in config
            acfg = self._agent_configs.get(name, {})
            if not acfg.get("enabled", True):
                log.debug(f"Agent {name} is disabled in configuration")
                continue
            
            # Load the agent class
            agent_class = plugin_system.load_agent_class(name)
            if agent_class is None:
                log.warning(f"Failed to load agent class for {name}")
                continue
            
            # Initialize the agent
            try:
                self.agents[name] = self._create_agent(agent_class, acfg)
                log.info("Initialized agent: %s (model: %s)", name, self.agents[name].model)
                # Surface the shadowing trap: a per-agent `model` override set to
                # the SAME value as agent_defaults.model is redundant AND a trap --
                # it silently will NOT follow a later change to the default, so an
                # operator who "switches the model" leaves these agents behind on
                # the old one. Warn so the pin is visible (see config.yaml note).
                default_model = (self.config.get("agent_defaults") or {}).get("model")
                if isinstance(acfg, dict) and acfg.get("model") and acfg.get("model") == default_model:
                    log.warning(
                        "Agent %s pins model %r, identical to agent_defaults.model -- a "
                        "redundant override that will NOT follow a change to the default. "
                        "Remove the per-agent `model` unless it is meant to differ.",
                        name, acfg.get("model"))
            except Exception as e:
                log.error(f"Failed to initialize agent {name}: {e}")
                raise
    
    def _create_agent(self, agent_class, agent_config):
        """One configuration contract for initial, dynamic and recreated agents."""
        from harness import prompt_budget
        defaults = self.config.get("agent_defaults", {})
        agent = agent_class(
            ollama=self.ollama,
            model=agent_config.get("model", defaults.get("model", "qwen3:8b")),
            temperature=agent_config.get("temperature", defaults.get("temperature", 0.1)),
        )
        # TOK-4: resolved before each prompt from the discovered window.
        agent.prompt_budget = prompt_budget.for_run(self.config)
        return agent
    
    def get_agent(self, name: str) -> BaseAgent | None:
        """
        Get an initialized agent by name.
        
        Args:
            name: The name of the agent
            
        Returns:
            The agent instance, or None if not found
        """
        return self.agents.get(name)
    
    def get_agent_class(self, name: str) -> Type[BaseAgent] | None:
        """
        Get the agent class for a given agent name.
        
        Args:
            name: The name of the agent
            
        Returns:
            The agent class, or None if not found
        """
        plugin_system = self._get_plugin_system()
        return plugin_system.load_agent_class(name)
    
    def get_enabled_agents(self) -> list[str]:
        """
        Get list of enabled agent names.
        
        Returns:
            List of names of enabled agents
        """
        return list(self.agents.keys())
    
    def register_agent(self, name: str, agent_class: Type[BaseAgent], config: dict | None = None) -> bool:
        """Initialize a runtime agent using agent_defaults; publish only on success."""
        if name in self.agents:
            log.warning("Agent %s already registered", name)
            return False
        acfg = dict(config) if config is not None else self._agent_configs.get(name, {})
        try:
            agent = self._create_agent(agent_class, acfg)
        except Exception as exc:  # boundary: logged
            log.error("Failed to register agent %s: %s", name, exc)
            return False
        self._agent_configs[name] = acfg
        self.agents[name] = agent
        return True
    
    def get_agent_metadata(self, name: str) -> dict | None:
        """
        Get metadata for a specific agent.
        
        Args:
            name: The name of the agent
            
        Returns:
            Metadata dictionary, or None if not found
        """
        plugin_system = self._get_plugin_system()
        metadata = plugin_system.get_agent_metadata(name)
        if metadata:
            return {
                'name': metadata.name,
                'display_name': metadata.display_name or metadata.name,
                'description': metadata.description,
                'version': metadata.version,
                'author': metadata.author,
                'tags': metadata.tags,
                'enabled_by_default': metadata.enabled_by_default,
            }
        return None
    
    def list_all_agents(self) -> list[dict]:
        """
        Get metadata for all available agents (including disabled ones).
        
        Returns:
            List of metadata dictionaries for all agents
        """
        plugin_system = self._get_plugin_system()
        all_metadata = plugin_system.get_all_metadata()
        
        result = []
        for name, metadata in all_metadata.items():
            is_enabled = name in self.agents
            result.append({
                'name': name,
                'display_name': metadata.display_name or name,
                'description': metadata.description,
                'version': metadata.version,
                'author': metadata.author,
                'tags': metadata.tags,
                'enabled': is_enabled,
                'enabled_by_default': metadata.enabled_by_default,
            })
        
        return result
    
    def run_agent(self, name: str, exchange, max_body_chars: int = 6000,
                  prior_context: str = "", effort_budget=None) -> AgentReport:
        """
        Run a specific agent on an exchange.
        
        Args:
            name: The name of the agent to run
            exchange: The HTTP exchange to analyze
            max_body_chars: Maximum number of characters to include from request/response bodies
            prior_context: Prior findings context
            
        Returns:
            AgentReport with findings
        """
        agent = self.get_agent(name)
        if agent is None:
            log.warning(f"Agent {name} not found")
            from harness.models import AgentReport
            return AgentReport(
                agent=name,
                model="unknown",
                findings=[],
                raw_error=f"Agent {name} not found"
            )
        
        # Run the agent
        import asyncio
        if asyncio.iscoroutinefunction(agent.run):
            # Agent.run is async
            import asyncio
            loop = asyncio.get_event_loop()
            return loop.run_until_complete(
                agent.run(exchange, max_body_chars, prior_context, effort_budget)
            )
        else:
            # Agent.run is sync (shouldn't happen with current BaseAgent)
            return agent.run(exchange, max_body_chars, prior_context, effort_budget)
    
    async def run_agent_async(self, name: str, exchange, max_body_chars: int = 6000,
                              prior_context: str = "", effort_budget=None, *,
                              attribution=None) -> AgentReport:
        """
        Async version of run_agent.
        
        Args:
            name: The name of the agent to run
            exchange: The HTTP exchange to analyze
            max_body_chars: Maximum number of characters to include from request/response bodies
            prior_context: Prior findings context
            
        Returns:
            AgentReport with findings
        """
        agent = self.get_agent(name)
        if agent is None:
            log.warning(f"Agent {name} not found")
            from harness.models import AgentReport
            return AgentReport(
                agent=name,
                model="unknown",
                findings=[],
                raw_error=f"Agent {name} not found"
            )
        
        # Run the agent
        return await agent.run(exchange, max_body_chars, prior_context, effort_budget,
                               attribution=attribution)

    async def run_multiple_agents(self, agent_names: list[str], exchange,
                                  max_body_chars: int = 6000, prior_context: str = "",
                                  effort_budget=None, *, attribution=None) -> list:
        """
        Run multiple agents on an exchange. With `coordinator.routing_mode`
        "families" (the default since refactor batch I2) dispatched
        agents that belong to a `harness.agent_families.DEFAULT_FAMILIES`
        family are collapsed into one composed model call per routed family
        (AR-1); "agents" runs one model call per agent. Either way, agent SELECTION (`agent_names`, produced by
        `_choose_agents`/dispatch upstream) is untouched -- only the number
        of model calls the dispatched set produces changes. Return shape
        (list of AgentReport) is identical in both modes.

        Args:
            agent_names: List of agent names to run
            exchange: The HTTP exchange to analyze
            max_body_chars: Maximum number of characters to include from request/response bodies
            prior_context: Prior findings context
            effort_budget: Optional effort budget to track token usage
            attribution: the analysis' evidence_ledger.LedgerAttribution, given to
                every agent call (None outside an analysis)

        Returns:
            List of AgentReport objects
        """
        if self.routing_mode == "families":
            return await self._run_multiple_agents_families(
                agent_names, exchange, max_body_chars, prior_context, effort_budget,
                attribution=attribution)
        return await self._run_multiple_agents_default(
            agent_names, exchange, max_body_chars, prior_context, effort_budget,
            attribution=attribution)

    async def _run_multiple_agents_default(self, agent_names: list[str], exchange,
                                           max_body_chars: int = 6000,
                                           prior_context: str = "", effort_budget=None,
                                           *, attribution=None) -> list:
        """routing_mode "agents": one model call per dispatched agent,
        bounded by `concurrency.max_parallel_agents` in config (see __init__)
        so a large dispatch doesn't fire every agent's inference request at
        once and exhaust GPU memory. The bound is manager-scoped and therefore
        also covers simultaneous calls for different exchanges when they share
        this manager; it does not coordinate separate manager instances."""
        reports = []
        tasks = []

        async def _run_bounded(name: str):
            # Preserve standalone overrides with the legacy four-argument API.
            args = (name, exchange, max_body_chars, prior_context)
            if effort_budget is not None:
                args += (effort_budget,)
            kwargs = {} if attribution is None else {"attribution": attribution}
            semaphore = self._loop_semaphore()
            if semaphore is not None:
                async with semaphore:
                    return await self.run_agent_async(*args, **kwargs)
            return await self.run_agent_async(*args, **kwargs)

        for name in agent_names:
            if name in self.agents:
                task = asyncio.create_task(_run_bounded(name))
                tasks.append(task)
            else:
                log.warning(f"Agent {name} not found, skipping")

        # Wait for all agents to complete
        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for result in results:
                if isinstance(result, Exception):
                    log.error(f"Agent failed with exception: {result}")
                    # Create error report
                    from harness.models import AgentReport
                    reports.append(AgentReport(
                        agent="unknown",
                        model="unknown",
                        findings=[],
                        raw_error=str(result)
                    ))
                else:
                    reports.append(result)

        return reports

    async def _run_multiple_agents_families(self, agent_names: list[str], exchange,
                                            max_body_chars: int = 6000,
                                            prior_context: str = "", effort_budget=None,
                                            *, attribution=None) -> list:
        """AR-1 families path: group `agent_names` (already filtered to
        agents this manager actually has initialized) into
        `agent_families.DEFAULT_FAMILIES` families -- only members present in
        THIS dispatch form a routed family, so a family with zero dispatched
        members costs zero calls. One `FamilyRunner.run` call per routed
        family; any dispatched agent that isn't in any family still runs its
        own single call via the default per-agent path (fallback -- never
        silently dropped). Bounded by the same `_loop_semaphore()` as the
        default path, one permit per model call (family or solo), so overall
        concurrent-inference pressure is governed identically."""
        from harness.agent_families import group_dispatched_agents, FamilyRunner

        available = [name for name in agent_names if name in self.agents]
        for name in agent_names:
            if name not in self.agents:
                log.warning(f"Agent {name} not found, skipping")

        families, solo = group_dispatched_agents(available)

        reports = []
        tasks = []

        async def _run_family_bounded(family_name: str, members: list[str]):
            runner = FamilyRunner(family_name, [self.agents[m] for m in members])
            semaphore = self._loop_semaphore()
            if semaphore is not None:
                async with semaphore:
                    return await runner.run(exchange, max_body_chars, prior_context, effort_budget,
                                            attribution=attribution)
            return await runner.run(exchange, max_body_chars, prior_context, effort_budget,
                                    attribution=attribution)

        async def _run_solo_bounded(name: str):
            args = (name, exchange, max_body_chars, prior_context)
            if effort_budget is not None:
                args += (effort_budget,)
            kwargs = {} if attribution is None else {"attribution": attribution}
            semaphore = self._loop_semaphore()
            if semaphore is not None:
                async with semaphore:
                    return await self.run_agent_async(*args, **kwargs)
            return await self.run_agent_async(*args, **kwargs)

        for family_name, members in families.items():
            tasks.append(asyncio.create_task(_run_family_bounded(family_name, members)))
        for name in solo:
            tasks.append(asyncio.create_task(_run_solo_bounded(name)))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for result in results:
                if isinstance(result, Exception):
                    log.error(f"Agent/family failed with exception: {result}")
                    from harness.models import AgentReport
                    reports.append(AgentReport(
                        agent="unknown",
                        model="unknown",
                        findings=[],
                        raw_error=str(result)
                    ))
                else:
                    reports.append(result)

        return reports
