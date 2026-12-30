"""One engagement's memory, facts and questions (engagement.client, engagement.knowledge).

`of` gives None while all of them are off; the run is then what it was. Otherwise the driver
asks `facts` before an agent starts on an endpoint and `finish` once at the end. A memory
that cannot be used is said in the result, and the run goes on without it.
"""
from __future__ import annotations

import logging
from typing import Any

from harness import client_memory, fact_graph, pattern_memory, threat_questions

log = logging.getLogger("harness.run_knowledge")


class RunKnowledge:
    def __init__(self, engagement: Any, base_url: str, registry: Any = None):
        self.client = client_memory.client_id(engagement.client)
        self.cfg, self.base_url = engagement.knowledge, base_url
        self.versions = pattern_memory.registry_versions(registry)
        self.refused = ""
        self.remembered: dict[str, Any] = {}
        if self.client:
            try:
                self.remembered = client_memory.hints(self.client, base_url, versions=self.versions,
                                                      folder=self.cfg.memory_dir)
            except Exception as e:  # boundary: a memory that cannot be used never ends a run
                self._refuse(e)

    def _refuse(self, error: Exception) -> None:
        self.refused = str(error) if isinstance(error, client_memory.MemoryRefused) else (
            f"the client's memory failed ({type(error).__name__})")
        log.warning("client memory not used: %s", self.refused)

    def facts(self, state: Any, exchange: Any) -> list[str]:
        """What an agent reads before it starts on `exchange`; [] while `knowledge.facts` is off."""
        if not self.cfg.facts:
            return []
        graph = fact_graph.build(state, self.remembered)
        lines = fact_graph.facts_for(graph, exchange.method, exchange.url, limit=self.cfg.max_facts)
        if self.cfg.questions:
            lines += threat_questions.lines_for(threat_questions.questions(graph, limit=1000),
                                                exchange.method, exchange.url)
        return lines

    def finish(self, state: Any, *, roles: Any, captures: Any, coverage: Any) -> dict[str, Any]:
        """The result's additions, after the client's memory took in what this run learned."""
        out: dict[str, Any] = {}
        if self.cfg.questions:
            graph = fact_graph.build(state, self.remembered)
            out["threat_questions"] = threat_questions.questions(graph)
        if self.client:
            kept = 0
            if not self.refused:
                try:
                    kept = client_memory.remember(self.client, self.base_url, state, roles=roles, captures=captures,
                                                  coverage=coverage, versions=self.versions,
                                                  folder=self.cfg.memory_dir)
                except Exception as e:  # boundary: nor costs it its result
                    self._refuse(e)
            now = {client_memory.address_form(ep.path) for ep in state.endpoints.values()}
            out["client_memory"] = {
                "client": self.client, "refused": self.refused, "endpoints_noted": kept,
                # Known from an earlier run and not seen in this one: a hint for the tester, nothing was sent.
                "not_seen_now": [n for n in self.remembered.get("endpoints") or {} if n.partition(" ")[2] not in now][:100]}
        return out


def of(settings: Any, base_url: str, registry: Any = None) -> RunKnowledge | None:
    eng = settings.engagement
    if not (eng.client or eng.knowledge.facts or eng.knowledge.questions):
        return None
    return RunKnowledge(eng, base_url, registry)
