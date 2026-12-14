"""
Tests for AnalysisPipeline: the injected ollama_client, no critique pass
(removed in refactor batch I2), and no duplicate known-vulnerability lookup.
"""
import unittest
from unittest.mock import AsyncMock, MagicMock

from harness.analysis_pipeline import AnalysisPipeline
from harness.models import AgentReport, ComponentCandidate, Finding, HttpExchange


def _make_pipeline(ollama_client=None) -> AnalysisPipeline:
    agent_manager = MagicMock()
    from harness.effort import BudgetMode, EffortBudget
    effort_budget = EffortBudget(BudgetMode.HARD)
    store = MagicMock()
    # Every _init_clients lookup other than the ollama fallback uses
    # .get() with a default; "ollama" is only required when no client is
    # injected (the fallback-construction path), so it's harmless to
    # always include it here.
    config: dict = {"ollama": {"base_url": "http://example.invalid"}}
    return AnalysisPipeline(agent_manager, effort_budget, store, config, ollama_client=ollama_client)


def _make_report(finding: Finding):
    from harness.models import AgentReport
    return AgentReport(agent="test_agent", model="m", findings=[finding])


def _make_finding(confidence: float = 0.9) -> Finding:
    return Finding(
        vulnerability_class="sqli",
        confidence=confidence,
        summary="s",
        evidence="e",
        suggested_test="t",
        basis="derived",
    )


class InjectedOllamaClientTests(unittest.TestCase):
    def test_pipeline_stores_the_injected_client_instead_of_building_one(self):
        fake_client = MagicMock()
        pipeline = _make_pipeline(ollama_client=fake_client)
        self.assertIs(pipeline.ollama_client, fake_client)

    def test_pipeline_without_an_injected_client_builds_a_standalone_one(self):
        # Documents the fallback path explicitly: still works, but the
        # docstring/log message says its breaker is not shared with
        # anything, which callers need to know if they rely on it.
        pipeline = _make_pipeline(ollama_client=None)
        self.assertIsNotNone(pipeline.ollama_client)


class NoCritiquePassTests(unittest.IsolatedAsyncioTestCase):
    """Refactor batch I2 removed the adversarial critique pass. A high-confidence
    finding -- exactly what the critique used to send back to the model -- now
    leaves run_full_analysis with no further model call, its confidence and
    review fields untouched."""

    async def test_high_confidence_finding_gets_no_model_review(self):
        client = MagicMock()
        client.chat_json_metered = AsyncMock()
        pipeline = _make_pipeline(ollama_client=client)
        finding = _make_finding(confidence=0.95)
        pipeline.agent_manager.run_multiple_agents = AsyncMock(return_value=[_make_report(finding)])
        exchange = HttpExchange(url="https://example.com/x?id=1", method="GET")

        reports = await pipeline.run_full_analysis(exchange, ["sqli"], "", 6000)

        client.chat_json_metered.assert_not_called()
        self.assertEqual(reports[0].findings, [finding])
        self.assertEqual(finding.confidence, 0.95)
        self.assertIsNone(finding.review_verdict)
        self.assertFalse(hasattr(pipeline, "_critique"))

    async def test_old_critique_config_is_ignored(self):
        """A config that still carries `critique.enabled: true` changes nothing."""
        client = MagicMock()
        client.chat_json_metered = AsyncMock()
        pipeline = _make_pipeline(ollama_client=client)
        pipeline.config["critique"] = {"enabled": True, "confidence_threshold": 0.1}
        pipeline.agent_manager.run_multiple_agents = AsyncMock(
            return_value=[_make_report(_make_finding(0.95))])
        await pipeline.run_full_analysis(
            HttpExchange(url="https://example.com/x", method="GET"), ["sqli"], "", 6000)
        client.chat_json_metered.assert_not_called()


class NoDuplicateKnownVulnerabilityResolutionTests(unittest.IsolatedAsyncioTestCase):
    """
    Regression tests for a real, live-reproduced bug: AnalysisPipeline
    used to run its own GitHub Advisory + KEV resolution pass inside
    run_full_analysis, duplicating orchestrator.analyze()'s own
    equivalent pass over the same components -- confirmed live during
    this project's first real (non-substituted) Ollama run, where both
    independently called GitHub's Advisory API for the same components
    in the same request and each logged its own "Known vulnerability
    lookup errors" line. See HANDOVER.md and the comment in
    AnalysisPipeline._init_clients.
    """

    def test_pipeline_no_longer_constructs_advisory_or_kev_clients(self):
        """The whole point of the fix: this class shouldn't even own
        these clients any more, since it never calls them."""
        pipeline = _make_pipeline()
        self.assertFalse(hasattr(pipeline, "gha_client"))
        self.assertFalse(hasattr(pipeline, "kev_client"))
        self.assertFalse(hasattr(pipeline, "registry_client"))

    async def test_run_full_analysis_never_appends_a_known_vuln_report(self):
        """Even with a component candidate present in an agent's report
        (the exact input that used to trigger a real, redundant GitHub
        API call), run_full_analysis must not produce a
        known_vuln_lookup report -- that's orchestrator.analyze()'s job
        now, exactly once, over the complete final list."""
        fake_client = MagicMock()
        pipeline = _make_pipeline(ollama_client=fake_client)

        component = ComponentCandidate(ecosystem="pypi", name="Werkzeug", version="3.1.7", source="Server header")
        report_with_component = AgentReport(agent="misconfig", model="m", components=[component])
        pipeline.agent_manager.run_multiple_agents = AsyncMock(return_value=[report_with_component])

        exchange = HttpExchange(
            url="https://example.com/x", method="GET",
            response_headers={"Server": "Werkzeug/3.1.7"},
        )
        reports = await pipeline.run_full_analysis(exchange, ["misconfig"], "", 6000)

        self.assertEqual([r.agent for r in reports], ["misconfig"])
        self.assertNotIn("known_vuln_lookup", [r.agent for r in reports])


if __name__ == "__main__":
    unittest.main()
