"""W-11: swallowed-exception + diagnostics observability.

Makes the "why did this target produce zero/few findings?" question answerable
from /telemetry rather than server logs: a swallowed exception increments a
visible counter, and the snapshot composes the fail-open / scope-denial /
crashed-validator signals in one place.
"""
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

import yaml

from harness import store
from harness import telemetry
from harness.orchestrator import Orchestrator
from harness.models import AgentReport, Finding, HttpExchange
from harness.testing_fixtures.server_app import make_app, server_of

_HARNESS = Path(__file__).resolve().parent


class TelemetryUnitTests(unittest.TestCase):
    def setUp(self):
        telemetry.reset()

    def tearDown(self):
        telemetry.reset()

    def test_record_swallowed_exception_counts_by_site_and_type(self):
        telemetry.record_swallowed_exception("site_a", ValueError("x"))
        telemetry.record_swallowed_exception("site_a", ValueError("y"))
        telemetry.record_swallowed_exception("site_b", KeyError("z"))
        self.assertEqual(telemetry.total_swallowed(), 3)
        sw = telemetry.swallowed_exceptions()
        self.assertEqual(sw["site_a:ValueError"], 2)
        self.assertEqual(sw["site_b:KeyError"], 1)

    def test_record_event_counts(self):
        telemetry.record_event("scope_denied")
        telemetry.record_event("scope_denied", 2)
        self.assertEqual(telemetry.events()["scope_denied"], 3)

    def test_snapshot_shape(self):
        telemetry.record_swallowed_exception("v", RuntimeError())
        telemetry.record_event("scope_denied")
        snap = telemetry.snapshot()
        self.assertEqual(snap["swallowed_exceptions"]["total"], 1)
        self.assertIn("v:RuntimeError", snap["swallowed_exceptions"]["by_site"])
        self.assertEqual(snap["events"]["scope_denied"], 1)
        self.assertIn("coordinator_fail_open", snap)

    def test_recording_never_raises(self):
        telemetry.record_swallowed_exception("site", None)
        telemetry.record_event("x")


class TelemetryWiringTests(unittest.TestCase):
    """A validator that throws during dispatch increments the visible counter --
    the exact 'a leg crashes on every exchange so nothing confirms' case."""

    def setUp(self):
        telemetry.reset()
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = store._DB_PATH
        store._DB_PATH = Path(self._tmp.name) / "state.db"

    def tearDown(self):
        store._DB_PATH = self._orig
        self._tmp.cleanup()
        telemetry.reset()

    def _config(self):
        with open(_HARNESS / "config.yaml") as f:
            cfg = yaml.safe_load(f) or {}
        cfg.setdefault("validators", {})["active_enabled"] = False
        cfg.setdefault("autonomous_discovery", {})["enabled"] = False
        cfg.setdefault("server", {})["allowed_hosts"] = ["target.test"]
        return cfg

    def test_crashed_validator_increments_counter(self):
        orch = Orchestrator(self._config())

        class _Boom:
            name = "boom"
            active = False
            def applies(self, f, e):
                return True
            def plan(self, f, e):
                return None
            async def validate(self, f, e):
                raise RuntimeError("kaboom")

        orch.validator_registry.for_finding = MagicMock(return_value=[_Boom()])
        orch.validator_registry.bind_run_context = MagicMock(side_effect=lambda vs, rc: vs)
        exchange = HttpExchange(url="http://target.test/x", method="GET")
        finding = Finding(vulnerability_class="sqli", confidence=0.5, summary="s",
                          evidence="e", suggested_test="t", basis="derived")
        asyncio.run(orch._validate_findings(exchange, [AgentReport(agent="a", model="m", findings=[finding])]))

        sw = telemetry.swallowed_exceptions()
        self.assertGreaterEqual(sw.get("validator_dispatch.boom:RuntimeError", 0), 1)
        self.assertGreaterEqual(telemetry.total_swallowed(), 1)


class TelemetryInvocationBindingTests(unittest.TestCase):
    """W-11: two overlapping run contexts must not contaminate each other's
    saved explanation, and each snapshot must contain only its own run's
    events when scoped by run_id."""

    def setUp(self):
        telemetry.reset()

    def tearDown(self):
        telemetry.reset()

    def test_concurrent_runs_record_distinct_events(self):
        """Item 4: each writer names its run; no ambient binding to inherit or lose."""
        async def run_a():
            telemetry.record_event("scope_denied", run_id="run-a")
            await asyncio.sleep(0.02)
            telemetry.record_swallowed_exception("site_a", ValueError(), run_id="run-a")

        async def run_b():
            telemetry.record_swallowed_exception("site_b", KeyError(), run_id="run-b")
            await asyncio.sleep(0.01)
            telemetry.record_event("scope_denied", 3, run_id="run-b")

        async def run_both():
            await asyncio.gather(run_a(), run_b())

        asyncio.run(run_both())

        snap_a = telemetry.snapshot("run-a")
        snap_b = telemetry.snapshot("run-b")
        self.assertEqual(snap_a["scope"], "run")
        self.assertEqual(snap_a["run_id"], "run-a")
        self.assertEqual(snap_a["events"].get("scope_denied"), 1)
        self.assertEqual(snap_a["swallowed_exceptions"]["total"], 1)
        self.assertIn("site_a:ValueError", snap_a["swallowed_exceptions"]["by_site"])
        self.assertNotIn("site_b:KeyError", snap_a["swallowed_exceptions"]["by_site"])

        self.assertEqual(snap_b["events"].get("scope_denied"), 3)
        self.assertEqual(snap_b["swallowed_exceptions"]["total"], 1)
        self.assertIn("site_b:KeyError", snap_b["swallowed_exceptions"]["by_site"])
        self.assertNotIn("site_a:ValueError", snap_b["swallowed_exceptions"]["by_site"])

    def test_unscoped_snapshot_declares_process_scope_and_run_count(self):
        telemetry.record_event("x", run_id="run-a")
        telemetry.record_event("y", run_id="run-b")
        snap = telemetry.snapshot()
        self.assertEqual(snap["scope"], "process")
        self.assertEqual(snap["runs_observed"], 2)
        self.assertIn("note", snap)

    def test_record_names_no_run_lands_unscoped_even_inside_a_run(self):
        """A record that names no run is "" whatever run is active around it: the
        old ambient binding put it in the enclosing run's bucket."""
        telemetry.record_event("ambient")
        self.assertEqual(telemetry.events(""), {"ambient": 1})
        self.assertEqual(telemetry.known_run_ids(), [])

    def test_reset_one_run_leaves_the_other_intact(self):
        telemetry.record_event("x", run_id="run-a")
        telemetry.record_event("y", run_id="run-b")
        telemetry.reset("run-a")
        self.assertEqual(telemetry.events("run-a"), {})
        self.assertEqual(telemetry.events("run-b").get("y"), 1)

    def test_two_overlapping_analyze_calls_persist_under_distinct_run_ids(self):
        """The real production caller: two top-level Orchestrator.analyze()
        invocations overlapping each name their own run_context.run_id where they
        persist findings (item 4: passed, not bound), not a shared/global value."""
        import yaml
        cfg = yaml.safe_load((_HARNESS / "config.yaml").read_text(encoding="utf-8")) or {}
        cfg.setdefault("validators", {})["active_enabled"] = False
        cfg.setdefault("autonomous_discovery", {})["enabled"] = False
        cfg.setdefault("iterative_agent", {})["enabled"] = False
        cfg.setdefault("engagement", {})["auto_escalate"] = False
        cfg.setdefault("server", {})["allowed_hosts"] = ["one.test", "two.test"]
        # run_agent_async is the per-agent seam patched below: pin per-agent routing.
        cfg.setdefault("coordinator", {})["routing_mode"] = "agents"

        import shutil
        import harness.cache as cache
        tmp = tempfile.mkdtemp(prefix="telemetry_binding_")
        orig_db, orig_cache = store._DB_PATH, cache._cache
        store._DB_PATH = Path(tmp) / "state.db"
        cache.init_cache(db_path=str(Path(tmp) / "cache.db"))
        try:
            orch = Orchestrator(cfg)
            agent_names = list(orch.agent_manager.agents)[:1]
            async def inert_agent(name, exchange, max_body_chars, prior_context, effort_budget=None,
                                  attribution=None):
                await asyncio.sleep(0.02)
                return AgentReport(agent=name, model="inert", findings=[Finding(
                    vulnerability_class="information_disclosure", confidence=0.4, summary="s",
                    evidence="ok", suggested_test="t", basis="derived")])

            orch.agent_manager.run_agent_async = inert_agent
            exchanges = [
                HttpExchange(url=f"http://{h}/x", method="GET", response_status=200,
                            response_headers={}, response_body="ok")
                for h in ("one.test", "two.test")
            ]

            async def run_both():
                return await asyncio.gather(*[
                    orch.analyze(ex, force_agents=agent_names, bypass_cache=True)
                    for ex in exchanges
                ])

            asyncio.run(run_both())

            observed_run_ids = [{row["run_id"] for row in store.all_host_findings(ex.url)}
                                for ex in exchanges]
            self.assertTrue(all(len(ids) == 1 for ids in observed_run_ids), observed_run_ids)
            observed = [next(iter(ids)) for ids in observed_run_ids]
            self.assertNotEqual(observed[0], observed[1])
            self.assertTrue(all(observed), "a persisted finding lost its run")
        finally:
            store._DB_PATH = orig_db
            cache._cache = orig_cache
            shutil.rmtree(tmp, ignore_errors=True)


class AdvisoryLookupRunBucketTests(unittest.TestCase):
    """Item 4 decision: an external advisory lookup made during a run counts in
    THAT run's bucket -- the orchestrator threads run_context.run_id down to
    each lookup client -- not in the unscoped "" bucket. No network: every
    request answers 404 locally."""

    def setUp(self):
        telemetry.reset()
        self.addCleanup(telemetry.reset)

    def _offline(self):
        import httpx
        from unittest.mock import AsyncMock, patch
        reply = httpx.Response(404, request=httpx.Request("GET", "https://lookup.invalid/"))
        return patch("httpx.AsyncClient.get", AsyncMock(return_value=reply))

    def test_each_lookup_client_counts_in_the_named_run(self):
        from harness.github_advisories import GitHubAdvisoryClient, EXTERNAL_LOOKUP_EVENT as GHA
        from harness.kev_check import KevClient, EXTERNAL_LOOKUP_EVENT as KEV
        from harness.models import ComponentCandidate
        from harness.package_registry_checks import PackageRegistryClient, EVENT_NPM
        comp = ComponentCandidate(ecosystem="npm", name="left-pad", version="1.0.0")

        async def go():
            await GitHubAdvisoryClient(external_lookups=True).lookup(comp, run_id="run-x")
            await KevClient(external_lookups=True).check("CVE-2021-44228", run_id="run-x")
            await PackageRegistryClient(external_lookups=True).check(comp, run_id="run-x")
            # Control: a lookup that names no run stays unscoped.
            await PackageRegistryClient(external_lookups=True).check(comp)
        with self._offline():
            asyncio.run(go())
        self.assertEqual(telemetry.events("run-x"), {GHA: 1, KEV: 1, EVENT_NPM: 1})
        self.assertEqual(telemetry.events(""), {EVENT_NPM: 1})

    def test_analyze_steps_hand_the_run_to_the_lookups(self):
        """The orchestrator steps pass their run_id through to the clients."""
        from harness.github_advisories import LookupResult
        from harness.models import ComponentCandidate
        seen = []

        class Client:
            minimum_age_days = 0

            async def lookup(self, component, *, run_id=""):
                seen.append(("gha", run_id))
                return LookupResult(component=component, status="no_match")

            async def check(self, component, *, run_id=""):
                seen.append(("registry", run_id))
                return MagicMock(status="error", age_days=None, detail="x")

        orch = Orchestrator.__new__(Orchestrator)
        orch.gha_enabled = orch.registry_checks_enabled = True
        orch.gha_max_lookups = 5
        orch.gha_client = orch.registry_client = Client()
        exchange = HttpExchange(url="http://one.test/x", method="GET", response_status=200,
                                response_headers={"X-Powered-By": "left-pad 1.0.0"},
                                response_body="left-pad 1.0.0")
        report = AgentReport(agent="a", model="m", findings=[], components=[
            ComponentCandidate(ecosystem="npm", name="left-pad", version="1.0.0")])
        asyncio.run(orch._resolve_known_vulnerabilities(exchange, [report], run_id="run-y"))
        asyncio.run(orch._check_registry_ages(exchange, [report], run_id="run-y"))
        self.assertEqual(seen, [("gha", "run-y"), ("registry", "run-y")])


class TelemetryEndpointTests(unittest.TestCase):
    def setUp(self):
        telemetry.reset()
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = store._DB_PATH
        store._DB_PATH = Path(self._tmp.name) / "state.db"
        srv = server_of(make_app())
        self.srv = srv
        from fastapi.testclient import TestClient
        self.client = TestClient(srv.app, base_url="http://localhost")

    def _auth(self):
        # /telemetry is a sensitive-read endpoint: it requires the effective
        # bearer token (even over loopback), like the rest of the API.
        return {"Authorization": f"Bearer {self.srv._mutation_token()}"}

    def tearDown(self):
        store._DB_PATH = self._orig
        self._tmp.cleanup()
        telemetry.reset()

    def test_telemetry_endpoint_exposes_diagnostics(self):
        telemetry.record_swallowed_exception("universal_header_audit", ValueError())
        resp = self.client.get("/telemetry", headers=self._auth())
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertIn("diagnostics", body)
        diag = body["diagnostics"]
        self.assertIn("swallowed_exceptions", diag)
        self.assertGreaterEqual(diag["swallowed_exceptions"]["total"], 1)
        self.assertIn("coordinator_fail_open", diag)
        self.assertEqual(diag["scope"], "process")

    def test_telemetry_endpoint_accepts_run_id_scope(self):
        telemetry.record_swallowed_exception("scoped_site", ValueError(), run_id="scoped-run")
        resp = self.client.get("/telemetry", params={"run_id": "scoped-run"}, headers=self._auth())
        self.assertEqual(resp.status_code, 200)
        diag = resp.json()["diagnostics"]
        self.assertEqual(diag["scope"], "run")
        self.assertEqual(diag["run_id"], "scoped-run")
        self.assertIn("scoped_site:ValueError", diag["swallowed_exceptions"]["by_site"])


if __name__ == "__main__":
    unittest.main()
