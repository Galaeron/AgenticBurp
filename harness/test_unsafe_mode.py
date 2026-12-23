"""Unsafe mode: the config switch, the run-start gate and the marks, at the caller.

The switch is off by default, only config.local.yaml may turn it on (with a valid
engagement acknowledgement), no operating profile may touch it, a run asks for it per
request and is refused with 403 unless it is admitted, and an admitted run behaves
exactly like a safe one: it is only marked (manifest, unsafe-run index, report banner,
the /health/details status). No provider or target network calls.
"""
from __future__ import annotations

import datetime as _dt
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml
from fastapi.testclient import TestClient

from harness import (config_model, config_schema, run_manifest, store, tool_runner_sandbox,
                     unsafe_mode)
from harness.test_pairing_contract import FakePassiveOrchestrator
from harness.testing_fixtures.server_app import set_section
from harness.testing_fixtures.fake_run import stub_marker_start_check

TOKEN = "synthetic-unsafe-token"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def _today(offset_days: int = 0) -> str:
    return (_dt.datetime.now(_dt.timezone.utc).date() + _dt.timedelta(days=offset_days)).isoformat()


def ack_terms(**over) -> dict:
    terms = {"target": "captured.example", "operator": "Synthetic Operator",
             "start": _today(-1), "end": _today(30)}
    terms.update(over)
    return terms


def unsafe_overlay(**terms_over) -> dict:
    return {"unsafe_mode": {"enabled": True}, "engagement_terms": ack_terms(**terms_over)}


class ConfigSwitchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.committed = config_model.shipped_config()

    def _write(self, name: str, data: dict) -> Path:
        path = self.dir / name
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        return path

    def load(self, local: dict | None = None, committed: dict | None = None):
        config_path = self._write("config.yaml", committed if committed is not None else self.committed)
        local_path = self._write("config.local.yaml", local) if local is not None else self.dir / "absent.yaml"
        return config_model.load_config(config_path, local_path)

    def test_off_by_default(self):
        loaded = self.load()
        self.assertFalse(loaded.typed.unsafe_mode.enabled)
        self.assertFalse(unsafe_mode.switch_on(loaded.typed))
        self.assertNotIn("unsafe_mode", self.committed, "config.yaml ships no unsafe_mode block")

    def test_local_overlay_with_acknowledgement_enables_it(self):
        loaded = self.load(local=unsafe_overlay())
        self.assertTrue(unsafe_mode.switch_on(loaded.typed))
        self.assertEqual(unsafe_mode.run_start_refusal(loaded.typed), "")

    def test_committed_config_may_never_enable_it(self):
        committed = {**self.committed, **unsafe_overlay()}
        with self.assertRaises(config_model.ConfigError) as caught:
            self.load(committed=committed)
        self.assertIn("unsafe_mode.enabled is true in config.yaml", str(caught.exception))
        # Negative control: the same committed config with the switch off loads.
        committed["unsafe_mode"] = {"enabled": False}
        self.assertFalse(self.load(committed=committed).typed.unsafe_mode.enabled)

    def test_committed_enable_is_refused_by_build_config_too(self):
        path = self._write("config.yaml", {**self.committed, "unsafe_mode": {"enabled": True}})
        with self.assertRaises(config_model.ConfigError):
            config_model.build_config({}, config_path=path)

    def test_enabling_without_acknowledgement_names_each_missing_field(self):
        for missing in ("target", "operator", "start", "end"):
            with self.subTest(missing=missing):
                local = unsafe_overlay()
                del local["engagement_terms"][missing]
                with self.assertRaises(config_model.ConfigError) as caught:
                    self.load(local=local)
                self.assertIn(f"engagement_terms.{missing}", str(caught.exception))

    def test_enabling_with_an_expired_acknowledgement_is_an_error(self):
        with self.assertRaises(config_model.ConfigError) as caught:
            self.load(local=unsafe_overlay(start=_today(-30), end=_today(-2)))
        self.assertIn("expired", str(caught.exception))

    def test_an_acknowledgement_without_the_switch_enables_nothing(self):
        loaded = self.load(local={"engagement_terms": ack_terms()})
        self.assertFalse(unsafe_mode.switch_on(loaded.typed))
        self.assertIn("unsafe mode is off", unsafe_mode.run_start_refusal(loaded.typed))

    def test_no_operating_profile_touches_unsafe_mode(self):
        cfg = config_model.build_config(unsafe_overlay()).data
        for name in config_schema.OPERATING_PROFILES:
            with self.subTest(profile=name):
                self.assertFalse([k for k in config_schema.OPERATING_PROFILES[name]
                                  if k.startswith("unsafe_mode")])
                resolved = config_schema.resolve_operating_profile(cfg, name)
                self.assertEqual(resolved["unsafe_mode"], {"enabled": True})
        off = config_model.build_config({}).data
        for name in config_schema.OPERATING_PROFILES:
            self.assertNotIn("unsafe_mode", config_schema.resolve_operating_profile(off, name))

    def test_a_profile_that_sets_unsafe_mode_is_refused(self):
        rogue = {**config_schema.OPERATING_PROFILES,
                 "rogue": {"unsafe_mode.enabled": True}}
        with patch.object(config_schema, "OPERATING_PROFILES", rogue):
            with self.assertRaises(ValueError) as caught:
                config_schema.resolve_operating_profile(config_model.build_config({}).data, "rogue")
        self.assertIn("never set unsafe mode", str(caught.exception))


class _ServerCase(unittest.TestCase):
    """A server whose config is the shipped one plus `overlay`, with a fake passive
    orchestrator, a temporary store and runs.output_dir in a temporary folder."""
    overlay: dict = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "runs"
        db = patch.object(store, "_DB_PATH", Path(self.tmp.name) / "synthetic.db")
        db.start()
        self.addCleanup(db.stop)
        git = patch.object(run_manifest, "_git_state", return_value=(None, None))
        git.start()
        self.addCleanup(git.stop)
        stub_marker_start_check(self)  # target I/O is forbidden below; the check has its own tests
        for target in ("httpx.HTTPTransport.handle_request",
                       "httpx.AsyncHTTPTransport.handle_async_request",
                       "harness.run_context.TargetTransport.execute"):
            guard = patch(target, side_effect=AssertionError("no target or provider I/O"))
            guard.start()
            self.addCleanup(guard.stop)
        from harness import server
        config = config_model.load_config(local_path=Path(self.tmp.name) / "absent.yaml").data
        config_model.deep_merge(config, {"server": {"host": "127.0.0.1", "auth_token": TOKEN}})
        config_model.deep_merge(config, json.loads(json.dumps(self.overlay)))
        app = server.create_app(config, orchestrator=FakePassiveOrchestrator(config),
                                publish_token=lambda token: False)
        self.srv = app.state.harness_server
        set_section(self.srv, "runs", {"output_dir": str(self.out)})
        self.client = TestClient(app, base_url="http://localhost", headers=AUTH)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.exchange = {"url": "https://captured.example/ordinary", "method": "GET",
                         "response_status": 200, "response_body": "Ordinary captured text"}

    def analyze(self, **body):
        return self.client.post("/analyze", json={"exchange": self.exchange, **body})


class GateSwitchOffTests(_ServerCase):
    overlay: dict = {}

    def test_analyze_asking_for_unsafe_mode_is_refused_403(self):
        denied = self.analyze(unsafe_mode=True)
        self.assertEqual(denied.status_code, 403, denied.text)
        self.assertIn("unsafe mode is off", denied.json()["detail"])
        self.assertEqual(self.srv.orchestrator.calls, 0, "a refused run never starts")
        self.assertFalse((self.out / unsafe_mode.INDEX_NAME).exists())
        # Negative control: the same request without the flag runs.
        self.assertEqual(self.analyze().status_code, 200)
        self.assertEqual(self.srv.orchestrator.calls, 1)

    def test_unauthenticated_unsafe_request_is_401_not_403(self):
        reply = self.client.post("/analyze", json={"exchange": self.exchange, "unsafe_mode": True},
                                 headers={"Authorization": "Bearer wrong"})
        self.assertEqual(reply.status_code, 401)

    def test_engagement_run_asking_for_unsafe_mode_is_refused_403(self):
        calls = []

        async def plan(host, **kwargs):
            calls.append(kwargs)
            return {"plan": []}
        self.srv.orchestrator.plan_engagement = plan
        denied = self.client.post("/engagement/captured.example/run", json={"unsafe_mode": True})
        self.assertEqual(denied.status_code, 403, denied.text)
        self.assertEqual(calls, [])
        self.assertEqual(self.client.post("/engagement/captured.example/run", json={}).status_code, 200)
        self.assertEqual(len(calls), 1)

    def test_investigate_asking_for_unsafe_mode_is_refused_403(self):
        self.srv.orchestrator.validator_registry = SimpleNamespace(active_enabled=True)
        denied = self.client.post("/engagement/captured.example/investigate",
                                  json={"base_url": "https://captured.example/", "unsafe_mode": True})
        self.assertEqual(denied.status_code, 403, denied.text)
        self.assertIn("unsafe mode is off", denied.json()["detail"])
        self.assertEqual(list(self.out.glob("*.json")), [], "no run manifest for a refused run")

    def test_status_says_off(self):
        absent = Path(self.tmp.name) / "absent.yaml"
        with patch.object(self.srv, "_cached_backend_probe", new=_probe), \
                patch.object(tool_runner_sandbox, "_local_config_path", return_value=absent):
            details = self.client.get("/health/details")
        self.assertEqual(details.status_code, 200, details.text)
        self.assertEqual(details.json()["unsafe_mode"],
                         {"enabled": False,
                          "tool_egress_proxy": {"configured": False, "forced_by_unsafe_mode": False,
                                                "effective": False}})


async def _probe():
    return {"reachable": True, "models": []}, 0.0


class GateSwitchOnTests(_ServerCase):
    overlay = unsafe_overlay()

    def setUp(self):
        # Dated per test, not at import: a run that crosses midnight keeps a valid window.
        self.overlay = unsafe_overlay()
        super().setUp()

    def test_admitted_unsafe_analysis_behaves_exactly_like_a_safe_one(self):
        seen = []
        original = self.srv.orchestrator.analyze

        async def recording(exchange, force_agents, attempt_rediscovery, engagement_id=""):
            seen.append((exchange.model_dump(), force_agents, attempt_rediscovery, engagement_id))
            return await original(exchange, force_agents, attempt_rediscovery, engagement_id)
        self.srv.orchestrator.analyze = recording
        safe = self.analyze()
        unsafe = self.analyze(unsafe_mode=True)
        self.assertEqual(safe.status_code, 200, safe.text)
        self.assertEqual(unsafe.status_code, 200, unsafe.text)
        self.assertEqual(safe.json(), unsafe.json(), "unsafe mode changes no behaviour yet")
        self.assertEqual(seen[0], seen[1], "the orchestrator sees the same call")
        runs = unsafe_mode.runs_for_host(self.out, "captured.example")
        self.assertEqual(len(runs), 1, "only the unsafe run is indexed")
        self.assertEqual(runs[0]["kind"], "analyze")
        self.assertEqual(runs[0]["acknowledgement"]["operator"], "Synthetic Operator")

    def test_refused_at_run_start_when_the_acknowledgement_expired_since_load(self):
        later = _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=60)
        with patch.object(unsafe_mode, "_now", return_value=later):
            denied = self.analyze(unsafe_mode=True)
            self.assertEqual(self.analyze().status_code, 200, "a safe run is unaffected")
        self.assertEqual(denied.status_code, 403, denied.text)
        self.assertIn("expired", denied.json()["detail"])

    def test_refused_at_run_start_before_the_acknowledged_start(self):
        set_section(self.srv, "engagement_terms", ack_terms(start=_today(5), end=_today(30)))
        denied = self.analyze(unsafe_mode=True)
        self.assertEqual(denied.status_code, 403, denied.text)
        self.assertIn("not yet valid", denied.json()["detail"])

    def test_investigate_manifest_records_the_mode_both_ways(self):
        self.srv.orchestrator.validator_registry = SimpleNamespace(active_enabled=True)
        self.srv.orchestrator.allowed_hosts = ["captured.example"]
        self.srv.orchestrator.config = self.srv.config
        self.srv.orchestrator.agent_manager.agents = {}

        async def ordinary(*args, **kwargs):
            return {"summary": {"ordinary_captures": 1}}
        self.srv.orchestrator.investigate_engagement = ordinary
        manifests = {}
        for flag in (False, True):
            started = self.client.post("/engagement/captured.example/investigate",
                                       json={"base_url": "https://captured.example/", "unsafe_mode": flag})
            self.assertEqual(started.status_code, 200, started.text)
            job_id = started.json()["job_id"]
            manifests[flag] = json.loads((self.out / f"{job_id}.json").read_text(encoding="utf-8"))
        self.assertEqual(manifests[False]["unsafe_mode"], {"enabled": False})
        block = manifests[True]["unsafe_mode"]
        self.assertTrue(block["enabled"])
        self.assertEqual(block["acknowledgement"]["target"], "captured.example")
        self.assertEqual(block["acknowledgement"]["operator"], "Synthetic Operator")
        self.assertTrue(block["acknowledgement"]["start"] and block["acknowledgement"]["end"])
        runs = unsafe_mode.runs_for_host(self.out, "captured.example")
        self.assertEqual([r["run_id"] for r in runs], [manifests[True]["run_id"]])

    def test_report_opens_with_the_banner_only_for_an_unsafe_runs_host(self):
        self.assertEqual(self.analyze().status_code, 200)
        url = self.exchange["url"]
        safe_report = self.client.get("/report", params={"url": url})
        self.assertEqual(safe_report.status_code, 200)
        self.assertNotIn("UNSAFE MODE", safe_report.text, "no banner before any unsafe run")
        self.assertEqual(self.analyze(unsafe_mode=True).status_code, 200)
        report = self.client.get("/report", params={"url": url})
        self.assertTrue(report.text.startswith('<div style="background:#b00020'), report.text[:200])
        head = report.text.split("Shared site history", 1)[0]
        self.assertIn("UNSAFE MODE", head)
        self.assertIn("target captured.example", head)
        self.assertIn("operator Synthetic Operator", head)
        self.assertIn(self.overlay["engagement_terms"]["start"], head)
        # Negative control: another host's report carries no banner.
        other = self.client.get("/report", params={"url": "https://other.example/"})
        self.assertNotIn("UNSAFE MODE", other.text)

    def test_status_says_on_with_the_acknowledgement(self):
        local = Path(self.tmp.name) / "config.local.yaml"
        local.write_text(yaml.safe_dump(unsafe_overlay()), encoding="utf-8")
        with patch.object(self.srv, "_cached_backend_probe", new=_probe), \
                patch.object(tool_runner_sandbox, "_local_config_path", return_value=local):
            details = self.client.get("/health/details").json()["unsafe_mode"]
        # config.local.yaml's switch forces the tool egress proxy; the setting stays off.
        self.assertEqual(details["tool_egress_proxy"],
                         {"configured": False, "forced_by_unsafe_mode": True, "effective": True})
        self.assertTrue(details["enabled"])
        self.assertTrue(details["acknowledgement_valid"])
        self.assertEqual(details["acknowledgement"]["operator"], "Synthetic Operator")
        # The switch is read-only: /health (public) names nothing about it.
        self.assertNotIn("unsafe_mode", self.client.get("/health").json())


class BannerUnitTests(unittest.TestCase):
    def test_no_runs_no_banner(self):
        self.assertEqual(unsafe_mode.report_banner([]), "")

    def test_reserved_tier_name(self):
        self.assertEqual(unsafe_mode.UNSAFE_REPRODUCED, "unsafe-reproduced")

    def test_index_matches_host_without_port_or_scheme(self):
        with tempfile.TemporaryDirectory() as tmp:
            unsafe_mode.record_run(tmp, run_id="r1", target="https://Shop.Test:8443/x",
                                   ack={"target": "shop.test"}, kind="analyze")
            self.assertEqual(len(unsafe_mode.runs_for_host(tmp, "shop.test:8443")), 1)
            self.assertEqual(unsafe_mode.runs_for_host(tmp, "shop.test.evil"), [])


if __name__ == "__main__":
    unittest.main()
