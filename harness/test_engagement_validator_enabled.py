"""Caller-level regression: `validators.<name>.enabled: false` holds on the engagement legs path.

The engagement path (orchestrator_chain_legs.py) builds most of its confirmation legs itself,
outside the ValidatorRegistry. Before this fix it never asked whether config had turned a
validator off: with `validators.sqlmap.enabled: false` the registry held no sqlmap, yet the
worklist's shape-precondition leg still ran SqlmapValidator.validate and confirmed with it.
Every test here drives the real `investigate_engagement` and asserts on the validator's own
call count; the enabled run is the negative control, proving the leg is reached at all.
"""
from __future__ import annotations

import asyncio
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import yaml

from harness import engagement_builder, role_crawl, worklist_investigator
from harness.chain_stage_patch import chain_patch
from harness.engagement import EngagementState
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.role_crawl import RoleSession
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.base import ValidationResult
from harness.validators.registry import ValidatorRegistry
from harness.validators.sqlmap import SqlmapValidator

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()


_HARNESS = Path(__file__).resolve().parent
BASE = "http://shop.test/"
CAPTURE = HttpExchange(
    method="GET", url=f"{BASE}filter?category=Pets", request_headers={},
    response_status=200, response_headers={"Content-Type": "text/html"},
    response_body="pets")


def _config(*, validators_enabled=True, sqlmap_enabled=True) -> dict:
    cfg = yaml.safe_load((_HARNESS / "config.yaml").read_text(encoding="utf-8")) or {}
    cfg.setdefault("coordinator", {})["cloud_primary"] = False
    cfg.setdefault("critique", {})["enabled"] = False
    validators = cfg.setdefault("validators", {})
    validators["active_enabled"] = True
    validators["allow_mutating_replay"] = False
    validators["enabled"] = validators_enabled
    validators.setdefault("sqlmap", {})["enabled"] = sqlmap_enabled
    cfg.setdefault("iterative_agent", {})["enabled"] = True
    eng = cfg.setdefault("engagement", {})
    eng["auto_escalate"] = False
    eng["feature_crawl"] = False
    eng["coverage_drive_legs"] = False
    cfg.setdefault("server", {})["allowed_hosts"] = ["shop.test"]
    return cfg


async def _build(base_url, roles, **kwargs):
    state = EngagementState(host="shop.test")
    state._ep("GET", "/filter")
    rc = role_crawl.RoleCrawlResult(base_url=base_url)
    rc.captured.append(CAPTURE)
    return state, rc


class EngagementLegHonoursEnabledFlagTest(unittest.TestCase):
    def _run(self, cfg):
        """Drive investigate_engagement over one SQLi-shaped worklist node; return
        (SqlmapValidator.validate call count, the node's findings)."""
        async def investigate(*args, **kwargs):
            node = {"method": "GET", "path": "/filter",
                    "template": {"method": "GET", "query": "category=Pets",
                                 "body": "", "content_type": "", "object_id": None}}
            exchange = worklist_investigator._seed_exchange(BASE, node, {}, "1")
            findings = await kwargs["precondition_fn"](node, exchange)
            return [{"path": "/filter", "method": "GET",
                     "findings_detail": findings, "confirmed": bool(findings)}]

        confirmed = ValidationResult(
            validator="sqlmap", status="confirmed", finding_class="sqli",
            confidence=0.99, summary="boolean differential",
            evidence="true/false responses differed")
        validate = AsyncMock(return_value=confirmed)
        orch = Orchestrator(cfg)
        orch.allowed_hosts = ["shop.test"]
        with patch.object(engagement_builder, "build_engagement", new=_build), \
             patch.object(worklist_investigator, "investigate_worklist", new=investigate), \
             chain_patch("review_captured_exchanges", new=AsyncMock(return_value=0)), \
             chain_patch("universal_header_audit", new=AsyncMock(return_value=0)), \
             patch.object(SqlmapValidator, "validate", new=validate), \
             patch.object(orch, "_persist_confirmation_proof",
                          new=AsyncMock(return_value=(False, None, "test"))):
            result = asyncio.run(orch.investigate_engagement(
                BASE, [RoleSession("anonymous", {})], max_nodes=1,
                max_chain_rounds=0, discovery_max_probes=1, stop_on_confirm=False))
        return validate.await_count, result["outcomes"][0]["findings_detail"]

    def test_enabled_sqlmap_runs_and_confirms(self):
        # Negative control: without it, a leg that is never reached would pass the
        # disabled tests below by sending nothing.
        calls, findings = self._run(_config())
        self.assertEqual(calls, 1)
        self.assertEqual([f.get("confirmed_by_leg") for f in findings], ["sqlmap"])

    def test_disabled_sqlmap_is_not_run_and_confirms_nothing(self):
        calls, findings = self._run(_config(sqlmap_enabled=False))
        self.assertEqual(calls, 0)
        self.assertFalse(any(f.get("confirmed") for f in findings))

    def test_validators_enabled_false_turns_off_the_leg(self):
        calls, findings = self._run(_config(validators_enabled=False))
        self.assertEqual(calls, 0)
        self.assertFalse(any(f.get("confirmed") for f in findings))


class ConfigDisabledRuleTest(unittest.TestCase):
    """ValidatorRegistry.config_disabled: the registry's own enabled rule, by validator."""

    @staticmethod
    def _named(name):
        return type("V", (), {"name": name})()

    def _registry(self, **sections):
        cfg = yaml.safe_load((_HARNESS / "config.yaml").read_text(encoding="utf-8")) or {}
        for key, value in sections.items():
            cfg.setdefault("validators", {})[key] = value
        return ValidatorRegistry(cfg)

    def test_shipped_config_disables_nothing_the_legs_build(self):
        registry = self._registry()
        for name in ("sqlmap", "ssti", "race_condition_validator", "jwt_forge", "cross_identity"):
            self.assertEqual(registry.config_disabled(self._named(name)), "", name)

    def test_name_with_validator_suffix_uses_its_config_key(self):
        registry = self._registry(race_condition={"enabled": False})
        self.assertIn("validators.race_condition.enabled",
                      registry.config_disabled(self._named("race_condition_validator")))

    def test_cross_identity_flag_does_not_disable_the_engagement_leg(self):
        # Its flag arms only the registry's tester-fed instance (orchestrator_chain_coverage).
        registry = self._registry(cross_identity={"enabled": False})
        self.assertEqual(registry.config_disabled(self._named("cross_identity")), "")

    def test_global_switch_disables_every_validator(self):
        registry = self._registry(enabled=False)
        self.assertEqual(registry.config_disabled(self._named("ssti")),
                         "validators.enabled is false")


if __name__ == "__main__":
    unittest.main()
