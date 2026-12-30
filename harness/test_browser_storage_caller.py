"""browser_storage through its caller: the engagement's coverage drive runs it on captured pages, its proofs
become findings, and with the switch off a run sends what it sent without the check."""
import asyncio
import re
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

from harness import browser_driver, engagement, engagement_builder, orchestrator_chain_coverage
from harness.chain_stage_patch import chain_patch
from harness.coverage_model import CellStatus, CoverageMatrix
from harness.role_crawl import RoleSession
from harness.test_browser_storage import _CHROMIUM, LOGIN, Target, capture
from harness.test_spa_route_xss import _config
from harness.testing_fixtures import storage_pages as sp
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.login_pages import LoginShop
from harness.validators import factory

setUpModule, tearDownModule = module_temp_store()
STORAGE, POLICY = "WSTG-CLNT-12", "AV-CLNT-CSP-01"
PAGES = ("/stored/local", "/stored/nothing")


def drive(target: Target, *, on: bool, legs=(), pages=PAGES, login=None):
    """investigate_engagement's coverage drive over the captured pages; every other browser leg is off."""
    from harness.orchestrator import Orchestrator
    from harness.orchestrator_helpers import per_run_gate_config
    from harness.run_context import RunContext
    token = target.shop.new_session()
    role = RoleSession("customer", {"Cookie": f"sid={token}"}, login=login)
    principal = role.principal_id()

    def canned(base_url, roles, **kw):
        if login:
            engagement_builder.register_role_sessions(kw["run_context"], base_url, roles)     # as build_engagement does first
        state = engagement.EngagementState(host="127.0.0.1")
        for path in pages:
            state.ingest_role_crawl({"endpoints": [{
                "method": "GET", "path": path, "by_role": {"customer": 200}, "reachable_roles": ["customer"],
                "object_scoped": False}], "idor_findings": []})
            state.record_template(target.base + path, "GET", capture(target, path, token))
        state.ingest_identity(f"rolecrawl:{principal}", "customer", source="seed")
        return state, SimpleNamespace(auth_bypass_candidates=[], idor_candidates=[], idor_findings=[])

    cfg = _config(enabled=legs)
    cfg["validators"]["browser_storage"].update(enabled=on, stored_credentials=on, wait_ms=100, max_pages=100)
    if login:
        cfg["validators"]["browser_storage"]["login_form"] = True
        cfg["validators"].update(allow_mutating_replay=True, mutating_ceiling_by_check={"browser_storage": 1})
    orch = Orchestrator(cfg)
    orch.engagement_coverage_drive = orch.engagement_coverage_case_drive = True
    orch.run_active_probe = AsyncMock(return_value={
        "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})

    async def investigate():
        async with RunContext.create(allowed_hosts=["127.0.0.1"], config=cfg,
                                     gate_config=per_run_gate_config(cfg, orch.validator_registry)) as run:
            return await orch.investigate_engagement(target.base, [role], max_nodes=0, step_budget=4,
                                                     max_chain_rounds=0, run_context=run)
    with patch("harness.engagement_builder.build_engagement", side_effect=canned), \
            chain_patch("shape_precondition_legs", return_value=[]):
        result = asyncio.run(investigate())
    return CoverageMatrix.from_dict(result["coverage"]["checkpoint"]["matrix"]), result, principal


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class CoverageDriveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        slow = browser_driver.PlaywrightDriver(launch_timeout_ms=60_000)
        with Target(sp.Shop()) as target, patch.object(browser_driver, "default_driver", lambda *a, **k: slow):
            cls.matrix, cls.result, cls.principal = drive(target, on=True)
            cls.sent = list(target.sent)

    def status(self, path, check):
        return {r.status for _, r in self.matrix.cases_for_cell(self.principal, f"GET {path}", check)}

    def test_the_flaw_is_confirmed_on_its_own_row(self):
        self.assertEqual(self.status("/stored/local", STORAGE), {CellStatus.CONFIRMED})
        self.assertEqual(self.status("/stored/nothing", STORAGE), {CellStatus.NOT_DETECTED})

    def test_a_part_that_is_off_is_not_reported_as_tested(self):
        self.assertFalse(self.status("/stored/local", POLICY) & {CellStatus.CONFIRMED, CellStatus.NOT_DETECTED})

    def test_the_proof_becomes_a_finding_and_nothing_else_does(self):
        found = {(f["vulnerability_class"], urlsplit(f["url"]).path) for f in self.result["findings"] if f.get("confirmed")}
        self.assertEqual(found, {("stored_credential", "/stored/local")})

    def test_no_write_reached_the_target(self):
        self.assertEqual({m for m, _, _ in self.sent}, {"GET"})


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class LoginFormTests(unittest.TestCase):
    def test_the_login_an_identity_declares_is_typed_once_in_a_run(self):
        slow = browser_driver.PlaywrightDriver(launch_timeout_ms=60_000)
        with Target(LoginShop("token")) as target, patch.object(browser_driver, "default_driver", lambda *a, **k: slow):
            matrix, result, principal = drive(target, on=True, pages=("/account",), login={**LOGIN, "page": "/signin"})
        self.assertEqual([p for p, _ in target.shop.posts], ["/login"])
        self.assertEqual({r.status for _, r in matrix.cases_for_cell(principal, "GET /account", STORAGE)}, {CellStatus.CONFIRMED})
        found = [f for f in result["findings"] if f.get("confirmed") and f["vulnerability_class"] == "stored_credential"]
        self.assertTrue(found)
        self.assertNotIn(sp.PASSWORD, repr(result))


class OffTests(unittest.TestCase):
    def test_off_a_run_sends_what_it_sent_without_the_check(self):
        def refuse(*a, **k):
            raise AssertionError("a browser was asked for")
        legs = orchestrator_chain_coverage._REGISTRY_LEGS
        seen = []
        with patch.object(browser_driver.PlaywrightDriver, "storage_probe", refuse):
            for specs, registry in ((factory.SPECS, legs),
                                    ({k: v for k, v in factory.SPECS.items() if k != "browser_storage"},
                                     tuple(x for x in legs if x != "browser_storage"))):
                with Target(sp.Shop()) as target, patch.object(factory, "SPECS", specs), \
                        patch.object(orchestrator_chain_coverage, "_REGISTRY_LEGS", registry):
                    drive(target, on=False, legs=("cors", "path_traversal", "header_injection"))
                    seen.append(sorted((m, re.sub(r"[0-9a-f]{8,}", "*", urlsplit(p).path)) for m, p, _ in target.sent))
        self.assertGreater(len(seen[0]), 10, "the run sent next to nothing")
        self.assertEqual(seen[0], seen[1])


if __name__ == "__main__":
    unittest.main()
