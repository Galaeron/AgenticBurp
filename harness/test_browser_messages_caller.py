"""browser_messages through its caller: the engagement's coverage drive runs it on captured pages,
its proofs become findings, and with the switch off a run sends what it sent without the check.
"""
import asyncio
import re
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

from harness import browser_driver, engagement, orchestrator_chain_coverage
from harness.chain_stage_patch import chain_patch
from harness.coverage_model import CellStatus, CoverageMatrix
from harness.models import HttpExchange
from harness.role_crawl import RoleSession
from harness.test_browser_messages import HTML, LOGIN, Target
from harness.test_spa_route_xss import _config
from harness.testing_fixtures import browser_pages as bp
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import factory

setUpModule, tearDownModule = module_temp_store()
_CHROMIUM = chromium_available()
MESSAGES, PATH, REDIRECT = "WSTG-CLNT-11", "AV-CLNT-PATH-01", "AV-CLNT-REDIRECT-01"
ROLE = RoleSession("customer", LOGIN)
PAGES = {"/inbox": bp.MESSAGE_FLAWS["no_check"], "/item": bp.PATH_FLAWS["marks_read"],
         "/go": bp.REDIRECT_FLAWS["slash_only"], "/plain": bp.MESSAGE_SAFE["origin_exact"]}
QUERY = {"/item": "?id=5", "/go": "?next=/home"}


def drive(target: Target, *, on: bool, pages=tuple(PAGES), legs=(), leg="browser_messages", query=QUERY, **options):
    """investigate_engagement's coverage drive over the captured pages; every browser leg but
    `leg` is off, and the agent's probe is stubbed."""
    from harness.orchestrator import Orchestrator
    from harness.orchestrator_helpers import per_run_gate_config
    from harness.run_context import RunContext
    base = f"http://127.0.0.1:{target.port}"
    principal = ROLE.principal_id()

    def canned(base_url, roles, **kw):
        state = engagement.EngagementState(host="127.0.0.1")
        for path in pages:
            state.ingest_role_crawl({"endpoints": [{
                "method": "GET", "path": path, "by_role": {"customer": 200}, "reachable_roles": ["customer"],
                "object_scoped": False}], "idor_findings": []})
            url = f"{base}{path}{query.get(path, '')}"
            state.record_template(url, "GET", HttpExchange(
                method="GET", url=url, request_headers=dict(LOGIN), response_status=200, response_headers=HTML,
                response_body="<html></html>"))
        state.ingest_identity(f"rolecrawl:{principal}", "customer", source="seed")
        return state, SimpleNamespace(auth_bypass_candidates=[], idor_candidates=[], idor_findings=[])

    cfg = _config(enabled=legs)
    cfg["validators"][leg].update(enabled=on, **{"wait_ms": 300, **options})
    orch = Orchestrator(cfg)
    orch.engagement_coverage_drive = orch.engagement_coverage_case_drive = True
    orch.run_active_probe = AsyncMock(return_value={
        "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})

    async def investigate():
        async with RunContext.create(allowed_hosts=["127.0.0.1"], config=cfg,
                                     gate_config=per_run_gate_config(cfg, orch.validator_registry)) as run:
            return await orch.investigate_engagement(base, [ROLE], max_nodes=0, step_budget=4,
                                                     max_chain_rounds=0, run_context=run)
    with patch("harness.engagement_builder.build_engagement", side_effect=canned), \
            chain_patch("shape_precondition_legs", return_value=[]):
        result = asyncio.run(investigate())
    return CoverageMatrix.from_dict(result["coverage"]["checkpoint"]["matrix"]), result


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class CoverageDriveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        slow = browser_driver.PlaywrightDriver(launch_timeout_ms=60_000)
        cls.matrix, cls.found, cls.sent = {}, set(), []
        # Two runs: the pages of all four take more than the 20 loads of one.
        for pages in (("/inbox", "/plain"), ("/item", "/go")):
            with Target(PAGES) as target, patch.object(browser_driver, "default_driver", lambda *a, **k: slow):
                matrix, result = drive(target, on=True, pages=pages)
                cls.matrix.update(dict.fromkeys(pages, matrix))
                cls.found |= {(f["vulnerability_class"], urlsplit(f["url"]).path)
                              for f in result["findings"] if f.get("confirmed")}
                cls.sent += target.sent

    def status(self, path, check):
        found = {r.status for _, r in self.matrix[path].cases_for_cell(ROLE.principal_id(), f"GET {path}", check)}
        self.assertTrue(found, f"no {check} case for {path}")
        return found

    def test_each_flaw_is_confirmed_on_its_own_row(self):
        for path, check in (("/inbox", MESSAGES), ("/item", PATH), ("/go", REDIRECT)):
            with self.subTest(page=path):
                self.assertEqual(self.status(path, check), {CellStatus.CONFIRMED})
        self.assertEqual(self.status("/plain", MESSAGES), {CellStatus.NOT_DETECTED})

    def test_the_proofs_become_findings_and_nothing_else_does(self):
        self.assertEqual(self.found, {("web_messaging", "/inbox"), ("client_request_path", "/item"),
                                      ("open_redirect", "/go")})

    def test_no_write_reached_the_target(self):
        self.assertEqual({method for method, _ in self.sent}, {"GET"})


class OffTests(unittest.TestCase):
    def test_off_a_run_sends_what_it_sent_without_the_check(self):
        def refuse(*a, **k):
            raise AssertionError("a browser was asked for")
        seen = []
        with patch.object(browser_driver.PlaywrightDriver, "page_probe", refuse):
            for specs, legs in ((factory.SPECS, orchestrator_chain_coverage._REGISTRY_LEGS),
                                ({k: v for k, v in factory.SPECS.items() if k != "browser_messages"},
                                 tuple(x for x in orchestrator_chain_coverage._REGISTRY_LEGS if x != "browser_messages"))):
                with Target(PAGES) as target, patch.object(factory, "SPECS", specs), \
                        patch.object(orchestrator_chain_coverage, "_REGISTRY_LEGS", legs):
                    drive(target, on=False, legs=("cors", "path_traversal", "header_injection"))
                    seen.append(sorted((m, re.sub(r"[0-9a-f]{8,}", "*", urlsplit(p).path)) for m, p in target.sent))
        self.assertGreater(len(seen[0]), 10, "the run sent next to nothing")
        self.assertEqual(seen[0], seen[1])


if __name__ == "__main__":
    unittest.main()
