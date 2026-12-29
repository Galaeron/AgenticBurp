"""browser_isolation through its caller: the engagement's coverage drive runs it on captured pages, its
proofs become findings, and with the switch off a run sends what it sent without the check."""
import asyncio
import re
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

from harness import browser_driver, engagement, orchestrator_chain_coverage
from harness.chain_stage_patch import chain_patch
from harness.coverage_model import CellStatus, CoverageMatrix
from harness.role_crawl import RoleSession
from harness.test_browser_isolation import FREE, LOGIN, SID, Target, capture
from harness.test_spa_route_xss import _config
from harness.testing_fixtures import isolation_pages as ip
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import factory

setUpModule, tearDownModule = module_temp_store()
_CHROMIUM = chromium_available()
FRAME, SCRIPT, LEAK = "AV-CLNT-FRAME-01", "WSTG-CLNT-13", "AV-CLNT-LEAK-01"
ROLE = RoleSession("customer", LOGIN)
PAGES = {"/account": ip.FRAME_FLAWS["form"], "/me": ip.SCRIPT_FLAWS["callback"], "/plain": ip.LEAK_SAFE["same_shape"]}


def serve(asked: ip.Asked) -> ip.Answer:
    page = PAGES.get(asked.path)
    if page is None:
        return ip.Answer("no such page", status=404)
    answer = page(asked)
    # A sliding session. The engagement's templates keep no Set-Cookie: the check learns the rule from this.
    return answer._replace(headers=(*answer.headers, ("Set-Cookie", FREE.replace("=x", f"={SID}")))) if asked.signed_in else answer


def drive(target: Target, *, on: bool, pages=tuple(PAGES), legs=()):
    """investigate_engagement's coverage drive over the captured pages; every other browser leg is
    off, and the agent's probe is stubbed."""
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
            state.record_template(base + path, "GET", capture(serve, base + path))
        state.ingest_identity(f"rolecrawl:{principal}", "customer", source="seed")
        return state, SimpleNamespace(auth_bypass_candidates=[], idor_candidates=[], idor_findings=[])

    cfg = _config(enabled=legs)
    cfg["validators"]["browser_isolation"].update(enabled=on, wait_ms=150, max_pages=100)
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
        with Target(serve) as target, patch.object(browser_driver, "default_driver", lambda *a, **k: slow):
            cls.matrix, cls.result = drive(target, on=True)
            cls.sent = list(target.sent)

    def status(self, path, check):
        return {r.status for _, r in self.matrix.cases_for_cell(ROLE.principal_id(), f"GET {path}", check)}

    def test_each_flaw_is_confirmed_on_its_own_row(self):
        self.assertEqual(self.status("/account", FRAME), {CellStatus.CONFIRMED})
        self.assertEqual(self.status("/me", SCRIPT), {CellStatus.CONFIRMED})
        self.assertEqual(self.status("/plain", LEAK), {CellStatus.NOT_DETECTED})

    def test_the_proofs_become_findings_and_nothing_else_does(self):
        found = {(f["vulnerability_class"], urlsplit(f["url"]).path)
                 for f in self.result["findings"] if f.get("confirmed")}
        self.assertEqual(found, {("framed_action", "/account"), ("script_inclusion", "/me")})

    def test_no_write_reached_the_target(self):
        self.assertEqual({method for method, _ in self.sent}, {"GET"})


class OffTests(unittest.TestCase):
    def test_off_a_run_sends_what_it_sent_without_the_check(self):
        def refuse(*a, **k):
            raise AssertionError("a browser was asked for")
        legs = orchestrator_chain_coverage._REGISTRY_LEGS
        seen = []
        with patch.object(browser_driver.PlaywrightDriver, "page_probe", refuse):
            for specs, registry in ((factory.SPECS, legs),
                                    ({k: v for k, v in factory.SPECS.items() if k != "browser_isolation"},
                                     tuple(x for x in legs if x != "browser_isolation"))):
                with Target(serve) as target, patch.object(factory, "SPECS", specs), \
                        patch.object(orchestrator_chain_coverage, "_REGISTRY_LEGS", registry):
                    drive(target, on=False, legs=("cors", "path_traversal", "header_injection"))
                    seen.append(sorted((m, re.sub(r"[0-9a-f]{8,}", "*", urlsplit(p).path)) for m, p in target.sent))
        self.assertGreater(len(seen[0]), 10, "the run sent next to nothing")
        self.assertEqual(seen[0], seen[1])


if __name__ == "__main__":
    unittest.main()
