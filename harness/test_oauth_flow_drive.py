"""The finished OAuth flows through investigate_engagement's coverage drive: a verdict a class when
they are on, and with the switch off the requests of a run without them."""
import asyncio
import re
import unittest
from unittest.mock import AsyncMock
from urllib.parse import urlsplit

from harness import test_param_dispatch_caller as caller
from harness.coverage_model import CellStatus, CoverageMatrix
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.testing_fixtures import oauth_server as server
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.factory import SPECS

setUpModule, tearDownModule = module_temp_store()
ROWS = {"AV-OAUTH-REDIRECT-01", "AV-OAUTH-PKCE-01", "AV-OAUTH-REPLAY-01", "AV-OAUTH-BINDING-01", "AV-OAUTH-LINK-01",
        "AV-OAUTH-SCOPE-01"}


class DriveTests(unittest.TestCase):
    def drive(self, word, section):
        """(statuses of the authorization request's cells, the findings, the world)."""
        world = server.World(word)
        roles = [RoleSession("anonymous", {}),
                 RoleSession("user", {"Authorization": f"Bearer {server.API_TOKENS['alice']}"}, name="alice", login=server.login())]
        config = caller._config()
        config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
        validators = config["validators"]
        for name in SPECS:
            if name not in ("oauth", "oauth_flow"):
                validators.setdefault(name, {})["enabled"] = False
        validators["oauth"] = {**validators["oauth"], **section}
        validators["mutating_ceiling_by_check"] = {"oauth_flow": 20}

        async def go(base):
            orch = Orchestrator(config)
            orch.engagement_coverage_drive = True
            orch.run_active_probe = AsyncMock(return_value={
                "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                return await orch.investigate_engagement(base, roles, max_nodes=0, step_budget=4, max_chain_rounds=0,
                                                         discovery_max_pages=2, discovery_max_probes=5, run_context=run, seed_exchanges=exchanges)
        with LoopbackApp(world) as app:
            world.base = app.base
            exchanges = server.captures(world, partner=False)
            with caller.chain_patch("shape_precondition_legs", return_value=[]):
                result = asyncio.run(go(app.base))
        matrix = CoverageMatrix.from_dict(result["coverage"]["checkpoint"]["matrix"])
        cells = {}
        for (_identity, _endpoint, row), cell in matrix.cells().items():
            if row in ROWS:
                cells.setdefault(row, set()).add(cell.status)
        return cells, result["findings"], world

    def test_on_the_flaw_is_a_finding_of_its_class(self):
        cells, findings, world = self.drive("code_twice", {"complete_flows": True})
        self.assertIn(CellStatus.CONFIRMED, cells["AV-OAUTH-REPLAY-01"])
        for row in ROWS - {"AV-OAUTH-REPLAY-01"}:
            self.assertNotIn(CellStatus.CONFIRMED, cells[row], row)
            self.assertIn(CellStatus.NOT_DETECTED, cells[row], row)
        found = [f for f in findings if f["vulnerability_class"].startswith("oauth_")]
        self.assertEqual({f["vulnerability_class"] for f in found}, {"oauth_code_replay"})
        self.assertTrue(all(f["confirmed"] for f in found))
        self.assertEqual(world.login_posts, 1)
        self.assertEqual(len(world.tokens), 0)
        self.assertEqual([s for s in world.secrets - set(server.API_TOKENS.values()) if s in repr(findings)], [])

    def test_off_the_same_requests_go_out(self):
        sent = {}
        for name, section in (("shipped", {}), ("off", {"complete_flows": False, "max_flows": 8})):
            cells, findings, world = self.drive("code_twice", section)
            self.assertFalse([f for f in findings if f["vulnerability_class"].startswith("oauth_")])
            self.assertFalse({CellStatus.CONFIRMED, CellStatus.NOT_DETECTED} & set().union(*cells.values()))
            self.assertEqual((world.login_posts, world.issued), (0, 0))
            # The discovery's own made-up names differ from run to run.
            sent[name] = [(m, re.sub(r"[0-9a-f]{16,}", "*", urlsplit(p).path)) for m, p in world.seen]
        self.assertEqual(sent["shipped"], sent["off"])


if __name__ == "__main__":
    unittest.main()
