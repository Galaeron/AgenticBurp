"""The reset flow through investigate_engagement's coverage drive: a verdict a class when it is on, and with the
switches off the requests of a run without it and no open port."""
import asyncio
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock
from unittest.mock import AsyncMock
from urllib.parse import urlsplit

from harness import test_param_dispatch_caller as caller
from harness.coverage_model import CellStatus, CoverageMatrix
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.reset_server import PASSWORDS, TOKENS, USERS, World, folder_to
from harness.validators.factory import SPECS

setUpModule, tearDownModule = module_temp_store()
ROWS = {f"AV-RESET-{name}-01" for name in ("HOST", "REUSE", "SWAP", "BOUND", "CHANGE")}


class DriveTests(unittest.TestCase):
    def drive(self, words, flow, sink):
        """(statuses of the reset rows' cells, the findings, the world)."""
        with TemporaryDirectory() as folder:
            world = World(words, folder_to(Path(folder)))
            roles = [RoleSession("anonymous", {}), *(
                RoleSession("user", {"Authorization": f"Bearer {TOKENS[u]}"}, name=u, login=world.login(u)) for u in USERS)]
            config = caller._config()
            config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
            validators = config["validators"]
            for name in SPECS:
                if name != "reset_flow":
                    validators.setdefault(name, {})["enabled"] = False
            validators["reset_flow"] = {**validators.get("reset_flow", {}), **flow}
            validators["mutating_ceiling_by_check"] = {"reset_flow": 20}
            config["mail_sink"] = {**config.get("mail_sink", {}), "folder": folder, "addresses": dict(USERS), "max_mails": 100,
                                   "seconds_between_mails": 0.0, "wait_seconds": 2.0, **sink}

            async def go(base):
                orch = Orchestrator(config)
                orch.engagement_coverage_drive = True
                orch.run_active_probe = AsyncMock(return_value={
                    "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
                async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                             gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                    return await orch.investigate_engagement(base, roles, max_nodes=0, step_budget=4, max_chain_rounds=0,
                                                             discovery_max_pages=2, discovery_max_probes=5, run_context=run,
                                                             seed_exchanges=world.captures())
            with LoopbackApp(world) as app:
                world.base = app.base
                with caller.chain_patch("shape_precondition_legs", return_value=[]):
                    result = asyncio.run(go(app.base))
        matrix = CoverageMatrix.from_dict(result["coverage"]["checkpoint"]["matrix"])
        cells = {}
        for (_identity, _endpoint, row), cell in matrix.cells().items():
            if row in ROWS:
                cells.setdefault(row, set()).add(cell.status)
        return cells, result["findings"], world

    def test_on_the_flaw_is_a_finding_of_its_class(self):
        cells, findings, world = self.drive("used_twice", {"enabled": True}, {"enabled": True})
        self.assertIn(CellStatus.CONFIRMED, cells["AV-RESET-REUSE-01"])
        for row in ROWS - {"AV-RESET-REUSE-01"}:
            self.assertNotIn(CellStatus.CONFIRMED, cells[row], row)
            self.assertIn(CellStatus.NOT_DETECTED, cells[row], row)
        found = [f for f in findings if f["vulnerability_class"].startswith("reset_")]
        self.assertEqual({f["vulnerability_class"] for f in found}, {"reset_token_reuse"})
        self.assertTrue(all(f["confirmed"] for f in found))
        self.assertEqual(world.passwords, PASSWORDS)
        self.assertEqual([s for s in world.secrets - set(TOKENS.values()) if s in repr(findings)], [])

    def test_off_the_same_requests_go_out_and_no_port_opens(self):
        sent = {}
        with mock.patch("harness.mail_sink.Mailroom.ready", side_effect=AssertionError("the mailbox was opened")):
            for name, flow, sink in (("shipped", {}, {}), ("off", {"enabled": False, "max_requests": 90}, {"enabled": False}),
                                     ("sink alone", {}, {"enabled": True})):
                cells, findings, world = self.drive("used_twice", flow, sink)
                self.assertFalse([f for f in findings if f["vulnerability_class"].startswith("reset_")])
                self.assertFalse({CellStatus.CONFIRMED, CellStatus.NOT_DETECTED} & set().union(*cells.values()))
                self.assertEqual(world.mails, 0)
                # The discovery's own made-up names differ from run to run.
                sent[name] = [(m, re.sub(r"[0-9a-f]{16,}", "*", urlsplit(p).path)) for m, p in world.seen]
        self.assertEqual(sent["shipped"], sent["off"])
        self.assertEqual(sent["shipped"], sent["sink alone"])


if __name__ == "__main__":
    unittest.main()
