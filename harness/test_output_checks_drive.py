"""P14's checks through investigate_engagement's coverage drive: a finding a flaw when they are on, and with the switches off
the requests of a run without them."""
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
from harness.testing_fixtures.output_runs import CLASSES, LEGS
from harness.testing_fixtures.output_server import ADDRESSES, TOKENS, World
from harness.testing_fixtures.reset_server import folder_to
from harness.validators.factory import SPECS

setUpModule, tearDownModule = module_temp_store()
ROWS = {"AV-MAIL-HEADER-01": "mail_header", "WSTG-INJT-10": "mail_command", "WSTG-INJT-21": "export_formula",
        "WSTG-INJT-13": "format_string"}


class DriveTests(unittest.TestCase):
    def drive(self, words, legs, sink=True):
        """(statuses of P14's cells, the findings, the world); `legs`: leg -> its section, {} for the shipped one."""
        with TemporaryDirectory() as folder:
            world = World(words, folder_to(Path(folder)))
            roles = [RoleSession("anonymous", {}), *(
                RoleSession("user", {"Authorization": f"Bearer {t}"}, name=u) for u, t in TOKENS.items())]
            config = caller._config()
            config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
            validators = config["validators"]
            for name in SPECS:
                if name not in LEGS:
                    validators.setdefault(name, {})["enabled"] = False
            for name in LEGS:
                validators[name] = {**validators.get(name, {}), **legs.get(name, {})}
            validators["mutating_ceiling_by_check"] = dict.fromkeys(LEGS, 20)
            config["mail_sink"] = {**config.get("mail_sink", {}), "enabled": sink, "folder": folder, "addresses": dict(ADDRESSES),
                                   "max_mails": 40, "seconds_between_mails": 0.0, "wait_seconds": 0.5}

            async def go(base):
                orch = Orchestrator(config)
                orch.engagement_coverage_drive = True
                orch.run_active_probe = AsyncMock(return_value={
                    "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
                captures = [world.invitation(), world.capture("GET", "/webmail/list?mailbox=INBOX"),
                            *world.exports(users="alice bob"), world.capture("GET", "/hello?name=ann")]
                async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                             gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                    return await orch.investigate_engagement(base, roles, max_nodes=0, step_budget=4, max_chain_rounds=0,
                                                             discovery_max_pages=2, discovery_max_probes=5, run_context=run,
                                                             seed_exchanges=captures)
            with LoopbackApp(world) as app:
                world.base = app.base
                with caller.chain_patch("shape_precondition_legs", return_value=[]):
                    result = asyncio.run(go(app.base))
        matrix = CoverageMatrix.from_dict(result["coverage"]["checkpoint"]["matrix"])
        cells = {}
        for (_identity, _endpoint, row), cell in matrix.cells().items():
            if row in ROWS:
                cells.setdefault(row, set()).add(cell.status)
        return cells, [f for f in result["findings"] if f["vulnerability_class"] in CLASSES.values()], world

    def test_on_each_flaw_is_a_finding_of_its_class(self):
        cells, findings, world = self.drive("raw_header raw_command raw_cells c_format", {leg: {"enabled": True} for leg in LEGS})
        for row in ROWS:
            self.assertIn(CellStatus.CONFIRMED, cells[row], row)
        self.assertEqual({f["vulnerability_class"] for f in findings if f["confirmed"]}, set(CLASSES.values()))
        self.assertEqual({f["severity"] for f in findings if f["vulnerability_class"] == "formula_injection"}, {"low"})
        # Every object of export_formula is deleted. format_string's POSTs to the same address stay, and its result says so.
        left = [n for i, n in world.notes.items() if i != 1]
        self.assertFalse([n for n in left if re.search(r"\d{5}\+\d{5}", n["title"] + n["note"])])
        self.assertTrue(all(re.search(r"[%{]", n["title"] + n["note"]) for n in left), left)

    def test_on_a_sound_application_has_no_finding(self):
        cells, findings, _ = self.drive("", {leg: {"enabled": True} for leg in LEGS})
        self.assertEqual([f for f in findings if f["confirmed"]], [])
        for row in ROWS:
            self.assertNotIn(CellStatus.CONFIRMED, cells[row], row)
            self.assertIn(CellStatus.NOT_DETECTED, cells[row], row)

    def test_each_switch_turns_on_its_own_check_alone(self):
        for leg in LEGS:
            cells, _, _ = self.drive("raw_header raw_command raw_cells c_format", {leg: {"enabled": True}})
            self.assertEqual({ROWS[row] for row, found in cells.items() if CellStatus.CONFIRMED in found}, {leg})

    def test_off_the_same_requests_go_out(self):
        sent = {}
        with mock.patch("harness.mail_sink.Mailroom.ready", side_effect=AssertionError("the mailbox was opened")):
            for name, legs, sink in (("shipped", {}, False), ("off", {leg: {"enabled": False} for leg in LEGS}, False),
                                     ("sink alone", {}, True)):
                cells, findings, world = self.drive("raw_header raw_command raw_cells c_format", legs, sink)
                self.assertEqual(findings, [])
                self.assertFalse({CellStatus.CONFIRMED, CellStatus.NOT_DETECTED} & set().union(*cells.values()))
                self.assertEqual(world.mails, [])
                # The discovery's own made-up names differ from run to run.
                sent[name] = [(m, re.sub(r"[0-9a-f]{16,}", "*", urlsplit(p).path)) for m, p, _ in world.seen]
        self.assertEqual(sent["shipped"], sent["off"])
        self.assertEqual(sent["shipped"], sent["sink alone"])
        # The same run with the checks' classes taken out of the factory: what was sent before they existed.
        with mock.patch.dict(SPECS), mock.patch.dict(LEGS):
            for leg in list(LEGS):
                SPECS.pop(leg)
                LEGS.pop(leg)
            _, _, world = self.drive("raw_header raw_command raw_cells c_format", {}, False)
        self.assertEqual(sent["shipped"], [(m, re.sub(r"[0-9a-f]{16,}", "*", urlsplit(p).path)) for m, p, _ in world.seen])


if __name__ == "__main__":
    unittest.main()
