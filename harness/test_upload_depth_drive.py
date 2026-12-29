"""validators.upload_depth through investigate_engagement's coverage drive: a finding a flaw when its switch is on, and with
the switches off the requests of a run without the checks. Also the switches themselves."""
import asyncio
import re
import unittest
from unittest import mock
from unittest.mock import AsyncMock

from harness import guardrails, test_param_dispatch_caller as caller
from harness.config_schema import resolve_operating_profile
from harness.coverage_model import CellStatus, CoverageMatrix
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.upload_runs import LEGS
from harness.testing_fixtures.upload_server import TOKEN, World
from harness.validators.factory import SPECS, UPLOAD_DEPTH, ValidatorFactory, validator_class

setUpModule, tearDownModule = module_temp_store()
# row -> (leg, the flaw of World that it proves)
ROWS = {"AV-UPLOAD-PHOTO-01": ("upload_photo", "keeps"), "AV-UPLOAD-KINDS-01": ("upload_two_kinds", "pages"),
        "AV-UPLOAD-ACTIVE-01": ("upload_active", "runs"), "AV-UPLOAD-TOOLS-01": ("upload_tools", "renders"),
        "AV-REMOTE-INCLUDE-01": ("remote_include", "includes")}
FLAWS = " ".join(flaw for _, flaw in ROWS.values())
CLASSES = {leg: LEGS[leg].finding_class for leg in LEGS}


class DriveTests(unittest.TestCase):
    def drive(self, words, switches, practice=("127.0.0.1",)):
        """(statuses of the rows' cells, the findings, the world); `switches`: what validators.upload_depth changes."""
        world = World(words)
        config = caller._config()
        config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
        validators = config["validators"]
        for name in SPECS:
            if name not in LEGS:
                validators.setdefault(name, {})["enabled"] = False
        validators["upload_depth"] = {**validators.get("upload_depth", {}), "callback_timeout": 0.3, **switches}
        validators["mutating_ceiling_by_check"] = dict.fromkeys(LEGS, 20)
        config.setdefault("engagement", {})["practice_targets"] = list(practice)

        async def go(base):
            orch = Orchestrator(config)
            orch.engagement_coverage_drive = True
            orch.run_active_probe = AsyncMock(return_value={
                "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
            roles = [RoleSession("anonymous", {}), RoleSession("user", {"Authorization": TOKEN}, name="alice")]
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                return await orch.investigate_engagement(base, roles, max_nodes=0, step_budget=4, max_chain_rounds=0,
                                                         discovery_max_pages=2, discovery_max_probes=5, run_context=run,
                                                         seed_exchanges=world.captures())
        with LoopbackApp(world) as app:
            world.base = app.base
            with caller.chain_patch("shape_precondition_legs", return_value=[]):
                result = asyncio.run(go(app.base))
        cells = {}
        for (_identity, _endpoint, row), cell in CoverageMatrix.from_dict(result["coverage"]["checkpoint"]["matrix"]).cells().items():
            if row in ROWS:
                cells.setdefault(row, set()).add(cell.status)
        return cells, [f for f in result["findings"] if f["vulnerability_class"] in CLASSES.values()], world

    def test_on_each_flaw_is_a_finding_of_its_class_and_nothing_stays(self):
        for row, (leg, flaw) in ROWS.items():
            with self.subTest(leg):
                cells, findings, world = self.drive(flaw, {UPLOAD_DEPTH[leg]: True})
                self.assertIn(CellStatus.CONFIRMED, cells[row])
                self.assertEqual({f["vulnerability_class"] for f in findings if f["confirmed"]}, {CLASSES[leg]})
                self.assertEqual(sorted(world.files), [1])

    def test_on_a_sound_application_has_no_finding(self):
        _, findings, world = self.drive("", dict.fromkeys(UPLOAD_DEPTH.values(), True))
        self.assertEqual([f for f in findings if f["confirmed"]], [])
        self.assertEqual(sorted(world.files), [1])

    def test_off_the_same_requests_go_out(self):
        def sent(world):        # the discovery's own made-up names differ from run to run
            return [(m, re.sub(r"[0-9a-f]{16,}", "*", p)) for m, p in world.log]
        runs = {}
        for name, switches in (("shipped", {}), ("off", dict.fromkeys(UPLOAD_DEPTH.values(), False))):
            _, findings, world = self.drive(FLAWS, switches)
            self.assertEqual(findings, [])
            self.assertFalse([m for m, _ in world.log if m in ("PUT", "DELETE")])
            runs[name] = sent(world)
        self.assertTrue(runs["shipped"])
        self.assertEqual(runs["shipped"], runs["off"])
        # The same run with the checks taken out of the factory: what was sent before they existed.
        with mock.patch.dict(SPECS):
            for leg in UPLOAD_DEPTH:
                SPECS.pop(leg)
            _, _, world = self.drive(FLAWS, {})
        self.assertEqual(runs["shipped"], sent(world))


class SwitchTests(unittest.TestCase):
    def test_every_switch_is_off_as_shipped(self):
        section = ValidatorFactory(None).section("upload_depth").model_dump()
        switches = [name for name, value in section.items() if isinstance(value, bool)]
        self.assertEqual(len(switches), 8)
        self.assertEqual([name for name in switches if section[name]], [])
        self.assertEqual([name for name in UPLOAD_DEPTH.values() if name not in switches], [])

    def test_each_switch_turns_on_its_own_check_alone(self):
        self.assertEqual([leg for leg in UPLOAD_DEPTH if ValidatorFactory(None).enabled(leg)], [])
        for leg, switch in UPLOAD_DEPTH.items():
            one = ValidatorFactory({"validators": {"upload_depth": {switch: True}}})
            self.assertEqual([x for x in UPLOAD_DEPTH if one.enabled(x)], [leg])

    def test_passive_only_forces_all_eight_off(self):
        shipped = ValidatorFactory(None).section("upload_depth").model_dump()
        switches = [name for name, value in shipped.items() if value is False]
        config = {"validators": {"upload_depth": dict.fromkeys(switches, True)}}
        section = resolve_operating_profile(config, "passive-only")["validators"]["upload_depth"]
        self.assertEqual({section[name] for name in switches}, {False})

    def test_the_least_writes_are_those_the_guardrails_name(self):
        for leg in [leg for leg in UPLOAD_DEPTH if leg != "remote_include"]:        # it only reads
            self.assertEqual(guardrails.CEILING_LEGS[leg], (validator_class(leg).least_writes, True), leg)
            self.assertLessEqual(validator_class(leg).least_writes, 20)


if __name__ == "__main__":
    unittest.main()
