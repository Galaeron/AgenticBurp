"""validators.ssrf's checks of what a fetch reaches, through investigate_engagement's coverage drive: each switch gives its own
finding, which needs `ssrf` to run before the check on the same input; with the switches off the requests are those of a run
without the checks. Also the order itself, in the drive and where findings are confirmed."""
import asyncio
import random
import re
import unittest
from unittest import mock
from unittest.mock import AsyncMock

from harness import coverage_tracker, engagement_terms, reach_addresses, test_param_dispatch_caller as caller
from harness.config_schema import resolve_operating_profile
from harness.coverage_model import CHECKS_BY_ID, CellStatus, CoverageMatrix
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import gather_sources_first, per_run_gate_config
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.reach_server import World
from harness.validators.factory import SPECS, SSRF_REACH, ValidatorFactory, validator_class

setUpModule, tearDownModule = module_temp_store()
# row -> (check, the words of World that it proves)
ROWS = {"AV-SSRF-METADATA-01": ("reach_metadata", "aws"), "AV-SSRF-SERVICES-01": ("reach_services", "services"),
        "AV-SSRF-PROTOCOLS-01": ("reach_protocols", "files"), "AV-SSRF-FILTER-01": ("reach_filter", "filter")}
CLASSES = {leg: validator_class(leg).finding_class for leg in SSRF_REACH}
ALL_ON = dict.fromkeys(SSRF_REACH.values(), True)


class DriveTests(unittest.TestCase):
    def drive(self, words, switches, *, seconds=0, workers=1, ssrf=True, inside=()):
        """(statuses of the rows' cells, the confirmed findings, the world)"""
        world = World(words)
        config = caller._config()
        config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
        for name in SPECS:
            if name not in SSRF_REACH:
                config["validators"].setdefault(name, {})["enabled"] = False
        config["validators"]["ssrf"] = {**config["validators"]["ssrf"], "enabled": ssrf, "timeout": 1.0, **switches}
        config["engagement"].update(coverage_drive_workers=workers, coverage_drive_seconds=seconds)

        config["engagement_terms"] = {"internal_addresses": list(inside)}
        self.addCleanup(engagement_terms.set_default, engagement_terms.EngagementTerms())

        async def go(base):
            orch = Orchestrator(config)
            orch.engagement_coverage_drive = True
            orch.run_active_probe = AsyncMock(return_value={
                "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                return await orch.investigate_engagement(base, [RoleSession("anonymous", {})], max_nodes=0, step_budget=4,
                                                         max_chain_rounds=0, discovery_max_pages=2, discovery_max_probes=5, run_context=run,
                                                         seed_exchanges=[world.capture()])
        with LoopbackApp(world) as app:
            world.base = app.base
            # The worklist would run ssrf before the drive begins: here the drive alone has to get the order right.
            with caller.chain_patch("shape_precondition_legs", return_value=[]):
                result = asyncio.run(go(app.base))
        cells = {}
        for (_identity, _endpoint, row), cell in CoverageMatrix.from_dict(result["coverage"]["checkpoint"]["matrix"]).cells().items():
            if row in ROWS:
                cells.setdefault(row, set()).add(cell.status)
        return cells, [f for f in result["findings"] if f["confirmed"]], world

    def test_on_each_reach_is_a_finding_of_its_class(self):
        for (row, (leg, words)), more in zip(ROWS.items(), ({}, {"seconds": 120}, {"workers": 4}, {"workers": 4, "seconds": 120})):
            with self.subTest(leg, **more):
                cells, findings, _ = self.drive(words, {SSRF_REACH[leg]: True}, **more)
                self.assertIn(CellStatus.CONFIRMED, cells[row])
                self.assertEqual({f["vulnerability_class"] for f in findings}, {"ssrf", CLASSES[leg]})

    def test_an_address_the_config_lists_is_reached(self):
        _, findings, _ = self.drive("inside", ALL_ON, inside=["10.0.0.5"])
        self.assertEqual({f["vulnerability_class"] for f in findings}, {"ssrf", "internal_service_reach"})
        _, findings, world = self.drive("inside", ALL_ON)
        self.assertEqual({f["vulnerability_class"] for f in findings}, {"ssrf"})
        self.assertFalse([url for url in world.asked if "10.0.0.5" in url])

    def test_on_nothing_to_reach_gives_the_ssrf_alone(self):
        _, findings, _ = self.drive("quotes", ALL_ON)
        self.assertEqual({f["vulnerability_class"] for f in findings}, {"ssrf"})

    def test_on_without_the_ssrf_check_nothing_is_asked(self):
        cells, findings, world = self.drive("aws services files filter", ALL_ON, ssrf=False)
        self.assertEqual((findings, world.asked), ([], []))
        self.assertNotIn(CellStatus.CONFIRMED, set().union(*cells.values()))

    def test_off_the_same_requests_go_out(self):
        def sent(world):        # ports and made-up names differ from run to run
            return [(m, re.sub(r"[0-9a-f]{16,}|(?<=127\.0\.0\.1%3A)\d{4,5}|(?<=127\.0\.0\.1:)\d{4,5}", "*", p)) for m, p in world.log]
        words = "aws services files filter"
        runs = {}
        for name, switches in (("shipped", {}), ("off", dict.fromkeys(ALL_ON, False))):
            _, findings, world = self.drive(words, switches)
            self.assertEqual({f["vulnerability_class"] for f in findings}, {"ssrf"})
            runs[name] = sent(world)
        self.assertTrue(runs["shipped"])
        self.assertEqual(runs["shipped"], runs["off"])
        # The same run with the checks taken out of the factory: what was sent before they existed.
        with mock.patch.dict(SPECS):
            for leg in SSRF_REACH:
                SPECS.pop(leg)
            _, _, world = self.drive(words, {})
        self.assertEqual(runs["shipped"], sent(world))


class OrderTests(unittest.TestCase):
    """`ssrf` ends on an endpoint, for every identity, before a reach check begins there."""
    ROW = {check.confirmation: row for row, check in CHECKS_BY_ID.items() if check.confirmation in ("ssrf", "cors", *SSRF_REACH)}

    def run_pool(self, seed, workers, spent):
        dice = random.Random(seed)
        items = [(who, f"GET /{page}", CHECKS_BY_ID[self.ROW[leg]]) for who in ("anonymous", "alice", "bob") for page in "abc"
                 for leg in ("ssrf", "cors", *SSRF_REACH)]
        dice.shuffle(items)
        ended, early, ran = [], [], []

        async def dispatch(item):
            who, endpoint, check = item
            if check.confirmation in SSRF_REACH and ended.count(endpoint) < 3:
                early.append(item)
            for _ in range(dice.randrange(4)):
                await asyncio.sleep(0)
            if spent is not None:
                spent[check.id] = spent.get(check.id, 0) + dice.random()
            if check.confirmation == "ssrf":
                ended.append(endpoint)
            ran.append((who, endpoint, check.id))
        asyncio.run(asyncio.wait_for(coverage_tracker._run_drive_pool(
            coverage_tracker._drive_order(items, frozenset(), spent), workers, lambda *_: "go", dispatch, lambda item: item, {}), 30))
        self.assertEqual(sorted(ran), sorted((w, e, c.id) for w, e, c in items))
        return early

    def test_the_drive_runs_ssrf_first(self):
        for workers in (1, 2, 5):
            for timed in (False, True):
                for seed in range(40):
                    self.assertEqual(self.run_pool(seed, workers, {} if timed else None), [], (workers, timed, seed))

    def test_control_without_the_rule_they_come_too_early(self):
        with mock.patch.dict("harness.validators.injection_targets.RUNS_AFTER", clear=True):
            self.assertTrue(any(self.run_pool(seed, 2, None) for seed in range(5)))

    def test_confirming_findings_runs_ssrf_first(self):
        ran = []

        async def job(leg):
            await asyncio.sleep(0)
            ran.append(leg)
            if leg == "cors":
                raise RuntimeError(leg)
            return leg
        legs = [*SSRF_REACH, "ssrf", "cors", "ssrf"]
        results = asyncio.run(gather_sources_first([job(leg) for leg in legs], legs, 2))
        self.assertEqual([getattr(r, "args", [r])[0] for r in results], legs)
        self.assertEqual(set(ran[:3]), {"ssrf", "cors"})
        self.assertEqual(sorted(ran[3:]), sorted(SSRF_REACH))


class SwitchTests(unittest.TestCase):
    def test_every_switch_is_off_as_shipped_and_turns_on_its_own_check_alone(self):
        self.assertEqual([leg for leg in SSRF_REACH if ValidatorFactory(None).enabled(leg)], [])
        for leg, switch in SSRF_REACH.items():
            one = ValidatorFactory({"validators": {"ssrf": {switch: True}}})
            self.assertEqual([x for x in SSRF_REACH if one.enabled(x)], [leg])

    def test_passive_only_forces_all_four_off(self):
        section = resolve_operating_profile({"validators": {"ssrf": dict(ALL_ON)}}, "passive-only")["validators"]["ssrf"]
        self.assertEqual({section[name] for name in ALL_ON}, {False})

    def test_the_order_names_every_reach_check(self):
        from harness.validators.injection_targets import RUNS_AFTER
        self.assertEqual(set(RUNS_AFTER), set(reach_addresses.LEGS))
        self.assertEqual(set(RUNS_AFTER.values()), {"ssrf"})


if __name__ == "__main__":
    unittest.main()
