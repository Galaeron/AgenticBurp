"""validators.http_request_smuggling's switches through investigate_engagement's coverage drive: a finding for each form when
its switch is on, and with them off the requests of a run without the checks."""
import asyncio
import re
import unittest
from unittest import mock
from unittest.mock import AsyncMock

from harness import run_context, test_param_dispatch_caller as caller
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.two_servers import PAGE, TwoServers
from harness.validators.factory import DESYNC, SPECS

setUpModule, tearDownModule = module_temp_store()
CLASSES = {"desync_http2": "h2_downgrade_smuggling", "desync_length": "ignored_length_smuggling", "request_capture": "request_capture"}
OFF = {switch: False for switches in DESYNC.values() for switch in switches}


async def _no_wait(*_a, **_kw):
    return None


class DriveTests(unittest.TestCase):
    def drive(self, flaws, switches, upstream="own"):
        pair = TwoServers(flaws, upstream=upstream)
        self.addCleanup(pair.close)
        config = caller._config()
        config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
        config.setdefault("transport", {})["http2"] = "h2" in flaws
        validators = config["validators"]
        for name in SPECS:
            if name not in DESYNC and name != "http_request_smuggling":
                validators.setdefault(name, {})["enabled"] = False
        validators["http_request_smuggling"] = {**validators.get("http_request_smuggling", {}), **switches}
        validators["mutating_ceiling_by_check"] = dict.fromkeys(DESYNC, 20)
        config.setdefault("engagement", {})["practice_targets"] = ["127.0.0.1"]
        seed = HttpExchange(url=pair.base + "/cart", method="GET", response_status=200, response_body=PAGE)

        async def go():
            orch = Orchestrator(config)
            orch.engagement_coverage_drive = True
            orch.run_active_probe = AsyncMock(return_value={
                "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                return await orch.investigate_engagement(pair.base, [RoleSession("anonymous", {})], max_nodes=0, step_budget=4,
                                                         max_chain_rounds=0, discovery_max_pages=2, discovery_max_probes=5,
                                                         run_context=run, seed_exchanges=[seed])
        with caller.chain_patch("shape_precondition_legs", return_value=[]), \
                mock.patch.object(run_context.global_throttle, "acquire_origin", _no_wait):
            result = asyncio.run(go())
        found = {f["vulnerability_class"] for f in result["findings"] if f["confirmed"] and f["vulnerability_class"] in CLASSES.values()}
        return found, [(m, re.sub(r"[0-9a-f]{12,}", "*", p)) for m, p in pair.seen]

    def test_each_switch_is_a_finding_of_its_class(self):
        for leg, switch, flaws, upstream in (("desync_length", "ignored_length", "ignores_length", "own"),
                                             ("desync_length", "early_answer", "early blind_length", "own"),
                                             ("request_capture", "request_capture", "ignores_length", "shared")):
            with self.subTest(switch):
                self.assertEqual(self.drive(flaws, {switch: True}, upstream)[0], {CLASSES[leg]})

    def test_http2(self):
        self.assertEqual(self.drive("h2_length", {"http2_downgrade": True})[0], {CLASSES["desync_http2"]})

    def test_on_two_servers_that_agree_nothing_is_found(self):
        self.assertEqual(self.drive("", dict.fromkeys(OFF, True))[0], set())

    def test_off_the_same_requests_go_out(self):
        runs = [self.drive("ignores_length", switches) for switches in ({}, OFF)]
        with mock.patch.dict(SPECS):
            for leg in DESYNC:
                SPECS.pop(leg)
            runs.append(self.drive("ignores_length", {}))
        self.assertTrue(runs[0][1])
        self.assertEqual([found for found, _ in runs], [set()] * 3)
        self.assertEqual(runs[0][1], runs[1][1])
        self.assertEqual(runs[0][1], runs[2][1])


if __name__ == "__main__":
    unittest.main()
