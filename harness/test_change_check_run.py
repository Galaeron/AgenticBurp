"""The check of a code change with nothing replaced but the model: source map, account, saved run,
admission, the real investigation of an application on 127.0.0.1, and the exit code."""
from __future__ import annotations

import tempfile
import unittest

from harness import team_accounts, team_profiles
from harness.test_change_check import OPEN, ROUTE, SAFE, Repository, run_check
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.testing_fixtures.live_harness import serving
from harness.testing_fixtures.team_world import SOON

setUpModule, tearDownModule = module_temp_store()


class ChangeEndToEndTests(unittest.TestCase):
    """The real route: source map, account, saved run, admission, investigation, verdict."""

    def test_an_opened_redirect_ends_with_1_and_an_unreachable_target_with_2(self):
        from harness.orchestrator import Orchestrator
        from harness.test_smoke_investigate import _test_config
        from harness.test_source_stage import App
        from harness.testing_fixtures.fake_model import FakeModel
        from harness.testing_fixtures.fake_run import stub_marker_start_check
        from harness.testing_fixtures.server_app import make_app
        temp_store(self, loop_guard="")
        stub_marker_start_check(self)
        repository = Repository(self, {"app.py": ROUTE.format(go=SAFE)})
        repository.write({"app.py": ROUTE.format(go=OPEN)})
        with tempfile.TemporaryDirectory() as output, App() as target:
            config = _test_config()
            config["server"]["allowed_hosts"] = ["127.0.0.1"]
            config["validators"]["active_enabled"] = True
            config["engagement"]["source"] = str(repository.path)
            config["team"] = {**config.get("team", {}), "enabled": True, "tool_calls_per_minute": 100_000}
            config["runs"]["output_dir"] = output
            orchestrator = Orchestrator(config)

            async def probe(*args, **kwargs):
                return {"iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}}
            orchestrator.run_active_probe = probe
            team_accounts.assign("127.0.0.1", "shop")
            token = team_accounts.add("pipeline", "tester", ["shop"], SOON, tool=True)[1]
            team_profiles.save("shop-ci", {"base_url": target.base + "/", "max_nodes": 3, "max_chain_rounds": 0, "discovery_max_probes": 60})
            team_profiles.save("down-ci", {"base_url": "http://127.0.0.1:9/", "max_nodes": 3, "max_chain_rounds": 0, "discovery_max_probes": 5})
            with FakeModel().wire(orchestrator.ollama), serving(make_app(config, orchestrator=orchestrator)) as address:
                code, said = run_check(repository.path, address, token)
                self.assertEqual(code, 1, said)
                self.assertIn("affected: GET /hidden/go", said)
                self.assertNotIn("affected: GET /about", said)
                self.assertRegex(said, r"proven: \w+ open_redirect at GET http.*hidden/go")
                self.assertIn("/hidden/go", target.asked())
                code, said = run_check(repository.path, address, token, profile="down-ci")
                self.assertEqual(code, 2, said)
                self.assertIn("could not test", said)
                self.assertNotIn("tested: ", said)


if __name__ == "__main__":
    unittest.main()
