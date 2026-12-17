"""Tests for the Phase 4 cloud-coordinator reasoning seam.

reasoning_model() selects the cloud model for the iterative agent + critique only
when the seam is toggled on AND a cloud_model is configured -- default off, since
enabling it sends real exchange content off-host."""
import unittest

from harness import coordinator
import harness.orchestrator as orch_mod
from harness.config_model import attach_settings, typed_section


def _coord(**kw):
    return typed_section("coordinator", _cfg(**kw)["coordinator"])


def _cfg(cloud_reasoning=False, cloud_model="cloud-frontier", model="qwen3:8b"):
    return {"coordinator": {"model": model, "cloud_reasoning": cloud_reasoning,
                            "cloud_model": cloud_model}}


class ReasoningModelTests(unittest.TestCase):
    def test_default_off_uses_local(self):
        self.assertEqual(coordinator.reasoning_model(_coord(cloud_reasoning=False)), "qwen3:8b")

    def test_enabled_with_cloud_model_uses_cloud(self):
        self.assertEqual(coordinator.reasoning_model(_coord(cloud_reasoning=True)), "cloud-frontier")

    def test_enabled_without_cloud_model_is_refused(self):
        # G2 (item 10): the dict is parsed strictly, and config_schema refuses the
        # seam on with no cloud model (it used to fall back to the local model).
        from harness.config_model import ConfigError
        with self.assertRaises(ConfigError):
            _coord(cloud_reasoning=True, cloud_model="")

    def test_missing_coordinator_block_uses_config_yaml(self):
        # G2 (item 10): an omitted section takes config.yaml's values (seam off).
        from harness.config_model import shipped_config
        self.assertEqual(coordinator.reasoning_model(typed_section("coordinator")),
                         shipped_config()["coordinator"]["model"])

    def test_misspelt_coordinator_key_is_refused(self):
        from harness.config_model import ConfigError
        with self.assertRaises(ConfigError):
            typed_section("coordinator", {"cloud_reasoninng": True})


class OrchestratorSeamTests(unittest.TestCase):
    def _orch(self):
        # object.__new__ avoids the heavy 36-agent init; reasoning_model/toggle
        # only need self.config.
        o = object.__new__(orch_mod.Orchestrator)
        attach_settings(o, _cfg(cloud_reasoning=False))
        return o

    def test_reasoning_model_reflects_config(self):
        o = self._orch()
        self.assertEqual(o.reasoning_model(), "qwen3:8b")

    def test_toggle_flips_reasoning_model(self):
        o = self._orch()
        state = o.set_cloud_reasoning(True)
        self.assertTrue(state["cloud_reasoning"])
        self.assertEqual(state["reasoning_model"], "cloud-frontier")
        self.assertEqual(o.reasoning_model(), "cloud-frontier")
        o.set_cloud_reasoning(False)
        self.assertEqual(o.reasoning_model(), "qwen3:8b")

    def test_toggle_mutates_shared_config_for_the_pipeline(self):
        # The critique pass reads the SAME config dict, so the toggle must be
        # visible there -- assert the mutation lands on self.config.
        o = self._orch()
        o.set_cloud_reasoning(True)
        self.assertTrue(o.config["coordinator"]["cloud_reasoning"])
        self.assertTrue(o.settings.coordinator.cloud_reasoning)  # and on the typed view
        self.assertEqual(coordinator.reasoning_model(o.settings.coordinator), "cloud-frontier")


if __name__ == "__main__":
    unittest.main()
