"""Refactor batch I2: old local configs still start after the critique pass and
five agents were removed, and family routing is the shipped default.

Real input shapes: the owner's config.local.yaml carries `critique: {temperature: 0}`,
older run kits carry the full shipped `critique:` block and `agents.<name>`
entries for the removed agents, and AR-10 think arms list `critique` as a stage.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import yaml

from harness import config_model

_SHIPPED = Path(__file__).resolve().parent / "config.yaml"

_REMOVED = sorted(config_model.REMOVED_AGENTS)

_OLD_LOCAL = {
    "critique": {"enabled": True, "model": "qwen3:8b", "temperature": 0.1,
                 "confidence_threshold": 0.5, "max_findings": 12, "provider": "ollama"},
    "agents": {"sqli": {"enabled": True}, "auth": {"enabled": True},
               "misconfig": {"enabled": True, "model": "qwen3:8b"},
               "rate_limit": {"enabled": True}, "supply_chain": {"enabled": True}},
    "ollama": {"think": ["iterative", "critique"]},
}


def _load(local: dict | None) -> config_model.LoadedConfig:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.local.yaml"
        if local is not None:
            path.write_text(yaml.safe_dump(local), encoding="utf-8")
        return config_model.load_config(_SHIPPED, path)


class DeprecatedConfigStartsTests(unittest.TestCase):
    def test_owner_style_critique_section_starts_with_one_warning(self):
        loaded = _load({"critique": {"temperature": 0}})
        warnings = [w for w in loaded.warnings if w.startswith("critique:")]
        self.assertEqual(len(warnings), 1, loaded.warnings)
        self.assertIn("ignored", warnings[0])
        self.assertNotIn("critique", loaded.data)  # no consumer can read it

    def test_full_old_run_kit_starts_and_names_each_removed_feature_once(self):
        loaded = _load(_OLD_LOCAL)
        text = "\n".join(loaded.warnings)
        self.assertEqual(sum(w.startswith("critique:") for w in loaded.warnings), 1)
        agent_warnings = [w for w in loaded.warnings if w.startswith("agents.{")]
        if _REMOVED:  # I2 slice 2 fills REMOVED_AGENTS when it deletes the agents
            self.assertEqual(len(agent_warnings), 1, text)
            for name in set(_REMOVED) & set(_OLD_LOCAL["agents"]):
                self.assertIn(name, agent_warnings[0])
            self.assertNotIn("sqli", agent_warnings[0])
        else:
            self.assertEqual(agent_warnings, [])
        self.assertIn("ollama.think lists removed model stage(s) ['critique']", text)

    def test_negative_control_an_unknown_section_is_still_an_error(self):
        # Deprecation is a named allowance, not a hole in strict parsing.
        with self.assertRaises(config_model.ConfigError) as caught:
            _load({"critiqe": {"temperature": 0}})
        self.assertIn("critiqe", str(caught.exception))
        with self.assertRaises(config_model.ConfigError):
            _load({"critique": {"temperature": 0}, "coordinator": {"routing_mod": "agents"}})

    def test_negative_control_a_current_config_has_no_deprecation_warning(self):
        loaded = _load(None)
        self.assertFalse([w for w in loaded.warnings
                          if "deprecated" in w or "removed model stage" in w], loaded.warnings)

    def test_parse_config_accepts_an_in_memory_critique_section(self):
        # create_app(config) parses a caller's dict: an old section must not refuse it.
        cfg = _load(None).data
        cfg["critique"] = {"enabled": False}
        config_model.parse_config(cfg, config_path=_SHIPPED)
        self.assertIn("critique", cfg)  # parse_config does not change the caller's dict


class FamilyRoutingDefaultTests(unittest.TestCase):
    def test_shipped_default_is_families_and_agents_still_parses(self):
        self.assertEqual(_load(None).data["coordinator"]["routing_mode"], "families")
        loaded = _load({"coordinator": {"routing_mode": "agents"}})
        self.assertEqual(loaded.data["coordinator"]["routing_mode"], "agents")

    def test_agent_manager_defaults_to_families_without_the_key(self):
        from unittest.mock import MagicMock
        from harness.agent_manager import AgentManager
        cfg = _load(None).data
        del cfg["coordinator"]["routing_mode"]
        self.assertEqual(AgentManager(cfg, MagicMock()).routing_mode, "families")

    def test_shipped_config_has_no_critique_section(self):
        shipped = yaml.safe_load(_SHIPPED.read_text(encoding="utf-8"))
        self.assertNotIn("critique", shipped)


if __name__ == "__main__":
    unittest.main()
