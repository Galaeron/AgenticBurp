"""Import layers (tools/import_rules.py, tools/import_rules_layers.txt): every source
module lands in a layer, imports only its own layer or lower, and a new upward import
fails the check."""
from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from unittest import mock

from tools import import_rules

MAP = import_rules.LayerMap.parse("""
# comment
[low]
harness.models
harness.store*
[mid]
harness.validators.*
harness.store_special   # an exact line beats the pattern of a lower layer
[high]
harness.orchestrator*
harness.server*
""")


class LayerMapTests(unittest.TestCase):
    def test_exact_line_beats_pattern_and_longest_pattern_wins(self):
        self.assertEqual(MAP.layer_of("harness.models"), "low")
        self.assertEqual(MAP.layer_of("harness.store_findings"), "low")
        self.assertEqual(MAP.layer_of("harness.store_special"), "mid")
        self.assertEqual(MAP.layer_of("harness.validators.base"), "mid")
        self.assertIsNone(MAP.layer_of("harness.unknown"))
        longest = import_rules.LayerMap.parse("[a]\nharness.run*\n[b]\nharness.run_context*\n")
        self.assertEqual(longest.layer_of("harness.run_context_sessions"), "b")
        self.assertEqual(longest.layer_of("harness.run_queue"), "a")

    def test_a_new_module_lands_by_pattern(self):
        # A split-out module matching an existing pattern needs no map edit.
        real = import_rules.LayerMap.load()
        self.assertEqual(real.layer_of("harness.orchestrator_detect_steps_more"), "orchestration")
        self.assertEqual(real.layer_of("harness.server_routes_new"), "surface")
        self.assertEqual(real.layer_of("harness.validators.new_validator"), "detection")
        self.assertEqual(real.layer_of("harness.store_new_repo"), "state")

    def test_named_cycles_section(self):
        parsed = import_rules.LayerMap.parse("[a]\nharness.x*\n[named cycles]\nx y -- kept: why\n[b]\nharness.z\n")
        self.assertEqual(parsed.layers, ["a", "b"])
        self.assertEqual(parsed.named_cycles, [(frozenset({"harness.x", "harness.y"}), "kept: why")])
        self.assertEqual(parsed.layer_of("harness.z"), "b")
        for bad in ("x y\n", "x -- one member\n", "x y -- \n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                import_rules.LayerMap.parse("[a]\nharness.x\n[named cycles]\n" + bad)

    def test_map_errors_are_refused(self):
        with self.assertRaises(ValueError):
            import_rules.LayerMap.parse("harness.models\n[low]\n")          # before any layer
        with self.assertRaises(ValueError):
            import_rules.LayerMap.parse("[a]\nharness.x\n[b]\nharness.x\n")  # one module, two layers
        tie = import_rules.LayerMap.parse("[a]\nharness.ab*\n[b]\nharness.a*c\n")
        with self.assertRaises(ValueError):
            tie.layer_of("harness.abc")                                      # equal patterns, two layers


class LayerViolationTests(unittest.TestCase):
    def test_downward_and_same_layer_imports_pass(self):
        g = {"harness.orchestrator": {"harness.validators.base", "harness.models", "harness.server_app"},
             "harness.validators.base": {"harness.models", "harness.validators.readiness"},
             "harness.models": {"harness.store"}}
        self.assertEqual(import_rules.layer_violations(g, MAP), set())

    def test_upward_import_is_a_violation(self):
        # Negative control: the low layer importing the high one.
        g = {"harness.models": {"harness.orchestrator", "harness.store"}}
        self.assertEqual(import_rules.layer_violations(g, MAP),
                         {"layers: harness.models (low) -> harness.orchestrator (high)"})

    def test_unmapped_module_is_a_violation(self):
        self.assertEqual(import_rules.layer_violations({"harness.brand_new": set()}, MAP),
                         {"unmapped-module: harness.brand_new"})

    def test_agents_may_not_import_validators(self):
        g = {"harness.agents.xss_agent": {"harness.validators.base"}}
        self.assertEqual(import_rules.rule_violations(g),
                         {"agents-not-validators: harness.agents.xss_agent -> harness.validators.base"})


class TreeTests(unittest.TestCase):
    """The real tree against the real map and allowlist."""

    @classmethod
    def setUpClass(cls):
        cls.graph = import_rules.graph()
        cls.layer_map = import_rules.LayerMap.load()
        cls.allowed = import_rules.read_allowed()

    def test_every_source_module_has_a_layer(self):
        self.assertEqual([m for m in self.graph if self.layer_map.layer_of(m) is None], [])

    def test_tree_has_no_new_violation_and_no_stale_entry(self):
        found = import_rules.violations(self.graph, self.layer_map)
        self.assertEqual(sorted(found - self.allowed), [])
        self.assertEqual(sorted(self.allowed - found), [])

    def test_new_upward_import_fails_main(self):
        # Negative control through the entry point: models (foundation) importing
        # server_app (surface) is a NEW VIOLATION and exit 1.
        g = {m: set(ds) for m, ds in self.graph.items()}
        g["harness.models"].add("harness.server_app")
        real_graph = import_rules.graph
        out = io.StringIO()
        with mock.patch.object(import_rules, "graph",
                               side_effect=lambda mode=import_rules.ALL: g if mode == import_rules.ALL
                               else real_graph(mode=mode)), \
             mock.patch.object(import_rules, "validators_base_loads", return_value=0), \
             redirect_stdout(out):
            code = import_rules.main([])
        self.assertEqual(code, 1)
        self.assertIn("NEW VIOLATION layers: harness.models (foundation) -> harness.server_app (surface)",
                      out.getvalue())

    def test_tree_passes_main(self):
        out = io.StringIO()
        with mock.patch.object(import_rules, "validators_base_loads", return_value=0), redirect_stdout(out):
            self.assertEqual(import_rules.main([]), 0, out.getvalue())

    def test_a_main_guard_import_does_not_count(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.py"
            modules = {"harness.a": path, "harness.b": path, "harness.c": path}
            path.write_text("import harness.c\n\nif __name__ == \"__main__\":\n    import harness.b\n",
                            encoding="utf-8")
            for mode in (import_rules.ALL, import_rules.RUNTIME, import_rules.IMPORT_TIME):
                with self.subTest(mode=mode):
                    self.assertEqual(import_rules.imports_of("harness.a", path, modules, mode=mode), {"harness.c"})
            # Negative control: the same import under any other test counts.
            path.write_text("import harness.c\n\nif __name__ == \"x\":\n    import harness.b\n",
                            encoding="utf-8")
            self.assertEqual(import_rules.imports_of("harness.a", path, modules), {"harness.b", "harness.c"})

    def test_a_named_cycle_is_left_out_only_while_its_members_match(self):
        g = {"harness.a": {"harness.b"}, "harness.b": {"harness.a"},
             "harness.c": {"harness.d"}, "harness.d": {"harness.e"}, "harness.e": {"harness.c"}}
        abc = frozenset({"harness.c", "harness.d", "harness.e"})
        self.assertEqual(import_rules.largest_cycle(g), 3)
        self.assertEqual(import_rules.largest_cycle(g, [abc]), 2)
        # Negative control: the named cycle gains a member and counts again.
        g["harness.e"].add("harness.f")
        g["harness.f"] = {"harness.c"}
        self.assertEqual(import_rules.largest_cycle(g, [abc]), 4)
        _failures, notes = import_rules.check(set(), set(), {}, [abc])
        self.assertEqual(notes, ["stale named cycle (no cycle has exactly these members, update or delete it): c d e"])

    def test_every_named_cycle_of_the_tree_occurs(self):
        present = {frozenset(c) for c in import_rules.components(import_rules.graph())}
        for names, reason in import_rules.LayerMap.load().named_cycles:
            with self.subTest(names=sorted(names)):
                self.assertIn(names, present, reason)

    def test_cycle_kinds_and_cuts(self):
        g = {"a": {"b"}, "b": {"c"}, "c": {"a", "d"}, "d": {"c"}}
        self.assertEqual(import_rules.components(g), [["a", "b", "c", "d"]])
        cuts = import_rules.greedy_cuts(g)
        self.assertEqual(cuts[-1][2], 1)
        self.assertEqual(import_rules.edge_kind("a", "b", {"a": {"b"}}, {"a": {"b"}}), "top")
        self.assertEqual(import_rules.edge_kind("a", "b", {"a": {"b"}}, {"a": set()}), "local")
        self.assertEqual(import_rules.edge_kind("a", "b", {"a": set()}, {"a": set()}), "type")


if __name__ == "__main__":
    unittest.main()
