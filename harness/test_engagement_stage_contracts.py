"""Refactor item 3: the engagement stages are typed parts, and functions stay small.

1. Stage contracts (static, AST): every `_engagement_stage_*` method takes typed stage
   outputs (no shared `ns` namespace), binds names only on its own output, and reads on
   each input only fields that input's class declares.
2. Stage outputs (runtime): an unset field raises UnboundLocalError (the NameError the
   old locals raised, which `except NameError` guards rely on), an undeclared field
   cannot be set, and the call's arguments are frozen.
3. Function size (static, AST): no function in the engagement modules is longer than
   MAX_LINES. RATCHET lists the ones not split yet, each with its current length: an
   entry may only shrink or go, and a function on it may not grow.
"""
from __future__ import annotations

import ast
import dataclasses
import pathlib
import unittest

from harness import orchestrator_chain_stages as stages

HARNESS = pathlib.Path(__file__).resolve().parent

# Per stage: its parameter -> output class, and its own output variable.
STAGE_TYPES = {
    "args": stages.EngagementArgs, "disc": stages.DiscoveryOut, "legs": stages.LegsOut,
    "wl": stages.WorklistOut, "rounds_out": stages.RoundsOut, "cov": stages.CoverageOut,
    "val": stages.EngagementValidators,
}
STAGES = {  # method -> (module, own output variable, own output class)
    "_engagement_stage_discovery": ("orchestrator_chain_discovery", "disc", stages.DiscoveryOut),
    "_engagement_stage_legs": ("orchestrator_chain_legs", "legs", stages.LegsOut),
    "_engagement_stage_worklist": ("orchestrator_chain_worklist", "wl", stages.WorklistOut),
    "_engagement_stage_rounds": ("orchestrator_chain_worklist", "rounds_out", stages.RoundsOut),
    "_engagement_stage_coverage": ("orchestrator_chain_coverage", "cov", stages.CoverageOut),
    "_engagement_stage_finish": ("orchestrator_chain_finish", "fin", stages.FinishOut),
}

# The engagement modules under the size limit.
SIZE_MODULES = sorted(
    [p.name for p in HARNESS.glob("orchestrator_chain*.py")]
    + ["worklist_investigator.py", "engagement_builder.py", "work_queue.py"])
# 80 lines: the 90th percentile of these modules' functions is under 40 and the median 13;
# above 80 sat only the pre-split stage bodies and a few drivers.
MAX_LINES = 80
# "module.py:qualname" -> current length. May only shrink; delete an entry once it fits.
RATCHET = {
    "orchestrator_chain_coverage.py:ChainCoverageMixin._engagement_stage_coverage": 591,
    "orchestrator_chain_legs.py:ChainLegsMixin._engagement_stage_legs": 480,
    "orchestrator_chain_finish.py:ChainFinishMixin._engagement_stage_finish": 476,
    "worklist_investigator.py:investigate_worklist": 419,
    "orchestrator_chain_worklist.py:ChainWorklistMixin._engagement_stage_worklist": 376,
    "orchestrator_chain_discovery.py:ChainDiscoveryMixin._engagement_stage_discovery": 299,
    "engagement_builder.py:build_engagement": 234,
    "orchestrator_chain_worklist.py:ChainWorklistMixin._engagement_stage_rounds": 215,
    "orchestrator_chain_legs.py:ChainLegsMixin._engagement_stage_legs._confirm": 179,
    "orchestrator_chain_coverage.py:ChainCoverageMixin._engagement_stage_coverage._run_leg_core": 134,
    "orchestrator_chain_coverage.py:ChainCoverageMixin._engagement_stage_coverage._run_captured_leg": 105,
    "orchestrator_chain.py:ChainMixin._auto_escalate": 94,
    "engagement_builder.py:feature_crawl_captures": 84,
}


def _functions(tree, prefix=""):
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = f"{prefix}{node.name}"
            yield name, node
            yield from _functions(node, name + ".")
        elif isinstance(node, ast.ClassDef):
            yield from _functions(node, f"{prefix}{node.name}.")
        else:
            yield from _functions(node, prefix)


def _function_lengths():
    out = {}
    for module in SIZE_MODULES:
        tree = ast.parse((HARNESS / module).read_text(encoding="utf-8"))
        for name, node in _functions(tree):
            out[f"{module}:{name}"] = node.end_lineno - node.lineno + 1
    return out


def _stage(method):
    module, _, _ = STAGES[method]
    tree = ast.parse((HARNESS / f"{module}.py").read_text(encoding="utf-8"))
    return next(n for n in ast.walk(tree)
                if isinstance(n, ast.AsyncFunctionDef) and n.name == method)


def _declared(cls):
    return {f.name for f in dataclasses.fields(cls)}


class StageContractTest(unittest.TestCase):
    def test_every_stage_takes_typed_outputs_and_no_shared_namespace(self):
        for method in STAGES:
            node = _stage(method)
            params = [a.arg for a in node.args.args][1:]
            self.assertNotIn("ns", params, method)
            self.assertTrue(params and params[0] == "args", method)
            for p in params:
                self.assertIn(p, STAGE_TYPES, f"{method}: untyped stage input {p!r}")
                annotation = node.args.args[params.index(p) + 1].annotation
                self.assertEqual(ast.unparse(annotation), STAGE_TYPES[p].__name__, method)

    def test_a_stage_binds_names_only_on_its_own_output(self):
        for method, (_, own, cls) in STAGES.items():
            inputs = {a.arg for a in _stage(method).args.args[1:]} | {"val"}
            for n in ast.walk(_stage(method)):
                if not (isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store)
                        and isinstance(n.value, ast.Name)):
                    continue
                var = n.value.id
                if var == own:
                    self.assertIn(n.attr, _declared(cls), f"{method}: {own}.{n.attr} undeclared")
                else:
                    self.assertNotIn(var, inputs - {own},
                                     f"{method} writes {var}.{n.attr} on an input")

    def test_a_stage_reads_only_declared_fields_of_its_inputs(self):
        for method, (_, own, cls) in STAGES.items():
            node = _stage(method)
            known = dict(STAGE_TYPES, **{own: cls})
            for n in ast.walk(node):
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) \
                        and n.value.id in known:
                    self.assertIn(n.attr, _declared(known[n.value.id]),
                                  f"{method}: {n.value.id}.{n.attr} is not a declared field")

    def test_stage_signatures_match_the_driver(self):
        src = (HARNESS / "orchestrator_chain.py").read_text(encoding="utf-8")
        for call in ("_engagement_stage_discovery(args)",
                     "_engagement_stage_legs(args, disc)",
                     "_engagement_stage_worklist(args, disc, legs)",
                     "_engagement_stage_rounds(args, disc, wl)",
                     "_engagement_stage_coverage(args, disc, legs, wl)",
                     "_engagement_stage_finish(args, disc, legs, wl, rounds_out, cov)"):
            self.assertIn(call, src)
        self.assertNotIn("EngagementRun", src)


class StageOutputTest(unittest.TestCase):
    def test_unset_field_reads_raise_the_old_unbound_local(self):
        disc = stages.DiscoveryOut()
        with self.assertRaises(UnboundLocalError):
            _ = disc.feature_caps
        caps = []
        try:   # the stages' guard, verbatim in shape
            caps.extend(disc.feature_caps)
        except NameError:
            pass
        self.assertEqual(caps, [])
        disc.feature_caps = ["x"]
        self.assertEqual(disc.feature_caps, ["x"])

    def test_undeclared_fields_cannot_be_bound(self):
        with self.assertRaises(AttributeError):
            stages.WorklistOut().typo_outcomes = []

    def test_carry_copies_the_raw_value_including_unset(self):
        disc = stages.DiscoveryOut()
        self.assertIs(stages.carry(disc, "_final_report"), stages.UNSET)
        fin = stages.FinishOut()
        fin._final_report = stages.carry(disc, "_final_report")
        with self.assertRaises(UnboundLocalError):
            _ = fin._final_report

    def test_arguments_are_frozen(self):
        args = stages.EngagementArgs(base_url="http://t", roles=[])
        with self.assertRaises(dataclasses.FrozenInstanceError):
            args.objective_task = object()


class FunctionSizeTest(unittest.TestCase):
    def test_no_new_function_exceeds_the_limit(self):
        over = {k: n for k, n in _function_lengths().items() if n > MAX_LINES and k not in RATCHET}
        self.assertEqual(over, {}, f"split these below {MAX_LINES} lines (or shrink, never add "
                                   "to, the RATCHET)")

    def test_ratchet_entries_only_shrink(self):
        lengths = _function_lengths()
        for key, limit in RATCHET.items():
            self.assertIn(key, lengths, f"{key} is gone: delete its RATCHET entry")
            self.assertLessEqual(lengths[key], limit, f"{key} grew past its RATCHET length")
            self.assertGreater(lengths[key], MAX_LINES,
                               f"{key} now fits ({lengths[key]} lines): delete its RATCHET entry")

    def test_the_limit_bites(self):
        # Negative control: a long function in a scanned module is reported.
        tree = ast.parse("def f():\n" + "    x = 1\n" * (MAX_LINES + 1))
        (name, node), = _functions(tree)
        self.assertGreater(node.end_lineno - node.lineno + 1, MAX_LINES)


if __name__ == "__main__":
    unittest.main()
