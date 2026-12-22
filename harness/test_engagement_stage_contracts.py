"""The engagement stages are typed parts, and functions stay small.

1. Stage contracts (static, AST): every `_engagement_stage_*` method takes typed stage
   outputs (no shared `ns` namespace), binds names only on its own output, and reads on
   each input only fields that input's class declares.
2. Stage outputs (runtime): an unset field raises UnboundLocalError (the NameError the
   old locals raised, which `except NameError` guards rely on), an undeclared field
   cannot be set, and the call's arguments are frozen.
3. analyze() steps (static, AST): every `_detect_step_*` method takes only typed step
   outputs (orchestrator_detect_stages.py), and `_analyze_inner` wires them in order.
4. _validate_findings steps (static, AST): `ConfirmMixin._validate_findings` is a driver
   that calls its `_confirm_step_*` steps in order.
5. Function size (static, AST): no function in the engagement, analyze(), confirmation, crawl,
   app-map and report modules is longer than MAX_LINES. RATCHET lists the ones not split yet, each with its current length: an
   entry may only shrink or go, and a function on it may not grow.
"""
from __future__ import annotations

import ast
import dataclasses
import pathlib
import unittest

from harness import orchestrator_chain_stages as stages
from harness import orchestrator_detect_stages as detect_stages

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

# analyze() step parameter -> its type (the annotation's name), and the driver's call order.
DETECT_STEP_TYPES = {"args": "AnalyzeArgs", "ctx": "AnalyzeContext", "inf": "InferenceOut",
                     "val": "ValidationOut", "known": "KnownVulnOut", "fnd": "FindingsOut",
                     "summ": "SummaryOut", "response": "AnalysisResponse"}
DETECT_DRIVER_CALLS = (
    "ctx = await self._detect_step_context(args)",
    "cached = self._detect_step_cache_lookup(args, ctx)",
    "blocked = await self._detect_step_admit(args, ctx)",
    "inf = await self._detect_step_inference(args, ctx)",
    "self._detect_step_rule_findings(args, inf)",
    "val = await self._detect_step_validate(args, ctx, inf)",
    "known = await self._detect_step_known_vulnerabilities(args, ctx, inf)",
    "self._detect_step_passive_findings(args, inf)",
    "await self._detect_step_persist_and_chain(args, ctx, inf)",
    "fnd = await self._detect_step_plans(args, ctx, inf, val)",
    "await self._detect_step_discovery(args, ctx, fnd)",
    "summ = self._detect_step_summary(args, ctx, inf, known, fnd)",
    "await self._detect_step_engagement_fold(args, ctx, fnd)",
    "response = self._detect_step_respond(args, ctx, inf, val, fnd, summ)",
    "self._detect_step_finish(args, ctx, inf, val, fnd, response)",
)

# _validate_findings' steps, in the order the driver reaches them.
CONFIRM_DRIVER_CALLS = (
    "call = self._confirm_step_admit(exchange, run_context, attribution)",
    "if self._confirm_step_fold(call, exchange, finding, case, only_validators):",
    "validators = self._confirm_step_bind(call, finding, case, validators, only_validators)",
    "await self._confirm_step_record(call, exchange, result, plan, meta, out)",
    "await self._file_split_offs(",
    "_downgrade_cross_identity_rejects(results, dispatch.metas)",
)

# The engagement, analyze(), confirmation, server-router, crawl, app-map and report modules under the size limit.
SIZE_MODULES = sorted(
    [p.name for p in HARNESS.glob("orchestrator_chain*.py")]
    + [p.name for p in HARNESS.glob("orchestrator_detect*.py")]
    + [p.name for p in HARNESS.glob("orchestrator_confirm*.py")]
    + ["worklist_investigator.py", "engagement_builder.py", "run_queue.py"]
    # The server routers whose handlers are module-level steps or handler-class methods.
    + ["server_routes_investigate.py", "server_routes_ingest.py", "server_routes_admin.py",
       "server_routes_active.py"]
    # The crawl, app-map, report and orchestrator-constructor modules.
    + ["orchestrator.py", "role_crawl.py", "crawler.py", "spa_navigation.py", "app_map.py",
       "report_generator.py", "report_sections.py"]
    # The agent loop, maintenance, data/report routers, experiment, health, wire and self-test modules.
    + ["iterative_agent.py", "store_maintenance.py", "server_routes_data.py",
       "experiment.py", "experiment_cross_account.py", "assessment_health.py",
       "server_routes_reports.py", "wire_raw.py", "leg_self_test.py"]
    # The validators whose validate() / probes are drivers over named steps.
    + [f"validators/{name}.py" for name in (
        "sqlmap", "sqlmap_probes", "jwt_forge_validator", "ssti_validator", "verb_tamper_validator",
        "race_condition_validator", "command_injection_validator", "nosql_validator",
        "path_traversal_validator", "registry",
        # The identity validators and the write-integrity update legs.
        "cross_identity_validator", "cross_identity_fields", "idor_read_validator",
        "write_integrity_validator", "write_integrity_updates")])
# 80 lines: the 90th percentile of these modules' functions is under 40 and the median 13;
# above 80 sat only the pre-split stage bodies and a few drivers.
MAX_LINES = 80
# "module.py:qualname" -> current length. May only shrink; delete an entry once it fits.
RATCHET: dict[str, int] = {
    # experiment.py: outside the long functions split so far; the module may not grow
    # (OVERSIZED_CEILING), so their steps go to a sibling module like experiment_cross_account.
    "experiment.py:judge": 99,
    "experiment.py:run_experiment": 90,
    "experiment.py:run_experiment_loop": 120,
    "experiment.py:translate_browser": 107,
    "experiment.py:_run_browser_experiment": 83,
    # The leg roster is a data table: one LegCase row per fixture class (its builders are module-level).
    "leg_self_test.py:_default_cases": 93,
    # The read-back verdict of the race burst: not among the functions split so far.
    "validators/race_condition_validator.py:RaceConditionValidator._readback_verdict": 105,
    # The create engine of the write-integrity leg: not among the functions split so far.
    "validators/write_integrity_validator.py:WriteIntegrityValidator._run_creates": 114,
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


def _detect_steps():
    for path in sorted(HARNESS.glob("orchestrator_detect*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and node.name.startswith("_detect_step_"):
                yield node


def _driver_body():
    tree = ast.parse((HARNESS / "orchestrator_detect.py").read_text(encoding="utf-8"))
    node = next(n for n in ast.walk(tree)
                if isinstance(n, ast.AsyncFunctionDef) and n.name == "_analyze_inner")
    return [ast.unparse(stmt) for stmt in node.body]


class DetectStepContractTest(unittest.TestCase):
    def test_every_step_takes_only_typed_step_outputs(self):
        steps = list(_detect_steps())
        self.assertEqual(len(steps), len(DETECT_DRIVER_CALLS))
        for node in steps:
            params = node.args.args[1:]
            self.assertTrue(params and params[0].arg == "args", node.name)
            for a in params:
                self.assertIn(a.arg, DETECT_STEP_TYPES, f"{node.name}: untyped step input {a.arg!r}")
                self.assertEqual(ast.unparse(a.annotation), DETECT_STEP_TYPES[a.arg], node.name)

    def test_the_driver_runs_the_steps_in_order(self):
        body = "\n".join(_driver_body())
        at = [body.find(call) for call in DETECT_DRIVER_CALLS]
        self.assertNotIn(-1, at, "a step call is missing from _analyze_inner")
        self.assertEqual(at, sorted(at), "the steps run out of order")

    def test_the_driver_binds_only_step_outputs(self):
        # The driver binds step outputs only; it computes nothing itself.
        allowed = {"args", "ctx", "cached", "blocked", "inf", "val", "known", "fnd", "summ",
                   "response"}
        tree = ast.parse("\n".join(_driver_body()))
        bound = {t.id for n in ast.walk(tree) if isinstance(n, ast.Assign)
                 for t in n.targets if isinstance(t, ast.Name)}
        self.assertLessEqual(bound, allowed)

    def test_the_call_is_frozen(self):
        args = detect_stages.AnalyzeArgs(exchange=None)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            args.bypass_cache = True


def _confirm_driver_body():
    tree = ast.parse((HARNESS / "orchestrator_confirm.py").read_text(encoding="utf-8"))
    node = next(n for n in ast.walk(tree)
                if isinstance(n, ast.AsyncFunctionDef) and n.name == "_validate_findings")
    return "\n".join(ast.unparse(stmt) for stmt in node.body)


class ConfirmStepContractTest(unittest.TestCase):
    def test_the_driver_runs_the_steps_in_order(self):
        body = _confirm_driver_body()
        at = [body.find(call) for call in CONFIRM_DRIVER_CALLS]
        self.assertNotIn(-1, at, "a step call is missing from _validate_findings")
        self.assertEqual(at, sorted(at), "the steps run out of order")

    def test_every_step_is_called_by_the_driver(self):
        tree = ast.parse((HARNESS / "orchestrator_confirm.py").read_text(encoding="utf-8"))
        steps = {n.name for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and n.name.startswith("_confirm_step_")}
        called = {n.attr for n in ast.walk(tree)
                  if isinstance(n, ast.Attribute) and n.attr.startswith("_confirm_step_")}
        self.assertTrue(steps)
        self.assertEqual(steps, called, "a _confirm_step_ method is defined but never called")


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
