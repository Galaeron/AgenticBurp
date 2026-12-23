"""Repo-wide function-size ratchet for the non-test harness code.

No function or method outside the test files (`test_*.py`, `testing_fixtures/`) may be
longer than LIMIT lines (AST span, decorators excluded, docstring included). OVER_LIMIT
lists the functions that were already longer, each at its recorded length: an entry may
only shrink. A listed function that grew fails; one that is gone or now fits passes and is
reported, so a parallel split does not break this guard (delete its entry when you see it).

The engagement, crawl, report and split validator modules have a stricter 80-line contract
(SIZE_MODULES in test_engagement_stage_contracts.py); this guard covers everything else.
"""
from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

HARNESS = Path(__file__).resolve().parent
LIMIT = 100
# Paths (relative to harness/) that are test code or not source: never scanned.
SKIPPED_PARTS = ("testing_fixtures", "run-output", "__pycache__")

# "path/relative/to/harness.py:qualname" -> recorded length. Shrink-only.
OVER_LIMIT: dict[str, int] = {
    # Split by parallel work in flight (run_context*, unsafe_agent/*, store_*; ollama_client* and
    # model_egress; write_integrity* and race*; coverage_tracker* and orchestrator_chain_*).
    "unsafe_agent/run.py:run_unsafe_agent": 152,
    # Frozen migration data: the first schema, kept verbatim.
    "store_migrations.py:_m1_baseline": 261,
    # Not split yet.
    "agents/base_agent.py:BaseAgent._user_prompt": 124,
    "browser_driver.py:PlaywrightDriver.visit": 136,
    "browser_driver.py:PlaywrightDriver.spa_views": 160,
    "config_schema.py:resolve_operating_profile": 103,
    "evidence_ledger.py:_assess_completeness": 123,
    "fast_path.py:select_fast_path_agents": 104,
    "feature_workflow.py:crawl_features": 125,
    "missing_auth_probe.py:probe": 109,
    "orchestrator_helpers.py:shape_precondition_findings": 126,
    "pivot_memory.py:integrate": 116,
    "planner.py:plans_for_findings": 123,
    "scope_discovery.py:discover_from_scope_change": 113,
    "tool_runner.py:run_process": 112,
    "tool_runner.py:run": 103,
    "validators/api_security_validator.py:ApiSecurityValidator._probe_exposure": 146,
    "validators/api_security_validator.py:ApiSecurityValidator._probe_mass_assignment": 128,
    "validators/browser_xss_validator.py:BrowserXssValidator.validate": 128,
    "validators/dom_xss_validator.py:DomXssValidator.validate": 150,
    "validators/file_upload_validator.py:FileUploadValidator._after_upload": 139,
    "validators/open_redirect_validator.py:OpenRedirectValidator.validate": 118,
    "validators/sequence_validator.py:SequenceValidator.validate_from_read": 163,
    "validators/toctou_validator.py:ToctouValidator.validate": 158,
    "writeups.py:_proof_facts": 115,
    # Not split yet: arrived with the detection work when main and the refactor branch were
    # merged (that merge also raised the lengths of the functions above it extended).
    "api_surface_discovery.py:SurfaceDiscovery.__init__": 101,
    "coverage_tracker_drive.py:_DriveMixin.drive_coverage_cases": 113,
    "coverage_tracker_drive.py:_run_drive_pool": 101,
    "coverage_tracker_report.py:_ReportMixin.phase_ledger": 105,
    "data_maintenance.py:close_engagement_store": 105,
    "js_api_harvest.py:harvest": 162,
    "validators/access_bypass_validator.py:AccessBypassValidator.validate": 102,
    "validators/challenge_echo_validator.py:ChallengeEchoValidator._active": 109,
    "validators/csrf_validator.py:CsrfValidator.validate": 108,
    "validators/encoding_parity.py:retry_creates": 129,
    "validators/exposure_leads.py:FilterBypassValidator.validate": 106,
    "validators/inband_injection_validator.py:InbandInjectionValidator.validate": 107,
    "validators/jndi_injection_validator.py:JndiInjectionValidator.validate": 160,
    "validators/prototype_pollution_validator.py:PrototypePollutionValidator._attempt": 156,
    "validators/saml_signature_validator.py:SamlSignatureValidator._run": 114,
    "validators/sequence_validator.py:SequenceValidator._captured_with_restore": 113,
    "validators/uniqueness_race_validator.py:UniquenessRaceValidator._run": 115,
}


def _functions(tree: ast.AST, prefix: str = ""):
    """(qualname, node) for every function and method, nested ones included."""
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = f"{prefix}{node.name}"
            yield name, node
            yield from _functions(node, name + ".")
        elif isinstance(node, ast.ClassDef):
            yield from _functions(node, f"{prefix}{node.name}.")
        else:
            yield from _functions(node, prefix)


def lengths_in(source: str, module: str) -> dict[str, int]:
    """"module:qualname" -> line span; a name defined twice keeps its longest span."""
    out: dict[str, int] = {}
    for name, node in _functions(ast.parse(source)):
        key = f"{module}:{name}"
        out[key] = max(out.get(key, 0), node.end_lineno - node.lineno + 1)
    return out


def _source_files():
    for path in sorted(HARNESS.rglob("*.py")):
        rel = path.relative_to(HARNESS)
        if path.name.startswith("test_") or any(p in SKIPPED_PARTS for p in rel.parts):
            continue
        yield rel.as_posix(), path


def harness_lengths() -> dict[str, int]:
    out: dict[str, int] = {}
    for module, path in _source_files():
        out.update(lengths_in(path.read_text(encoding="utf-8"), module))
    return out


def check(lengths: dict[str, int], listed: dict[str, int], limit: int = LIMIT):
    """(problems, stale): a function over `limit` that is not listed or grew past its
    listed length is a problem; a listed one that is gone or now fits is stale."""
    problems, stale = [], []
    for key, n in sorted(lengths.items()):
        if n <= limit:
            continue
        if key not in listed:
            problems.append(f"{key}: {n} lines is over {limit} and not in OVER_LIMIT (split it)")
        elif n > listed[key]:
            problems.append(f"{key}: grew to {n} lines past its OVER_LIMIT length {listed[key]}")
    for key, recorded in sorted(listed.items()):
        n = lengths.get(key)
        if n is None:
            stale.append(f"{key}: gone (was {recorded} lines)")
        elif n <= limit:
            stale.append(f"{key}: now {n} lines (was {recorded})")
    return problems, stale


class FunctionSizeRatchetTest(unittest.TestCase):
    def test_no_function_is_over_the_limit_or_grew(self):
        problems, stale = check(harness_lengths(), OVER_LIMIT)
        if stale:
            sys.stderr.write("\nOVER_LIMIT entries to delete (split or gone):\n  "
                             + "\n  ".join(stale) + "\n")
        self.assertEqual(problems, [])

    def test_the_scan_finds_the_harness_functions(self):
        # The scan itself works: it reaches nested modules and methods, and skips tests.
        lengths = harness_lengths()
        self.assertIn("browser_driver.py:PlaywrightDriver.cross_site_submit", lengths)
        self.assertTrue(any(k.startswith("validators/") for k in lengths))
        self.assertFalse(any(k.split(":")[0].rsplit("/", 1)[-1].startswith("test_") for k in lengths))
        self.assertFalse(any(k.startswith("testing_fixtures/") for k in lengths))

    def test_a_new_long_function_fails(self):
        source = "class C:\n    def f(self):\n" + "        x = 1\n" * LIMIT
        problems, _ = check(lengths_in(source, "m.py"), {})
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("m.py:C.f", problems[0])

    def test_a_listed_function_may_shrink_but_not_grow(self):
        listed = {"m.py:f": LIMIT + 10}
        self.assertEqual(check({"m.py:f": LIMIT + 10}, listed), ([], []))
        self.assertEqual(check({"m.py:f": LIMIT + 5}, listed), ([], []))
        problems, _ = check({"m.py:f": LIMIT + 11}, listed)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("grew", problems[0])

    def test_a_gone_or_split_listed_function_passes_and_is_reported(self):
        listed = {"m.py:f": LIMIT + 10, "m.py:g": LIMIT + 3}
        problems, stale = check({"m.py:g": 40}, listed)
        self.assertEqual(problems, [])
        self.assertEqual(len(stale), 2, stale)

    def test_the_limit_itself_fits(self):
        source = "def f():\n" + "    x = 1\n" * (LIMIT - 1)
        self.assertEqual(lengths_in(source, "m.py"), {"m.py:f": LIMIT})
        self.assertEqual(check(lengths_in(source, "m.py"), {}), ([], []))


if __name__ == "__main__":
    unittest.main()
