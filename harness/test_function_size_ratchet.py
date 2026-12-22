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
    "run_context.py:TargetTransport._execute": 208,
    "unsafe_agent/__init__.py:run_unsafe_agent": 152,
    "store_findings.py:bind_confirmation_proof": 119,
    "store_findings.py:all_host_findings": 114,
    "ollama_client.py:OllamaClient.__init__": 161,
    "ollama_client.py:OllamaClient._send_with_retries": 101,
    "ollama_client.py:OllamaClient._send_once": 167,
    "validators/write_integrity_validator.py:WriteIntegrityValidator._run_creates": 114,
    "validators/race_condition_validator.py:RaceConditionValidator._readback_verdict": 105,
    "validators/ssrf_validator.py:SsrfValidator.validate": 112,
    "coverage_tracker_drive.py:_DriveMixin._drive_parameter_cases": 105,
    # Frozen migration data: the first schema, kept verbatim.
    "store_migrations.py:_m1_baseline": 261,
    # Not split yet.
    "access_matrix.py:build_draft": 131,
    "agents/base_agent.py:BaseAgent._user_prompt": 124,
    "browser_driver.py:PlaywrightDriver.visit": 127,
    "browser_driver.py:PlaywrightDriver.spa_views": 138,
    "config_schema.py:resolve_operating_profile": 103,
    "confirmation_gate.py:apply_confirmation_suppression": 142,
    "evidence_ledger.py:_assess_completeness": 123,
    "fast_path.py:select_fast_path_agents": 104,
    "feature_workflow.py:crawl_features": 125,
    "missing_auth_probe.py:probe": 109,
    "orchestrator_helpers.py:shape_precondition_findings": 101,
    "orchestrator_review.py:review_captured_exchanges": 105,
    "orchestrator_review.py:_review_captured_exchanges": 148,
    "orchestrator_review.py:universal_header_audit": 130,
    "pivot_memory.py:integrate": 116,
    "planner.py:plans_for_findings": 123,
    "prompt_budget.py:fit_agent_prompts": 133,
    "prompt_validator.py:PromptValidator._validate_prompt": 136,
    "scope_discovery.py:discover_from_scope_change": 113,
    "tool_runner.py:run_process": 112,
    "tool_runner.py:run": 103,
    "validators/api_security_validator.py:ApiSecurityValidator._probe_exposure": 146,
    "validators/api_security_validator.py:ApiSecurityValidator._probe_mass_assignment": 125,
    "validators/auth_sequence_validator.py:AuthSequenceValidator._check_logout_invalidation": 133,
    "validators/auth_sequence_validator.py:AuthSequenceValidator._check_mfa_bypass": 116,
    "validators/auth_sequence_validator.py:AuthSequenceValidator._check_username_enum": 150,
    "validators/browser_xss_validator.py:BrowserXssValidator.validate": 120,
    "validators/business_flow_validator.py:BusinessFlowValidator._race": 104,
    "validators/client_trust_validator.py:ClientTrustValidator._validate_value": 104,
    "validators/client_trust_validator.py:ClientTrustValidator._validate_state": 111,
    "validators/client_trust_validator.py:ClientTrustValidator._state_verdict": 105,
    "validators/cors_validator.py:CorsValidator._run_tests": 104,
    "validators/dom_xss_validator.py:DomXssValidator.validate": 142,
    "validators/file_upload_validator.py:FileUploadValidator._after_upload": 131,
    "validators/http_request_smuggling_validator.py:HttpRequestSmugglingValidator._test_cl_te": 102,
    "validators/http_request_smuggling_validator.py:HttpRequestSmugglingValidator._test_te_cl": 110,
    "validators/open_redirect_validator.py:OpenRedirectValidator.validate": 113,
    "validators/rate_limit_validator.py:RateLimitValidator.validate": 103,
    "validators/reflection_context.py:_HtmlState.scan": 101,
    "validators/sequence_validator.py:SequenceValidator.validate_from_read": 140,
    "validators/stored_xss_validator.py:StoredXssValidator.validate": 103,
    "validators/toctou_validator.py:ToctouValidator.validate": 145,
    "workflow_engine.py:execute_workflow": 140,
    "writeups.py:_proof_facts": 115,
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
