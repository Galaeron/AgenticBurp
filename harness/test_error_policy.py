"""Error policy (review item 18, docs/ERROR_POLICY.md): errors become a recorded
error/unknown outcome, never a negative result; new unmarked catch-alls fail."""
from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import telemetry
from harness.models import HttpExchange
from tools import error_policy

BASE = "http://app.test"


def _page(path="/"):
    return HttpExchange(url=BASE + path, method="GET", request_headers={}, response_status=200,
                        response_headers={"Content-Type": "text/html"}, response_body="<html></html>")


class EnforcementTests(unittest.TestCase):
    def test_tree_has_no_new_unmarked_catchall(self):
        violations, _notes = error_policy.check(error_policy.scan(), error_policy.load_baseline())
        self.assertEqual(violations, [])

    def test_an_unmarked_catchall_is_reported(self):
        src = "try:\n    f()\nexcept Exception:\n    pass\n"
        self.assertEqual(error_policy.unmarked_catchalls(src), [3])
        for variant in ("except:", "except BaseException:", "except (ValueError, Exception) as e:"):
            self.assertEqual(error_policy.unmarked_catchalls(src.replace("except Exception:", variant)), [3])
        violations, _ = error_policy.check({"harness/x.py": [3]}, {})
        self.assertEqual(len(violations), 1)

    def test_marked_reraised_and_narrow_handlers_pass(self):
        # Negative controls: a boundary marker, a final re-raise, a narrow type.
        for src in ("try:\n    f()\nexcept Exception:  # boundary: route top level\n    log()\n",
                    "try:\n    f()\nexcept Exception:\n    cleanup()\n    raise\n",
                    "try:\n    f()\nexcept ValueError:\n    pass\n"):
            self.assertEqual(error_policy.unmarked_catchalls(src), [], src)

    def test_baseline_allows_only_its_count(self):
        self.assertEqual(error_policy.check({"a.py": [1, 2]}, {"a.py": 2})[0], [])
        self.assertEqual(len(error_policy.check({"a.py": [1, 2, 3]}, {"a.py": 2})[0]), 1)


class _Validator:
    name = "csp_validator"
    finding_classes = {"csp"}

    def __init__(self, error=None):
        self.error = error

    def get_name(self):
        return self.name

    async def audit(self, ex):
        if self.error:
            raise self.error
        return {}


class _State:
    def __init__(self):
        self.ingested = []

    def ingest_findings(self, url, method, findings):
        self.ingested.append(findings)


class HeaderAuditErrorTests(unittest.TestCase):
    def setUp(self):
        telemetry.reset()

    def _audit(self, validator, captured):
        from harness.orchestrator_review import universal_header_audit
        registry = SimpleNamespace(header_audit_validators=lambda: [validator])
        orch = SimpleNamespace(validator_registry=registry)
        return asyncio.run(universal_header_audit(orch, _State(), captured))

    def test_a_validator_error_is_recorded_not_a_clean_audit(self):
        self.assertEqual(self._audit(_Validator(RuntimeError("boom")), [_page()]), 0)
        self.assertIn("universal_header_audit.csp_validator:RuntimeError",
                      telemetry.swallowed_exceptions())

    def test_a_clean_audit_records_nothing(self):
        # Negative control: no error, nothing recorded.
        self._audit(_Validator(), [_page()])
        self.assertEqual(telemetry.total_swallowed(), 0)


class ChainHypothesisErrorTests(unittest.TestCase):
    def setUp(self):
        telemetry.reset()

    def _apply(self, fail):
        from harness import engagement
        state = engagement.EngagementState.__new__(engagement.EngagementState)
        state.endpoints, state.graph = {}, SimpleNamespace()
        asm = SimpleNamespace(chaining_hypotheses=[SimpleNamespace(id="h1")])
        side = RuntimeError("graph down") if fail else None
        with patch.object(engagement, "add_chain_hypothesis_task", side_effect=side) as add:
            state.apply_semantic_model(asm)
        return add

    def test_a_proposal_that_cannot_be_filed_is_recorded(self):
        self._apply(fail=True)
        self.assertIn("apply_semantic_model.chain_hypothesis:RuntimeError", telemetry.swallowed_exceptions())

    def test_a_filed_proposal_records_nothing(self):
        add = self._apply(fail=False)
        add.assert_called_once()
        self.assertEqual(telemetry.total_swallowed(), 0)


class LockCheckErrorTests(unittest.TestCase):
    def test_a_failed_lock_check_is_unknown_not_ok(self):
        from harness import lock_preflight
        from harness.server_app import HarnessServer
        with patch.object(lock_preflight, "check_lock", side_effect=OSError("unreadable")):
            report = HarnessServer._check_dependency_lock()
        self.assertIsNone(report["ok"])
        self.assertIn("OSError", report["error"])

    def test_a_clean_lock_check_is_ok(self):
        from harness import lock_preflight
        from harness.server_app import HarnessServer
        clean = lock_preflight.LockReport(lock_path="requirements.lock", lock_found=True, checked=1)
        with patch.object(lock_preflight, "check_lock", return_value=clean):
            self.assertTrue(HarnessServer._check_dependency_lock()["ok"])


class SurfaceProbeErrorTests(unittest.TestCase):
    def _probe(self, transport):
        from harness import global_throttle
        from harness.api_surface_discovery import SurfaceDiscovery
        sd = SurfaceDiscovery(BASE, allowed_hosts=["app.test"])

        async def _free():
            return None
        with patch("harness.run_context.transport_for", return_value=(transport, None)), \
                patch.object(global_throttle, "acquire", _free):
            return sd, asyncio.run(sd._probe("GET", "/admin"))

    def test_a_send_error_is_counted_and_reported_as_unknown(self):
        class _Raising:
            async def send_creds(self, *a, **k):
                raise ConnectionError("reset")
        sd, got = self._probe(_Raising())
        self.assertIsNone(got)
        self.assertEqual(sd._send_errors, 1)

    def test_a_real_response_counts_no_error(self):
        class _Ok:
            async def send_creds(self, *a, **k):
                return SimpleNamespace(ok=True, status=404, body="", headers={})
        sd, got = self._probe(_Ok())
        self.assertEqual(got[0], 404)
        self.assertEqual(sd._send_errors, 0)


class SmugglingTestErrorTests(unittest.TestCase):
    """A smuggling test that raises after its send made the verdict 'no anomalies'."""

    def _validate(self, broken):
        import httpx
        from harness.models import Finding
        from harness.validators.http_request_smuggling_validator import HttpRequestSmugglingValidator
        v = HttpRequestSmugglingValidator(allowed_hosts=["app.test"], run_context=SimpleNamespace())

        async def _send(*a, **k):
            return httpx.Response(200, text="ok")

        def _unexpected(*a, **k):
            if broken:
                raise KeyError("parser bug")
            return False
        finding = Finding(vulnerability_class="http_request_smuggling", severity="medium", confidence=0.5,
                          summary="", evidence="", suggested_test="", basis="derived")
        with patch.object(v, "_send_raw_request", _send), patch.object(v, "_is_unexpected_response", _unexpected):
            return asyncio.run(v.validate(finding, _page()))

    def test_a_test_error_is_inconclusive_not_negative(self):
        res = self._validate(broken=True)
        self.assertEqual(res.status, "inconclusive")
        self.assertIn("KeyError", res.evidence)

    def test_clean_tests_report_no_anomaly(self):
        # Negative control: the same responses without the error are a plain negative.
        res = self._validate(broken=False)
        self.assertEqual(res.status, "not_confirmed")


class CancelProbeErrorTests(unittest.TestCase):
    def test_a_cancel_probe_that_raises_stops_the_tool(self):
        import sys
        from harness import tool_runner

        def broken():
            raise RuntimeError("token store gone")
        with self.assertRaises(tool_runner.ToolRunCancelled):
            tool_runner.run_process([sys.executable, "-c", "pass"], timeout=30, cancel=broken)

    def test_a_working_cancel_probe_lets_the_tool_run(self):
        import sys
        from harness import tool_runner
        result = tool_runner.run_process([sys.executable, "-c", "pass"], timeout=30, cancel=lambda: False)
        self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
