"""VG-7: a callback-only SSRF confirmation is capped at medium; a lower severity stays."""
import asyncio
import unittest

from harness.models import AgentReport
from harness.test_confirmation_soundness_rvd import _CallerBase, _UrlCheckApp, _exchange, _finding
from harness.validators.base import capped_severity


# unittest.TestCase is named explicitly so the static guard in
# harness/test_no_orphan_test_files.py sees the class as collected (_CallerBase is one).
class CallbackSeverityCapTests(_CallerBase, unittest.TestCase):
    def _confirm_ssrf(self, severity):
        from harness.collaborator import Collaborator
        from harness.validators.ssrf_validator import SsrfValidator
        app = _UrlCheckApp("fetch")
        collab = Collaborator()
        try:
            orch = self._orch(hosts=("127.0.0.1",))
            orch.validator_registry.active_enabled = True
            v = SsrfValidator(allowed_hosts=["127.0.0.1"], collaborator=collab, timeout=5.0)
            orch.validator_registry.validators = {v.name: v}
            finding = _finding("ssrf")
            finding.severity = severity
            report = AgentReport(agent="ssrf", model="fake", findings=[finding])
            asyncio.run(orch._validate_findings(
                _exchange(f"http://127.0.0.1:{app.port}/check?url=http://example.invalid/"), [report]))
            return finding
        finally:
            collab.stop()
            app.close()

    def test_callback_only_ssrf_is_capped_at_medium(self):
        finding = self._confirm_ssrf("high")
        self.assertTrue(finding.confirmed)
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.original_severity, "high")

    def test_cap_never_raises_a_lower_severity(self):
        # Negative control.
        finding = self._confirm_ssrf("low")
        self.assertTrue(finding.confirmed)
        self.assertEqual(finding.severity, "low")
        self.assertIsNone(finding.original_severity)


class CappedSeverityTests(unittest.TestCase):
    def test_table(self):
        for sev, cap, want in (("critical", "medium", "medium"), ("high", "medium", "medium"),
                               ("medium", "medium", "medium"), ("low", "medium", "low"),
                               ("high", "", "high"), ("", "medium", ""), ("HIGH", "medium", "medium")):
            with self.subTest(sev=sev, cap=cap):
                self.assertEqual(capped_severity(sev, cap), want)
