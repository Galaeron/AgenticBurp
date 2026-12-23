"""Every finding created already confirmed goes through
confirmation_gate.confirm_finding. A source scan refuses a new `Finding(confirmed=True)`
or `{"confirmed": True}` literal outside the allow-list below; caller tests show the
routed creators still mark their findings confirmed, with the leg that did it."""
import ast
import pathlib
import unittest
from unittest import mock

from harness import api_surface_sensitive, evidence, role_crawl

HARNESS = pathlib.Path(__file__).resolve().parent

# (file, line-independent marker) of literals that are NOT finding creators.
ALLOWED = {
    ("assessment_health.py", "dict"),            # a read-only view of an already-proven finding
    ("evidence.py", "dict"),                      # confirm_finding itself
    ("orchestrator_chain_legs.py", "dict"),       # evidence-ledger event data
    ("orchestrator_chain_worklist.py", "dict"),   # an objective outcome entry (stats)
    ("orchestrator_confirm.py", "dict"),          # evidence-ledger event data
    ("orchestrator_confirm.py", "_persist_confirmation_proof"),
    ("orchestrator_confirm.py", "ValidationReport"),
    # `confirmed=True` here states which rows are scored (the callers pass confirmed rows).
    ("severity_calibration.py", "calibrate"),
    ("severity_calibration.py", "cvss_fields"),
    ("severity_calibration.py", "derive"),
    ("second_order.py", "SecondOrderResult"),     # a probe verdict, not a finding
}


def confirmed_literals(source: str) -> list[str]:
    hits = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if (isinstance(key, ast.Constant) and key.value == "confirmed"
                        and isinstance(value, ast.Constant) and value.value is True):
                    hits.append("dict")
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if (kw.arg == "confirmed" and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True):
                    func = node.func
                    name = getattr(func, "id", None) or getattr(func, "attr", "?")
                    hits.append("dict" if name == "dict" else name)
    return hits


class ConfirmedLiteralScanTests(unittest.TestCase):
    def test_no_finding_is_created_confirmed_outside_confirm_finding(self):
        found = set()
        for path in HARNESS.rglob("*.py"):
            rel = path.relative_to(HARNESS).as_posix()
            if path.name.startswith("test_") or rel.startswith(("testing", "testing_fixtures")):
                continue
            for hit in confirmed_literals(path.read_text(encoding="utf-8")):
                found.add((rel, hit))
        self.assertEqual(sorted(found - ALLOWED), [])

    def test_control_the_scan_sees_a_confirmed_finding_literal(self):
        self.assertEqual(confirmed_literals("Finding(confirmed=True)\n"), ["Finding"])
        self.assertEqual(confirmed_literals("x = {'confirmed': True}\n"), ["dict"])
        self.assertEqual(confirmed_literals("Finding(confirmed=False)\n"), [])


class RoutedCreatorTests(unittest.TestCase):
    def test_sensitive_file_exposure_is_confirmed_through_confirm_finding(self):
        calls = []
        real = evidence.confirm_finding

        def spy(finding, proof=None, *, leg):
            calls.append(leg)
            real(finding, proof, leg=leg)
        with mock.patch.object(api_surface_sensitive.evidence, "confirm_finding", spy):
            finding = api_surface_sensitive.sensitive_file_finding(
                {"path": "/.env", "confirmed": True, "structure": "dotenv", "status": 200})
        self.assertEqual(calls, ["sensitive_file_probe"])
        self.assertTrue(finding["confirmed"])
        self.assertEqual(finding["confirmed_by_leg"], "sensitive_file_probe")

    def test_cross_role_finding_is_confirmed_by_the_probe(self):
        finding = role_crawl._cross_role_finding("GET", "http://shop.invalid/o/1", "alice", "bob", 200)
        self.assertTrue(finding.confirmed)
        self.assertEqual(finding.confirmed_by_leg, "cross_role_probe")

    def test_control_an_unconfirmed_sensitive_file_is_not_confirmed(self):
        finding = api_surface_sensitive.sensitive_file_finding({"path": "/.env", "status": 200})
        self.assertFalse(finding.get("confirmed"))

if __name__ == "__main__":
    unittest.main()
