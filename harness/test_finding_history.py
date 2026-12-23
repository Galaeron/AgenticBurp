"""Stored findings keep the severity before a downgrade and the runs that saw them."""
import shutil
import sqlite3
import unittest
from pathlib import Path
from unittest import mock

from harness import report_generator, store
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_store import temp_store

URL = "https://shop.example/item?id=1"


def _finding(**over) -> Finding:
    return Finding(**{"vulnerability_class": "sqli", "confidence": 0.4, "severity": "medium", "summary": "s",
                      "evidence": "e", "suggested_test": "t", "basis": "derived", **over})


def _exchange(body: str = "a") -> HttpExchange:
    return HttpExchange(url=URL, method="GET", response_status=200, response_body=body)


class FindingHistoryTests(unittest.TestCase):
    def setUp(self):
        self.db = temp_store(self)

    def export(self, **kw) -> dict:
        exports = report_generator.export_issues_for_host(URL, **kw)
        self.assertEqual(len(exports), 1)
        return exports[0]

    def test_a_downgraded_finding_keeps_the_severity_it_came_with(self):
        store.persist_findings(_exchange(), "a", [_finding(original_severity="critical")])
        row = store.all_host_findings(URL)[0]
        self.assertEqual((row["severity"], row["original_severity"]), ("medium", "critical"))
        exported = self.export()
        self.assertEqual((exported["severity"], exported["impact_severity"]), ("medium", "critical"))
        self.assertIn("**Impact severity:** critical", report_generator.generate_report_for_host(URL))

    def test_wiping_the_host_removes_the_kept_severity(self):
        store.persist_findings(_exchange(), "a", [_finding(original_severity="critical")])
        store.wipe_engagement("shop.example")
        with sqlite3.connect(self.db) as conn:
            left = conn.execute("SELECT COUNT(*) FROM finding_severity").fetchone()[0]
        conn.close()
        self.assertEqual(left, 0)

    def test_control_a_finding_nobody_lowered_has_one_severity(self):
        store.persist_findings(_exchange(), "a", [_finding()])
        self.assertEqual(store.all_host_findings(URL)[0]["original_severity"], "")
        self.assertEqual(self.export()["impact_severity"], "medium")

    def test_the_export_lists_each_run_that_saw_the_issue(self):
        for run_id, bodies in (("run-1", "ab"), ("run-2", "a"), ("run-2", "a")):
            for body in bodies:
                store.persist_findings(_exchange(body), "a", [_finding()], run_id=run_id)
        exported = self.export()
        self.assertEqual([(h["run_id"], h["exchanges"]) for h in exported["run_history"]],
                         [("run-1", 2), ("run-2", 1)])      # the repeat in run-2 is the same sighting
        self.assertTrue(all(h["first_seen"].endswith("+00:00") for h in exported["run_history"]))
        self.assertFalse(exported["confirmed"], "being seen twice proves nothing")

    def test_control_another_engagements_runs_are_not_listed(self):
        store.persist_findings(_exchange(), "a", [_finding()], run_id="run-1", engagement_id="one")
        store.persist_findings(_exchange(), "a", [_finding()], run_id="run-2", engagement_id="two")
        self.assertEqual([h["run_id"] for h in self.export(engagement_id="one")["run_history"]], ["run-1"])
        self.assertNotIn("run_history", report_generator.issue_exports(
            store.all_host_findings(URL, engagement_id="one"))[0])      # not read from the store: absent

    def test_a_database_of_the_version_before_keeps_its_rows(self):
        store.persist_findings(_exchange(), "a", [_finding()], run_id="run-1")
        with sqlite3.connect(self.db) as conn:
            conn.execute("DROP TABLE finding_severity")
            conn.execute("DELETE FROM schema_version WHERE version >= 5")
        conn.close()
        copy = Path(shutil.copy(self.db, self.db.with_name("older.db")))    # a file this process never set up
        with mock.patch.object(store, "_DB_PATH", copy):
            row = store.all_host_findings(URL)[0]
            store.persist_findings(_exchange("b"), "a", [_finding(vulnerability_class="xss", original_severity="high")])
            lowered = [r["original_severity"] for r in store.all_host_findings(URL)]
        self.assertEqual((row["severity"], row["original_severity"], row["run_id"]), ("medium", "", "run-1"))
        self.assertEqual(lowered, ["", "high"])

    def test_the_first_report_decides_and_a_proof_keeps_it(self):
        store.persist_findings(_exchange(), "a", [_finding(original_severity="critical")])
        store.persist_findings(_exchange("b"), "a", [_finding(original_severity="low")])
        proven = _finding(confirmed=True, proof_id="proof-1", case_id="case-1")
        self.assertEqual(store.bind_confirmation_proof(_exchange(), proven, "sqlmap"), 1)
        row = store.all_host_findings(URL)[0]
        self.assertEqual((row["case_id"], row["original_severity"]), ("case-1", "critical"))

    def test_control_a_later_downgrade_does_not_rewrite_an_undowngraded_finding(self):
        store.persist_findings(_exchange(), "a", [_finding()])
        store.persist_findings(_exchange("b"), "a", [_finding(original_severity="critical")])
        self.assertEqual(store.all_host_findings(URL)[0]["original_severity"], "")


if __name__ == "__main__":
    unittest.main()
