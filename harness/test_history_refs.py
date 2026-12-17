"""Comments describe current behaviour: history references in comments and docstrings
may only go down (tools/history_refs.py, tools/history_refs_baseline.txt)."""
from __future__ import annotations

import unittest

from tools import history_refs


class HistoryRefsTests(unittest.TestCase):
    def test_tree_has_no_new_history_reference(self):
        violations, _notes = history_refs.check(history_refs.scan(), history_refs.load_baseline())
        self.assertEqual(violations, [])

    def test_ticket_ids_and_bookkeeping_are_counted(self):
        text = "ARC-14: route through RV-J (R11-8, I05-D, T05-T08); Refactor item 16, batch RV-N, part 2"
        self.assertEqual(history_refs.history_refs(text),
                         ["ARC-14", "RV-J", "R11-8", "I05-D", "T05-T08",
                          "RV-N", "Refactor item 16", "part 2"])

    def test_domain_ids_are_not_counted(self):
        # Negative controls: WSTG and catalog rows, CWE/CVE, check and property ids, standards.
        text = ("WSTG-SESS-07, BUSL-05, INJT-05, AV-BUSL-COUPON-01, HS-PIN-01, CWE-79, "
                "CVE-2021-44228, SHA-256, UTF-8, ISO-8601, A01, API1, RFC 6265, X-Frame-Options")
        self.assertEqual(history_refs.history_refs(text), [])

    def test_only_comments_and_docstrings_are_read(self):
        src = ('"""Module ARC-1."""\nX = "ARC-2"  # RV-3\n\n\ndef f():\n    """W-4."""\n'
               '    return {"id": "PR-5"}\n')
        self.assertEqual(sorted(ref for _line, ref in history_refs.python_texts(src)),
                         ['# RV-3', 'Module ARC-1.', 'W-4.'])
        java = 'String s = "ARC-9 // not a comment"; // RV-1\n/* WL-2 */ char c = \'"\';\n'
        self.assertEqual([t for _l, t in history_refs.java_comments(java)], ["// RV-1", "/* WL-2 */"])

    def test_a_grown_file_is_a_violation(self):
        violations, _ = history_refs.check({"harness/x.py": [(1, "ARC-1"), (2, "RV-2")]},
                                           {"harness/x.py": 1})
        self.assertEqual(len(violations), 1)
        violations, notes = history_refs.check({}, {"harness/x.py": 1})
        self.assertEqual(violations, [])
        self.assertEqual(len(notes), 1)


if __name__ == "__main__":
    unittest.main()
