"""Tests for testing/corpus_sanitize.py. Offline, deterministic.

Synthetic tests (always run) prove the sanitizer removes ground-truth annotations
while preserving realistic disclosed source, plus the mandatory byte-identical
negative control. The corpus-file audit runs on made-up files; the recorded
benchmark corpora are not in the repository and are not audited here.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

_TESTING_DIR = Path(__file__).resolve().parent
if str(_TESTING_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTING_DIR))

import corpus_sanitize as cs  # noqa: E402


class SanitizeTextTests(unittest.TestCase):
    def test_full_line_bug_comment_removed_code_preserved(self):
        src = "def login(u, p):\n    # BUG: SQL injection on the password field\n    return q(u, p)"
        clean, removed = cs.sanitize_text(src)
        self.assertEqual(removed, 1)
        self.assertNotIn("BUG:", clean)
        self.assertIn("def login(u, p):", clean)      # real code preserved
        self.assertIn("return q(u, p)", clean)         # exploit-relevant code preserved

    def test_inline_bug_comment_stripped_keeps_code_before_it(self):
        src = "pw = request.args.get('pw')  # BUG: no validation, SQLi here"
        clean, removed = cs.sanitize_text(src)
        self.assertEqual(removed, 1)
        self.assertNotIn("BUG:", clean)
        self.assertEqual(clean, "pw = request.args.get('pw')")  # inline comment gone, code kept

    def test_answer_key_prose_reference_redacted(self):
        src = "See ANSWER_KEY.md for the full list of planted vulns."
        clean, removed = cs.sanitize_text(src)
        self.assertEqual(removed, 1)
        self.assertNotIn("ANSWER_KEY", clean)
        self.assertIn("[annotation removed]", clean)

    def test_clean_text_is_byte_identical_same_object(self):
        # NEGATIVE CONTROL: nothing to remove -> returns the ORIGINAL object.
        src = "def add(a, b):\n    return a + b  # sums two numbers\n"
        clean, removed = cs.sanitize_text(src)
        self.assertEqual(removed, 0)
        self.assertIs(clean, src)

    def test_ordinary_hash_comment_not_a_marker_is_kept(self):
        src = "x = 1  # initialise counter"
        clean, removed = cs.sanitize_text(src)
        self.assertEqual(removed, 0)
        self.assertIs(clean, src)

    def test_crlf_convention_preserved(self):
        src = "a = 1\r\n# BUG: x\r\nb = 2"
        clean, removed = cs.sanitize_text(src)
        self.assertEqual(removed, 1)
        self.assertIn("\r\n", clean)
        self.assertIn("a = 1", clean)
        self.assertIn("b = 2", clean)


class AuditExchangesTests(unittest.TestCase):
    def test_detects_contaminated_response_body(self):
        exchanges = [
            {"label": "TP1", "response_body": "ok, nothing here"},
            {"label": "TP10", "response_body": "def f():\n    # BUG: idor\n    pass\n# ANSWER_KEY"},
            {"label": "TP2", "response": {"body": "clean body"}},
        ]
        report = cs.audit_exchanges(exchanges)
        self.assertFalse(report["clean"])
        self.assertIn("TP10", report["contaminated_exchange_ids"])
        self.assertNotIn("TP1", report["contaminated_exchange_ids"])
        self.assertEqual(report["n_exchanges"], 3)
        self.assertGreaterEqual(report["total_marker_hits"], 2)

    def test_clean_corpus_reports_clean(self):
        exchanges = [{"label": "TP1", "response_body": "def add(a,b): return a+b"}]
        report = cs.audit_exchanges(exchanges)
        self.assertTrue(report["clean"])
        self.assertEqual(report["contaminated_exchange_ids"], [])

    def test_sanitize_exchanges_only_touches_contaminated_and_deepcopies(self):
        exchanges = [
            {"label": "TP1", "response_body": "clean", "meta": {"k": 1}},
            {"label": "TP10", "response_body": "code()\n# BUG: sqli"},
        ]
        cleaned, total = cs.sanitize_exchanges(exchanges)
        self.assertEqual(total, 1)
        # contaminated body sanitized
        self.assertNotIn("BUG:", cleaned[1]["response_body"])
        self.assertIn("code()", cleaned[1]["response_body"])
        # clean exchange untouched, and it's a copy (original not mutated)
        self.assertEqual(cleaned[0]["response_body"], "clean")
        self.assertIsNot(cleaned[0], exchanges[0])
        self.assertEqual(exchanges[1]["response_body"], "code()\n# BUG: sqli")  # original intact

    def test_after_sanitize_audit_is_clean(self):
        exchanges = [{"label": "TP10", "response_body": "x=1\n# BUG: xss\n# ANSWER_KEY ref"}]
        cleaned, _ = cs.sanitize_exchanges(exchanges)
        self.assertTrue(cs.audit_exchanges(cleaned)["clean"])


class CorpusFileAuditTests(unittest.TestCase):
    """audit_corpus_file on made-up corpus files, in each shape a capture is stored in."""

    LEAKY = {"label": "TP10: path traversal", "response_body":
             "@app.get('/file')\ndef read(name):\n    # BUG: no check of the name\n    return open(name).read()\n"}
    CLEAN = {"label": "TP1: login", "response_body": "<form action='/login'><input name='user'></form>"}

    def _audit(self, document) -> dict:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "made_up_exchanges.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            report = cs.audit_corpus_file(path)
        self.assertEqual(report["corpus"], str(path))
        return report

    def test_a_corpus_that_discloses_annotated_source_is_flagged(self):
        nested = {"id": "x-2", "response": {"body": self.LEAKY["response_body"]}}
        for document in ([self.CLEAN, self.LEAKY, nested], {"exchanges": [self.CLEAN, self.LEAKY, nested]},
                         {"captures": [self.CLEAN, self.LEAKY, nested]}):
            with self.subTest(shape=type(document).__name__):
                report = self._audit(document)
                self.assertFalse(report["clean"])
                self.assertEqual(report["n_exchanges"], 3)
                self.assertEqual(report["contaminated_exchange_ids"], ["TP10: path traversal", "x-2"])
                self.assertEqual(report["total_marker_hits"], 2)

    def test_a_corpus_without_annotations_is_clean(self):
        report = self._audit({"exchanges": [self.CLEAN, dict(self.CLEAN, label="TN1")]})
        self.assertEqual((report["clean"], report["n_exchanges"]), (True, 2))


if __name__ == "__main__":
    unittest.main()
