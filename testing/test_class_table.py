"""One class table: the scorers read a class as the product does (harness/categories.py)."""
import sys
import unittest
from pathlib import Path

_TESTING_DIR = str(Path(__file__).resolve().parent)
if _TESTING_DIR not in sys.path:
    sys.path.insert(0, _TESTING_DIR)

import class_table  # noqa: E402
import score  # noqa: E402
import strict_score  # noqa: E402
from harness import categories  # noqa: E402
from labels.manifest import EXACT_CLASSES  # noqa: E402


class OneTableTests(unittest.TestCase):
    def test_every_phrase_of_the_product_table_reads_the_same_in_both_scorers(self):
        for phrase in categories.all_known_phrases():
            cls = categories.finding_class(phrase)
            with self.subTest(phrase):
                self.assertEqual(strict_score.classify_exact(phrase), cls)
                self.assertEqual(score.classify(phrase), class_table.OWASP_BY_CLASS.get(cls))

    def test_every_product_class_has_an_owasp_category_or_is_listed_without_one(self):
        known = {*categories.CANONICAL_CATEGORIES, *categories.GROUPING_CLASSES}
        mapped = set(class_table.OWASP_BY_CLASS)
        self.assertEqual(mapped | class_table.WITHOUT_OWASP, known)
        self.assertFalse(mapped & class_table.WITHOUT_OWASP)

    def test_every_label_name_is_a_product_class_of_its_own(self):
        named = {class_table.label_class(c) for c in EXACT_CLASSES}
        self.assertLessEqual(named, set(categories.CANONICAL_CATEGORIES))
        self.assertEqual(len(named), len(EXACT_CLASSES))

    def test_csrf_is_not_ssrf_in_the_coarse_scorer(self):
        self.assertEqual(score.classify("Cross-Site Request Forgery"), "A01:Broken-Access-Control")
        self.assertEqual(score.classify("Server-Side Request Forgery"), "A10:SSRF")

    def test_an_authentication_bypass_satisfies_its_label(self):
        for text in ("Authentication Bypass", "auth bypass"):
            self.assertEqual(class_table.product_class(text), class_table.label_class("auth_bypass"))

    def test_nosql_and_dom_xss_are_not_the_sqli_and_xss_labels(self):
        self.assertEqual(class_table.product_class("NoSQL Injection"), "nosql")
        self.assertEqual(class_table.product_class("DOM XSS"), "dom_xss")

    def test_an_unknown_text_is_named_unmapped_and_never_dropped(self):
        self.assertIsNone(class_table.product_class("Quantum Header Leak"))
        self.assertEqual(class_table.prediction_key("Quantum_Header-Leak"), "unmapped:quantum header leak")
        self.assertTrue(class_table.is_unmapped(class_table.prediction_key("")))
        self.assertFalse(class_table.is_unmapped(class_table.prediction_key("sql_injection")))


if __name__ == "__main__":
    unittest.main()
