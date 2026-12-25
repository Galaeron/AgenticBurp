"""
Regression tests for categories.canonicalize(), specifically the
normalization fix found live against a real Juice Shop exchange
(PUT /api/BasketItems/<id>): several real, correctly-shaped
vulnerability_class strings failed to canonicalize at all purely due to
cosmetic decoration -- a trailing parenthetical annotation ("Insecure
Direct Object Reference (IDOR)") or a hyphen where the synonym table has
a space ("Object-Level" vs "object level"). This meant findings that
were, in substance, exactly the categories the harness already knows
about were falling through as "uncategorized", which (via planner.py)
meant they got no test plan at all, or fell into an overly-permissive
fallback path instead of their correct one.
"""
import unittest
from harness.categories import canonicalize, finding_class, is_known_class, legacy_canonicalize
from harness.models import Finding
from harness.store_rows import finding_fingerprint
from harness.validators.base import ValidationResult, proves_finding_class


class CanonicalizeNormalizationTests(unittest.TestCase):
    def test_trailing_parenthetical_annotation_is_stripped(self):
        self.assertEqual(canonicalize("Insecure Direct Object Reference (IDOR)"), "idor")
        self.assertEqual(canonicalize("Cross-site scripting (reflected)"), "xss")
        self.assertEqual(canonicalize("Cross-site scripting (stored)"), "xss")

    def test_hyphen_vs_space_variation_is_normalized(self):
        self.assertEqual(canonicalize("Broken Object-Level Authorization (BOLA/IDOR)"), "idor")

    def test_exact_matches_still_work_unchanged(self):
        self.assertEqual(canonicalize("idor"), "idor")
        self.assertEqual(canonicalize("sqli"), "sqli")
        self.assertEqual(canonicalize("SQL Injection"), "sqli")

    def test_genuinely_ambiguous_category_still_returns_none(self):
        """"Broken Access Control" is a real OWASP Top 10 category name,
        but it's genuinely ambiguous across idor/auth/business_logic --
        normalization must not force a guess here just because it's
        cosmetically simple. canonicalize()'s "return None rather than
        guess" guarantee is about substance, not just decoration."""
        self.assertIsNone(canonicalize("Broken Access Control"))

    def test_genuinely_unrecognized_phrase_still_returns_none(self):
        self.assertIsNone(canonicalize("Some totally unrecognized made-up phrase (with parens)"))

    def test_none_and_empty_input_still_return_none(self):
        self.assertIsNone(canonicalize(None))
        self.assertIsNone(canonicalize(""))


class AuthenticationBypassTests(unittest.TestCase):
    """"Authentication bypass" is an auth finding, and only when nothing names more."""

    def test_the_bare_outcome_reads_as_auth_in_every_spelling(self):
        for label in ("authentication bypass", "auth bypass", "Authentication Bypass", "auth_bypass",
                      "auth-bypass", "Authentication Bypass (login)", "Authentication Bypass / Weak Password"):
            with self.subTest(label):
                self.assertEqual(finding_class(label), "auth")

    def test_a_named_class_beside_it_wins(self):
        for label, cls in (("JWT authentication bypass", "jwt"),
                           ("Authentication Bypass / SQL Injection", "sqli"),
                           ("SQL Injection / Auth Bypass", "sqli"),
                           ("IDOR / Authentication Bypass", "idor")):
            with self.subTest(label):
                self.assertEqual(finding_class(label), cls)

    def test_a_sentence_that_names_another_class_is_not_auth(self):
        # Exact matching: no table phrase, so no class, as before.
        self.assertFalse(is_known_class(finding_class("Authentication bypass via SQL injection")))

    def test_the_stored_fingerprint_does_not_move(self):
        self.assertIsNone(legacy_canonicalize("authentication bypass"))
        self.assertIsNone(legacy_canonicalize("Authentication Bypass / SQL Injection"))
        # Recorded before the two phrases were added.
        self.assertEqual(finding_fingerprint("h.test", "POST", "http://h.test/login", "Authentication Bypass"),
                         "3abb4a2452bfa3258c4983981277c5eec187ed279f5a2aa86450eefd4c8e9c10")

    def test_a_proof_of_another_class_does_not_bind(self):
        class Leg:
            def __init__(self, cls):
                self.cls = cls

            def claims_class(self, finding, exchange=None):
                return finding_class(finding.vulnerability_class) == self.cls
        finding = Finding(vulnerability_class="Authentication Bypass", confidence=0.5, summary="s",
                          evidence="e", suggested_test="t", basis="derived")
        result = ValidationResult(validator="leg", status="confirmed", finding_class="x")
        self.assertTrue(proves_finding_class(Leg("auth"), result, finding))
        for other in ("sqli", "idor", "jwt", "session_fixation"):
            self.assertFalse(proves_finding_class(Leg(other), result, finding), other)


if __name__ == "__main__":
    unittest.main()
