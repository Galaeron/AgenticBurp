"""LabelRule matches a label's class_key against the keyed declaration, as
Validator.applies does: spaced, hyphenated, underscore and mixed-case forms of
one class reach the same engagement leg."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from harness.validators import routing
from harness.validators.routing import LabelRule, label_leg


class LabelRuleKeyTest(unittest.TestCase):
    def test_every_form_matches_a_spaced_declaration(self):
        rule = LabelRule(phrases=("weak token",))
        for label in ("weak token", "Weak Token", "weak_token", "Weak-Token", "WEAK_TOKEN entropy"):
            self.assertTrue(rule.matches(label.lower()), label)
        self.assertFalse(rule.matches("strong password"))

    def test_every_form_matches_an_underscore_declaration(self):
        rule = LabelRule(phrases=("sql_injection",))
        for label in ("sql_injection", "SQL Injection", "sql-injection"):
            self.assertTrue(rule.matches(label.lower()), label)

    def test_keyed_excludes_still_exclude(self):
        rule = LabelRule(phrases=("token",), excludes=("csrf token",))
        self.assertFalse(rule.matches("csrf_token"))
        self.assertFalse(rule.matches("csrf token"))
        self.assertTrue(rule.matches("reset_token"))

    def test_negative_control_plain_lower_key_misses(self):
        """With class_key patched to plain lower, an underscore label misses a spaced phrase."""
        with patch.object(routing, "class_key", lambda s: (s or "").strip().lower()):
            self.assertFalse(LabelRule(phrases=("weak token",)).matches("weak_token"))


class NarrowedDeclarationTest(unittest.TestCase):
    """browser_xss's and jwt_forge's declarations no longer take CSRF or reset-token labels."""

    def test_csrf_labels_never_reach_browser_xss(self):
        for label in ("Cross Site Request Forgery", "cross-site request forgery",
                      "cross_site_request_forgery", "CSRF"):
            self.assertEqual(label_leg(label), "csrf", label)

    def test_scripting_labels_reach_browser_xss(self):
        for label in ("Cross Site Scripting", "cross_site_scripting", "Cross-Site Scripting", "XSS"):
            self.assertEqual(label_leg(label), "browser_xss", label)

    def test_client_side_xss_reaches_dom_xss(self):
        for label in ("Client Side Xss", "client-side xss", "client_side_xss"):
            self.assertEqual(label_leg(label), "dom_xss", label)

    def test_weak_token_stays_reset_token(self):
        for label in ("Weak Token", "weak token", "weak_token", "Weak Token Entropy"):
            self.assertEqual(label_leg(label), "reset_token", label)

    def test_jwt_labels_still_reach_jwt_forge(self):
        for label in ("JWT None Algorithm", "JWT Algorithm Confusion", "jwt", "algorithm_confusion",
                      "algorithm confusion", "Algorithm-Confusion", "jwt_algorithm_confusion"):
            self.assertEqual(label_leg(label), "jwt_forge", label)

    def test_websocket_hijacking_is_not_xss(self):
        self.assertNotEqual(label_leg("Cross Site Websocket Hijacking"), "browser_xss")


if __name__ == "__main__":
    unittest.main()
