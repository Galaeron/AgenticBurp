"""ValidatorRegistry.for_finding routes the model's spaced, hyphenated or mixed-case
label ("Stack Trace", "Verbose-Error") like its underscore form, the only spelling the
validator declares: Validator.applies matches under class_key()."""
from __future__ import annotations

import unittest
from unittest import mock

from harness.models import Finding, HttpExchange
from harness.validators import base as base_module
from harness.validators.base import class_key
from harness.validators.registry import ValidatorRegistry

_EXCHANGE = HttpExchange(
    method="GET", url="http://127.0.0.1:3000/api/Products/1",
    response_status=500, response_headers={"Content-Type": "text/html"},
    response_body="<pre>Traceback (most recent call last):</pre>")


def _routed(label: str, validators: dict | None = None) -> set[str]:
    registry = ValidatorRegistry({"server": {"allowed_hosts": ["127.0.0.1"]},
                                  "validators": dict(validators or {})})
    finding = Finding(vulnerability_class=label, confidence=0.5, severity="medium",
                      summary=label, evidence="", suggested_test="", basis="derived")
    return {getattr(v, "name", "?") for v in registry.for_finding(finding, _EXCHANGE.model_copy())}


class ClassKeyTests(unittest.TestCase):
    def test_strips_lowercases_and_underscores_spaces_and_hyphens(self):
        self.assertEqual(class_key(" Stack Trace "), "stack_trace")
        self.assertEqual(class_key("Verbose-Error"), "verbose_error")
        self.assertEqual(class_key("verbose_error"), "verbose_error")
        self.assertEqual(class_key(None), "")


class SpacedLabelRoutingTests(unittest.TestCase):
    def test_spaced_hyphenated_and_mixed_case_route_like_the_underscore_form(self):
        cases = {"verbose_error": ("Verbose Error", "verbose error", " VERBOSE ERROR ",
                                   "Verbose-Error"),
                 "stack_trace": ("Stack Trace", "stack-trace", "STACK TRACE")}
        for underscored, labels in cases.items():
            self.assertIn("verbose_error_validator", _routed(underscored))
            for label in labels:
                with self.subTest(label=label):
                    self.assertIn("verbose_error_validator", _routed(label))

    def test_an_unrelated_label_does_not_reach_the_validator(self):
        self.assertNotIn("verbose_error_validator", _routed("Totally Unrelated Thing"))

    def test_an_undeclared_label_routes_nowhere(self):
        self.assertEqual(_routed("Totally Unrelated Thing"), set())
        self.assertEqual(_routed("Quantum Entanglement Flaw"), set())

    def test_negative_control_without_the_key_the_spaced_label_is_unrouted(self):
        with mock.patch.object(base_module, "class_key", lambda label: (label or "").lower()):
            self.assertNotIn("verbose_error_validator", _routed("Stack Trace"))
        self.assertIn("verbose_error_validator", _routed("Stack Trace"))


class DeclaredPhraseRoutingTests(unittest.TestCase):
    """Validators that declare a spaced or hyphenated phrase are reached by every form."""
    ACTIVE = {"active_enabled": True}

    def test_declared_phrases_route_every_label_form_in_active_mode(self):
        cases = {"dom_xss": ("Client Side Cross Site Scripting", "client-side cross-site scripting",
                             "Dom Based Cross Site Scripting"),
                 "api_security_validator": ("excessive_data_exposure", "Excessive Data Exposure",
                                            "excessive-data-exposure")}
        for name, labels in cases.items():
            for label in labels:
                with self.subTest(label=label):
                    self.assertIn(name, _routed(label, self.ACTIVE))

    def test_passive_default_still_skips_the_active_legs(self):
        for label in ("Client Side Cross Site Scripting", "excessive_data_exposure"):
            with self.subTest(label=label):
                self.assertFalse({"dom_xss", "api_security_validator"} & _routed(label))

    def test_negative_control_without_the_key_the_phrase_is_missed(self):
        with mock.patch.object(base_module, "class_key", lambda label: (label or "").lower()):
            self.assertNotIn("api_security_validator",
                             _routed("excessive_data_exposure", self.ACTIVE))


if __name__ == "__main__":
    unittest.main()
