"""Declared finding classes are matched under class_key() too: a validator declaring a
spaced or hyphenated phrase takes the underscore, spaced and hyphenated label forms,
and business_flow's own class matcher keys both sides the same way."""
from __future__ import annotations

import unittest
from unittest import mock

from harness.models import Finding, HttpExchange
from harness.validators import base as base_module
from harness.validators import business_flow_support as bf_support
from harness.validators import business_flow_validator as bf
from harness.validators.base import Validator

_GET = HttpExchange(method="GET", url="http://127.0.0.1:3000/api/Products/1")
_CHECKOUT = HttpExchange(url="http://x/api/checkout", method="POST",
                         request_body='{"deliveryId": 1}')


def _finding(label: str) -> Finding:
    return Finding(vulnerability_class=label, confidence=0.5, severity="medium", summary=label,
                   evidence="", suggested_test="", basis="derived")


class _PhraseValidator(Validator):
    name = "phrase_stub"
    # Declared the way some validators do: hyphenated and spaced, not underscored.
    finding_classes = {"client-side cross-site scripting", "excessive data exposure"}

    async def validate(self, finding, exchange):  # pragma: no cover - never run here
        raise NotImplementedError


_FORMS = {
    "client-side cross-site scripting": (
        "client_side_cross_site_scripting", "Client Side Cross Site Scripting",
        "Client-Side Cross-Site Scripting", "client-side cross_site scripting"),
    "excessive data exposure": (
        "excessive_data_exposure", "Excessive Data Exposure", "excessive-data-exposure"),
}


class DeclaredPhraseTests(unittest.TestCase):
    def test_underscore_spaced_and_hyphenated_labels_match_a_declared_phrase(self):
        v = _PhraseValidator()
        for labels in _FORMS.values():
            for label in labels:
                with self.subTest(label=label):
                    self.assertTrue(v.applies(_finding(label), _GET))
                    self.assertTrue(v.claims_class(_finding(label), _GET))

    def test_an_undeclared_label_matches_nothing(self):
        v = _PhraseValidator()
        for label in ("Totally Unrelated Thing", "client_side", "excessive data", ""):
            with self.subTest(label=label):
                self.assertFalse(v.applies(_finding(label), _GET))

    def test_negative_control_without_the_key_the_underscore_form_misses(self):
        with mock.patch.object(base_module, "class_key", lambda label: (label or "").lower()):
            self.assertFalse(_PhraseValidator().applies(
                _finding("excessive_data_exposure"), _GET))
        self.assertTrue(_PhraseValidator().applies(_finding("excessive_data_exposure"), _GET))


class BusinessFlowKeyTests(unittest.TestCase):
    def setUp(self):
        self.leg = bf.BusinessFlowValidator(allow_writes=True)

    def test_payment_tamper_label_forms(self):
        for label in ("payment_tampering", "Payment Tampering", "payment-tampering",
                      " PAYMENT TAMPER ", "Order-Total Tamper", "Checkout Tamper"):
            with self.subTest(label=label):
                self.assertTrue(self.leg.applies(_finding(label), _CHECKOUT))
                self.assertTrue(self.leg.claims_class(_finding(label), _CHECKOUT))
                self.assertEqual(bf_support._claimed_kind(label), bf_support.PAYMENT_TAMPER)

    def test_generic_and_other_kind_label_forms(self):
        for label in ("Business Logic", "business-logic", "Logic Flaw"):
            with self.subTest(label=label):
                self.assertTrue(self.leg.applies(_finding(label), _CHECKOUT))
        for label in ("2FA Disable", "two-factor-disable", "Coupon Reuse", "Promo Code Abuse"):
            with self.subTest(label=label):
                self.assertTrue(self.leg.claims_class(_finding(label), _CHECKOUT))
                # The class is this leg's, but a checkout capture is the wrong shape for it.
                self.assertFalse(self.leg.applies(_finding(label), _CHECKOUT))

    def test_an_undeclared_label_matches_nothing(self):
        for label in ("SQL Injection", "Totally Unrelated Thing", "payment", ""):
            with self.subTest(label=label):
                self.assertFalse(self.leg.applies(_finding(label), _CHECKOUT))
                self.assertFalse(self.leg.claims_class(_finding(label), _CHECKOUT))
                self.assertIsNone(bf_support._claimed_kind(label))

    def test_writes_off_still_routes_nothing(self):
        off = bf.BusinessFlowValidator(allow_writes=False)
        self.assertFalse(off.applies(_finding("Payment Tampering"), _CHECKOUT))

    def test_negative_control_without_the_key_the_hyphenated_label_misses(self):
        plain = lambda label: (label or "").strip().lower()  # noqa: E731
        with mock.patch.object(bf, "class_key", plain), \
                mock.patch.object(bf_support, "class_key", plain):
            self.assertFalse(self.leg.applies(_finding("Payment-Tampering"), _CHECKOUT))
            self.assertFalse(self.leg.claims_class(_finding("Payment-Tampering"), _CHECKOUT))
            self.assertIsNone(bf_support._claimed_kind("Payment-Tampering"))
        self.assertTrue(self.leg.applies(_finding("Payment-Tampering"), _CHECKOUT))


if __name__ == "__main__":
    unittest.main()
