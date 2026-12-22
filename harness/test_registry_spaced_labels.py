"""ValidatorRegistry.for_finding routes the model's spaced label "Verbose Error" like
its underscore form, which is the only spelling the verbose-error validator declares."""
from __future__ import annotations

import unittest
from unittest import mock

from harness.models import Finding, HttpExchange
from harness.validators import registry as registry_module
from harness.validators.registry import ValidatorRegistry

_EXCHANGE = HttpExchange(
    method="GET", url="http://127.0.0.1:3000/api/Products/1",
    response_status=500, response_headers={"Content-Type": "text/html"},
    response_body="<pre>Traceback (most recent call last):</pre>")


def _routed(label: str) -> set[str]:
    registry = ValidatorRegistry({"server": {"allowed_hosts": ["127.0.0.1"]}, "validators": {}})
    finding = Finding(vulnerability_class=label, confidence=0.5, severity="medium",
                      summary=label, evidence="", suggested_test="", basis="derived")
    return {getattr(v, "name", "?") for v in registry.for_finding(finding, _EXCHANGE.model_copy())}


class SpacedLabelRoutingTests(unittest.TestCase):
    def test_spaced_title_case_routes_like_the_underscore_form(self):
        self.assertIn("verbose_error_validator", _routed("verbose_error"))
        for label in ("Verbose Error", "verbose error", " VERBOSE ERROR "):
            with self.subTest(label=label):
                self.assertIn("verbose_error_validator", _routed(label))

    def test_an_unrelated_label_does_not_reach_the_validator(self):
        self.assertNotIn("verbose_error_validator", _routed("Totally Unrelated Thing"))

    def test_negative_control_without_the_alias_the_spaced_label_is_unrouted(self):
        with mock.patch.object(registry_module, "SPACED_CLASS_LABELS", {}):
            self.assertNotIn("verbose_error_validator", _routed("Verbose Error"))


if __name__ == "__main__":
    unittest.main()
