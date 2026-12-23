"""The write-integrity leg matches a finding label under class_key, as
Validator.applies does: the model's spaced Title Case, hyphenated and mixed-case
labels reach the same sub-check as the underscore form, on the registry path
(applies -> _kind_of) and on the engagement path (chain_routes)."""
from __future__ import annotations

import unittest
from unittest import mock

from harness.models import HttpExchange
from harness.validators import routing
from harness.validators import write_integrity_support as support
from harness.validators.write_integrity_support import (BUSINESS_RULE_TAMPER, CREATE_VALIDATION,
                                                        CROSS_IDENTITY_WRITE, FORGED_AUTHORSHIP,
                                                        MASS_ASSIGNMENT_CREATE, chain_routes, kind_for)

_CREATE = HttpExchange(
    method="POST", url="http://127.0.0.1:3000/api/Feedbacks",
    request_headers={"Content-Type": "application/json"},
    request_body='{"comment": "x", "rating": 5, "price": 3}',
    response_status=201, response_headers={"Content-Type": "application/json"},
    response_body='{"id": 7, "comment": "x"}')

_FORMS = {
    CROSS_IDENTITY_WRITE: ("cross_identity_write", "Cross Identity Write", "cross-identity-write",
                           "  CROSS identity-Write "),
    FORGED_AUTHORSHIP: ("forged_authorship", "Forged Authorship", "forged-authorship"),
    BUSINESS_RULE_TAMPER: ("negative_quantity", "Negative Quantity", "negative-quantity"),
    MASS_ASSIGNMENT_CREATE: ("mass_assignment_create", "Mass Assignment Create",
                             "Registration Mass-Assignment"),
    CREATE_VALIDATION: ("duplicate_registration", "Duplicate Registration", "Empty Required Fields"),
}


class WriteIntegrityClassKeyTest(unittest.TestCase):
    def test_every_label_form_names_the_same_sub_check(self):
        for kind, forms in _FORMS.items():
            for label in forms:
                with self.subTest(label=label):
                    self.assertEqual(kind_for(label, _CREATE), kind)

    def test_spaced_labels_route_to_the_leg_on_the_engagement_path(self):
        for label in ("Cross Identity Write", "Forged Authorship", "Negative Quantity",
                      "Mass Assignment Create"):
            with self.subTest(label=label):
                self.assertTrue(chain_routes(label, _CREATE))
                self.assertEqual(routing.engagement_leg(label, "POST", _CREATE,
                                                        write_integrity_enabled=True),
                                 routing.WRITE_INTEGRITY)

    def test_unrelated_labels_name_nothing(self):
        for label in ("Totally Unrelated Thing", "Cross Identity Read", "SQL Injection", ""):
            with self.subTest(label=label):
                self.assertIsNone(kind_for(label, _CREATE))
                self.assertFalse(chain_routes(label, _CREATE))

    def test_negative_control_plain_lower_misses_the_spaced_form(self):
        # Without the key, "Cross Identity Write" is not an alias and the leg drops it.
        with mock.patch.object(support, "class_key", lambda s: (s or "").strip().lower()):
            self.assertIsNone(kind_for("Cross Identity Write", _CREATE))
            self.assertFalse(chain_routes("Forged Authorship", _CREATE))
            self.assertEqual(kind_for("cross_identity_write", _CREATE), CROSS_IDENTITY_WRITE)


if __name__ == "__main__":
    unittest.main()
