"""confirmation_leg_of: which confirmation leg proved a finding (harness.attribution).

The recall-benchmark scorer these tests used to sit beside was deleted as dead code
(refactor item 14); the leg extraction it shared with attribution lives on there."""
import unittest

from harness.attribution import confirmation_leg_of


class LegExtractionTests(unittest.TestCase):
    def test_leg_from_evidence_stamp(self):
        f = {"evidence": "hypothesis || cross-identity CONFIRMED: replayed as bob"}
        self.assertEqual(confirmation_leg_of(f), "cross_identity")

    def test_leg_from_proactive_field(self):
        self.assertEqual(confirmation_leg_of({"evidence": "", "proactive_leg": "xxe"}), "xxe")

    def test_leg_from_validation_hint(self):
        self.assertEqual(
            confirmation_leg_of({"validation_hints": ["confidential_info:secret"]}),
            "confidential_info")

    def test_no_leg(self):
        self.assertEqual(confirmation_leg_of({"evidence": "just a hypothesis"}), "")

    def test_structured_field_preferred_over_evidence_text(self):
        # 2026-09-17 coverage-recovery plan, Step 4: confirmed_by_leg is the
        # reliable, structured source -- checked before falling back to
        # regex-parsing free-text evidence, which never has to phrase things
        # a particular way for the leg to be recoverable.
        f = {"confirmed_by_leg": "sqlmap", "evidence": "nothing named here at all"}
        self.assertEqual(confirmation_leg_of(f), "sqlmap")

    def test_structured_field_wins_even_if_evidence_names_a_different_leg(self):
        f = {"confirmed_by_leg": "cross_identity",
            "evidence": "hypothesis || jwt-forge CONFIRMED: unrelated stale text"}
        self.assertEqual(confirmation_leg_of(f), "cross_identity")


if __name__ == "__main__":
    unittest.main()
