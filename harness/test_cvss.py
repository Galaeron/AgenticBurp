"""cvss-calibration-20261130: the CVSS 3.1 base score, Roundup, vector string and band.

Fixed vectors with known scores (FIRST CVSS 3.1 specification and its calculator). The
module was also checked against the PyPI `cvss` package on all 2,592 base vectors in a
throwaway venv (HANDOFF.md); no dependency is added.
"""
import unittest

from harness import cvss

KNOWN = {
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "critical"),
    "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": (10.0, "critical"),
    "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": (6.5, "medium"),
    "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "medium"),
    "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": (5.9, "medium"),
    "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N": (5.3, "medium"),
    "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": (7.2, "high"),
    "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": (9.9, "critical"),
    "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H": (8.8, "high"),
    "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": (0.0, "info"),
    "AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N": (0.0, "info"),
    "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": (7.8, "high"),
    "AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": (1.6, "low"),
    "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N": (3.7, "low"),
}


class ScoreTests(unittest.TestCase):
    def test_known_vectors(self):
        for text, (score, band) in KNOWN.items():
            with self.subTest(text):
                vector = cvss.Vector.parse(text)
                self.assertEqual(vector.score, score)
                self.assertEqual(vector.band, band)
                self.assertEqual(vector.string, "CVSS:3.1/" + text)
                self.assertEqual(cvss.Vector.parse(vector.string), vector)

    def test_roundup_is_integer_based(self):
        self.assertEqual(cvss.roundup(4.000000000000001), 4.0)
        self.assertEqual(cvss.roundup(4.02), 4.1)
        self.assertEqual(cvss.roundup(4.0), 4.0)
        self.assertEqual(cvss.roundup(0.0), 0.0)

    def test_bands_at_their_floors(self):
        self.assertEqual([cvss.band(s) for s in (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)],
                         ["info", "low", "low", "medium", "medium", "high", "high",
                          "critical", "critical"])

    def test_control_malformed_vectors_are_refused(self):
        for text in ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",             # A missing
                     "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",         # bad value
                     "AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",    # repeated
                     "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
            with self.subTest(text), self.assertRaises(ValueError):
                cvss.Vector.parse(text)


if __name__ == "__main__":
    unittest.main()
