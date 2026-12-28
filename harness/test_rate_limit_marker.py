"""The rate-limit check: the digits 429 inside a token are no throttle, a throttle that names
the status is one. The burst of failed logins runs on the clean twin's signin-limit page,
whose every token holds those digits (test_clean_twin_login runs both of its forms)."""
from __future__ import annotations

import unittest

from harness.testing_fixtures.clean_twin_run import run_twin
from harness.validators.rate_limit_validator import is_throttle_signal


class RateLimitMarkerTests(unittest.TestCase):
    def test_a_missing_lockout_confirms_although_the_tokens_hold_the_digits(self):
        out = run_twin(self, ["signin-limit"], vulnerable=["signin-limit"], legs=["rate_limit"])
        self.assertIn("rate_limit", {leg for _page, leg, _cls in out.confirmed}, out)

    def test_a_lockout_does_not(self):
        out = run_twin(self, ["signin-limit"], legs=["rate_limit"])
        self.assertEqual(out.confirmed, [])

    def test_the_digits_count_as_a_named_status_only(self):
        for text in ('{"token": "ab42917c4290ffe1"}', '{"id": 14290}', '{"code": "429871"}', "order 429 shipped"):
            self.assertFalse(is_throttle_signal(200, False, text), text)
        for text in ('{"status": 429}', '{"error": {"code": "429"}}', "HTTP 429", "<h1>429</h1>", "Error: 429",
                     "HTTP/1.1 429 Slow", '{"statusCode":429}'):
            self.assertTrue(is_throttle_signal(200, False, text), text)


if __name__ == "__main__":
    unittest.main()
