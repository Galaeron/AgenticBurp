"""validators.password_checks against applications that answer by chance or by turns, in process, with fixed seeds."""
import asyncio
import random
import unittest
from unittest import mock

from harness import password_tries
from harness.test_password_checks import Base, ask
from harness.testing_fixtures.password_app import PasswordApp
from harness.validators import password_checks_validator as checks, random_order


class ChanceTests(Base, unittest.TestCase):
    def test_an_application_that_takes_turns_or_names_accounts_by_luck_is_not_confirmed(self):
        for word, seeds in (("turns_2", 60), ("turns_3", 60), ("request_2", 60), ("request_3", 60), ("page_by_chance", 300)):
            for own, runs in ((True, seeds), (False, 30)):
                self.assertEqual(self.confirmed(word, runs, own), 0, (word, own))

    def test_a_login_that_lets_anybody_in_by_luck_is_confirmed_no_more_often_than_said(self):
        """Broken too, and the evidence says that it looks the same: at most about once in 10."""
        seeds = 300
        self.assertLess(self.confirmed("by_chance", seeds), seeds * 0.13)

    def confirmed(self, word, seeds, own=True):
        found = 0
        for seed in range(seeds):
            rng = random.Random(seed)
            app = PasswordApp(word, password="Not-Known-1", seed=seed)
            app.base = "http://127.0.0.1:9"
            with mock.patch.object(random_order.secrets, "SystemRandom", lambda r=rng: r), \
                    mock.patch.object(checks.secrets, "randbelow", rng.randrange), \
                    mock.patch.object(password_tries, "reserve", return_value=""), \
                    mock.patch.object(password_tries, "known", return_value=password_tries.PasswordTries(0, 0)), \
                    mock.patch.object(password_tries, "end"):
                result = asyncio.run(ask(app, in_process=True, own=own, settings={"company": "Acme"}))
            self.assertLessEqual(len(self.tried(app)), 5)
            found += result.status == "confirmed"
        return found


if __name__ == "__main__":
    unittest.main()
