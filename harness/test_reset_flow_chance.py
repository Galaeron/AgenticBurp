"""Logins that let a password in by chance or by turns, several hundred times in process, with a fixed seed."""
import asyncio
import logging
import random
import unittest
from collections import Counter
from unittest import mock

from harness.testing_fixtures.reset_runs import in_process
from harness.testing_fixtures.reset_server import CASE_WORDS, PASSWORDS, World
from harness.validators.reset_flow import CASES, NO_TOKEN, OUTLIVES, POISON, REUSE, SWAP


class ChanceTests(unittest.TestCase):
    def setUp(self):
        fixed = random.Random(20)
        patch = mock.patch("harness.validators.random_order.secrets.SystemRandom", lambda: fixed)
        patch.start()
        self.addCleanup(patch.stop)
        logging.disable(logging.WARNING)
        self.addCleanup(logging.disable, logging.NOTSET)

    def count(self, words, case, times, **kw):
        async def go():
            return Counter([(await in_process(words, case, seed, **kw)).status for seed in range(times)])
        return asyncio.run(go())

    def test_a_login_by_chance(self):
        """At most 1 in 290 (reset_without_token) passes by chance: 0.7 of these 400 are expected."""
        found = sum(self.count("chance_login", case, 100)["confirmed"] for case in (REUSE, SWAP, NO_TOKEN, OUTLIVES))
        self.assertLessEqual(found, 2)

    def test_a_login_by_turns(self):
        """Two or three servers in turn, one of which lets anybody in. The order and the places exclude it."""
        for words in ("turns2:login says_ok", "turns2:request says_ok", "turns3:login says_ok", "turns3:request says_ok"):
            for case in (REUSE, SWAP, NO_TOKEN, OUTLIVES):
                for jwt in (False, True):
                    with self.subTest(words=words, case=case, jwt=jwt):
                        self.assertEqual(self.count(words, case, 20, jwt=jwt)["confirmed"], 0)

    def test_no_order_locks_an_account(self):
        """The order is random, so the lock at three wrong logins in a row is tried with many."""
        worlds = []

        class Noted(World):
            def __init__(self, *args, **kw):
                super().__init__(*args, **kw)
                worlds.append(self)
        with mock.patch("harness.testing_fixtures.reset_runs.World", Noted):
            for case in (REUSE, SWAP, NO_TOKEN, OUTLIVES):
                for words, status in (("locks says_ok", "not_confirmed"), (f"locks {CASE_WORDS[case]}", "confirmed")):
                    with self.subTest(case=case, words=words):
                        self.assertEqual(self.count(words, case, 20), {status: 20})
        self.assertLessEqual(max(w.most_wrong for w in worlds), 2)
        self.assertEqual([w.passwords for w in worlds if w.passwords != PASSWORDS], [])

    def test_the_flaw_itself_is_always_found(self):
        for case in CASES:
            words = "host:X-Forwarded-Host" if case == POISON else CASE_WORDS[case]     # no Host header in process
            with self.subTest(case=case):
                self.assertEqual(self.count(words, case, 10), {"confirmed": 10})


if __name__ == "__main__":
    unittest.main()
