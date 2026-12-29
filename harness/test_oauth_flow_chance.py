"""A token address that answers by chance or by turns is not confirmed (P19).

Several hundred runs in process, without waiting. The closing proof is short, because each of its
flows is a write: 3 attacks and 3 controls. A server that takes strict turns never passes, because a
made-up code has to be refused twice in a row. One that answers by a coin passes the 8 answers of the
proof once in 256 tries, after the examination, so the order and the server's choices come from fixed
seeds here: a test gives one answer however often it runs. The rates measured with other seeds are in
the batch's handoff.

A server that has its flaw now and then is no such case: a code that reaches a stranger once is a flaw.
"""
import asyncio
import itertools
import json
import random
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness.testing_fixtures import oauth_server as server
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.oauth_runs import InProcess, ask, context
from harness.testing_fixtures.oauth_server import World
from harness.validators import random_order
from harness.validators.oauth_finish import BINDING, PKCE, REDIRECT, REPLAY, SCOPE

setUpModule, tearDownModule = module_temp_store()

RUNS = 100          # of each case and each habit: 900 servers
BASE = "http://127.0.0.1:9"
FLAWS = {REDIRECT: "any_address", PKCE: "verifier_ignored", REPLAY: "code_twice", BINDING: "code_for_any_address",
         SCOPE: "scope_from_token_request"}
CASES = (PKCE, REPLAY, BINDING)


class Careless(World):
    """Its token address gives a working token, or an error, whatever it is sent."""

    def __init__(self, mood):
        super().__init__(base=BASE)
        self.mood = mood

    def token(self, method, path, headers, body):
        if not self.mood():
            return self._refuse("invalid_grant")
        access = self._secret(32)
        self.tokens[access] = {"user": "alice", "scope": server.SCOPE, "useless": False}
        return self._token_answer(access, "")


def chance(seed, share=0.5):
    rng = random.Random(seed)
    return lambda: rng.random() < share


def turns(start):
    count = itertools.count(start)
    return lambda: next(count) % 2 == 0


class ChanceTests(unittest.TestCase):
    def setUp(self):
        rng = random.Random(20261229)
        order = patch.object(random_order, "secrets", SimpleNamespace(SystemRandom=lambda: rng))
        order.start()
        self.addCleanup(order.stop)

    def confirmed(self, case, make, runs=RUNS):
        """How many of `runs` servers are confirmed as `case`, and how many got to a proof."""
        async def go():
            confirmed = proofs = 0
            for number in range(runs):
                world = make(number)
                exchanges = server.captures(world)
                run = context(world, exchanges)
                stand_in = InProcess(world, run)
                run.target_transport = lambda stand_in=stand_in: stand_in
                result = (await ask(run, exchanges[0], [case]))[case]
                confirmed += result.confirmed
                proofs += result.confirmed or "closing repeats" in result.summary
                await run.aclose()
            return confirmed, proofs
        return asyncio.run(go())

    def test_a_flaw_that_is_there_is_found_every_time(self):
        for case, flaw in FLAWS.items():
            with self.subTest(case):
                self.assertEqual(self.confirmed(case, lambda n: World(flaw, base=BASE), 20), (20, 20))

    def test_a_token_address_that_does_not_read_what_it_is_sent(self):
        for case in CASES:
            for name, make in (("chance", lambda n: Careless(chance(n))), ("mostly", lambda n: Careless(chance(n, 0.8))),
                               ("turns", lambda n: Careless(turns(n)))):
                with self.subTest(case, answers=name):
                    self.assertEqual(self.confirmed(case, make)[0], 0)

    def test_one_that_takes_everything(self):
        """It refuses no made-up code either, so nothing shows that it reads the changed part."""
        for case in CASES:
            with self.subTest(case):
                self.assertEqual(self.confirmed(case, lambda n: Careless(lambda: True), 10)[0], 0)


if __name__ == "__main__":
    unittest.main()
