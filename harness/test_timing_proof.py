"""The judge of proofs by delay, on made-up times only: no request, no waiting.

The simulations run whole inputs through `examine`, the code a real target runs, against
pages without the flaw. Run this file as a script for the long version:
    python -m harness.test_timing_proof 100000
"""
import itertools
import math
import random
import sys
import unittest
from collections import Counter

from harness import timing_proof as tp
from harness.timing_proof import NOT_SHOWN, PROVEN, UNDECIDED, Sample

SHORT, LONG, BUDGET = 2, 4, 24


# ---- pages -----------------------------------------------------------------------
# A page is a function (ask) -> Sample, made new for each case from a random source.

def _page(seconds):
    """A page whose time is `seconds(number of the request, ask)`."""
    count = itertools.count()
    return lambda ask: Sample(ask.delay, max(0.001, seconds(next(count), ask)), 200, 1000)


def normal_noise(rng):
    base, spread = rng.uniform(0.02, 1.5), rng.choice((0.01, 0.1, 0.5, 2.0))
    return _page(lambda n, ask: rng.gauss(base, spread))


def heavy_tail(rng):
    base, scale, shape = rng.uniform(0.02, 0.5), rng.choice((0.02, 0.2, 1.0)), rng.uniform(1.1, 2.5)
    return _page(lambda n, ask: base + scale * (rng.paretovariate(shape) - 1))


def drift(rng):
    base, step = rng.uniform(0.02, 0.5), rng.choice((0.01, 0.1, 0.3, 1.0))
    return _page(lambda n, ask: base + step * n)


def bursts(rng):
    state = {"left": 0, "extra": 0.0}
    start, length = rng.uniform(0.05, 0.5), rng.randint(1, 5)

    def seconds(n, ask):
        if not state["left"] and rng.random() < start:
            state.update(left=length, extra=rng.choice((SHORT, LONG)) + rng.gauss(0, 0.05))
        if state["left"]:
            state["left"] -= 1
            return 0.1 + state["extra"]
        return 0.1
    return _page(seconds)


def two_speeds(rng):
    slow, share = rng.choice((SHORT, LONG)), rng.uniform(0.1, 0.9)
    return _page(lambda n, ask: 0.1 + (slow if rng.random() < share else 0) + rng.gauss(0, 0.02))


def three_speeds(rng):
    """The worst case by chance: it jumps between exactly the times a proof looks for."""
    return _page(lambda n, ask: 0.1 + (0 if n < tp.BEFORE else rng.choice((0, 0, SHORT, LONG))))


def rate_limit(rng):
    free, wait = rng.randint(3, 15), rng.choice((1, SHORT, LONG))
    return _page(lambda n, ask: 0.1 + (wait if n >= free else 0) + rng.gauss(0, 0.02))


def cached(rng):
    """The first request for each address is slow, a repeated one is quick."""
    seen, slow = set(), rng.choice((SHORT, LONG))

    def seconds(n, ask):
        key = (ask.statement, ask.delay)
        first = key not in seen
        seen.add(key)
        return 0.1 + (slow if first and ask.statement is not None else 0)
    return _page(seconds)


def queue(rng):
    """Every request leaves work behind that the next ones wait for."""
    work, served = rng.uniform(0.1, 3), rng.uniform(0.05, 1.5)
    state = {"behind": 0.0}

    def seconds(n, ask):
        waited = state["behind"]
        state["behind"] = max(0.0, waited + work - served)
        return 0.1 + waited
    return _page(seconds)


SAFE = (normal_noise, heavy_tail, drift, bursts, two_speeds, three_speeds, rate_limit, cached, queue)


def waits(rng, *, statement=2, base=0.2, noise=0.02, factor=1.0, added=0.0, cap=math.inf):
    """A page with the flaw for one statement."""
    def seconds(n, ask):
        held = ask.delay * factor + (added if ask.delay else 0) if ask.delay and ask.statement == statement else 0
        return min(base + held + abs(rng.gauss(0, noise)), cap)
    return _page(seconds)


def run(page, statements=6, budget=BUDGET, short=SHORT, long=LONG):
    asks, steps = [], tp.examine(statements, short, long, budget)
    ask = next(steps)
    try:
        while True:
            asks.append(ask)
            ask = steps.send(page(ask))
    except StopIteration as end:
        return end.value, asks


def simulate(model, cases, seed="p08"):
    rng = random.Random(f"{seed}-{model.__name__}")
    return Counter(run(model(rng))[0].verdict for _ in range(cases))


# ---- a finished case, by hand ------------------------------------------------------

def finished(order=(0, 2, 4, None) + (4, 0, 2) * 3, base=0.2, **change):
    """(before, rounds, after) of a page that waits as asked; `change` maps `r5` to Sample fields."""
    alone = Sample(None, base, 200, 1000)
    rounds = [Sample(d, base + (d or 0), 200, 1000) for d in order]
    for place, fields in change.items():
        at = int(place[1:])
        rounds[at] = Sample(**{**vars(rounds[at]), **fields})
    return [alone] * tp.BEFORE, rounds, [alone]


class JudgeTests(unittest.TestCase):
    def assertUndecided(self, case, words):
        result = tp.judge(*case)
        self.assertEqual(result.verdict, UNDECIDED, result.reason)
        self.assertIn(words, result.reason)

    def test_a_wait_as_asked_is_proven(self):
        result = tp.judge(*finished())
        self.assertEqual(result.verdict, PROVEN, result.reason)
        self.assertLess(0.75, result.slope[0])

    def test_one_fast_answer_to_a_delay_ends_it(self):
        self.assertEqual(tp.judge(*finished(r2={"seconds": 0.2})).verdict, NOT_SHOWN)

    def test_one_slow_answer_to_a_zero_delay_ends_it(self):
        self.assertUndecided(finished(r0={"seconds": 1.2}), "a zero delay took")

    def test_an_answer_before_the_delay_is_over_is_no_wait(self):
        # Within the band around 0.3 + 2 s, but a real wait of 2 s cannot take 1.9 s.
        self.assertUndecided(finished(base=0.3, r1={"seconds": 1.9}), "too early")

    def test_an_answer_far_later_than_asked(self):
        self.assertUndecided(finished(r1={"seconds": 3.0}), "far later")

    def test_the_page_alone_must_stay_quick_during_and_after(self):
        self.assertUndecided(finished(r3={"seconds": 1.0}), "the page alone took")
        before, rounds, _ = finished()
        self.assertUndecided((before, rounds, [Sample(None, 1.0)]), "the page alone took")
        self.assertUndecided((before, rounds, []), "after the rounds")

    def test_the_spread_is_taken_over_the_whole_case(self):
        before, rounds, _ = finished()
        before = [Sample(None, s) for s in (0.05, 0.2, 0.2, 0.25)]
        self.assertUndecided((before, rounds, [Sample(None, 0.47)]), "varied by")

    def test_every_pair_must_give_a_slope_near_one(self):
        # Each answer lies in its band, but one pair adds only 0.68 s for each second asked for.
        change = {f"r{i}": {"seconds": 2.6} for i in (1, 6)} | {"r2": {"seconds": 3.95}}
        case = finished(**change)
        self.assertEqual([s.delay for s in case[1] if s.seconds in (2.6, 3.95)], [2, 4, 2])
        self.assertUndecided(case, "not close enough to one")

    def test_a_changed_page_is_not_the_same_answer(self):
        late = {f"r{i}": {"status": 302} for i in (1, 2, 4, 6, 7, 9, 10, 12)}
        self.assertUndecided(finished(**late), "status changed")
        small = {place: {"size": 100} for place in late}
        self.assertUndecided(finished(**small), "size changed")

    def test_a_page_that_prints_its_own_time_is_the_same_answer(self):
        late = {f"r{i}": {"size": 1004} for i in (1, 2, 4, 6, 7, 9, 10, 12)}
        self.assertEqual(tp.judge(*finished(**late)).verdict, PROVEN)

    def test_refusals_and_errors_are_undecided(self):
        for status, words in ((0, "stopped answering"), (429, "429"), (500, "500"), (503, "503"),
                              (403, "refused")):
            with self.subTest(status=status):
                self.assertUndecided(finished(r1={"status": status}), words)

    def test_what_a_proof_needs(self):
        rounds = (0, 2, 4)
        self.assertUndecided(finished((None,) + rounds * 3), "complete rounds")
        self.assertUndecided(finished((None,) + (0, 4) * 6), "two different delays")
        self.assertUndecided(finished((None,) + (2, 4) * 6), "zero delay")
        self.assertUndecided(finished((None,) + (0,) * 4 + (2,) * 4 + (4,) * 4), "alternating")
        self.assertUndecided(finished(rounds * 4), "between the rounds")
        before, sent, after = finished()
        self.assertUndecided((before[:3], sent, after), "often enough")


class ExamineTests(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(8)

    def test_the_right_statement_is_named(self):
        for statement in range(6):
            result, asks = run(waits(self.rng, statement=statement))
            self.assertEqual((result.verdict, result.statement), (PROVEN, statement), result.reason)
            self.assertLessEqual(len(asks), BUDGET)
            self.assertEqual(len(result.samples), len(asks))

    def test_the_longest_input_fits_its_budget(self):
        self.assertEqual(tp.least_requests(6), BUDGET)
        result, asks = run(waits(self.rng, statement=5))
        self.assertEqual((result.verdict, len(asks)), (PROVEN, BUDGET))

    def test_a_slow_or_uneven_page_gets_no_delay(self):
        for page in (_page(lambda n, a: 2.1), _page(lambda n, a: 0.1 + 0.5 * (n == 2))):
            result, asks = run(page)
            self.assertEqual(result.verdict, UNDECIDED)
            self.assertEqual([a.delay for a in asks], [None] * tp.BEFORE)

    def test_a_page_without_the_flaw_costs_one_request_per_statement(self):
        result, asks = run(_page(lambda n, a: 0.1))
        self.assertEqual((result.verdict, len(asks)), (NOT_SHOWN, tp.BEFORE + 6))

    def test_a_target_that_limits_its_answer_time_is_undecided(self):
        for cap in (1.0, 2.0, 3.0, 3.8):
            with self.subTest(cap=cap):
                self.assertEqual(run(waits(self.rng, cap=cap))[0].verdict, UNDECIDED)

    def test_a_constant_added_time_is_not_a_delay(self):
        def page(added):
            return _page(lambda n, a: 0.1 + (added if a.delay else 0))
        for added in (1.0, SHORT, 3.0, LONG, 6.0):
            with self.subTest(added=added):
                self.assertNotEqual(run(page(added))[0].verdict, PROVEN)

    def test_a_wait_for_every_row_is_not_what_was_asked(self):
        self.assertEqual(run(waits(self.rng, factor=3))[0].verdict, UNDECIDED)

    def test_errors_end_the_input_at_once(self):
        for status in (0, 429, 501, 502, 403):
            for at in (1, tp.BEFORE, tp.BEFORE + 2, tp.BEFORE + 5):
                count = itertools.count()
                inner = waits(self.rng, statement=1)

                def page(ask):
                    sample = inner(ask)
                    return Sample(sample.delay, sample.seconds, status if next(count) == at else 200, 1000)
                with self.subTest(status=status, at=at):
                    result, asks = run(page)
                    self.assertEqual((result.verdict, len(asks)), (UNDECIDED, at + 1))

    def answers(self, wrong):
        """The page with the flaw in statement 4, `wrong(ask, sample)` changing its answers."""
        inner = waits(self.rng, statement=4)
        return run(lambda ask: wrong(ask, inner(ask)))

    def test_a_quick_500_to_a_first_request_moves_on(self):
        def failing(statements, status=500, seconds=0.2):
            return self.answers(lambda ask, s: Sample(s.delay, seconds, status, 1)
                                if ask.statement in statements else s)
        result, _ = failing({0, 2})
        self.assertEqual((result.verdict, result.statement), (PROVEN, 4), result.reason)
        for case in (failing({0, 1, 2}), failing({2}, seconds=3), failing({2}, status=503)):
            self.assertEqual((case[0].verdict, case[0].statement), (UNDECIDED, 2))
        # Nothing was found, but a statement that met an error was not tested.
        result, _ = run(lambda ask: Sample(ask.delay, 0.2, 500 if ask.statement == 1 else 200))
        self.assertEqual(result.verdict, UNDECIDED)

    def test_a_500_during_the_case_ends_it(self):
        result, asks = self.answers(lambda ask, s: Sample(s.delay, s.seconds, 500 if ask.delay == 0 else 200, 1))
        self.assertEqual((result.verdict, asks[-1].delay), (UNDECIDED, 0))

    def test_too_small_a_budget(self):
        steps = tp.examine(6, SHORT, LONG, tp.least_requests() - 1)
        with self.assertRaises(StopIteration) as end:
            next(steps)
        self.assertEqual(end.exception.value.verdict, UNDECIDED)
        # Room for one statement: the others were not tried, which is not "nothing found".
        result, asks = run(_page(lambda n, a: 0.1), budget=tp.least_requests())
        self.assertEqual((result.verdict, len(asks)), (UNDECIDED, tp.BEFORE + 1))

    def test_delays(self):
        self.assertEqual([tp.delays(n) for n in (2, 3, 4, 10)], [(1, 2), (1, 3), (2, 4), (5, 10)])
        with self.assertRaises(ValueError):
            tp.delays(1)

    def test_the_order_is_drawn_for_each_case(self):
        orders = {tuple(tp.plan(SHORT, LONG)) for _ in range(200)}
        self.assertGreater(len(orders), 150)
        for order in orders:
            tests = [d for d in order if d is not None]
            self.assertEqual(len(order), 13)
            self.assertTrue(all(set(tests[i:i + 3]) == {0, 2, 4} for i in range(0, 12, 3)))


class FalsePositiveTests(unittest.TestCase):
    def test_no_pattern_of_times_fits_more_than_one_arrangement(self):
        # Exact: how often each pattern of quick/short/long comes out of `plan`.
        def level(d):
            return d or 0
        with_page = Counter(tuple(map(level, p)) for p in itertools.permutations((0, 2, 4, None)))
        without = Counter(itertools.permutations((0, 2, 4)))
        self.assertEqual((set(with_page.values()), len(with_page)), ({2}, 12))
        self.assertEqual((set(without.values()), len(without)), ({1}, 6))
        self.assertEqual([tp.chance(n) for n in (1, 2, 4)], [2592, 5184, 20736])
        self.assertGreaterEqual(tp.chance(), 1000)

    def test_the_bands_do_not_touch(self):
        # Otherwise one time could stand for two delays and `chance` would not hold.
        for base in (0.01, 0.5, 2.0):
            for hundredth in range(0, 900):
                fits = [d for d in (0, SHORT, LONG)
                        if tp._contradiction(Sample(d, hundredth / 100), base, SHORT) is None]
                self.assertLessEqual(len(fits), 1)

    def test_pages_without_the_flaw(self):
        for model in SAFE:
            with self.subTest(model=model.__name__):
                counts = simulate(model, 3000)
                self.assertLessEqual(counts[PROVEN], 3000 // 1000, counts)

    def test_pages_with_the_flaw_are_found(self):
        rng = random.Random("found")
        found = sum(run(waits(rng, statement=rng.randrange(6), base=rng.uniform(0.02, 1), noise=0.05))[0].verdict
                    == PROVEN for _ in range(500))
        self.assertGreater(found, 450)


if __name__ == "__main__":
    number = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    for safe in SAFE:
        print(f"{safe.__name__:14}", dict(simulate(safe, number)))
    source = random.Random("found")
    for noise in (0.02, 0.05, 0.1, 0.15, 0.2):
        seen = Counter(run(waits(source, statement=source.randrange(6), base=source.uniform(0.02, 1),
                                 noise=noise))[0].verdict for _ in range(number // 10))
        print(f"flaw, noise {noise}", dict(seen))
