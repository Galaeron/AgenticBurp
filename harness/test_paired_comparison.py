"""The paired rule: equal models seldom get a verdict, a real gain gets one."""
import random
import unittest

from evaluation import paired_comparison as pc


def solved(chances, runs, rnd):
    return [sum(rnd.random() < p for _ in range(runs)) for p in chances]


class PairedRuleTests(unittest.TestCase):
    def verdict_rate(self, base, better, *, runs, rounds=1500, seed=7):
        rnd = random.Random(seed)
        verdicts = [pc.compare(solved(base, runs, rnd), solved(better, runs, rnd),
                               runs_per_case=runs)["verdict"] for _ in range(rounds)]
        return {v: verdicts.count(v) / rounds for v in (pc.BETTER, pc.WORSE)}

    def test_two_equal_models_get_a_verdict_in_at_most_5_percent(self):
        rnd = random.Random(1)
        for cases, runs in ((22, 3), (60, 1), (60, 3), (150, 3)):
            for name, chances in (("mixed", [rnd.random() for _ in range(cases)]), ("coin", [0.5] * cases),
                                  ("rare", [0.1] * cases)):
                with self.subTest(cases=cases, runs=runs, chances=name):
                    rate = self.verdict_rate(chances, chances, runs=runs, rounds=600)
                    # 0.04 by construction; three standard errors of 600 rounds on top.
                    self.assertLessEqual(sum(rate.values()), 0.04 + 0.024)

    def test_the_bound_for_equal_models_is_exact(self):
        # Every number of untied cases: the chance of a verdict from fair coins.
        for untied in range(0, 200):
            need = pc._critical_wins(untied)
            self.assertLessEqual(2 * pc._tail(need, untied, 0.5), 0.04 + 1e-9, untied)

    def test_a_25_point_gain_is_found_with_the_stated_number_of_cases(self):
        self.assertEqual(pc.cases_needed(0.25, 0.0), 31)              # the candidate loses no case
        self.assertEqual(pc.cases_needed(0.30, 0.05), 47)
        self.assertEqual(pc.cases_needed(0.65 * 0.6, 0.4 * 0.35), 75)  # 40 % against 65 %, independent
        rate = self.verdict_rate([0.4] * 75, [0.65] * 75, runs=1)
        self.assertGreaterEqual(rate[pc.BETTER], 0.75)
        self.assertLess(self.verdict_rate([0.4] * 25, [0.65] * 25, runs=1)[pc.BETTER], 0.5)

    def test_the_interval_excludes_zero_exactly_when_there_is_a_verdict(self):
        for cases in (6, 22, 40):
            for wins in range(0, cases + 1, 2):
                for losses in range(0, cases - wins + 1, 3):
                    base = [0] * wins + [1] * losses + [0] * (cases - wins - losses)
                    cand = [1] * wins + [0] * (cases - wins)
                    out = pc.compare(base, cand, runs_per_case=1)
                    low, high = out["interval_95"]
                    with self.subTest(wins=wins, losses=losses, cases=cases):
                        self.assertEqual(out["verdict"] == pc.BETTER, low > 0)
                        self.assertEqual(out["verdict"] == pc.WORSE, high < 0)
                        self.assertTrue(low <= out["net_share"] <= high)

    def test_the_interval_holds_the_true_difference(self):
        rnd = random.Random(3)
        held = 0
        for _ in range(600):
            draws = [rnd.random() for _ in range(40)]     # win .30, loss .10, else tie
            out = pc.compare([int(.30 <= d < .40) for d in draws], [int(d < .30) for d in draws],
                             runs_per_case=1)
            held += out["interval_95"][0] <= 0.20 <= out["interval_95"][1]
        self.assertGreaterEqual(held / 600, 0.95)

    def test_nothing_differed_is_no_difference_shown_with_a_wide_interval(self):
        out = pc.compare([1, 0, 1, 0, 1], [1, 0, 1, 0, 1], runs_per_case=1)
        self.assertEqual(out["verdict"], pc.NO_DIFFERENCE)
        self.assertLess(out["interval_95"][0], -0.5)
        self.assertGreater(out["interval_95"][1], 0.5)

    def test_cases_are_paired_not_pooled(self):
        # Eight wins and no loss decide; the same eight wins beside eight losses do not.
        self.assertEqual(pc.compare([0] * 8 + [1] * 8, [1] * 16, runs_per_case=1)["verdict"], pc.BETTER)
        self.assertEqual(pc.compare([0] * 8 + [1] * 8, [1] * 8 + [0] * 8, runs_per_case=1)["verdict"],
                         pc.NO_DIFFERENCE)

    def test_malformed_input_is_refused(self):
        for base, cand, runs in (([], [], 1), ([1], [1, 0], 1), ([2], [1], 1), ([0], [0], 0)):
            with self.assertRaises(ValueError):
                pc.compare(base, cand, runs_per_case=runs)


if __name__ == "__main__":
    unittest.main()
