"""W-23: repeated eval reports variance and gates on the mean, not one run."""
import unittest

from evaluation.eval_repeat import EvalReport, EvalRun, run_repeated


def _scorer(recalls, precisions):
    seq = {"i": 0}

    def scorer(seed):
        i = seq["i"]
        seq["i"] += 1
        return EvalRun(recall=recalls[i], precision=precisions[i], seed=seed)
    return scorer


class RepeatedEvalTests(unittest.TestCase):
    def test_reports_mean_and_variance_across_runs(self):
        rep = run_repeated(_scorer([0.8, 0.7, 0.75, 0.72, 0.78],
                                   [0.6, 0.6, 0.6, 0.6, 0.6]),
                           list(range(5)))
        s = rep.summary()
        self.assertEqual(s["runs"], 5)
        self.assertAlmostEqual(s["recall"]["mean"], 0.75, places=2)
        self.assertGreater(s["recall"]["stdev"], 0.0)      # variance quantified
        self.assertEqual(s["precision"]["stdev"], 0.0)     # constant -> zero variance

    def test_floor_gate_uses_the_mean(self):
        # one lucky high run cannot clear a floor the mean misses
        rep = run_repeated(_scorer([0.95, 0.70, 0.70, 0.70, 0.70],
                                   [0.6, 0.6, 0.6, 0.6, 0.6]),
                           list(range(5)), recall_floor=0.80)
        ok, reasons = rep.passes_floor()
        self.assertFalse(ok)
        self.assertTrue(any("mean recall" in r for r in reasons))

    def test_precision_floor_enforced(self):
        rep = run_repeated(_scorer([0.9] * 5, [0.30] * 5),
                           list(range(5)), precision_floor=0.50)
        ok, reasons = rep.passes_floor()
        self.assertFalse(ok)
        self.assertTrue(any("mean precision" in r for r in reasons))

    def test_high_variance_is_flagged_even_when_mean_clears(self):
        # mean recall 0.80 clears the floor, but the spread is huge -> flagged
        rep = run_repeated(_scorer([1.0, 0.6, 1.0, 0.6, 0.8],
                                   [0.7] * 5),
                           list(range(5)), recall_floor=0.75)
        ok, reasons = rep.passes_floor()
        self.assertFalse(ok)
        self.assertTrue(any("variance too high" in r for r in reasons))

    def test_stable_run_within_floors_passes(self):
        rep = run_repeated(_scorer([0.82, 0.81, 0.83, 0.80, 0.82],
                                   [0.6, 0.61, 0.59, 0.6, 0.6]),
                           list(range(5)), recall_floor=0.80, precision_floor=0.50)
        ok, reasons = rep.passes_floor()
        self.assertTrue(ok, reasons)

    def test_summary_reports_run_count_and_uncertainty(self):
        """P1.7: the summary must surface HOW MANY runs backed the mean and
        its spread (n/stdev/min/max), not just a bare number."""
        rep = run_repeated(_scorer([0.8, 0.7, 0.75, 0.72, 0.78], [0.6] * 5), list(range(5)))
        s = rep.summary()
        self.assertEqual(s["recall"]["n"], 5)
        for key in ("mean", "stdev", "min", "max", "n", "high_variance"):
            self.assertIn(key, s["recall"])
            self.assertIn(key, s["precision"])


class CorpusAwareComparisonTests(unittest.TestCase):
    """P1.7: a comparison between two eval reports must never present a
    cross-corpus (or budget-changed) delta as a model-only effect."""

    def _report(self, recalls, corpus_id):
        runs = [EvalRun(recall=r, precision=0.6, seed=i, corpus_id=corpus_id)
                for i, r in enumerate(recalls)]
        return EvalReport(runs=runs)

    def test_same_corpus_both_sides_is_attributable_to_model(self):
        a = self._report([0.70] * 5, corpus_id="test-target@budget400")
        b = self._report([0.80] * 5, corpus_id="test-target@budget400")
        delta = a.compare(b)
        self.assertTrue(delta["attributable_to_model_only"])
        self.assertAlmostEqual(delta["recall_delta"], 0.10, places=4)

    def test_different_corpus_is_not_attributable_to_model(self):
        """Negative control: a delta between two DIFFERENT corpora must be
        flagged, never silently presented as a pure model effect."""
        a = self._report([0.70] * 5, corpus_id="test-target@budget400")
        b = self._report([0.90] * 5, corpus_id="juiceshop-full@budget400")
        delta = a.compare(b)
        self.assertFalse(delta["attributable_to_model_only"])
        self.assertIn("unlabeled corpora", delta["reason"])

    def test_unlabeled_corpus_is_not_assumed_to_match(self):
        """Negative control: an eval run with NO corpus_id must never be
        treated as matching another unlabeled run just because both are
        blank -- absence of a label is not evidence of a match."""
        a = self._report([0.70] * 5, corpus_id="")
        b = self._report([0.90] * 5, corpus_id="")
        delta = a.compare(b)
        self.assertFalse(delta["attributable_to_model_only"])

    def test_reviewer_repro_partial_label_report_is_not_attributable(self):
        """R08 reproduction: a report with ONE labeled and ONE unlabeled run,
        compared against a single labeled run of the same corpus, must NOT
        read as attributable_to_model_only -- corpus_ids() previously dropped
        the unlabeled run, so the remaining label set matched by accident."""
        mixed = EvalReport(runs=[
            EvalRun(recall=0.70, precision=0.6, seed=0, corpus_id="test-target@budget400"),
            EvalRun(recall=0.72, precision=0.6, seed=1, corpus_id=""),
        ])
        single = self._report([0.90], corpus_id="test-target@budget400")
        delta = mixed.compare(single)
        self.assertFalse(delta["attributable_to_model_only"])
        self.assertFalse(mixed.fully_labeled())
        self.assertTrue(single.fully_labeled())

    def test_fully_labeled_matching_single_corpus_is_comparable(self):
        """Positive control: when every run on both sides is labeled with the
        SAME corpus, the comparison is still allowed through."""
        a = self._report([0.70] * 5, corpus_id="test-target@budget400")
        b = self._report([0.80] * 3, corpus_id="test-target@budget400")
        delta = a.compare(b)
        self.assertTrue(delta["attributable_to_model_only"])


if __name__ == "__main__":
    unittest.main()
