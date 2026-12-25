"""
strict_score.py -- versioned strict exact-class scorer + indiscriminate
baselines.

Why: ``testing/score.py`` answers per COARSE OWASP-2021 category (A03:Injection
covers SQLi AND XSS AND SSTI AND command injection together). Under that scheme
an indiscriminate detector looks high-recall: any finding of any class of a
category satisfies the category's TP.

This module is the strict scorer on top of the exact-class label manifest
(``testing.labels.manifest``). Classes are read by the product's own table
(``class_table`` over ``harness/categories.py``), the one reading both scorers
and the harness share. It reports THREE metric families side by side, never
merged:

  * ``any_alert_coverage``   -- the OLD coarse notion, kept and clearly
    labelled as *coverage*, not recall: did the exchange get >=1 finding of
    ANY class at all. An indiscriminate detector scores 1.0 here trivially
    -- that is the point of keeping it visible next to, not instead of, the
    metric below.
  * ``exact_class``          -- strict exact-class precision/recall/F1,
    micro and per-class. A TP requires a predicted exact class that is
    literally in that exchange's ``expected_classes``. On a NEGATIVE exchange
    every prediction is an FP, a class outside the label vocabulary and a
    class text the product does not know included: dropping those overstates
    precision. On a positive exchange another class of the label vocabulary is
    an FP; a finding the labels could not have named is counted in
    ``n_unjudged_on_positives``, not judged. A positive exchange
    with none of its expected classes predicted is a miss (FN) for each
    unmatched expected class.
  * ``evidence_supported``   -- DEFINED here (see ``score_evidence_supported``
    and ``EvidenceGradeHook``) but left as an explicit ``"unavailable"``
    sentinel -- NEVER a fabricated ``0`` -- until a caller supplies an
    evidence-grading hook. testing/evidence_grade.py (reusing
    ``evaluation_integrity/evidence_audit.py``) populates this by passing
    ``evidence_grade_hook=...`` into ``score()`` without needing to reshape
    this API.

Matching + dedup units (explicit, load-bearing for the tests):
  * Duplicate predictions of the SAME exact class on the SAME exchange
    count ONCE -- predicted classes are deduplicated per exchange via a
    ``set`` before any TP/FP arithmetic, so repeating a finding string
    cannot inflate recall.
  * A missing prediction for a known positive exchange/class is a miss
    (FN), never silently ignored.
  * ``inconclusive`` (unresolved) and ``setup`` exchanges are EXCLUDED from
    scoring entirely -- this module only ever iterates
    ``Manifest.scorable()`` (positive + negative), reusing the manifest's own
    partitioning rather than re-deriving "is this scorable" locally. They
    are never treated as secure and never eligible to become FPs, no
    matter what a predictor emits for their exchange_id.

Baselines (``baseline_silent``, ``baseline_always_alert``,
``baseline_all_classes``) are first-class, independently callable/testable
functions -- the negative controls this module's acceptance criteria hinge
on. See ``passes_precision_gate`` / ``passes_recall_gate``.

Predictions are represented the same shape ``testing/score.py`` already
uses (``dict[exchange_id, list[raw vulnerability_class string]]``) so an
existing findings adapter needs no reshaping to feed this scorer too.

This module is pure offline scoring/analysis: no model, network, target,
or third-party dependency.
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path
from typing import Callable

# `labels` is a bare top-level package under testing/ (mirrors the sys.path
# trick testing/score.py and testing/test_label_manifest.py already use).
_TESTING_DIR = Path(__file__).resolve().parent
if str(_TESTING_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTING_DIR))

from class_table import (  # noqa: E402
    UNMAPPED, is_unmapped, label_class, prediction_key, product_class,
)
from labels.manifest import EXACT_CLASSES, Manifest  # noqa: E402
# precision/recall/f1 arithmetic lives once in testing/eval_metrics.py.
# Bare top-level import (not `from testing import eval_metrics`) to match how
# this module itself is always loaded -- as a bare `strict_score` module with
# `testing/` on sys.path (see the sys.path trick above), never as a dotted
# `testing.strict_score` import -- so this works identically whether a caller
# discovers it via `python -m unittest testing.test_strict_score` or loads it
# directly off `testing/` with the same sys.path trick.
import eval_metrics  # noqa: E402

SCORER_VERSION = "2.0.0"

# What a caller passes in: exchange_id -> raw vulnerability_class strings a
# predictor emitted for that exchange (may be empty/absent -- absent and
# empty are treated identically, both mean "no finding for this exchange").
Predictions = dict[str, list[str]]

# (exchange_id, exact_class, raw_prediction_string) -> one of
# {"supported", "unsupported", "insufficient", "unavailable"}. testing/evidence_grade.py
# supplies the real implementation (reusing evaluation_integrity's
# evidence_audit.py); only "supported" counts towards an evidence-backed TP
# here -- see score_evidence_supported.
EvidenceGradeHook = Callable[[str, str, str], str]


# --- exact-class reading ------------------------------------------------------

# The label vocabulary under the product's class names: the classes a manifest can
# expect, so the ones a prediction on a positive exchange can be judged against.
LABEL_CLASSES: frozenset[str] = frozenset(label_class(c) for c in EXACT_CLASSES)


def classify_exact(vulnerability_class: str) -> str | None:
    """The product's class for a raw ``vulnerability_class`` string, or ``None`` when
    the product knows none (the finding then counts as unmapped, never as nothing)."""
    return product_class(vulnerability_class)


def _predicted_classes(raw: list[str]) -> set[str]:
    """Dedup unit: the distinct classes a raw prediction list resolves to. Two
    raw strings that both read as ``sqli`` (or the same raw string repeated)
    contribute exactly one ``sqli``; each distinct unmapped text contributes one
    ``unmapped:<text>``."""
    return {prediction_key(r) for r in raw}


def _row_class(key: str) -> str:
    """The per-class row a predicted class is counted in."""
    return UNMAPPED if is_unmapped(key) else key


def _tally(expected_hits, over_predictions, *, tested_negative=None) -> dict:
    """Per-class rows and the micro total from the counted hits and false positives.

    ``expected_hits`` is one ``(class, hit)`` per expected class of a record,
    ``over_predictions`` one row class per false positive."""
    tp, fn, fp = Counter(), Counter(), Counter(over_predictions)
    for cls, hit in expected_hits:
        (tp if hit else fn)[cls] += 1
    rows = []
    for c in sorted(LABEL_CLASSES | set(fp)):
        # recall(tp, fn) == tp / support exactly: support is tp + fn.
        prec = eval_metrics.precision(tp[c], fp[c], on_zero=None)
        rec = eval_metrics.recall(tp[c], fn[c], on_zero=None)
        f1 = eval_metrics.f1(prec, rec)
        row = {"class": c, "support": tp[c] + fn[c], "tp": tp[c], "fp": fp[c], "fn": fn[c]}
        if tested_negative is not None:
            row["fp_on_tested_negative_control"] = tested_negative[c]
        row.update(precision=round(prec, 3) if prec is not None else None,
                   recall=round(rec, 3) if rec is not None else None,
                   f1=round(f1, 3) if f1 is not None else None)
        rows.append(row)
    total_tp, total_fp, total_fn = sum(tp.values()), sum(fp.values()), sum(fn.values())
    micro_p = eval_metrics.precision(total_tp, total_fp, on_zero=0.0)
    micro_r = eval_metrics.recall(total_tp, total_fn, on_zero=0.0)
    return {"per_class": rows,
            "overall": {"tp": total_tp, "fp": total_fp, "fn": total_fn,
                        "precision": round(micro_p, 3), "recall": round(micro_r, 3),
                        "f1": round(eval_metrics.f1(micro_p, micro_r), 3)}}


def _is_false(record, key: str) -> bool:
    """Whether a prediction that names no expected class is a false positive: always on
    a negative record; on a positive one only when the labels could have named it."""
    return record.status == "negative" or key in LABEL_CLASSES


# --- metric family: any-alert coverage (the old coarse notion) --------------

def any_alert_coverage(manifest: Manifest, predictions: Predictions) -> dict:
    """Did each scorable exchange get >=1 finding of ANY class at all,
    regardless of whether it was the right class. This is the metric an
    indiscriminate always-alert (or all-classes) predictor maxes out
    trivially -- it is reported explicitly labelled as COVERAGE, never as
    "recall", and must always be read next to ``exact_class`` below, not
    instead of it."""
    scorable = manifest.scorable()
    n = len(scorable)
    covered = sum(1 for r in scorable if predictions.get(r.exchange_id))
    return {
        "metric": "any_alert_coverage",
        "label": ("coverage: >=1 finding of ANY class per exchange -- NOT recall. "
                  "An indiscriminate detector scores 1.0 here trivially; see "
                  "exact_class for the metric that actually penalizes wrong-class "
                  "and over-alerting predictions."),
        "n_scorable": n,
        "n_covered": covered,
        "coverage": round(covered / n, 3) if n else None,
    }


# --- metric family: strict exact-class precision/recall ---------------------

def score_exact_class(manifest: Manifest, predictions: Predictions) -> dict:
    """Strict exact-class precision/recall/F1, micro and per-class.

    For every scorable (positive + negative) record:
      * each expected class among the exchange's (deduplicated) predicted
        classes is a TP for that class; each that is not is a miss (FN), so a
        partially-correct multi-class prediction stays visible.
      * every other predicted class is an FP (see ``_is_false``). An FP whose
        class is in the record's ``tested_negative_classes`` violated a
        documented control: it is also counted in
        ``fp_on_tested_negative_control``, never twice in tp/fp/fn.

    ``n_unmapped`` counts the predictions (deduplicated per exchange) whose class
    text the product does not know; ``n_unjudged_on_positives`` those on a
    positive exchange that the labels cannot judge."""
    hits: list[tuple[str, bool]] = []
    false_positives: list[str] = []
    fp_on_tested_negative: Counter = Counter()
    n_unmapped = n_unjudged = 0

    for record in manifest.scorable():
        predicted = _predicted_classes(predictions.get(record.exchange_id, []))
        expected = {label_class(c) for c in record.expected_classes}
        tested_negative = {label_class(c) for c in record.tested_negative_classes}
        hits += [(c, c in predicted) for c in sorted(expected)]
        n_unmapped += sum(is_unmapped(c) for c in predicted)
        for c in predicted - expected:
            if not _is_false(record, c):
                n_unjudged += 1
                continue
            false_positives.append(_row_class(c))
            if c in tested_negative:
                fp_on_tested_negative[c] += 1

    return {
        "metric": "exact_class_precision_recall",
        **_tally(hits, false_positives, tested_negative=fp_on_tested_negative),
        "n_unmapped": n_unmapped,
        "n_unjudged_on_positives": n_unjudged,
        "fp_on_tested_negative_control_total": sum(fp_on_tested_negative.values()),
    }


# --- metric family: evidence-supported precision/recall ----------------------

def score_evidence_supported(manifest: Manifest, predictions: Predictions,
                             evidence_grade_hook: EvidenceGradeHook | None = None) -> dict:
    """Evidence-supported precision/recall -- the structure
    testing/evidence_grade.py populates. With no hook supplied this returns an explicit
    ``status: "unavailable"`` sentinel with every numeric field ``None``:
    NEVER a fabricated ``0`` that would read as "we checked and found no
    evidence-backed findings" when really no evidence grading ran at all.

    When ``evidence_grade_hook`` is supplied, a predicted class only counts
    as an evidence-backed TP (or FP, for an over-prediction) if the hook
    grades at least one of the raw predictions that resolved to it as
    ``"supported"`` for that exchange/class. An expected class that was
    predicted but never graded ``"supported"`` is a miss here (FN) even
    though it is a TP in ``exact_class`` -- the two families answer
    different questions on purpose and must never be merged."""
    if evidence_grade_hook is None:
        return {
            "metric": "evidence_supported_precision_recall",
            "status": "unavailable",
            "per_class": None,
            "overall": {"tp": None, "fp": None, "fn": None,
                        "precision": None, "recall": None, "f1": None},
            "note": ("No evidence_grade_hook supplied -- this is an explicit "
                     "sentinel, not a real zero. PR-4/BP-1b (reusing "
                     "evaluation_integrity/evidence_audit.py) fills this in by "
                     "passing evidence_grade_hook=... into score()/"
                     "score_evidence_supported(), without reshaping this API."),
        }

    hits: list[tuple[str, bool]] = []
    false_positives: list[str] = []

    for record in manifest.scorable():
        by_class: dict[str, list[str]] = {}
        for r in predictions.get(record.exchange_id, []):
            by_class.setdefault(prediction_key(r), []).append(r)
        supported = {c for c, raws in by_class.items()
                     if any(evidence_grade_hook(record.exchange_id, c, r) == "supported"
                            for r in raws)}
        expected = {label_class(c) for c in record.expected_classes}
        hits += [(c, c in supported) for c in sorted(expected)]
        # An over-prediction the hook could not support is already visible as an
        # exact_class FP; nothing was proven, so it is no FP here.
        false_positives += [_row_class(c) for c in supported - expected if _is_false(record, c)]

    return {
        "metric": "evidence_supported_precision_recall",
        "status": "computed",
        **_tally(hits, false_positives),
    }


# --- combined report ----------------------------------------------------------

def score(manifest: Manifest, predictions: Predictions, *,
          evidence_grade_hook: EvidenceGradeHook | None = None) -> dict:
    """Score `predictions` against `manifest`, emitting all three metric
    families side by side (never merged). See the module docstring."""
    return {
        "scorer": "testing.strict_score",
        "scorer_version": SCORER_VERSION,
        "corpus": manifest.corpus,
        "n_scorable": len(manifest.scorable()),
        "n_positive": len(manifest.positives()),
        "n_negative": len(manifest.negatives()),
        "n_unresolved_excluded": len(manifest.unresolved()),
        "n_setup_excluded": len(manifest.setup_records()),
        "any_alert_coverage": any_alert_coverage(manifest, predictions),
        "exact_class": score_exact_class(manifest, predictions),
        "evidence_supported": score_evidence_supported(manifest, predictions, evidence_grade_hook),
    }


# --- precision/recall gates ---------------------------------------------------

def passes_precision_gate(report: dict, threshold: float, *, family: str = "exact_class") -> bool:
    """True iff `report[family]`'s overall precision is defined (not the
    `unavailable` sentinel) and >= `threshold`. An undefined precision
    never passes -- it is not silently treated as 0.0 or 1.0."""
    fam = report.get(family)
    if not fam:
        raise KeyError(f"unknown metric family {family!r} in report")
    precision = (fam.get("overall") or {}).get("precision")
    if precision is None:
        return False
    return precision >= threshold


def passes_recall_gate(report: dict, threshold: float, *, family: str = "exact_class") -> bool:
    """True iff `report[family]`'s overall recall is defined and >=
    `threshold`. Symmetric to `passes_precision_gate`; used by the silent
    baseline's negative-control assertion (recall must fail, not merely be
    "low")."""
    fam = report.get(family)
    if not fam:
        raise KeyError(f"unknown metric family {family!r} in report")
    recall = (fam.get("overall") or {}).get("recall")
    if recall is None:
        return False
    return recall >= threshold


# --- baselines: mandatory negative controls -----------------------------------

def baseline_silent(manifest: Manifest) -> Predictions:
    """Predicts nothing on every scorable exchange. Negative control: exact-
    class recall must be 0 on any manifest with >=1 positive record (a
    detector that never alerts cannot recall anything)."""
    return {r.exchange_id: [] for r in manifest.scorable()}


def baseline_always_alert(manifest: Manifest, fixed_class: str = "sqli") -> Predictions:
    """Predicts exactly ONE fixed/arbitrary exact class on every scorable
    exchange -- any_alert coverage is 1.0 by construction. Negative
    control: on a balanced manifest this MUST fail the exact-class
    precision gate even at that perfect coverage -- it is only ever right
    on the subset of exchanges that happen to expect `fixed_class`, and
    wrong (FP) on every other positive exchange plus every negative one."""
    if fixed_class not in EXACT_CLASSES:
        raise ValueError(f"fixed_class must be one of {sorted(EXACT_CLASSES)}, got {fixed_class!r}")
    return {r.exchange_id: [label_class(fixed_class)] for r in manifest.scorable()}


def baseline_all_classes(manifest: Manifest) -> Predictions:
    """Predicts EVERY exact class on every scorable exchange. Negative
    control: perfect exact-class recall (every expected class is always
    among the predictions, by construction) but the worst-case precision --
    every exchange also racks up an FP for every class it was NOT
    positive/expected for (12 FPs per single-class positive exchange, 13
    per negative exchange)."""
    all_classes = sorted(LABEL_CLASSES)
    return {r.exchange_id: list(all_classes) for r in manifest.scorable()}
