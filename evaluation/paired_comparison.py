"""Compare two models over the same cases: better, worse, or no difference shown.

Each case (a labelled exchange, a mechanism of the sealed mapping) is run the same
number of times with both models. A case the candidate solves more often than the
baseline is a win, less often a loss, equally often a tie. The verdict and its interval
come from the wins and losses:

- With two equal models a win and a loss of any one case are equally likely, however
  hard the case is. Given the untied cases, wins are therefore a fair coin's heads, and
  the exact two-sided sign test at 4 % gives a verdict in at most 4 % of such
  comparisons.
- The interval is for (wins - losses) / cases over a population the cases are a sample
  of. It joins two exact (Clopper-Pearson) intervals: 96 % for the share of untied cases
  the candidate wins, 99 % for the share of cases that are untied. Both hold together at
  least 95 % of the time. It excludes 0 exactly when there is a verdict.

"No difference shown" is a finished comparison. It does not say the models are equal;
the interval says how large a difference is still possible.

The rule assumes that cases fail independently of each other. An outage that takes many
cases down at once breaks that, which is why a run whose model did not answer is not
eligible and must not get here. `cases_needed` says how many cases a gain needs.

Offline and pure: standard library only.
"""
from __future__ import annotations

from collections.abc import Sequence
from functools import lru_cache
from math import exp, lgamma, log

BETTER, WORSE, NO_DIFFERENCE = "better", "worse", "no_difference_shown"
# The two parts of the 5 % the verdict and its interval may be wrong together.
ALPHA = 0.04
_ALPHA_UNTIED = 0.01


def _pmf(k: int, n: int, p: float) -> float:
    if p <= 0.0 or p >= 1.0:
        return float(k == (0 if p <= 0.0 else n))
    return exp(lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1)
               + k * log(p) + (n - k) * log(1.0 - p))


def _tail(k: int, n: int, p: float) -> float:
    """P(X >= k) for X ~ Binomial(n, p)."""
    return min(1.0, sum(_pmf(i, n, p) for i in range(max(k, 0), n + 1)))


@lru_cache(maxsize=None)
def sign_test_p(wins: int, losses: int) -> float:
    """The exact two-sided p-value of `wins` against `losses` under a fair coin."""
    return min(1.0, 2.0 * _tail(max(wins, losses), wins + losses, 0.5))


def _lower_share(hits: int, n: int, alpha: float) -> float:
    """The Clopper-Pearson lower bound of a share: the p with P(X >= hits) = alpha/2."""
    if hits == 0:
        return 0.0
    low, high = 0.0, 1.0
    for _ in range(60):
        mid = (low + high) / 2
        low, high = (mid, high) if _tail(hits, n, mid) < alpha / 2 else (low, mid)
    return low


def _interval(wins: int, losses: int, cases: int) -> tuple[float, float]:
    """The joint interval of (wins - losses) / cases (module docstring)."""
    untied = wins + losses
    win_low = 2 * _lower_share(wins, untied, ALPHA) - 1
    win_high = 1 - 2 * _lower_share(losses, untied, ALPHA)
    few = _lower_share(untied, cases, _ALPHA_UNTIED)
    many = 1 - _lower_share(cases - untied, cases, _ALPHA_UNTIED)
    return (win_low * (few if win_low > 0 else many), win_high * (many if win_high > 0 else few))


def compare(baseline: Sequence[int], candidate: Sequence[int], *, runs_per_case: int) -> dict:
    """The verdict on `candidate` against `baseline`.

    Both list, per case and in the same order, in how many of `runs_per_case` runs the
    model solved the case. Equal run counts are what makes a win as likely as a loss
    under equal models, so there is one count for both."""
    if len(baseline) != len(candidate):
        raise ValueError("both models must be run on the same cases")
    if not baseline:
        raise ValueError("no case to compare")
    if runs_per_case < 1 or not all(0 <= x <= runs_per_case for x in (*baseline, *candidate)):
        raise ValueError("a case is solved between 0 and runs_per_case times")
    cases = len(baseline)
    wins = sum(c > b for b, c in zip(baseline, candidate))
    losses = sum(c < b for b, c in zip(baseline, candidate))
    untied = wins + losses
    p_value = sign_test_p(wins, losses)
    verdict = NO_DIFFERENCE if p_value > ALPHA else (BETTER if wins > losses else WORSE)
    runs = cases * runs_per_case
    return {
        "verdict": verdict,
        "cases": cases, "runs_per_case": runs_per_case,
        "wins": wins, "losses": losses, "ties": cases - untied,
        "net_share": round((wins - losses) / cases, 4),
        "interval_95": [round(x, 4) for x in _interval(wins, losses, cases)],
        "p_value": round(p_value, 6),
        "solve_rate": {"baseline": round(sum(baseline) / runs, 4),
                       "candidate": round(sum(candidate) / runs, 4)},
    }


@lru_cache(maxsize=None)
def _critical_wins(untied: int) -> int:
    """The fewest wins among `untied` cases that give the verdict "better"."""
    return next((k for k in range(untied // 2 + 1, untied + 1)
                 if sign_test_p(k, untied - k) <= ALPHA), untied + 1)


def power(cases: int, win: float, loss: float) -> float:
    """The chance of the verdict "better" over `cases` cases when each is a win with
    chance `win` and a loss with chance `loss`."""
    untied = win + loss
    return sum(_pmf(n, cases, untied) * _tail(_critical_wins(n), n, win / untied)
               for n in range(cases + 1)) if untied > 0 else 0.0


def cases_needed(win: float, loss: float, *, chance: float = 0.8, limit: int = 2000) -> int | None:
    """The fewest cases from which the verdict "better" is reached with at least
    `chance`, for this and the next nine sizes (the exact test's power is a saw-tooth)."""
    good = 0
    for n in range(1, limit + 1):
        good = good + 1 if power(n, win, loss) >= chance else 0
        if good == 10:
            return n - 9
    return None
