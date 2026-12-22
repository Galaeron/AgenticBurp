"""Loop control for the unsafe agent, measured on harness-owned state.

  - `fingerprint`: a response's status plus its body with volatile tokens
    (numbers, long hex, whitespace runs) folded, so identical empty or error
    replies look the same and count as no progress.
  - `Progress`: per step, what the harness state gained (new response
    fingerprints, new endpoints, new leads) and the no-progress streak.
  - `Productivity`: the model's own rating of each step checked against that
    growth; a step rated productive with no growth is an overclaim.
  - `AxisLedger`: the request dimensions (method, path, parameters, headers,
    body) of each step that made no progress; after three such steps in a
    row it names the dimension the agent kept constant.
  - `check_replan`: a re-plan must list at least two hypotheses, each with a
    probe, the probes distinct, and must not be a near-copy of the last plan.
  - `ReconBudget`: recon steps are counted; once spent, the agent must commit
    (move to the active phase, propose a lead, or finish).
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

_VOLATILE = re.compile(r"\b[0-9a-f]{12,}\b|\d+", re.I)
_SPACE = re.compile(r"\s+")
_WORD = re.compile(r"[a-z0-9_]{3,}")

NO_PROGRESS_REPLAN = 3      # no-progress steps in a row before a re-plan is required
AXIS_NAME_AFTER = 3         # failed steps before the constant axis is named
REPLAN_SIMILARITY = 0.8     # Jaccard similarity at or above which a plan is a near-copy
MIN_HYPOTHESES = 2


def fingerprint(status: int | None, body: object) -> str:
    """A short stable fingerprint of a response's status and normalized body."""
    text = _SPACE.sub(" ", _VOLATILE.sub("#", str(body or ""))).strip().lower()
    return hashlib.sha256(f"{status}|{text}".encode("utf-8")).hexdigest()[:16]


def endpoint_of(method: str, url: str) -> str:
    return f"{(method or 'GET').upper()} {urlsplit(url or '').path or '/'}"


@dataclass
class Growth:
    """What one step added to the harness state."""
    new_fingerprints: int = 0
    new_endpoints: int = 0
    new_leads: int = 0

    @property
    def grew(self) -> bool:
        return bool(self.new_fingerprints or self.new_endpoints or self.new_leads)

    @property
    def score(self) -> int:
        return self.new_fingerprints + 2 * self.new_endpoints + 3 * self.new_leads


@dataclass
class Progress:
    """The fingerprints and endpoints seen, and the no-progress streak."""
    fingerprints: set[str] = field(default_factory=set)
    endpoints: set[str] = field(default_factory=set)
    streak: int = 0

    def seed(self, method: str, url: str, status: int | None, body: object) -> None:
        self.fingerprints.add(fingerprint(status, body))
        self.endpoints.add(endpoint_of(method, url))

    def observe(self, *, sends: Sequence[tuple[str, str, int | None, object]] = (),
                new_leads: int = 0) -> Growth:
        growth = Growth(new_leads=new_leads)
        for method, url, status, body in sends:
            fp = fingerprint(status, body)
            if fp not in self.fingerprints:
                self.fingerprints.add(fp)
                growth.new_fingerprints += 1
            ep = endpoint_of(method, url)
            if status is not None and ep not in self.endpoints:
                self.endpoints.add(ep)
                growth.new_endpoints += 1
        self.streak = 0 if growth.grew else self.streak + 1
        return growth

    @property
    def needs_replan(self) -> bool:
        return self.streak >= NO_PROGRESS_REPLAN


@dataclass
class Productivity:
    """Each step's model rating (0-3) against the harness-measured growth."""
    steps: list[dict] = field(default_factory=list)

    def record(self, step: int, tool: str, model_rating: object, growth: Growth) -> dict:
        rating = model_rating if isinstance(model_rating, int) and not isinstance(
            model_rating, bool) and 0 <= model_rating <= 3 else None
        row = {"step": step, "tool": tool, "model_rating": rating, "score": growth.score,
               "overclaim": bool(rating and rating >= 2 and not growth.grew)}
        self.steps.append(row)
        return row

    @property
    def total(self) -> int:
        return sum(r["score"] for r in self.steps)

    @property
    def overclaims(self) -> int:
        return sum(1 for r in self.steps if r["overclaim"])


def axes_of(method: str, url: str, headers: dict | None, body: object) -> dict[str, str]:
    """The request dimensions an axis ledger tracks."""
    parts = urlsplit(url or "")
    params = sorted(k for k, _ in parse_qsl(parts.query, keep_blank_values=True))
    return {"method": (method or "GET").upper(), "path": parts.path or "/",
            "parameters": ",".join(params) or "(none)",
            "headers": ",".join(sorted(k.lower() for k in (headers or {}))) or "(none)",
            "body": hashlib.sha256(str(body or "").encode("utf-8")).hexdigest()[:8]
            if body else "(none)"}


@dataclass
class AxisLedger:
    """The axes of the failed steps in a row; names the one held constant."""
    failed: list[dict[str, str]] = field(default_factory=list)

    def record(self, axes: dict[str, str] | None, *, progressed: bool) -> None:
        if progressed:
            self.failed.clear()
        elif axes:
            self.failed.append(axes)

    def constant_axes(self) -> list[str]:
        window = self.failed[-AXIS_NAME_AFTER:]
        if len(window) < AXIS_NAME_AFTER:
            return []
        return [k for k in window[0] if all(row.get(k) == window[0][k] for row in window)]

    def advice(self) -> str:
        names = [k for k in self.constant_axes() if k != "body"]
        if not names:
            return ""
        held = ", ".join(f"{k}={self.failed[-1][k]}" for k in names)
        return (f"the last {AXIS_NAME_AFTER} sends made no progress and all held {held} "
                "constant: vary one of these next")


def _words(text: str) -> set[str]:
    return set(_WORD.findall((text or "").lower()))


def _plan_text(plan: dict) -> str:
    return " ".join(f"{h.get('claim', '')} {h.get('probe', '')}"
                    for h in plan.get("hypotheses") or [] if isinstance(h, dict))


def similarity(a: str, b: str) -> float:
    wa, wb = _words(a), _words(b)
    return len(wa & wb) / len(wa | wb) if wa and wb else 0.0


def check_replan(plan: object, previous: dict | None) -> str:
    """Why a re-plan is not accepted, or ""."""
    if not isinstance(plan, dict) or not isinstance(plan.get("hypotheses"), list):
        return "a re-plan is {\"hypotheses\": [{\"claim\": ..., \"probe\": ...}, ...]}"
    rows = [h for h in plan["hypotheses"] if isinstance(h, dict)
            and str(h.get("claim") or "").strip() and str(h.get("probe") or "").strip()]
    if len(rows) < MIN_HYPOTHESES:
        return (f"a re-plan needs at least {MIN_HYPOTHESES} hypotheses, each with a claim "
                "and a probe that would tell them apart")
    probes = {_SPACE.sub(" ", str(h["probe"]).strip().lower()) for h in rows}
    if len(probes) < len(rows):
        return "each hypothesis needs its own probe: two hypotheses share one"
    if previous and similarity(_plan_text(plan), _plan_text(previous)) >= REPLAN_SIMILARITY:
        return "this re-plan is a near-copy of the last one: change the hypotheses"
    return ""


@dataclass
class ReconBudget:
    """Recon steps allowed before the agent must commit."""
    limit: int = 12
    used: int = 0

    def charge(self) -> None:
        self.used += 1

    @property
    def spent(self) -> bool:
        return self.used >= self.limit

    def refusal(self) -> str:
        if not self.spent:
            return ""
        return (f"recon budget spent ({self.used} of {self.limit} recon steps): commit to a "
                "vulnerability class: advance to the active phase, propose a lead, or finish")
