"""CVSS 3.1 base score, vector string and qualitative band (cvss-calibration-20261130).

The base equations of the FIRST CVSS v3.1 specification (section 7.1, "Base Metrics
Equations"), with its Roundup function (Appendix A), so a score never differs from the
reference calculator by a floating-point artefact. Pure arithmetic: no network, no model
call, no dependency. Which metric values a finding gets is decided by cvss_profiles, from
harness facts only; this module only scores a vector it is given.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

VERSION = "3.1"
METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_ALLOWED: dict[str, dict] = {"AV": _AV, "AC": _AC, "PR": _PR_UNCHANGED, "UI": _UI, "S": {"U": 0, "C": 0},
                             "C": _CIA, "I": _CIA, "A": _CIA}

# Qualitative severity rating scale (specification section 5), as the harness's labels.
# A 0.0 score is "None" in the specification; the harness's lowest label is "info".
BANDS = (("critical", 9.0), ("high", 7.0), ("medium", 4.0), ("low", 0.1))


def roundup(value: float) -> float:
    """The specification's Roundup: the smallest number, to one decimal place, that is
    equal to or higher than `value`, computed on integers so 4.000000000000001 is 4.0
    and 4.02 is 4.1 (Appendix A)."""
    as_int = int(round(value * 100000))
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (math.floor(as_int / 10000) + 1) / 10.0


@dataclass(frozen=True)
class Vector:
    """One CVSS 3.1 base vector. Values are the specification's one-letter codes."""
    AV: str = "N"
    AC: str = "L"
    PR: str = "N"
    UI: str = "N"
    S: str = "U"
    C: str = "N"
    I: str = "N"   # noqa: E741 -- the specification's metric name
    A: str = "N"

    def __post_init__(self) -> None:
        for metric in METRICS:
            if getattr(self, metric) not in _ALLOWED[metric]:
                raise ValueError(f"CVSS 3.1 {metric} has no value {getattr(self, metric)!r}")

    @property
    def string(self) -> str:
        return f"CVSS:{VERSION}/" + "/".join(f"{m}:{getattr(self, m)}" for m in METRICS)

    @property
    def score(self) -> float:
        return base_score(self)

    @property
    def band(self) -> str:
        return band(self.score)

    @classmethod
    def parse(cls, text: str) -> "Vector":
        """A vector from its string, with or without the `CVSS:3.1/` prefix. Every base
        metric must appear exactly once."""
        parts = [p for p in (text or "").strip().split("/") if p]
        if parts and parts[0].upper().startswith("CVSS:"):
            if parts[0].split(":", 1)[1] != VERSION:
                raise ValueError(f"not a CVSS {VERSION} vector: {text!r}")
            parts = parts[1:]
        values: dict[str, str] = {}
        for part in parts:
            metric, _, value = part.partition(":")
            if metric not in _ALLOWED or metric in values:
                raise ValueError(f"unknown or repeated CVSS metric {metric!r} in {text!r}")
            values[metric] = value
        missing = [m for m in METRICS if m not in values]
        if missing:
            raise ValueError(f"CVSS vector {text!r} lacks {', '.join(missing)}")
        return cls(**values)


def base_score(vector: Vector) -> float:
    """The CVSS 3.1 base score of `vector` (specification section 7.1)."""
    changed = vector.S == "C"
    iss = 1 - (1 - _CIA[vector.C]) * (1 - _CIA[vector.I]) * (1 - _CIA[vector.A])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[vector.PR]
    exploitability = 8.22 * _AV[vector.AV] * _AC[vector.AC] * pr * _UI[vector.UI]
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


def band(score: float) -> str:
    """The qualitative band of a base score: critical, high, medium, low, or info (0.0)."""
    for label, floor in BANDS:
        if score >= floor:
            return label
    return "info"
