"""The verdict a Burp-plane observation judge returns (review item 12, batch F2).

Shared by plane_observations (the route's judge table) and plane_arms (the arms
moved in part 8), so neither imports the other's judges.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaneVerdict:
    status: str
    confidence: float
    summary: str
    evidence: str

    @property
    def confirmed(self) -> bool:
        return self.status == "confirmed"


def plane_status(validator_status: str, summary: str, can_confirm: bool) -> str:
    """A validator's status word as a plane result status (models.PlaneResultStatus)."""
    if validator_status == "confirmed":
        return "confirmed" if can_confirm else "supported"
    if validator_status == "not_confirmed":
        return "rejected"
    if validator_status == "skipped":
        return "invalid" if summary.startswith("not applicable") else "inconclusive"
    if validator_status in ("supported", "rejected", "inconclusive", "invalid", "error"):
        return validator_status
    return "inconclusive"


def from_result(result, can_confirm: bool) -> PlaneVerdict:
    """A validator's ValidationResult as a plane verdict; inconclusive and invalid carry no confidence."""
    status = plane_status(result.status, result.summary or "", can_confirm)
    confidence = float(result.confidence or 0.0) if status not in ("inconclusive", "invalid") else 0.0
    return PlaneVerdict(status, max(0.0, min(1.0, confidence)), result.summary or "", result.evidence or "")
