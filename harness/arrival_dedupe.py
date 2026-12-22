"""arrival_dedupe.py -- fold an exact duplicate candidate before it is validated.

A candidate finding whose fold key equals one already queued for validation in
this run is folded into that one: counted, its evidence linked (an OBSERVATION
naming the finding it was folded into), and not validated again. The key is
narrow on purpose -- class (issues.issue_class), method, host, endpoint family
(engagement.normalize_path), parameter location and name, identity, and the
validator restriction of the call. Anything that differs keeps the candidate:
the same class and endpoint with another parameter or identity is validated.
An input-bearing class whose candidate names no parameter has no key (unsure
which input it is), and neither does a candidate with no class or URL.

The run's state lives on the run context (`arrival_folds`), so it is per run;
`state()` is what the run manifest records.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from harness import issues
from harness.engagement import normalize_path

# The ledger reason_code of a fold record.
FOLD_REASON_CODE = "arrival_duplicate"
_ATTR = "arrival_folds"


@dataclass
class ArrivalFolds:
    """One run's queued fold keys and what was folded into each."""
    primary: dict = field(default_factory=dict)    # key -> primary finding_id
    folded: dict = field(default_factory=dict)     # primary finding_id -> [folded finding_id]

    @property
    def count(self) -> int:
        return sum(len(v) for v in self.folded.values())

    def state(self) -> dict:
        return {"folded": self.count, "queued_keys": len(self.primary),
                "folded_into": {k: list(v) for k, v in sorted(self.folded.items())}}


def fold_key(finding, exchange, *, principal: str = "", only_validators=None) -> tuple | None:
    """The exact-match key of a candidate, or None when it has none (never folded)."""
    vc = getattr(finding, "vulnerability_class", "") or ""
    url = getattr(exchange, "url", "") or ""
    if not vc.strip() or not url:
        return None
    canon = issues.issue_class(vc)
    location = (getattr(finding, "parameter_location", "") or "").strip().lower()
    name = (getattr(finding, "parameter_name", "") or "").strip()
    if canon in issues._INPUT_BEARING_CLASSES and not name:
        return None
    identity = getattr(finding, "principal_id", "") or principal or ""
    restriction = None if only_validators is None else tuple(sorted(only_validators))
    return (canon, (getattr(exchange, "method", "") or "").upper(), issues._host_of(url),
            normalize_path(url), location, name, identity,
            getattr(finding, "workflow_state_id", "") or "", restriction)


def folds_of(run_context) -> ArrivalFolds:
    """The run's fold state, created on first use."""
    folds = getattr(run_context, _ATTR, None)
    if not isinstance(folds, ArrivalFolds):
        folds = ArrivalFolds()
        try:
            setattr(run_context, _ATTR, folds)
        except (AttributeError, TypeError):  # boundary: stand-in run object without the slot
            pass
    return folds


def admit(run_context, key: tuple | None, finding_id: str) -> str:
    """"" when the candidate is queued (validate it), else the finding id it folds into."""
    if key is None:
        return ""
    folds = folds_of(run_context)
    primary = folds.primary.get(key)
    if primary is None or primary == finding_id:
        folds.primary.setdefault(key, finding_id)
        return ""
    folds.folded.setdefault(primary, []).append(finding_id)
    return primary


def state(run_context) -> dict:
    """What the run manifest records: how many candidates were folded, into which."""
    folds = getattr(run_context, _ATTR, None)
    return folds.state() if isinstance(folds, ArrivalFolds) else ArrivalFolds().state()
