"""proof_assessment.py -- the harness's own account of how strong a proof is.

A ProofRecord carries four assessment fields beside its verdict. Every one is
derived here from structured facts the harness recorded (the verdict, whether the
probe executed, the exchange artifacts, the validator's control outcome and
numeric confidence, the measured hit counts and the target's address). None is
copied from model text or a validator's free-text summary, so a model cannot
talk a proof stronger than its exchanges show.

- `proven_by`: how the verdict was reached. "live" -- the harness executed the
  comparison against the target; "lab" -- it executed it against a lab target (a
  loopback or private address, or a reserved lab name such as *.localhost or
  *.test); "static" -- nothing was executed by the harness (a legacy result, a
  tool's unreproduced report, a gate-blocked or errored leg). "" on a record
  written before the field existed.
- `counterevidence`: what was checked that argues against the verdict, one
  sentence per check, including "nothing was checked against it" when that is
  the case.
- `confidence_rationale`: why the verdict stands at its strength, built from the
  same facts.
- `impact_hits` / `impact_trials` / `impact_unit`: the measured impact with its
  denominator ("3 of 20 payloads returned rows"). Trials 0 means not measured.

Pure: standard library only.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

PROVEN_LIVE = "live"
PROVEN_LAB = "lab"
PROVEN_STATIC = "static"
PROVEN_BY_VALUES = frozenset({PROVEN_LIVE, PROVEN_LAB, PROVEN_STATIC})

TOOL_REPORTED = "tool_reported"
CONTROL_HELD = "control_held"
CONTROL_FAILED = "control_failed"

# Decode-only checks that send nothing, by validator. Their proof names one artifact:
# the captured exchange the decoded value came from, recorded under the case as an
# OBSERVATION with this proof shape and check. Every other validator keeps the
# three-artifact rule (baseline, attack, at least one control).
OBSERVATION_PROOF_CHECKS = {"auth_sequence": frozenset({"token_expiry"})}
OBSERVATION_PROOF_SHAPE = "captured_observation"

_LAB_SUFFIXES = (".localhost", ".test", ".local", ".internal", ".lan")


def is_lab_host(url_or_host: str) -> bool:
    """True when the target is a lab target: loopback or private address, or a
    reserved lab name (localhost, *.localhost, *.test, *.local, *.internal, *.lan)."""
    text = (url_or_host or "").strip()
    if not text:
        return False
    host = urlsplit(text).hostname if "//" in text else text.split("/")[0].rsplit(":", 1)[0]
    host = (host or "").strip("[]").lower().rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(_LAB_SUFFIXES):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private


def proven_by_of(*, executed: bool, evidence_source: str = "", legacy: bool = False,
                 target_url: str = "") -> str:
    """How a proof was proven, from the harness's own execution facts."""
    if not executed or legacy or evidence_source == TOOL_REPORTED:
        return PROVEN_STATIC
    return PROVEN_LAB if is_lab_host(target_url) else PROVEN_LIVE


def measured_impact_text(hits: int, trials: int, unit: str = "") -> str:
    """'3 of 20 payloads returned rows'; '' when nothing was measured."""
    if trials <= 0:
        return ""
    return f"{hits} of {trials}" + (f" {unit.strip()}" if unit and unit.strip() else "")


def check_impact(hits: int, trials: int) -> None:
    """Refuse a measured impact without a sound denominator."""
    if hits < 0 or trials < 0:
        raise ValueError("measured impact counts cannot be negative")
    if hits > trials:
        raise ValueError(f"measured impact {hits} exceeds its denominator {trials}")
    if hits and not trials:
        raise ValueError("a measured impact needs its denominator")


def counterevidence_of(*, confirms: bool, executed: bool, controls: int,
                       control_outcome: str = "", evidence_source: str = "",
                       impact_hits: int = 0, impact_trials: int = 0) -> tuple[str, ...]:
    """What the harness checked that argues against the verdict."""
    out: list[str] = []
    if evidence_source == TOOL_REPORTED:
        out.append("the harness did not reproduce the tool's detection with its own exchanges")
    if not executed:
        out.append("no comparison was executed by the harness")
    if control_outcome == CONTROL_HELD:
        out.append("the control held: the defence was observed working against a reference")
    elif control_outcome == CONTROL_FAILED:
        out.append("the control did not behave as expected, so it cannot rule the effect out")
    elif control_outcome:
        out.append(f"control outcome: {control_outcome}")
    if controls and confirms:
        out.append(f"{controls} control exchange(s) were sent beside the attack")
    elif executed and confirms and not controls:
        out.append("no control exchange was sent: nothing was checked against this verdict")
    if impact_trials and impact_hits < impact_trials:
        out.append(f"{impact_trials - impact_hits} of {impact_trials} attempts showed no effect")
    return tuple(out)


def confidence_rationale_of(*, verdict: str, executed: bool, legacy: bool, baseline: bool,
                            attack: bool, controls: int, control_outcome: str = "",
                            evidence_source: str = "", confidence: float | None = None,
                            impact_hits: int = 0, impact_trials: int = 0,
                            proven_by: str = "") -> str:
    """Why the verdict stands at its strength, in one line of harness facts."""
    parts = [verdict or "unknown"]
    if proven_by:
        parts.append(f"proven {proven_by}")
    if legacy:
        parts.append("legacy result without exchange artifacts")
    elif executed:
        roles = [name for name, present in (("baseline", baseline), ("attack", attack)) if present]
        if controls:
            roles.append(f"{controls} control(s)")
        parts.append("executed with " + (", ".join(roles) if roles else "no named exchanges"))
    else:
        parts.append("not executed")
    if evidence_source == TOOL_REPORTED:
        parts.append("tool-reported, not reproduced")
    if control_outcome:
        parts.append(f"control {control_outcome.replace('_', ' ')}")
    if confidence is not None and confidence > 0:
        parts.append(f"validator confidence {confidence:.2f}")
    impact = measured_impact_text(impact_hits, impact_trials)
    if impact:
        parts.append(f"measured {impact}")
    return "; ".join(parts)


def is_observation_proof(proof) -> bool:
    """A proof of an allow-listed decode-only check that names exactly one
    artifact (its attack) and no baseline or control."""
    return bool(proof.get("validator") in OBSERVATION_PROOF_CHECKS and proof.get("attack_artifact_id")
                and not proof.get("baseline_artifact_id") and not (proof.get("control_artifact_ids") or []))


def observation_token_shape(proof) -> str:
    """The token shape a session_expiry observation proof names (auth_sequence's
    "token shape <id>"), or ""."""
    match = re.search(r"token shape ([0-9a-f]{12})", str(proof.get("observed_result") or ""))
    return match.group(1) if match else ""
