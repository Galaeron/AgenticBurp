"""Finding lifecycle: the CONFIRMED / SUSPECTED / LEAD state a finding shows.

One canonical mapping from (confirmed, review_verdict, evidence_source) to the
state the findings API, the report and the Burp tab show, plus why a LEAD is
LEAD and the lifecycle totals. Pure data and rules: the confirmation gate
(harness.confirmation_gate) sets the verdicts, this module only reads them.
"""
from __future__ import annotations


# --------------------------------------------------------------------------- #
# Explicit finding lifecycle states, surfaced to the operator so the UI
# shows CONFIRMED vs not at a glance instead of asking a reader to interpret a
# raw confidence number ("unconfirmed != confirmed in the UI"). Derived from the
# confirmed flag plus the review verdict the suppression gate / cross-identity
# reject / other review gates already set -- one canonical mapping for the findings API,
# the report, and the Burp tab.
# --------------------------------------------------------------------------- #
STATE_CONFIRMED = "CONFIRMED"
STATE_SUSPECTED = "SUSPECTED"
STATE_LEAD = "LEAD"

# Verdicts meaning a reliable check had its shot and the finding did not hold up
# (a live-verified leg refuted it or could not run a negative, a cross-identity
# reject, or a review rejection) -> demoted, weakest actionable state.
LEAD_VERDICTS = frozenset({
    "unconfirmed_hypothesis",   # REFUTED: a live-verified leg ran and stayed silent
    "inconclusive_unverified",  # live-verified leg for the class, but none ran a negative
    "downgraded",               # cross-identity reject cap (every other identity denied)
    "rejected",                 # a review rejected the hypothesis (once: the removed critique)
    # header_noise_gate.ENVIRONMENT_VERDICT: cleartext transport on a plain-HTTP
    # loopback target (a fact of the test deployment, a hardening item)
    "environment_observation",
})


def lifecycle_state(confirmed: bool, review_verdict: str | None = "",
                    evidence_source: str | None = "") -> str:
    """Map (confirmed, review_verdict, evidence_source) to a CONFIRMED / SUSPECTED /
    LEAD state.

    CONFIRMED: a deterministic leg proved it -- ships at true severity. A
      confirmation whose only proof is an external tool's detection the harness
      did not reproduce (evidence_source "tool_reported") is SUSPECTED, as the
      report headline, issue export and SARIF already say (D6).
    SUSPECTED: a plausible, still-open hypothesis (no leg for the class, or a
      not-yet-live-verified leg) -- kept visible, capped, awaiting verification.
    LEAD: a reliable check had its shot and the finding did not hold (likely a
      false positive, or unverifiable) -- demoted, lowest actionable.
    """
    if confirmed and (evidence_source or "") != "tool_reported":
        return STATE_CONFIRMED
    if (review_verdict or "").lower() in LEAD_VERDICTS:
        return STATE_LEAD
    return STATE_SUSPECTED


def finding_lifecycle_state(finding) -> str:
    """lifecycle_state for a Finding object or a finding dict."""
    return lifecycle_state(*_confirmed_and_verdict(finding))


def _confirmed_and_verdict(finding) -> tuple[bool, str, str]:
    """(confirmed, review_verdict, evidence_source) of a Finding or a finding dict."""
    get = finding.get if isinstance(finding, dict) else (
        lambda key, default=None: getattr(finding, key, default))
    return (bool(get("confirmed", False)), get("review_verdict", "") or "",
            get("evidence_source", "") or "")


# LEAD covers findings a check REFUTED and findings no leg TESTED (a live
# leg exists for the class but none ran a held negative for this case). They are
# not the same thing to an analyst, so every count and badge splits LEAD by this
# reason; the LEAD state value itself is unchanged for API compatibility.
LEAD_REFUTED = "refuted"          # a held negative control said no
LEAD_UNTESTED = "untested"        # no leg ran a held negative for this case
LEAD_REJECTED = "rejected"        # cross-identity reject cap or a review rejection
LEAD_ENVIRONMENT = "environment"  # a fact of the test deployment, a hardening item
LEAD_REASONS = (LEAD_REFUTED, LEAD_UNTESTED, LEAD_REJECTED, LEAD_ENVIRONMENT)
_LEAD_REASON_BY_VERDICT = {
    "unconfirmed_hypothesis": LEAD_REFUTED,
    "inconclusive_unverified": LEAD_UNTESTED,
    "downgraded": LEAD_REJECTED,
    "rejected": LEAD_REJECTED,
    "environment_observation": LEAD_ENVIRONMENT,
}


def lead_reason(confirmed: bool, review_verdict: str | None = "",
                evidence_source: str | None = "") -> str:
    """Why a finding is LEAD (one of LEAD_REASONS); "" for CONFIRMED / SUSPECTED."""
    if lifecycle_state(confirmed, review_verdict, evidence_source) != STATE_LEAD:
        return ""
    return _LEAD_REASON_BY_VERDICT[(review_verdict or "").lower()]


def finding_lead_reason(finding) -> str:
    """lead_reason for a Finding object or a finding dict."""
    return lead_reason(*_confirmed_and_verdict(finding))


def lifecycle_counts(findings) -> dict:
    """Lifecycle totals with LEAD split by reason: {"CONFIRMED": n,
    "SUSPECTED": n, "LEAD": n, "lead_by_reason": {reason: n for LEAD_REASONS}}.
    A finding dict that already carries `lifecycle_state` / `lead_reason` (the
    findings API, where an unresolved proof clears `confirmed`) is counted as it
    reads; otherwise both are derived."""
    counts: dict = {STATE_CONFIRMED: 0, STATE_SUSPECTED: 0, STATE_LEAD: 0,
              "lead_by_reason": {reason: 0 for reason in LEAD_REASONS}}
    for finding in findings or []:
        given = finding.get("lifecycle_state") if isinstance(finding, dict) else None
        state = given if given in (STATE_CONFIRMED, STATE_SUSPECTED, STATE_LEAD) \
            else finding_lifecycle_state(finding)
        counts[state] += 1
        if state == STATE_LEAD:
            given_reason = finding.get("lead_reason") if isinstance(finding, dict) else None
            reason = given_reason or _LEAD_REASON_BY_VERDICT.get(
                _confirmed_and_verdict(finding)[1].lower(), "")
            # A LEAD with no known reason had no held negative on record: untested,
            # so the split always sums to the LEAD total.
            counts["lead_by_reason"][reason if reason in LEAD_REASONS else LEAD_UNTESTED] += 1
    return counts
