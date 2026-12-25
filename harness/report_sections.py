"""The steps of report_generator.generate_markdown_report.

generate_markdown_report is a driver: it routes the findings into sections
(`route_findings`), reconstructs their evidence chains once (`reconstruct_evidence`),
then appends each section's lines in order. Every step takes its inputs as
arguments and returns its lines; none keeps state between calls. The per-finding
renderer and the shared helpers stay in report_generator and are read through the
module, so a patch of `harness.report_generator.<name>` still applies.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from harness import report_generator as rg
from harness.effort import EffortLedger
from harness.report_generator import ReportFinding


@dataclass(frozen=True)
class ReportOptions:
    """The routing options of generate_markdown_report (see its docstring)."""
    effort_ledger: EffortLedger | None = None
    quarantine_leads: bool = False
    gate_low_confidence_generic: bool = False
    generic_confidence_floor: float = 0.5
    gate_uncorroborated_catchall: bool = False
    scanner_overlap_appendix: bool = False
    severity_options: object = None   # severity_calibration.Options, or None (render neither)


@dataclass(frozen=True)
class RoutedFindings:
    """The findings, routed into the report's sections."""
    individual_pairs: list          # (raw dict, ReportFinding), chains excluded
    chains: list
    individual: list                # after duplicate collapse, sorted
    collapsed_count: int
    confirmed: list
    tool_reported: list
    unconfirmed: list
    leads_bucket: list
    appendix: list


def route_findings(findings: list[dict], opts: ReportOptions) -> RoutedFindings:
    """Parse, gate, collapse, sort and split the findings into sections."""
    from harness.confirmation_gate import (
        should_quarantine_as_lead, is_low_confidence_generic_guess,
        is_uncorroborated_catchall_guess,
    )
    # Parse raw dicts alongside their findings so the quarantine predicate can
    # read all stored fields (oracle_verified, basis, confirmed, ...) from the
    # original dict -- the ReportFinding view does not carry every field.
    pairs = [(raw, rg._from_store_dict(raw)) for raw in findings]

    individual_pairs = [(r, f) for r, f in pairs if not f.is_chain]
    chains = [f for _, f in pairs if f.is_chain]

    # Quarantine / gate: route assumed/recalled live-class unverified findings
    # (quarantine_leads) and/or low-confidence generic-class guesses
    # (gate_low_confidence_generic) into a shared leads bucket rather than the
    # main list. Both predicates read the raw dict so they see oracle_verified
    # / basis / confirmed / confidence exactly as stored. With both flags
    # False (the shipped default), every finding falls through to `individual`
    # in the same order as before either flag existed -- byte-for-byte
    # unchanged output.
    leads_bucket: list = []
    individual: list = []
    # Scanner-equivalent findings, routed before the lead gates so an item
    # is counted in exactly one place. Empty unless the option is on.
    appendix: list = []
    for raw, f in individual_pairs:
        if opts.scanner_overlap_appendix and rg._routes_to_scanner_appendix(raw):
            appendix.append(f)
        elif opts.quarantine_leads and should_quarantine_as_lead(raw):
            leads_bucket.append(f)
        elif opts.gate_low_confidence_generic and is_low_confidence_generic_guess(
                raw, opts.generic_confidence_floor):
            leads_bucket.append(f)
        elif opts.gate_uncorroborated_catchall and is_uncorroborated_catchall_guess(raw):
            leads_bucket.append(f)
        else:
            individual.append(f)

    # Collapse per-(endpoint-family, class) duplicates, floating confirmed. A
    # max-coverage run's 225 findings / 45 confirmed were heavy duplicates over ~4
    # endpoint-families (HANDOVER_6 §4/§6.2); this turns that pile into a real
    # shortlist without dropping any distinct bug.
    individual, collapsed_count = rg._collapse_duplicates(individual)

    individual.sort(key=lambda f: (rg._SEVERITY_ORDER.get(f.severity, 99), -f.confidence))

    # A tool-reported row (an external tool's unreproduced detection) is its own
    # bucket: neither confirmed nor a generic unconfirmed hypothesis.
    tool_reported = [f for f in individual if f.confirmed and f.tool_reported]
    confirmed = [f for f in individual if f.confirmed and not f.tool_reported]
    unconfirmed = [f for f in individual if not f.confirmed]

    if opts.effort_ledger is not None and unconfirmed:
        unconfirmed = rg._rank_unconfirmed_by_value_density(unconfirmed, opts.effort_ledger)
    return RoutedFindings(
        individual_pairs=individual_pairs, chains=chains, individual=individual,
        collapsed_count=collapsed_count, confirmed=confirmed, tool_reported=tool_reported,
        unconfirmed=unconfirmed, leads_bucket=leads_bucket, appendix=appendix)


def reconstruct_evidence(routed: RoutedFindings, engagement_id: str | None,
                         captured_principal: str | None) -> dict:
    """Every rendered finding's evidence-chain summary, from one batched store read."""
    # Reconstruct every rendered finding's evidence-chain summary ONCE,
    # up front, via a single batched store read -- rather than each
    # _render_finding call below doing its own reconstruct_persisted, which
    # opens a fresh SQLite connection for the events query plus another per
    # blob field it needs to resolve. Only findings that actually reach a
    # _render_finding call need this (confirmed/unconfirmed/leads_bucket);
    # chains render through a separate path that never calls
    # reconstruct_persisted, so they are deliberately excluded here.
    from harness import evidence_ledger
    _recon_targets = routed.confirmed + routed.tool_reported + routed.unconfirmed + routed.leads_bucket
    _recon_finding_ids = [f.finding_id for f in _recon_targets if f.finding_id]
    try:
        ownership = {"engagement_id": engagement_id} if engagement_id is not None else {}
        if captured_principal is not None:
            ownership["captured_principal"] = captured_principal
        recon_map = evidence_ledger.reconstruct_persisted_many(_recon_finding_ids, **ownership)
    except Exception:  # boundary: report enrichment; the finding renders without ownership
        # Best-effort, same as the per-finding lookup this replaces: a failure
        # of the whole lookup degrades to an empty map, and _render_finding's own
        # per-finding fallback (see below) still reconstructs each finding
        # individually rather than losing the evidence-chain line entirely.
        recon_map = {}
    if engagement_id is not None:
        # Failed/missing scoped reconstruction may never fall back to an
        # unfiltered lookup when rendering a shared deterministic finding id.
        for ref in _recon_finding_ids:
            recon_map.setdefault(ref, {})
    return recon_map


def headline_lines(host: str, generated_at: datetime, routed: RoutedFindings,
                   suppressed_count: int) -> list[str]:
    """The title, the counts, the collapse/suppression notes and the reading note."""
    r = routed
    lines: list[str] = []
    lines.append(f"# Security Findings Report -- {host}")
    lines.append("")
    lines.append(f"Generated: {generated_at.strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append("")
    _leads_note = (f", **{len(r.leads_bucket)} quarantined test suggestion(s)**"
                   if r.leads_bucket else "")
    _tool_note = (f"**{len(r.tool_reported)} tool-reported finding(s) not reproduced by the harness**, "
                  if r.tool_reported else "")
    _appendix_note = (f", **{len(r.appendix)} scanner-equivalent item(s) in the appendix**"
                      if r.appendix else "")
    lines.append(f"**{len(r.confirmed)} confirmed finding(s)**, {_tool_note}"
                 f"**{len(r.unconfirmed)} unconfirmed finding(s)**, "
                 f"**{len(r.chains)} potential attack chain(s)**{_leads_note}{_appendix_note}.")
    lines.append("")
    lines.append(rg._lifecycle_line(r.confirmed + r.tool_reported + r.unconfirmed + r.leads_bucket))
    lines.append("")
    lines.append(rg._units_line([raw for raw, _ in r.individual_pairs],
                                [raw for raw, f in r.individual_pairs
                                 if f.confirmed and not f.tool_reported]))
    if r.collapsed_count:
        lines.append("")
        lines.append(f"*{r.collapsed_count} duplicate finding(s) were collapsed* -- the same class proven or "
                     f"suspected on the same endpoint family (object ids normalised) is shown once, as one "
                     f"finding, with the confirmed/highest-confidence instance kept.")
    if suppressed_count:
        lines.append("")
        lines.append(f"*{suppressed_count} previously-suppressed finding(s) from earlier scans are not "
                      f"shown below.* Suppression means an analyst already reviewed and dismissed these "
                      f"(typically as false positives) -- not that they were re-checked and cleared this "
                      f"run. Declared here so the count is never silently missing from the total.")
    lines.append("")
    lines.append("> Unconfirmed findings are hypotheses from an LLM agent's analysis of captured "
                 "traffic, not verified vulnerabilities. Each is labeled with its `basis` -- treat "
                 "`assumed` and `recalled` findings with extra scrutiny before acting on them. "
                 "Confirmed findings were independently checked by a validator (an active probe, "
                 "a byte-level format check, or equivalent) and carry stronger evidence.")
    lines.append("")
    return lines


def confirmed_lines(confirmed: list[ReportFinding], recon_map: dict,
    severity_options=None) -> list[str]:
    """The Confirmed Findings section, exploits apart from observations."""
    lines: list[str] = []
    if not confirmed:
        return lines
    # Step 4 (2026-09-17 coverage-recovery plan): an exploit a deterministic
    # leg actually confirmed (SQLi, IDOR, RCE, ...) is a different kind of
    # claim than a passive header/content OBSERVATION (CORS, CSP,
    # verbose-error, ...) that happens to also set confirmed=True -- split
    # them so the reader (and anyone counting "N confirmed") can tell which
    # is which, without changing the overall confirmed count or heading any
    # existing caller already relies on.
    confirmed_exploits = [f for f in confirmed if not f.is_observation]
    confirmed_observations = [f for f in confirmed if f.is_observation]
    lines.append("## Confirmed Findings")
    lines.append("")
    if confirmed_observations:
        lines.append(f"Of these, **{len(confirmed_exploits)}** are confirmed EXPLOITS "
                    f"(a deterministic leg actively proved the vulnerability) and "
                    f"**{len(confirmed_observations)}** are confirmed OBSERVATIONS "
                    f"(a passive header/content check, not a live exploit).")
        lines.append("")
    if confirmed_exploits:
        if confirmed_observations:
            lines.append("### Confirmed Exploits")
            lines.append("")
        for f in confirmed_exploits:
            lines.extend(rg._render_finding(f, recon_map, severity_options))
    if confirmed_observations:
        lines.append("### Confirmed Observations")
        lines.append("")
        lines.append("_Passive header/content checks (CORS, CSP, verbose errors, ...) -- real "
                    "findings, but not live-exploited the way the findings above were._")
        lines.append("")
        for f in confirmed_observations:
            lines.extend(rg._render_finding(f, recon_map, severity_options))
    return lines


def _section(heading: str, note: str, findings: list[ReportFinding], recon_map: dict,
             severity_options=None) -> list[str]:
    """A heading, its italic note, then each finding rendered; nothing when empty."""
    if not findings:
        return []
    lines = [heading, "", note, ""]
    for f in findings:
        lines.extend(rg._render_finding(f, recon_map, severity_options))
    return lines


def tool_reported_lines(tool_reported: list[ReportFinding], recon_map: dict,
    severity_options=None) -> list[str]:
    return _section(
        "## Tool-Reported Findings (not reproduced)",
        "_An external tool (e.g. sqlmap) reported these, but the harness did not reproduce "
        "them with its own exchanges. They are not confirmed findings; reproduce one "
        "before reporting it._", tool_reported, recon_map, severity_options)


def unconfirmed_lines(unconfirmed: list[ReportFinding], recon_map: dict,
    severity_options=None) -> list[str]:
    return _section(
        "## Unconfirmed Findings",
        "_These have not been independently validated. Verify manually before including "
        "them in a submission._", unconfirmed, recon_map, severity_options)


def chain_lines(chains: list[ReportFinding]) -> list[str]:
    """The Potential Attack Chains section."""
    lines: list[str] = []
    if not chains:
        return lines
    lines.append("## Potential Attack Chains")
    lines.append("")
    lines.append("_Rule-based hypotheses from combining two independently-flagged findings on the "
                 "same host. These are NOT confirmed exploit paths -- individually-valid findings "
                 "don't automatically compose. Each requires an explicit, deliberate test to confirm "
                 "the chain actually works before it's submitted as one finding rather than two._")
    lines.append("")
    from harness import issues
    for f in chains:
        lines.append(f"### {f.vulnerability_class.replace('potential-attack-chain:', '').replace('+', ' → ')}")
        lines.append("")
        lines.append(f"**Severity if confirmed:** {rg._SEVERITY_BADGE.get(f.severity, f.severity)}")
        lines.append("")
        # A chain's evidence/suggested_test can quote a captured
        # ?token=/Authorization-shaped value; redact it at this boundary with
        # the same issues.redact _render_finding uses, so export parity holds.
        lines.append(issues.redact(f.evidence))
        lines.append("")
        lines.append(f"**Suggested verification:** {issues.redact(f.suggested_test)}")
        lines.append("")
    return lines


def leads_lines(leads_bucket: list[ReportFinding], recon_map: dict,
    severity_options=None) -> list[str]:
    return _section(
        "## Test Suggestions (unverified leads)",
        "_These assumed/recalled-basis findings were quarantined from the main list because "
        "the class has a live-verified oracle leg that did not run on this exchange, and no "
        "leg independently confirmed or refuted them. They are test suggestions, not reported "
        "vulnerabilities -- manually trigger the appropriate validator before treating these "
        "as real findings._", leads_bucket, recon_map, severity_options)


def closing_lines(routed: RoutedFindings, tested_clean: list[dict] | None,
                  partly_tested: list[dict] | None = None, run_state: str = "") -> list[str]:
    """The empty-report line, what the latest run did, the Tested Clean and Not Fully
    Tested sections and the scanner appendix."""
    r = routed
    lines: list[str] = []
    if not r.individual and not r.chains and not r.leads_bucket and not r.appendix:
        lines.append("_No findings recorded for this host._")
        lines.append("")
    if tested_clean is not None:
        from harness.report_negatives import render_partly_tested, render_tested_clean
        lines.extend(render_tested_clean(tested_clean, findings_count=len(r.individual) + len(r.chains)
                                         + len(r.leads_bucket) + len(r.appendix), run_state=run_state))
        lines.extend(render_partly_tested(partly_tested or []))
    if r.appendix:
        lines.extend(rg._render_scanner_appendix(r.appendix))
    return lines


def _cell(value) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def gap_feedback_lines(gap_feedback: dict | None, *, limit: int = 50) -> list[str]:
    """The coverage gap feed (the coverage section's `gap_feedback`): the gaps fed back
    to the worklist with their outcome, the gaps not fed with the reason, and the cap.
    No lines when the run had no gap."""
    gf = gap_feedback if isinstance(gap_feedback, dict) else {}
    fed = [g for g in gf.get("fed") or [] if isinstance(g, dict)]
    not_fed = [g for g in gf.get("not_fed") or [] if isinstance(g, dict)]
    if not fed and not not_fed:
        return []
    lines = ["## Coverage Gaps Fed Back", "",
             f"_Untested cells left after the coverage pass: {len(fed)} fed to one more worklist "
             f"sweep (cap {gf.get('cap')} per run), {len(not_fed)} not fed; "
             f"{gf.get('still_untested', 0)} fed gap(s) still untested._", ""]
    if fed:
        lines += ["| Identity | Endpoint | Check | Outcome | Status after | Worklist | Reason |",
                  "|---|---|---|---|---|---|---|"]
        lines += ["| " + " | ".join(_cell(g.get(k)) for k in (
            "identity", "endpoint", "check", "outcome", "status_after", "worklist", "reason")) + " |"
            for g in fed[:limit]]
        if len(fed) > limit:
            lines.append(f"_... {len(fed) - limit} more fed gap(s)._")
        lines.append("")
    if not_fed:
        by_reason = gf.get("not_fed_by_reason") or {}
        lines.append("**Not fed (reason x count):** " + ", ".join(
            f"{_cell(reason)} x{count}" for reason, count in sorted(by_reason.items())))
        lines.append("")
        lines += ["| Identity | Endpoint | Check | Status | Reason |", "|---|---|---|---|---|"]
        lines += ["| " + " | ".join(_cell(g.get(k)) for k in (
            "identity", "endpoint", "check", "status", "reason")) + " |" for g in not_fed[:limit]]
        if len(not_fed) > limit:
            lines.append(f"_... {len(not_fed) - limit} more gap(s) not fed._")
        lines.append("")
    return lines
