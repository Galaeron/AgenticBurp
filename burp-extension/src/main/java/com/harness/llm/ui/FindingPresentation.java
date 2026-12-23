package com.harness.llm.ui;

import com.harness.llm.model.AnalysisModels.Finding;
import java.awt.Color;
import java.util.Collection;
import java.util.Set;

/**
 * Server-derived evidence and next action; raw confidence never establishes proof.
 *
 * <p>The single place the Burp panel decides how a finding's verification state reads,
 * so the list row, the detail view and the exported report cannot disagree. The three axes
 * stay separate: impact severity ({@code severity}/{@code impact_severity}), evidence maturity
 * and triage priority (server-derived), and the model's uncalibrated {@code confidence}.
 * A maturity string alone never presents a finding as confirmed: a {@code confirmed*} maturity
 * is honoured only when the harness-owned {@code confirmed} boolean agrees, and missing or
 * unknown values fail safe to {@code unverified}. Vocabulary mirrors
 * {@code harness/confirmation_gate.finding_triage} (checked by a Python parity test).
 *
 * <p>Proof tiers ({@code confirmation_gate.TIER_ORDER}): {@code confirmed}, then
 * {@code unsafe-reproduced} below it (a lead the harness reproduced by replay while unsafe
 * mode was on; never a confirmation), then {@code lead}. {@link #tierLabel} is the one
 * mapping; an unknown tier shows verbatim and never as confirmed.
 *
 * <p>UNBUILT: no JDK was available when this was written; source review only.
 */
public final class FindingPresentation {
    private FindingPresentation() {}
    public static final String TIER_CONFIRMED = "confirmed";
    public static final String TIER_UNSAFE_REPRODUCED = "unsafe-reproduced";
    public static final String TIER_LEAD = "lead";
    /** The red of the unsafe-mode marks (UnsafeModeControl's label). */
    public static final Color UNSAFE_RED = UnsafeModeControl.UNSAFE_RED;
    static final String UNSAFE_REPRODUCED_LABEL =
            "UNSAFE-REPRODUCED (below confirmed: reproduced by replay in unsafe mode; not a confirmation)";
    private static final int MAX_TIER_TEXT = 80;
    private static final Set<String> STATES = Set.of("confirmed", "confirmed_observation",
            "controlled_negative", "review_rejected", "unverified", "unverified_no_leg", TIER_UNSAFE_REPRODUCED);
    private static final Set<String> PRIORITIES = Set.of("review_confirmed", "review_negative", "manual_verification");

    /** Normalised, fail-safe maturity: unknown/missing -> unverified; confirmed* needs {@code confirmed}. */
    public static String maturity(Finding finding) {
        String maturity = finding.evidence_maturity == null ? "" : finding.evidence_maturity;
        if (!STATES.contains(maturity)) return "unverified";
        if (maturity.startsWith("confirmed") && !finding.confirmed) return "unverified";
        return maturity;
    }

    public static boolean isConfirmed(Finding finding) { return maturity(finding).startsWith("confirmed"); }

    public static boolean isUnverified(Finding finding) { return maturity(finding).startsWith("unverified"); }

    /** Reproduced in unsafe mode: its own tier, below confirmed, never counted as confirmed. */
    public static boolean isUnsafeReproduced(Finding finding) {
        return TIER_UNSAFE_REPRODUCED.equals(maturity(finding));
    }

    /**
     * The label of a proof tier or verdict as the harness sent it. {@code unsafe-reproduced} has
     * its own label below confirmed; an unknown value is shown verbatim (cleaned of control
     * characters) and marked not confirmed; a missing one reads as no tier.
     */
    public static String tierLabel(String tier) {
        if (tier == null || tier.isBlank()) return "NO TIER (not confirmed)";
        switch (tier) {
            case TIER_CONFIRMED: return "CONFIRMED";
            case TIER_UNSAFE_REPRODUCED: return UNSAFE_REPRODUCED_LABEL;
            case TIER_LEAD: return "LEAD (not proven)";
            default: return verbatim(tier) + " (unrecognised tier; not confirmed)";
        }
    }

    /** Whether a tier gets the red unsafe styling. */
    public static boolean isUnsafeTier(String tier) { return TIER_UNSAFE_REPRODUCED.equals(tier); }

    /** The foreground for a tier's label: unsafe red for unsafe-reproduced, else {@code normal}. */
    public static Color tierColor(String tier, Color normal) { return isUnsafeTier(tier) ? UNSAFE_RED : normal; }

    /** Report order of a tier (0 = first), as confirmation_gate.tier_rank: an unknown tier sorts last. */
    public static int tierRank(String tier) {
        if (TIER_CONFIRMED.equals(tier)) return 0;
        if (TIER_UNSAFE_REPRODUCED.equals(tier)) return 1;
        if (TIER_LEAD.equals(tier)) return 2;
        return 3;
    }

    private static String verbatim(String value) {
        StringBuilder out = new StringBuilder();
        value.codePoints().filter(c -> c >= 32 && c != 127).limit(MAX_TIER_TEXT).forEach(out::appendCodePoint);
        return "\"" + out.toString().trim() + "\"";
    }

    public static String priority(Finding finding) {
        String priority = finding.triage_priority == null ? "" : finding.triage_priority;
        if (!PRIORITIES.contains(priority) || isUnverified(finding)) return "manual_verification";
        return priority;
    }

    public static String evidenceLine(Finding finding) {
        String impact = finding.impact_severity == null ? finding.severity : finding.impact_severity;
        return "Evidence maturity: " + maturity(finding) + "; Triage priority: " + priority(finding)
                + "; Impact severity: " + impact;
    }

    /** Human-readable verification status; same words as the Markdown/SARIF surfaces. */
    public static String stateLabel(Finding finding) {
        if (finding.oracle_verified || "verified".equals(finding.verification_state)) return "ORACLE-VERIFIED";
        String raw = finding.evidence_maturity == null ? "" : finding.evidence_maturity;
        switch (maturity(finding)) {
            case "confirmed": return "CONFIRMED (leg fired, not oracle-verified)";
            case TIER_UNSAFE_REPRODUCED: return UNSAFE_REPRODUCED_LABEL;
            case "confirmed_observation": return "CONFIRMED OBSERVATION (passive check, not a live exploit)";
            case "controlled_negative": return "NOT CONFIRMED (controlled negative)";
            case "review_rejected": return "NOT CONFIRMED (review rejected or downgraded)";
            case "unverified_no_leg": return "UNVERIFIED (no confirmation leg; manual verification)";
            default:
                if (!raw.isBlank() && !STATES.contains(raw)) {
                    return "UNVERIFIED (unrecognised tier " + verbatim(raw) + "; manual verification)";
                }
                return "UNVERIFIED (confirmation not established; manual verification)";
        }
    }

    /**
     * The model's confidence as text. It is an uncalibrated model score, so it is never
     * shown as a probability or a likelihood word, and it always comes after {@link #stateLabel}.
     */
    public static String modelScore(double score) {
        return String.format(java.util.Locale.ROOT, "model score %.2f (uncalibrated, not a probability)", score);
    }

    /** Per-state counts for the export headline; impact counts are by severity, not by proof. */
    public record Tally(int total, int critical, int high, int confirmed, int unsafeReproduced, int unverified,
                        int other) {
        public String headline(int exchanges) {
            String unsafe = unsafeReproduced == 0 ? ""
                    : String.format("**%d unsafe-reproduced (below confirmed; not confirmed)**, ", unsafeReproduced);
            return String.format("**%d findings** (%d critical, %d high by impact severity) across %d analyzed exchange(s): "
                    + "**%d confirmed**, %s**%d unverified (manual verification)**, %d reviewed-negative or rejected.",
                    total, critical, high, exchanges, confirmed, unsafe, unverified, other);
        }
    }

    public static Tally tally(Collection<Finding> findings) {
        int total = 0, critical = 0, high = 0, confirmed = 0, unsafeReproduced = 0, unverified = 0, other = 0;
        for (Finding finding : findings) {
            total++;
            if ("critical".equals(finding.severity)) critical++;
            if ("high".equals(finding.severity)) high++;
            if (isConfirmed(finding)) confirmed++;
            else if (isUnsafeReproduced(finding)) unsafeReproduced++;
            else if (isUnverified(finding)) unverified++;
            else other++;
        }
        return new Tally(total, critical, high, confirmed, unsafeReproduced, unverified, other);
    }
}
