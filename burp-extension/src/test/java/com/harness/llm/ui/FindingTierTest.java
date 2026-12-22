package com.harness.llm.ui;

import com.harness.llm.model.AnalysisModels.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.awt.Color;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Proof tiers in the Burp panel: unsafe-reproduced is its own label below confirmed with the
 * red unsafe styling and is never counted or shown as confirmed; an unknown tier is shown
 * verbatim and never as confirmed.
 */
public final class FindingTierTest {

    private static Finding finding(String maturity, boolean confirmed) {
        Finding f = new Finding();
        f.vulnerability_class = "idor";
        f.severity = "high";
        f.evidence_maturity = maturity;
        f.confirmed = confirmed;
        return f;
    }

    @Test
    @DisplayName("tier labels: confirmed, unsafe-reproduced below it, lead; unknown verbatim, never confirmed")
    void tierMapping() {
        assertEquals("CONFIRMED", FindingPresentation.tierLabel("confirmed"));
        String unsafe = FindingPresentation.tierLabel("unsafe-reproduced");
        assertTrue(unsafe.startsWith("UNSAFE-REPRODUCED (below confirmed"), unsafe);
        assertFalse(unsafe.contains("CONFIRMED"), "never reads as confirmed: " + unsafe);
        assertEquals("LEAD (not proven)", FindingPresentation.tierLabel("lead"));
        assertEquals("\"Proven-Live\" (unrecognised tier; not confirmed)", FindingPresentation.tierLabel("Proven-Live"));
        assertEquals("\"confirmed!\" (unrecognised tier; not confirmed)", FindingPresentation.tierLabel("confirmed\u0007!"));
        assertEquals("\"unsafe_reproduced\" (unrecognised tier; not confirmed)",
                FindingPresentation.tierLabel("unsafe_reproduced"));
        assertEquals("NO TIER (not confirmed)", FindingPresentation.tierLabel(null));
        assertEquals(List.of(0, 1, 2, 3), List.of(FindingPresentation.tierRank("confirmed"),
                FindingPresentation.tierRank("unsafe-reproduced"), FindingPresentation.tierRank("lead"),
                FindingPresentation.tierRank("whatever")));
        assertEquals(FindingPresentation.UNSAFE_RED, FindingPresentation.tierColor("unsafe-reproduced", Color.BLACK));
        assertEquals(Color.BLACK, FindingPresentation.tierColor("confirmed", Color.BLACK));
        assertEquals(Color.BLACK, FindingPresentation.tierColor("Unsafe-Reproduced", Color.BLACK));
    }

    @Test
    @DisplayName("an unsafe-reproduced finding is its own state, below confirmed, even with confirmed=true")
    void unsafeReproducedFinding() {
        for (boolean confirmed : new boolean[]{false, true}) {
            Finding f = finding("unsafe-reproduced", confirmed);
            assertFalse(FindingPresentation.isConfirmed(f));
            assertFalse(FindingPresentation.isUnverified(f));
            assertTrue(FindingPresentation.isUnsafeReproduced(f));
            assertTrue(FindingPresentation.stateLabel(f).startsWith("UNSAFE-REPRODUCED (below confirmed"),
                    FindingPresentation.stateLabel(f));
            assertTrue(FindingPresentation.evidenceLine(f).startsWith("Evidence maturity: unsafe-reproduced;"));
        }
        FindingPresentation.Tally t = FindingPresentation.tally(List.of(finding("unsafe-reproduced", true),
                finding("confirmed", true), finding("unverified", false)));
        assertEquals(1, t.confirmed());
        assertEquals(1, t.unsafeReproduced());
        assertEquals(1, t.unverified());
        assertEquals(0, t.other());
        assertTrue(t.headline(2).contains("**1 confirmed**, **1 unsafe-reproduced (below confirmed; not confirmed)**, "
                + "**1 unverified"), t.headline(2));
    }

    @Test
    @DisplayName("with no unsafe-reproduced finding the headline is unchanged")
    void headlineUnchangedWithoutUnsafe() {
        FindingPresentation.Tally t = FindingPresentation.tally(List.of(finding("confirmed", true),
                finding("unverified", false), finding("controlled_negative", false)));
        assertEquals("**3 findings** (0 critical, 3 high by impact severity) across 1 analyzed exchange(s): "
                + "**1 confirmed**, **1 unverified (manual verification)**, 1 reviewed-negative or rejected.", t.headline(1));
    }

    @Test
    @DisplayName("an unknown maturity shows verbatim, as unverified, never as confirmed")
    void unknownMaturityVerbatim() {
        Finding f = finding("proven_live", true);
        assertFalse(FindingPresentation.isConfirmed(f));
        assertFalse(FindingPresentation.isUnsafeReproduced(f));
        assertEquals("UNVERIFIED (unrecognised tier \"proven_live\"; manual verification)", FindingPresentation.stateLabel(f));
        Finding missing = finding(null, false);
        assertEquals("UNVERIFIED (confirmation not established; manual verification)",
                FindingPresentation.stateLabel(missing));
        Finding unbacked = finding("confirmed", false);
        assertEquals("UNVERIFIED (confirmation not established; manual verification)",
                FindingPresentation.stateLabel(unbacked), "a known state without the boolean is not 'unrecognised'");
    }
}
