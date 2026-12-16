package com.harness.llm.logic;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.harness.llm.logic.CommandInjectionSleeps.*;
import static org.junit.jupiter.api.Assertions.*;

public final class CommandInjectionSleepsTest {

    @Test
    @DisplayName("render substitutes the duration into the template")
    void renderSubstitutesDuration() {
        Payload p = new Payload("Unix", "; sleep {N} ;");
        assertEquals("; sleep 6 ;", p.render(6));
    }

    @Test
    @DisplayName("all payload templates contain the {N} placeholder")
    void allPayloadsHavePlaceholder() {
        for (Payload p : PAYLOADS) {
            assertTrue(p.template().contains("{N}"), "missing placeholder in: " + p.template());
        }
    }

    @Test
    @DisplayName("the short sleep is shorter than the long one")
    void sleepsIncrease() {
        assertTrue(0 < SHORT_SECONDS && SHORT_SECONDS < LONG_SECONDS);
    }
}
