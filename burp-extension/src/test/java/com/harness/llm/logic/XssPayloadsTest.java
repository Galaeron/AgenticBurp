package com.harness.llm.logic;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.harness.llm.logic.XssPayloads.*;
import static org.junit.jupiter.api.Assertions.*;

/** Payload selection only: the verdict cases (the former XssPayloadLogicTest) are
 * harness/test_plane_observations.py ReflectionContextJudgeTests (review item 12). */
public final class XssPayloadsTest {

    @Test
    @DisplayName("nextTemplate cycles through untried templates, ends at null")
    void nextTemplateCyclesAndExhausts() {
        List<String> tried = new ArrayList<>();
        String t;
        while ((t = nextTemplate(tried)) != null) {
            assertFalse(tried.contains(t));
            tried.add(t);
            if (tried.size() > 10) fail("nextTemplate did not terminate");
        }
        assertEquals(TEMPLATES, tried);
    }

    @Test
    @DisplayName("every template carries the canary slot; the plain echo probe is last")
    void templatesRenderTheCanary() {
        for (String t : TEMPLATES) assertTrue(render(t, "ABC123").contains("ABC123"), t);
        assertEquals("\"><script>ABC123</script>", render(TEMPLATES.get(0), "ABC123"));
        assertEquals(CANARY_SLOT, TEMPLATES.get(TEMPLATES.size() - 1));
    }
}
