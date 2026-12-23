package com.harness.llm.ui;

import com.google.gson.Gson;
import com.harness.llm.model.AnalysisModels.AnalysisResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** The analysis detail names the engagement its findings were stored under. */
class HarnessPanelEngagementTest {

    private static String lines(String json) {
        return HarnessPanel.engagementLines(new Gson().fromJson(json, AnalysisResponse.class));
    }

    @Test
    @DisplayName("a named engagement and its captured principal are shown as the server sent them")
    void named() {
        assertEquals("Engagement ID: acme-2026\nCaptured principal: p-1f2e\n",
                lines("{\"engagement_id\":\"acme-2026\",\"captured_principal_id\":\"p-1f2e\"}"));
    }

    @Test
    @DisplayName("no engagement and an older server read differently, and neither invents a principal")
    void missing() {
        assertEquals("Engagement ID: none (this site's shared findings)\n",
                lines("{\"engagement_id\":\"\",\"captured_principal_id\":\"\"}"));
        assertEquals("Engagement ID: not reported (older server)\n", lines("{}"));
    }
}
