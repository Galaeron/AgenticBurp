package com.harness.llm.logic;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;


import static com.harness.llm.logic.SsrfCallbackLogic.*;
import static org.junit.jupiter.api.Assertions.*;

public final class SsrfCallbackLogicTest {

    @Test
    @DisplayName("classic SSRF-shaped param names are recognized")
    void classicParamNamesRecognized() {
        for (String name : new String[]{"url", "URL", "redirect", "next", "return_to", "callback",
                "webhook", "target", "endpoint", "fetch", "proxy", "dest", "destination", "uri", "link"}) {
            assertTrue(isCallbackCandidateParam(name), name + " should be recognized as a callback candidate");
        }
    }

    @Test
    @DisplayName("profileImage is recognized -- the real Juice Shop ground truth this session found, "
            + "which PathScorer's existing narrower list missed")
    void profileImageIsRecognized() {
        assertTrue(isCallbackCandidateParam("profileImage"));
        assertTrue(isCallbackCandidateParam("avatarUrl"));
        assertTrue(isCallbackCandidateParam("photo_url"));
        assertTrue(isCallbackCandidateParam("picture"));
    }

    @Test
    @DisplayName("unrelated parameter names are not flagged")
    void unrelatedNamesNotFlagged() {
        for (String name : new String[]{"quantity", "id", "page", "sort", "email", "password"}) {
            assertFalse(isCallbackCandidateParam(name), name + " should NOT be a callback candidate");
        }
    }

    @Test
    @DisplayName("null/blank name does not match and does not throw")
    void nullOrBlankIsSafe() {
        assertFalse(isCallbackCandidateParam(null));
        assertFalse(isCallbackCandidateParam(""));
        assertFalse(isCallbackCandidateParam("   "));
    }
}
