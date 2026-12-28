package com.harness.llm.logic;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

final class EngagementLimitsTest {
    @Test
    @DisplayName("an excluded path is refused exactly where harness/target_request_policy.py refuses it")
    void pathsMatchTheHarness() throws Exception {
        int cases = 0;
        try (var in = new BufferedReader(new InputStreamReader(
                getClass().getResourceAsStream("/excluded_path_cases.txt"), StandardCharsets.UTF_8))) {
            for (String line; (line = in.readLine()) != null; ) {
                if (line.isBlank() || line.startsWith("//")) continue;
                String[] part = line.split(" ");
                assertEquals(3, part.length, line);
                var limits = new EngagementLimits(null, null, List.of(part[1]));
                assertEquals(part[0].equals("denied"), limits.refusal("https://shop.example" + part[2]) != null, line);
                cases++;
            }
        }
        assertTrue(cases > 40, "cases read: " + cases);
    }

    @Test
    @DisplayName("the window closes on the clock, whatever else is set")
    void windowCloses() {
        AtomicLong now = new AtomicLong(1_000_000);
        var limits = new EngagementLimits(60L, null, List.of(), now::get);
        assertNull(limits.refusal("https://shop.example/"));
        now.addAndGet(59_999);
        assertNull(limits.refusal("https://shop.example/"));
        now.addAndGet(1);
        assertNotNull(limits.refusal("https://shop.example/"));
    }

    @Test
    @DisplayName("with excluded hosts set only the plan's host is sent to")
    void onlyThePlansHost() {
        var limits = new EngagementLimits(null, "shop.example", List.of());
        for (String ok : List.of("https://shop.example/", "http://SHOP.example:8080/a?b", "https://shop.example")) {
            assertNull(limits.refusal(ok), ok);
        }
        for (String no : List.of("https://pay.example/", "https://shop.example@pay.example/", "https://shop.example.pay.example/",
                "/a", "")) {
            assertNotNull(limits.refusal(no), no);
        }
        assertNotNull(limits.refusal(null));
        assertNull(new EngagementLimits(null, "::1", List.of()).refusal("http://[::1]:80/a"));
    }

    @Test
    @DisplayName("a rewrite header that names an excluded path is refused")
    void rewriteHeaders() {
        var limits = new EngagementLimits(null, null, List.of("/logout"));
        for (String value : List.of("/logout", "//logout", "logout", "/%6cogout", "/logout;x=1", "http://shop.test/logout",
                "HTTPS://shop.test/a/../logout?b", "/logout#a", "/a\\\\b")) {
            assertNotNull(limits.headerRefusal("X-Original-URL", value), value);
            assertNotNull(limits.headerRefusal("x_rewrite_url", value), value);
        }
        assertNull(limits.headerRefusal("X-Original-URL", "/logout-help"));
        assertNull(limits.headerRefusal("X-Original-URL", ""));
        assertNull(limits.headerRefusal("Referer", "/logout"));
        assertNull(EngagementLimits.NONE.headerRefusal("X-Original-URL", "/%zz"));
    }

    @Test
    @DisplayName("no limit refuses nothing, not even an address it cannot read")
    void noneRefusesNothing() {
        for (String url : List.of("https://shop.example/%zz", "x", "https://shop.example/logout")) {
            assertNull(EngagementLimits.NONE.refusal(url), url);
        }
    }
}
