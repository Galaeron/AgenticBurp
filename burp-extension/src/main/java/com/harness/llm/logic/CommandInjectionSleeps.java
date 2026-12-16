package com.harness.llm.logic;

import java.util.List;

/**
 * The sleep payloads command_injection_validation sends. Montoya-free.
 *
 * Each payload is sent twice, asking for SHORT_SECONDS and LONG_SECONDS of
 * sleep. The harness compares the two response times with each other and
 * with a baseline (harness/validators/command_injection_validator.py,
 * judge_sleep_timing): ordinary jitter does not scale with a number baked
 * into the payload, so a delta that tracks the requested difference is
 * evidence the injected command ran. This class only builds the requests;
 * the verdict is the harness's (review item 12).
 */
public final class CommandInjectionSleeps {

    public record Payload(String osHint, String template) {
        /** Substitutes the requested sleep duration (seconds) into this payload's template. */
        public String render(int seconds) { return template.replace("{N}", String.valueOf(seconds)); }
    }

    public static final List<Payload> PAYLOADS = List.of(
            new Payload("Unix", "; sleep {N} ;"),
            new Payload("Unix", "| sleep {N}"),
            new Payload("Unix", "`sleep {N}`"),
            new Payload("Windows", "& timeout /t {N} & echo done"),
            new Payload("Windows", "| timeout /t {N}")
    );

    // Deliberately not 5 vs 10 or similar round numbers -- values that
    // could coincide with an unrelated server-side timeout setting.
    public static final int SHORT_SECONDS = 2;
    public static final int LONG_SECONDS = 6;

    private CommandInjectionSleeps() {}
}
