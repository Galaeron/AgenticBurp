package com.harness.llm.logic;

import java.util.List;

/**
 * The payloads reflection_context_validation (XSS) sends. Montoya-free.
 *
 * Each template is sent with a fresh unique canary in its {@code __C__} slot.
 * The harness decides whether a reflected payload executes where it landed
 * (harness/validators/reflection_context.py, the former XssPayloadLogic.classify,
 * which keys each template's breakout context by this exact text): this class
 * only builds the probes; the verdict is the harness's (review item 12).
 * Ordered weakest-signal-last: real breakout attempts first, the plain canary
 * (echo only, proves nothing about escaping) last.
 */
public final class XssPayloads {

    public static final String CANARY_SLOT = "__C__";

    public static final List<String> TEMPLATES = List.of(
            "\"><script>__C__</script>",  // tag breakout
            "'-__C__-'",                   // JS string breakout
            "\"onmouseover=\"__C__",      // event-handler injection, no new tag
            "__C__"                        // plain echo probe -- proves nothing about escaping, kept last
    );

    private XssPayloads() {}

    /** Substitutes the canary into a template. */
    public static String render(String template, String canary) { return template.replace(CANARY_SLOT, canary); }

    /** The first template not yet tried, or null when all were. */
    public static String nextTemplate(List<String> tried) {
        for (String t : TEMPLATES) if (!tried.contains(t)) return t;
        return null;
    }
}
