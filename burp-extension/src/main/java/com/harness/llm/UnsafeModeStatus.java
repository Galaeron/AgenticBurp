package com.harness.llm;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.util.ArrayList;
import java.util.List;

/**
 * The harness's unsafe-mode switch as GET /health/details reports it under
 * "unsafe_mode": {"enabled": false}, or {"enabled": true, "acknowledgement":
 * {target, operator, start, end}, "acknowledgement_valid": bool, "problems": [..]}.
 * Read-only here: only config.local.yaml on the harness turns the switch on.
 * Fails closed: a missing, malformed or non-boolean field reads as off/invalid.
 */
public final class UnsafeModeStatus {

    /** The reason shown while the switch is off (the web UI's wording). */
    public static final String OFF_REASON = "off: set unsafe_mode.enabled and engagement_terms in config.local.yaml";
    static final String UNKNOWN_REASON = "unsafe mode status unknown: test the connection to the harness";
    private static final int MAX_TEXT = 300;

    /** No status read yet (not connected, or an older harness without the field). */
    public static final UnsafeModeStatus UNKNOWN = new UnsafeModeStatus(false, false, null, null, null, null,
            List.of(), UNKNOWN_REASON);

    public final boolean enabled;
    public final boolean acknowledgementValid;
    public final String target;
    public final String operator;
    public final String start;
    public final String end;
    public final List<String> problems;
    private final String unavailableReason;

    private UnsafeModeStatus(boolean enabled, boolean acknowledgementValid, String target, String operator,
                             String start, String end, List<String> problems, String unavailableReason) {
        this.enabled = enabled;
        this.acknowledgementValid = acknowledgementValid;
        this.target = target;
        this.operator = operator;
        this.start = start;
        this.end = end;
        this.problems = List.copyOf(problems);
        this.unavailableReason = unavailableReason;
    }

    /** True only when the switch is on and the acknowledgement is valid. */
    public boolean available() {
        return enabled && acknowledgementValid && target != null && end != null;
    }

    /** Why the operator may not turn unsafe mode on, or null when available(). */
    public String reason() {
        return available() ? null : unavailableReason;
    }

    /** The "unsafe_mode" object of a /health/details reply (null or absent: UNKNOWN). */
    public static UnsafeModeStatus fromDetails(JsonObject details) {
        JsonElement el = details == null ? null : details.get("unsafe_mode");
        if (el == null || !el.isJsonObject()) return UNKNOWN;
        JsonObject o = el.getAsJsonObject();
        if (!bool(o, "enabled")) return new UnsafeModeStatus(false, false, null, null, null, null, List.of(), OFF_REASON);
        JsonObject ack = o.has("acknowledgement") && o.get("acknowledgement").isJsonObject()
                ? o.getAsJsonObject("acknowledgement") : new JsonObject();
        List<String> problems = new ArrayList<>();
        if (o.has("problems") && o.get("problems").isJsonArray()) {
            for (JsonElement p : o.getAsJsonArray("problems")) {
                String text = p.isJsonPrimitive() && p.getAsJsonPrimitive().isString() ? clean(p.getAsString()) : null;
                if (text != null) problems.add(text);
            }
        }
        boolean valid = bool(o, "acknowledgement_valid");
        String target = text(ack, "target");
        String end = text(ack, "end");
        String why = null;
        if (!valid || target == null || end == null) {
            why = "acknowledgement not valid: " + (problems.isEmpty()
                    ? "engagement_terms target, operator, start and end are required in config.local.yaml"
                    : String.join("; ", problems));
        }
        return new UnsafeModeStatus(true, valid, target, text(ack, "operator"), text(ack, "start"), end, problems, why);
    }

    private static boolean bool(JsonObject o, String field) {
        return o.has(field) && o.get(field).isJsonPrimitive() && o.get(field).getAsJsonPrimitive().isBoolean()
                && o.get(field).getAsBoolean();
    }

    private static String text(JsonObject o, String field) {
        JsonElement el = o.get(field);
        return el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isString() ? clean(el.getAsString()) : null;
    }

    /** Server text for display: control characters dropped, bounded length, blank as null. */
    static String clean(String value) {
        if (value == null) return null;
        StringBuilder out = new StringBuilder();
        value.codePoints().filter(c -> c >= 32 && c != 127).limit(MAX_TEXT).forEach(out::appendCodePoint);
        String text = out.toString().trim();
        return text.isEmpty() ? null : text;
    }
}
