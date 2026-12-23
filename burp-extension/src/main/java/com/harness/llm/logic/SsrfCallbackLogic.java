package com.harness.llm.logic;

import java.util.regex.Pattern;

/**
 * Candidate parameters for {@code controlled_callback_probe} (category
 * {@code ssrf}). ValidationExecutor places a unique Burp Collaborator payload
 * in each candidate (active mode only) and posts the payloads and the
 * interactions Collaborator returned; the harness judges them (an
 * interaction counts only for its own payload id, inside its send window).
 *
 * Candidates: URL/callback-shaped names
 * (url|uri|link|redirect|next|return_to|callback|webhook|target|endpoint|
 * fetch|proxy|dest|destination) and any name containing
 * image/avatar/photo/picture (a profile-image-from-URL field such as
 * "profileImage" is a real SSRF sink).
 */
public final class SsrfCallbackLogic {

    private static final Pattern CANDIDATE_EXACT = Pattern.compile(
            "(?i)^(url|uri|link|redirect|next|return_to|callback|webhook|target|endpoint|fetch|proxy|dest|destination)$");
    private static final Pattern CANDIDATE_SUBSTRING = Pattern.compile("(?i)(image|avatar|photo|picture)");

    private SsrfCallbackLogic() {}

    public static boolean isCallbackCandidateParam(String name) {
        if (name == null || name.isBlank()) return false;
        return CANDIDATE_EXACT.matcher(name).matches() || CANDIDATE_SUBSTRING.matcher(name).find();
    }
}
