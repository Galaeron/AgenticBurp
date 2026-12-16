package com.harness.llm.logic;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Probe construction for jwt_validation: finds the token's carrier, forges
 * the alg:none and garbled-signature variants and picks the cookies a probe
 * may keep. No verdict: the harness judges the posted sends (item 12,
 * plane_observations._judge_jwt). Montoya-free --
 * base64url and a narrow regex substitution on the header segment only
 * (never touching the payload or attempting to forge a valid signature),
 * no JSON library needed for this narrow a task. Ties directly to the
 * alg:none finding worked through by hand earlier this project (see
 * testing/test-target/) -- this is that same check, now something the
 * harness can run deterministically instead of a human reasoning through
 * it.
 */
public final class JwtProbes {

    private static final Pattern ALG_FIELD = Pattern.compile("\"alg\"\\s*:\\s*\"[^\"]*\"");

    /**
     * Header names that carry a credential: the standard ones, the cookie
     * (the browser's ambient credential), and custom names such as
     * X-Auth-Token, X-Api-Key or X-Session-Id.
     */
    private static final Pattern CREDENTIAL_HEADER_NAME = Pattern.compile(
            "(?i)^(authorization|proxy-authorization|cookie)$|auth|token|api[-_]?key|session|secret|credential|jwt|bearer");
    private static final Pattern SCHEME_CREDENTIAL_VALUE = Pattern.compile("(?i)^\\s*(bearer|basic|digest|token)\\s+\\S");
    /** Session and login cookie names CREDENTIAL_HEADER_NAME misses: PHPSESSID, connect.sid, remember_me. */
    private static final Pattern SESSION_COOKIE_NAME = Pattern.compile("(?i)sess|sid$|remember|login|identity|refresh");

    private JwtProbes() {}

    /** True if `token` has the three dot-separated segments a JWT needs.
     * Doesn't verify anything about validity, just shape -- deliberately
     * permissive about the signature segment being empty, since that's
     * exactly what an alg:none forgery looks like. */
    public static boolean looksLikeJwt(String token) {
        if (token == null) return false;
        String[] parts = token.split("\\.", -1);
        return parts.length == 3 && !parts[0].isEmpty() && !parts[1].isEmpty();
    }

    private static String b64UrlDecode(String s) {
        return new String(Base64.getUrlDecoder().decode(pad(s)), StandardCharsets.UTF_8);
    }

    private static String b64UrlEncode(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String pad(String s) {
        int rem = s.length() % 4;
        return rem == 0 ? s : s + "=".repeat(4 - rem);
    }

    /**
     * Forges an alg:none token carrying the ORIGINAL, unmodified payload
     * -- this probes whether signature verification is enforced at all,
     * not whether claims can be tampered with; a server accepting this
     * is vulnerable either way, and leaving the payload untouched keeps
     * the probe from also being a (separate, not-yet-proven) privilege
     * escalation attempt. Returns null if the token isn't JWT-shaped or
     * the header segment doesn't decode as UTF-8/valid base64url.
     */
    public static String forgeAlgNone(String originalToken) {
        if (!looksLikeJwt(originalToken)) return null;
        String[] parts = originalToken.split("\\.", -1);
        try {
            String headerJson = b64UrlDecode(parts[0]);
            var matcher = ALG_FIELD.matcher(headerJson);
            String forgedHeaderJson = matcher.find() ? matcher.replaceFirst("\"alg\":\"none\"") : headerJson;
            String forgedHeader = b64UrlEncode(forgedHeaderJson);
            return forgedHeader + "." + parts[1] + ".";
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Forges a token with the same header/payload but a garbled
     * signature -- a second, independent probe of whether the signature
     * is checked at all (distinct from the alg:none-specific bypass
     * above; a server could reject alg:none but still fail to verify a
     * garbled-but-present signature under its normal algorithm).
     */
    public static String forgeGarbledSignature(String originalToken) {
        if (!looksLikeJwt(originalToken)) return null;
        String[] parts = originalToken.split("\\.", -1);
        return parts[0] + "." + parts[1] + ".AAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    }

    /** True for a 2xx status: the server served the request. */
    public static boolean isSuccess(int status) {
        return status >= 200 && status < 300;
    }

    /**
     * True if `token` is JWT-shaped and its header segment decodes to JSON
     * naming an "alg" -- stricter than {@link #looksLikeJwt}, for values
     * outside the Authorization header, where a dotted value such as a host
     * name or a version string must not be taken for a token.
     */
    public static boolean isDecodableJwt(String token) {
        if (!looksLikeJwt(token)) return false;
        try {
            String headerJson = b64UrlDecode(token.split("\\.", -1)[0]);
            return headerJson.trim().startsWith("{") && ALG_FIELD.matcher(headerJson).find();
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Where a request carries its JWT (code review 02 RV-J residual N2): a
     * header, whose value is {@code prefix + token}, or a cookie.
     */
    public record Carrier(boolean cookie, String name, String prefix, String token) {
        /** The header name a probe sends the token in. */
        public String headerName() { return cookie ? "Cookie" : name; }
        /** The header value carrying {@code token} in place of the original. */
        public String headerValue(String token) { return cookie ? name + "=" + token : prefix + token; }
        public String describe() { return (cookie ? "cookie " : "header ") + name; }
    }

    /**
     * Finds the JWT a request authenticates with: an Authorization Bearer
     * token first (JWT-shaped, as before), then another header whose value is
     * a decodable JWT or "Bearer " and one, then a cookie whose value is a
     * decodable JWT. Returns null if there is none.
     *
     * @param headers the request's headers, in order, as name/value pairs
     */
    public static Carrier findCarrier(List<Map.Entry<String, String>> headers) {
        for (Map.Entry<String, String> h : headers) {
            String value = h.getValue();
            if ("authorization".equalsIgnoreCase(h.getKey()) && value != null
                    && value.regionMatches(true, 0, "Bearer ", 0, 7)) {
                String token = value.substring(7).trim();
                if (looksLikeJwt(token)) return new Carrier(false, h.getKey(), "Bearer ", token);
            }
        }
        for (Map.Entry<String, String> h : headers) {
            String name = h.getKey();
            String value = h.getValue() == null ? "" : h.getValue().trim();
            if (name == null || "cookie".equalsIgnoreCase(name)) continue;
            if (isDecodableJwt(value)) return new Carrier(false, name, "", value);
            if (value.regionMatches(true, 0, "Bearer ", 0, 7) && isDecodableJwt(value.substring(7).trim())) {
                return new Carrier(false, name, "Bearer ", value.substring(7).trim());
            }
        }
        for (Map.Entry<String, String> h : headers) {
            if (!"cookie".equalsIgnoreCase(h.getKey()) || h.getValue() == null) continue;
            for (String pair : h.getValue().split(";")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String name = pair.substring(0, eq).trim();
                String value = pair.substring(eq + 1).trim();
                if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) value = value.substring(1, value.length() - 1);
                if (!name.isEmpty() && isDecodableJwt(value)) return new Carrier(true, name, "", value);
            }
        }
        return null;
    }

    /**
     * True if this header carries a credential, so the probes must not keep
     * it: a credential-named header, or a value that is a scheme credential
     * ("Bearer ...", "Basic ...") or a decodable JWT. The forged and the
     * no-token requests carry no credential but the token under test --
     * otherwise a session cookie or a second token header authenticates them
     * and the forged token is never what the server checked.
     */
    public static boolean isCredentialHeader(String name, String value) {
        if (name == null) return false;
        if (CREDENTIAL_HEADER_NAME.matcher(name.trim()).find()) return true;
        if (value == null) return false;
        return SCHEME_CREDENTIAL_VALUE.matcher(value).find() || isDecodableJwt(value.trim());
    }

    /**
     * The request's cookies that the probes may keep when the token alone is
     * refused (batch RV-Q item Q3): neither the carrier nor credential-like
     * by name or value (see {@link #isCredentialHeader}), nor a session or
     * login name such as PHPSESSID or connect.sid -- a tenant, a locale, a
     * theme. Returns them as a Cookie header value, or null if there are none.
     *
     * @param cookieHeader the request's Cookie header values joined with "; ", or null
     * @param carrier where the token under test is carried
     */
    public static String nonCredentialCookies(String cookieHeader, Carrier carrier) {
        if (cookieHeader == null) return null;
        List<String> kept = new ArrayList<>();
        for (String pair : cookieHeader.split(";")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) continue;
            String name = pair.substring(0, eq).trim();
            String value = pair.substring(eq + 1).trim();
            if (name.isEmpty() || (carrier != null && carrier.cookie() && carrier.name().equals(name))) continue;
            if (isCredentialHeader(name, value) || SESSION_COOKIE_NAME.matcher(name).find()) continue;
            kept.add(name + "=" + value);
        }
        return kept.isEmpty() ? null : String.join("; ", kept);
    }

    /** The Cookie header a probe sends: the kept cookies, and the token if the carrier is a cookie. */
    public static String cookieHeaderWith(String keptCookies, Carrier carrier, String token) {
        return carrier.cookie() ? keptCookies + "; " + carrier.headerValue(token) : keptCookies;
    }
}
