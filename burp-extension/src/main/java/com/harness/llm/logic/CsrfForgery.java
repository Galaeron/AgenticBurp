package com.harness.llm.logic;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The forged request of csrf_validation: what a cross-site page can make a
 * victim's browser send. Montoya-free. The harness judges what the probe
 * observed (review item 12, harness/validators/csrf_validator.judge_csrf_probe).
 *
 * Scope, stated explicitly because it's easy to over-claim here: this
 * only evaluates classic, cookie-based session CSRF on state-changing
 * requests. A request authenticated purely by a Bearer token or a
 * custom API key isn't meaningfully exposed to cross-site request
 * forgery the same way -- browsers don't auto-attach those headers to
 * a cross-origin request the way they do cookies, so REJECTED there
 * means "not applicable", not "definitely safe" (a CORS misconfiguration
 * could still expose it a different way -- that's
 * cors_misconfiguration_detection's job, not this one's).
 */
public final class CsrfForgery {

    private static final Pattern SAFE_METHOD = Pattern.compile("^(GET|HEAD|OPTIONS)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern CSRF_TOKEN_NAME = Pattern.compile(
            "(?i)^(csrf[_-]?token|x[_-]?csrf[_-]?token|xsrf[_-]?token|x[_-]?xsrf[_-]?token|"
                    + "authenticity_token|csrfmiddlewaretoken|__requestverificationtoken|_csrf)$");

    /**
     * Request headers a cross-site page can make a victim's browser send:
     * those the browser sets itself, and the CORS-safelisted ones a form or a
     * no-cors fetch may carry. Any other header on a captured request was set
     * by the application's own script (a token header, Authorization, a
     * custom credential such as X-Auth-Token) and needs a preflight the
     * attacker's origin cannot pass.
     */
    private static final Set<String> CROSS_SITE_SENDABLE_HEADERS = Set.of(
            "host", "cookie", "content-type", "content-length", "content-language", "accept",
            "accept-language", "accept-encoding", "user-agent", "connection", "keep-alive", "origin",
            "referer", "cache-control", "pragma", "upgrade-insecure-requests", "dnt", "te", "priority");

    /**
     * The host of the foreign page a forged request is sent from: a reserved
     * name (RFC 6761: .invalid never resolves), so it is no real site's origin.
     */
    public static final String CROSS_SITE_PAGE_HOST = "csrf-probe.invalid";

    /** The enctypes a form can submit; a body of any other type is not a CORS simple request. */
    private static final Set<String> FORM_ENCTYPES = Set.of(
            "application/x-www-form-urlencoded", "multipart/form-data", "text/plain");

    /**
     * Fields the change marker is never appended to: credentials, contact
     * details and links the account depends on, and identifiers. Matched
     * anywhere in the name, so it errs towards not marking.
     */
    private static final Pattern UNMARKABLE_FIELD = Pattern.compile(
            "(?i)pass|pwd|secret|token|key|otp|pin|code|captcha|user|login|account|mail|phone|url|uri|link|redirect|"
                    + "return|next|callback|(^|[_-])id$|^id");
    private static final Pattern BOOLEAN_LIKE = Pattern.compile("(?i)true|false|on|off|yes|no");

    private CsrfForgery() {}

    public static boolean isSafeMethod(String method) {
        return method != null && SAFE_METHOD.matcher(method.trim()).matches();
    }

    public static boolean looksLikeCsrfTokenName(String name) {
        return name != null && CSRF_TOKEN_NAME.matcher(name.trim()).matches();
    }

    /** True for a 2xx status: the server performed the request. */
    public static boolean isSuccess(int status) {
        return status >= 200 && status < 300;
    }

    /** True if a cross-site page can make the victim's browser send this header (see the allowlist above). */
    public static boolean isCrossSiteSendableHeader(String name) {
        if (name == null) return false;
        String n = name.trim().toLowerCase(Locale.ROOT);
        return n.startsWith(":") || n.startsWith("sec-fetch-") || n.startsWith("sec-ch-") || n.equals("sec-gpc")
                || CROSS_SITE_SENDABLE_HEADERS.contains(n);
    }

    /**
     * The browser-set headers of the forged request (batch RV-Q item Q1). The
     * captured request carries the application's own Origin, Referer and
     * Sec-Fetch-Site; the browser sets those from the page that sends the
     * request, so a cross-site page cannot keep them, and a server that checks
     * them refuses the real attack. The forged request is modelled as a POST
     * form with rel="noreferrer" on a foreign page of the target's scheme --
     * a request a browser does send: Origin is that page's origin, Referer is
     * absent (so a Referer check that only applies when the header is present
     * does not stop it), and Fetch Metadata says cross-site navigation with no
     * user activation. Browsers send Fetch Metadata to an https target; to an
     * http one only where they did so on the captured request.
     *
     * @param targetUrl the captured request's URL (its scheme is the foreign page's)
     * @param capturedFetchMetadata true if the captured request carried a Sec-Fetch-* header
     * @return header name to value, in order; a null value means the header is removed
     */
    public static Map<String, String> crossSiteBrowserHeaders(String targetUrl, boolean capturedFetchMetadata) {
        boolean http = targetUrl != null && targetUrl.regionMatches(true, 0, "http://", 0, 7);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Origin", (http ? "http://" : "https://") + CROSS_SITE_PAGE_HOST);
        headers.put("Referer", null);
        boolean fetchMetadata = !http || capturedFetchMetadata;
        headers.put("Sec-Fetch-Site", fetchMetadata ? "cross-site" : null);
        headers.put("Sec-Fetch-Mode", fetchMetadata ? "navigate" : null);
        headers.put("Sec-Fetch-Dest", fetchMetadata ? "document" : null);
        headers.put("Sec-Fetch-User", null);
        return headers;
    }

    /**
     * Why a cross-site page cannot make the browser send this request without
     * a CORS preflight (batch RV-Q item Q2), or null if it can. A form sends
     * only GET and POST, with a form enctype; a fetch() with any other method
     * or Content-Type is not a CORS simple request, so the browser first asks
     * the target with an OPTIONS preflight and sends nothing unless the
     * target's CORS policy approves the foreign origin with credentials. A
     * header a page cannot set is never sent (see isCrossSiteSendableHeader),
     * so it is not a reason here.
     */
    public static String preflightReason(String method, String contentType) {
        String m = method == null ? "" : method.trim().toUpperCase(Locale.ROOT);
        if (isSafeMethod(m)) return null;
        if (!m.isEmpty() && !m.equals("POST")) {
            return "a form cannot send " + m + ", and a cross-site fetch() with it needs a CORS preflight";
        }
        String essence = contentTypeEssence(contentType);
        if (essence == null || FORM_ENCTYPES.contains(essence)) return null;
        return "a form cannot send Content-Type " + essence + ", and a cross-site fetch() with it needs a CORS preflight";
    }

    private static String contentTypeEssence(String contentType) {
        if (contentType == null) return null;
        int semi = contentType.indexOf(';');
        String essence = (semi < 0 ? contentType : contentType.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
        return essence.isEmpty() ? null : essence;
    }

    /**
     * True if the request needs a preflight only for its Content-Type, so the
     * same body can go as text/plain: a no-cors fetch() sends that cross-site
     * with the victim's cookies and no preflight, and a server that reads the
     * body whatever its declared type is exposed to it.
     */
    public static boolean canSendAsTextPlain(String method, String contentType) {
        return method != null && method.trim().equalsIgnoreCase("POST") && preflightReason(method, contentType) != null;
    }

    /**
     * The headers that make the forged request that no-cors fetch(): the body
     * as text/plain and, where Fetch Metadata is sent (see
     * {@link #crossSiteBrowserHeaders}), a no-cors request for no document.
     * Sent with referrer "" the fetch keeps the foreign Origin and no Referer.
     */
    public static Map<String, String> textPlainFetchHeaders(Map<String, String> crossSite) {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "text/plain;charset=UTF-8");
        if (crossSite != null && crossSite.get("Sec-Fetch-Mode") != null) {
            headers.put("Sec-Fetch-Mode", "no-cors");
            headers.put("Sec-Fetch-Dest", "empty");
        }
        return headers;
    }

    /**
     * True if the change marker may be appended to this submitted field: a
     * free-text-looking value (it has a letter and is not an e-mail address,
     * a link or a boolean) in a field whose name is not a credential, a
     * contact detail, a link or an identifier -- so the marked value is
     * likely to pass validation, and the probe never rewrites a password, an
     * address the account depends on or a redirect target.
     */
    public static boolean isMarkableField(String name, String value) {
        if (name == null || value == null || looksLikeCsrfTokenName(name)) return false;
        if (UNMARKABLE_FIELD.matcher(name).find()) return false;
        String v = value.trim();
        if (v.isEmpty() || v.length() > 200 || v.indexOf('@') >= 0 || v.contains("://")) return false;
        if (BOOLEAN_LIKE.matcher(v).matches()) return false;
        return v.chars().anyMatch(Character::isLetter);
    }

    /** A unique, letters-only marker, so it survives most text validation and needs no escaping. */
    public static String newChangeMarker(Random random) {
        StringBuilder marker = new StringBuilder("csrfmark");
        for (int i = 0; i < 10; i++) marker.append((char) ('a' + random.nextInt(26)));
        return marker.toString();
    }
}
