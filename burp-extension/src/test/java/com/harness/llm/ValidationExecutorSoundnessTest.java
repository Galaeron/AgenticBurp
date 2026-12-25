package com.harness.llm;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import com.harness.llm.FakeMontoya.Reply;
import com.harness.llm.FakeMontoya.Run;
import com.harness.llm.logic.XssPayloads;
import com.harness.llm.logic.FileUploadProbe;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.regex.Pattern;

import static com.harness.llm.FakeMontoya.csrfChangeShown;
import static com.harness.llm.FakeMontoya.csrfObs;
import static com.harness.llm.FakeMontoya.execute;
import static com.harness.llm.FakeMontoya.maChange;
import static com.harness.llm.FakeMontoya.headerOf;
import static com.harness.llm.FakeMontoya.headers;
import static com.harness.llm.FakeMontoya.jwtObservation;
import static com.harness.llm.FakeMontoya.paramOf;
import static com.harness.llm.FakeMontoya.request;
import static com.harness.llm.FakeMontoya.xssProbe;
import static com.harness.llm.FakeMontoya.xssRawReflected;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Burp executor soundness cases, driven through
 * the public ValidationExecutor.execute() path: capability dispatch, the
 * fingerprint check, the executor's probes, its Logic class and the
 * submission it sends. Each finding has the reviewer's reproduction, the
 * reviewer's control and a positive control showing the check can still
 * confirm a real case.
 */
final class ValidationExecutorSoundnessTest {
    private static final String SAME = "same response content";
    private MontoyaObjectFactory previousFactory;

    @BeforeEach void installFactory() { previousFactory = FakeMontoya.installParameterFactory(); }
    @AfterEach void restoreFactory() { ObjectFactoryLocator.FACTORY = previousFactory; }

    private static Function<HttpRequest, Reply> always(int status, String body) {
        return r -> Reply.of(status, body);
    }

    // --------------------------------------------------------------
    private static final String MULTIPART_BODY = "--boundary\r\nContent-Disposition: form-data; name=\"file\"; "
            + "filename=\"sample.txt\"\r\nContent-Type: text/plain\r\n\r\noriginal\r\n--boundary--\r\n";

    @Test
    @DisplayName("R24: upload fetch-back is a GET with no upload body or upload headers; both legs still run")
    void uploadFetchBackUsesGet() throws Exception {
        HttpRequest upload = request("POST", "/upload", MULTIPART_BODY,
                headers("Content-Type", "multipart/form-data; boundary=boundary", "Cookie", "session=synthetic"));
        Run run = execute("file_upload_validation", upload, Reply.of(200, "{\"ok\":true}"), r -> {
            if (r.method().equals("POST") && r.path().equals("/upload")) return Reply.of(200, "{\"url\":\"/uploads/item.txt\"}");
            if (r.method().equals("GET") && r.path().equals("/uploads/item.txt")) return Reply.of(200, FileUploadProbe.EICAR_STRING);
            return Reply.of(405, "method not allowed");
        });
        assertEquals(2, run.sent().size(), "upload and fetch-back both exercised; sent " + describe(run));
        HttpRequest uploadLeg = run.sent().get(0);
        HttpRequest fetchBack = run.sent().get(1);
        assertEquals("POST /upload", uploadLeg.method() + " " + uploadLeg.path());
        assertTrue(uploadLeg.bodyToString().contains(FileUploadProbe.EICAR_STRING), "upload leg carries the test file");
        assertEquals("GET /uploads/item.txt", fetchBack.method() + " " + fetchBack.path(), "fetch-back; sent " + describe(run));
        assertEquals("", fetchBack.bodyToString(), "fetch-back carries no upload body");
        assertNull(headerOf(fetchBack, "Content-Type"), "fetch-back carries no multipart Content-Type");
        assertNull(headerOf(fetchBack, "Content-Length"), "fetch-back carries no upload Content-Length");
        assertEquals("session=synthetic", headerOf(fetchBack, "Cookie"), "fetch-back keeps the session");
        assertNull(run.submission(), "no Java verdict is submitted (a retrievable test file used to be posted as confirmed)");
        var o = run.observation().file_upload;
        assertTrue(o.multipart && o.file_part_found && o.fetch_sent && o.fetch_has_marker, describe(run));
        assertEquals("POST", o.method);
        assertEquals(200, o.upload_status);
        assertEquals("/uploads/item.txt", o.fetch_url);
        assertEquals(200, o.fetch_status);
    }

    @Test
    @DisplayName("Item 12: a non-multipart request posts its shape and sends nothing")
    void uploadArmPostsANonMultipartRequestUnsent() throws Exception {
        Run run = execute("file_upload_validation", request("POST", "/upload", "{\"a\":1}",
                headers("Content-Type", "application/json")), Reply.of(200, "{}"), always(200, "{}"));
        assertNull(run.submission(), describe(run));
        assertEquals(0, run.sent().size(), describe(run));
        var o = run.observation().file_upload;
        assertFalse(o.multipart);
        assertEquals(-1, o.upload_status);
    }

    // --------------------------------------------------------------
    @Test
    @DisplayName("R25: a bearer-only request is not confirmed as cookie CSRF")
    void csrfBearerOnlyIsNotConfirmed() throws Exception {
        Run run = execute("csrf_validation",
                request("POST", "/change", "", headers("X-CSRF-Token", "test", "Authorization", "Bearer synthetic")),
                Reply.of(200, SAME), always(200, SAME));
        assertNull(run.submission(), "no Java verdict is submitted");
        assertFalse(csrfObs(run).cookie_auth_present, "bearer-only: " + describe(run));
        // No ambient cookie means no cookie-CSRF premise: send no forged probe at all.
        assertEquals(0, run.sent().size(), "no state-changing probe without a session cookie; sent " + describe(run));
    }

    @Test
    @DisplayName("R25: HTTP 403 before and after token removal is not a successful CSRF")
    void csrfUnchangedForbiddenIsNotConfirmed() throws Exception {
        Run run = execute("csrf_validation",
                request("POST", "/change", "", headers("X-CSRF-Token", "test", "Cookie", "session=synthetic")),
                Reply.of(403, SAME), always(403, SAME));
        assertEquals(403, csrfObs(run).original_status);
        assertEquals(-1, csrfObs(run).forged_status, "403 captured: nothing performed to reproduce; sent " + describe(run));
    }

    @Test
    @DisplayName("R25 control: a GET stays unconfirmed")
    void csrfGetNegativeControl() throws Exception {
        Run run = execute("csrf_validation", request("GET", "/read", "", headers("X-CSRF-Token", "test")),
                Reply.of(200, SAME), always(200, SAME));
        assertEquals("GET", csrfObs(run).method);
        assertFalse(csrfChangeShown(run));
    }

    /**
     * Cookie-gated action that ignores its CSRF token: no Cookie is refused;
     * a Cookie alone stores display_name, which GET /profile shows. A constant
     * 200 {"changed":true} proves no state change, so the positive controls
     * read the stored value back.
     */
    private static Function<HttpRequest, Reply> cookieGatedTokenIgnored() {
        AtomicReference<String> name = new AtomicReference<>("Alice");
        return r -> {
            if (headerOf(r, "Cookie") == null) return Reply.of(403, "login required");
            if (r.method().equals("GET")) return Reply.of(200, "<p>Name: " + name.get() + "</p>");
            String submitted = paramOf(r, "display_name");
            if (submitted != null) name.set(submitted);
            return Reply.of(200, "{\"changed\":true}");
        };
    }

    private static HttpRequest firstPost(Run run) {
        return run.sent().stream().filter(r -> r.method().equals("POST")).findFirst().orElseThrow();
    }

    @Test
    @DisplayName("R25 positive control: token dropped, ambient cookie alone performs the action, anonymous refused")
    void csrfCookieOnlySuccessIsConfirmed() throws Exception {
        Run run = execute("csrf_validation",
                request("POST", "/change", "email=a@b.example", headers("X-CSRF-Token", "test",
                        "Cookie", "session=synthetic", "Authorization", "Bearer synthetic",
                        "Referer", FakeMontoya.ORIGIN + "/profile"), Map.of("display_name", "Alice")),
                Reply.of(200, "{\"changed\":true}"), cookieGatedTokenIgnored());
        assertTrue(csrfChangeShown(run), describe(run));
        HttpRequest forged = firstPost(run);
        assertNull(headerOf(forged, "X-CSRF-Token"), "forged request drops the token");
        assertNull(headerOf(forged, "Authorization"), "forged request drops the non-ambient credential");
        assertEquals("session=synthetic", headerOf(forged, "Cookie"), "forged request keeps the ambient cookie");
    }

    @Test
    @DisplayName("R25: an action that also succeeds with no cookie at all is not cookie CSRF")
    void csrfPublicActionIsNotConfirmed() throws Exception {
        Run run = execute("csrf_validation",
                request("POST", "/change", "", headers("X-CSRF-Token", "test", "Cookie", "session=synthetic")),
                Reply.of(200, SAME), always(200, SAME));
        assertEquals(200, csrfObs(run).anonymous_status, "public action: " + describe(run));
        assertFalse(csrfChangeShown(run));
    }

    @Test
    @DisplayName("R25 positive control, form-token path: invalidated token, ambient cookie, anonymous refused")
    void csrfParameterTokenPathIsConfirmed() throws Exception {
        Run run = execute("csrf_validation",
                request("POST", "/change", "", headers("Cookie", "session=synthetic",
                        "Referer", FakeMontoya.ORIGIN + "/profile"), Map.of("csrf_token", "real", "display_name", "Alice")),
                Reply.of(200, "{\"changed\":true}"), cookieGatedTokenIgnored());
        assertTrue(csrfChangeShown(run), describe(run));
        assertNotEquals("real", paramOf(firstPost(run), "csrf_token"), "forged request does not carry the real token");
    }

    // --------------------------------------------------------------
    private static final String JWT = "eyJhbGciOiJIUzI1NiJ9.e30.c2ln";

    @Test
    @DisplayName("R26: a public constant response does not establish a JWT signature bypass")
    void jwtPublicConstantResponseIsNotConfirmed() throws Exception {
        Run run = execute("jwt_validation",
                request("GET", "/public", "", headers("Authorization", "Bearer " + JWT)),
                Reply.of(200, SAME), always(200, SAME));
        // Verdict (rejected: not token-gated) is the harness's: test_plane_observations JWT_SCENARIOS "public".
        var o = jwtObservation(run);
        assertEquals(200, o.alg_none.status_code);
        assertEquals(200, o.no_token.status_code, "the no-token control was sent and answered");
    }

    @Test
    @DisplayName("R26 positive control: a token-gated resource accepting a forged token is confirmed")
    void jwtTokenGatedForgeryIsConfirmed() throws Exception {
        Run run = execute("jwt_validation",
                request("GET", "/account", "", headers("Authorization", "Bearer " + JWT)),
                Reply.of(200, "{\"account\":\"synthetic\"}"),
                r -> headerOf(r, "Authorization") == null ? Reply.of(401, "unauthorized") : Reply.of(200, "{\"account\":\"synthetic\"}"));
        // Verdict (confirmed) is the harness's: JWT_SCENARIOS "token gated".
        var o = jwtObservation(run);
        assertEquals(200, o.alg_none.status_code);
        assertEquals(401, o.no_token.status_code);
        assertEquals(o.original_body_length, o.alg_none.body_length);
        assertTrue(run.sent().stream().anyMatch(r -> headerOf(r, "Authorization") == null),
                "an unauthenticated control was sent");
    }

    @Test
    @DisplayName("R26: a forged token that is refused stays unconfirmed")
    void jwtRefusedForgeryIsNotConfirmed() throws Exception {
        Run run = execute("jwt_validation",
                request("GET", "/account", "", headers("Authorization", "Bearer " + JWT)),
                Reply.of(200, "{\"account\":\"synthetic\"}"),
                r -> JWT.equals(String.valueOf(headerOf(r, "Authorization")).replace("Bearer ", ""))
                        ? Reply.of(200, "{\"account\":\"synthetic\"}") : Reply.of(401, "unauthorized"));
        // Verdict (rejected) is the harness's: JWT_SCENARIOS "verified".
        var o = jwtObservation(run);
        assertEquals(401, o.alg_none.status_code);
        assertEquals(401, o.garbled.status_code);
        assertNull(o.no_token, "no forged token got a 2xx, so no control");
        assertEquals(200, o.token_alone_status, "the token alone is the captured request");
    }

    // --------------------------------------------------------------
    private static final String REJECTED_ROLE = "{\"error\":\"Unknown field. Request rejected.\",\"rejected\":{\"role\":\"admin\"}}";
    private static final Pattern ROLE_ADMIN = Pattern.compile("\"role\"\\s*:\\s*\"admin\"");

    @Test
    @DisplayName("R27: HTTP 400 rejecting role=admin is not confirmed as mass assignment")
    void massAssignmentRejectedFieldIsNotConfirmed() throws Exception {
        Run run = execute("api_security_validation",
                request("POST", "/profile", "{\"name\":\"sample\"}", headers("Content-Type", "application/json")),
                Reply.of(400, SAME), always(400, REJECTED_ROLE));
        assertFalse(maChange(run), "rejected field: " + describe(run));
    }

    @Test
    @DisplayName("R27 control: a response without the injected field stays negative")
    void massAssignmentNoFieldResponseIsNegative() throws Exception {
        Run run = execute("api_security_validation",
                request("POST", "/profile", "{\"name\":\"sample\"}", headers("Content-Type", "application/json")),
                Reply.of(200, SAME), always(200, SAME));
        assertFalse(maChange(run), describe(run));
    }

    @Test
    @DisplayName("R27: a 200 that echoes role=admin without persisting it is not confirmed")
    void massAssignmentEchoWithoutPersistenceIsNotConfirmed() throws Exception {
        Run run = execute("api_security_validation",
                request("PATCH", "/profile", "{\"name\":\"sample\"}", headers("Content-Type", "application/json")),
                Reply.of(200, "{\"name\":\"sample\"}"),
                r -> r.method().equals("GET") ? Reply.of(200, "{\"name\":\"sample\",\"role\":\"user\"}")
                        : Reply.of(200, r.bodyToString()));
        assertFalse(maChange(run), "echo only: " + describe(run));
    }

    @Test
    @DisplayName("R27 positive control: a successful write that persists role=admin is confirmed")
    void massAssignmentPersistedChangeIsConfirmed() throws Exception {
        AtomicReference<String> role = new AtomicReference<>("user");
        Run run = execute("api_security_validation",
                request("PATCH", "/profile", "{\"name\":\"sample\"}", headers("Content-Type", "application/json", "Cookie", "session=synthetic")),
                Reply.of(200, "{\"name\":\"sample\"}"),
                r -> {
                    if (r.method().equals("PATCH") && ROLE_ADMIN.matcher(r.bodyToString()).find()) role.set("admin");
                    return Reply.of(200, "{\"name\":\"sample\",\"role\":\"" + role.get() + "\"}");
                });
        assertTrue(maChange(run), describe(run));
        for (HttpRequest r : run.sent()) {
            if (!r.method().equals("GET")) continue;
            assertEquals("/profile", r.path());
            assertEquals("", r.bodyToString(), "read-back carries no body");
            assertNull(headerOf(r, "Content-Type"), "read-back carries no write Content-Type");
            assertEquals("session=synthetic", headerOf(r, "Cookie"), "read-back keeps the session");
        }
    }

    // --------------------------------------------------------------
    private static Function<HttpRequest, Reply> echoQuery(String before, String after) {
        return r -> Reply.of(200, "<html><body>" + before + paramOf(r, "q") + after + "</body></html>");
    }

    /** Every template was sent once to q, answered, and none of the canaries came back. */
    private static void assertNoReflection(Run run) {
        assertEquals(XssPayloads.TEMPLATES.size(), run.observation().xss.probes.size(), "every template was sent");
        for (String t : XssPayloads.TEMPLATES) {
            var probe = xssProbe(run, t);
            assertTrue(probe.response_received, t);
            assertFalse(probe.canary_in_body, t);
            assertEquals("", probe.body, "no body is posted without its canary");
        }
    }

    @Test
    @DisplayName("R28: an ordinary script without the injected canary is not XSS")
    void xssOrdinaryScriptIsNotConfirmed() throws Exception {
        String page = "<script>console.log('ordinary application script');</script>";
        Run run = execute("reflection_context_validation",
                request("GET", "/search", "", Map.of(), Map.of("q", "ordinary")), Reply.of(200, page), always(200, page));
        // Verdict (rejected) is the harness's: test_plane_observations XSS_SCENARIOS "ordinary script".
        assertNoReflection(run);
    }

    @Test
    @DisplayName("R28 control: a plain page without any reflection stays unconfirmed")
    void xssPlainPageControl() throws Exception {
        Run run = execute("reflection_context_validation",
                request("GET", "/search", "", Map.of(), Map.of("q", "ordinary")), Reply.of(403, SAME), always(403, SAME));
        // Verdict (rejected) is the harness's: XSS_SCENARIOS "plain page".
        assertNoReflection(run);
    }

    @Test
    @DisplayName("R28 positive control: the unique payload reflected raw into HTML is confirmed")
    void xssRawHtmlReflectionIsConfirmed() throws Exception {
        Run run = execute("reflection_context_validation",
                request("GET", "/search", "", Map.of(), Map.of("q", "ordinary")),
                Reply.of(200, "<html></html>"), echoQuery("<p>Results for ", "</p>"));
        // Verdict (confirmed) is the harness's: XSS_SCENARIOS "raw in html text".
        var probe = xssProbe(run, XssPayloads.TEMPLATES.get(0));
        assertEquals("q", probe.parameter);
        assertTrue(probe.canary.startsWith("LLMHARNESS_"), probe.canary);
        assertTrue(xssRawReflected(probe), probe.body);
        assertTrue(probe.body.startsWith("<html><body><p>Results for \"><script>LLMHARNESS_"), probe.body);
    }

    @Test
    @DisplayName("R28: the payload reflected raw inside a textarea is not in an executable context")
    void xssTextareaReflectionIsNotConfirmed() throws Exception {
        Run run = execute("reflection_context_validation",
                request("GET", "/search", "", Map.of(), Map.of("q", "ordinary")),
                Reply.of(200, "<html></html>"), echoQuery("<textarea>", "</textarea>"));
        // Verdict (supported: echoed, not executable) is the harness's: XSS_SCENARIOS "raw in textarea".
        var probe = xssProbe(run, XssPayloads.TEMPLATES.get(0));
        assertTrue(xssRawReflected(probe), probe.body);
        assertTrue(probe.body.contains("<textarea>\"><script>"), probe.body);
    }

    // --------------------------------------------------------------
    @Test
    @DisplayName("R29: takeover is passive: the captured answer is posted, nothing is sent")
    void takeoverPostsTheCapturedAnswerAndSendsNothing() throws Exception {
        Run run = execute("subdomain_takeover_detection", request("GET", "/projects/missing", "", Map.of()),
                Reply.of(404, "Project not found"), always(404, "Project not found"));
        // Verdict (a lead, never confirmed) is the harness's: judge_takeover, pinned in test_plane_arms.
        var o = run.observation().subdomain_takeover;
        assertEquals(404, o.response_status);
        assertEquals("Project not found", o.response_body);
        assertFalse(o.host.isEmpty());
        assertEquals(0, run.sent().size(), "passive check sends nothing");
    }

    // --------------------------------------------------------------
    // The verdict moved to the harness: oauth_validator's rule, pinned in
    // harness/test_plane_arms.py (a same-origin error redirect naming the URI is not one).
    @Test
    @DisplayName("Item 12: the OAuth arm posts the tampered redirect_uri probe and its Location, judges nothing")
    void oauthArmPostsTheProbe() throws Exception {
        HttpRequest authorize = request("GET", "/authorize", "", Map.of(),
                Map.of("redirect_uri", "https://client.example/callback/", "state", "synthetic"));
        Run run = execute("oauth_flow_validation", authorize, Reply.of(200, "<html>synthetic</html>"),
                r -> new Reply(302, "", Map.of("Location", "https://client.example/callback/oauth-validator-probe?code=x")));
        assertNull(run.submission(), "no Java verdict is submitted (an attacker-host redirect used to be posted as confirmed)");
        assertEquals(1, run.sent().size(), describe(run));
        assertEquals("https://client.example/callback/oauth-validator-probe", paramOf(run.sent().get(0), "redirect_uri"));
        var o = run.observation().oauth;
        assertEquals("redirect_uri", o.redirect_parameter);
        assertEquals("https://client.example/callback/oauth-validator-probe", o.injected_redirect_uri);
        assertTrue(o.probe_sent && o.response_received, describe(run));
        assertEquals(302, o.status_code);
        assertEquals("https://client.example/callback/oauth-validator-probe?code=x", o.location);
    }

    @Test
    @DisplayName("Item 12: without a redirect parameter the OAuth arm sends nothing and still posts the URL")
    void oauthArmWithoutRedirectSendsNothing() throws Exception {
        Run run = execute("oauth_flow_validation", request("GET", "/authorize", "", Map.of(), Map.of("state", "s")),
                Reply.of(200, "ok"), always(200, "ok"));
        assertNull(run.submission(), describe(run));
        assertEquals(0, run.sent().size(), describe(run));
        assertFalse(run.observation().oauth.probe_sent);
        assertNull(run.observation().oauth.redirect_parameter);
    }

    // --------------------------------------------------------------
    // The framing verdict (header parsing included) is the harness's
    // (harness/validators/csp_validator.py judge_framing, tested in
    // harness/test_plane_observations.py). The arm posts the headers unchanged.
    private static Run csp(String policy) throws Exception {
        Map<String, String> h = headers("Content-Type", "text/html", "Content-Security-Policy", policy);
        return execute("csp_clickjacking_validation", request("GET", "/page", "", Map.of()), new Reply(200, "<html></html>", h),
                r -> { throw new AssertionError("passive check must not send"); });
    }

    @Test
    @DisplayName("R32 / item 12: the CSP arm posts the framing headers as observed and judges nothing")
    void cspArmPostsTheHeadersItObserved() throws Exception {
        Run run = csp("report-uri /frame-ancestors/report");
        assertNull(run.submission(), "no Java verdict is submitted");
        var o = run.observation().csp_clickjacking;
        assertEquals(Integer.valueOf(200), o.response_status);
        assertEquals("text/html", o.content_type);
        assertEquals("report-uri /frame-ancestors/report", o.content_security_policy);
        assertNull(o.x_frame_options);
        assertEquals("burp:csp_clickjacking_validation", run.observation().executor);
        assertEquals(FakeMontoya.NONCE, run.observation().dispatch_nonce);
        assertEquals(FakeMontoya.FAKE_VERDICT, run.status(), "the panel shows the harness's verdict");
    }

    @Test
    @DisplayName("Item 12: the info-disclosure arm posts the captured response and judges nothing")
    void infoDisclosureArmPostsTheResponse() throws Exception {
        String body = "Traceback (most recent call last):\n  File \"app.py\", line 1, in view";
        Run run = execute("info_disclosure_scan", request("GET", "/err", "", Map.of()),
                new Reply(500, body, headers("Content-Type", "text/plain")),
                r -> { throw new AssertionError("passive check must not send"); });
        assertNull(run.submission(), "no Java verdict is submitted");
        var o = run.observation().info_disclosure;
        assertEquals(Integer.valueOf(500), o.response_status);
        assertEquals(body, o.response_body);
        assertEquals("text/plain", o.response_headers.get("Content-Type"));
        assertEquals(FakeMontoya.FAKE_VERDICT, run.status());
    }

    @Test
    @DisplayName("Item 12: the crypto-transport arm posts the transport posture and judges nothing")
    void cryptoTransportArmPostsThePosture() throws Exception {
        Run run = execute("crypto_transport_validation",
                request("GET", "/account", "", headers("Cookie", "session=synthetic")),
                new Reply(200, "<html></html>", headers("Set-Cookie", "s=1; HttpOnly")),
                r -> { throw new AssertionError("passive check must not send"); });
        assertNull(run.submission(), "no Java verdict is submitted");
        var o = run.observation().crypto_transport;
        assertEquals("https", o.scheme);
        assertNull(o.strict_transport_security);
        assertEquals(java.util.List.of("s=1; HttpOnly"), o.set_cookies);
        assertTrue(o.request_carries_credentials);
    }

    @Test
    @DisplayName("Item 12: the cache-poisoning arm posts both reflections and the follow-up's cache headers")
    void cachePoisoningArmPostsWhatItObserved() throws Exception {
        // The header is sent only where the cache keys on the query; this one never stores its answer.
        java.util.Set<String> stored = new java.util.HashSet<>();
        Run run = execute("web_cache_poisoning_detection", request("GET", "/home", "", Map.of()),
                Reply.of(200, "<html></html>"),
                r -> headerOf(r, "X-Forwarded-Host") != null
                        ? Reply.of(200, "<a href=\"https://harness-cache-probe.example/\">")
                        : new Reply(200, "<html>clean</html>", stored.add(r.path())
                                ? headers("X-Cache", "MISS", "Age", "0") : headers("X-Cache", "HIT", "Age", "1")));
        assertNull(run.submission(), "no Java verdict is submitted");
        assertEquals(7, run.sent().size(), describe(run));
        assertEquals("", run.observation().web_cache_poisoning.not_run);
        var o = run.observation().web_cache_poisoning;
        assertEquals("harness-cache-probe.example", o.marker);
        assertTrue(o.probe_reflected);
        assertFalse(o.followup_reflected);
        assertEquals("MISS", o.followup_cache_status);
        assertEquals("0", o.followup_age);
        assertTrue(o.probe_received);
        assertTrue(o.followup_received);
    }

    @Test
    @DisplayName("Item 12: a cache-poisoning follow-up with no response is posted, not judged inconclusive in Java")
    void cachePoisoningArmPostsAnUnansweredFollowUp() throws Exception {
        Run run = execute("web_cache_poisoning_detection", request("GET", "/home", "", Map.of()),
                Reply.of(200, "<html></html>"),
                new Function<HttpRequest, Reply>() {
                    private String probed;
                    @Override public Reply apply(HttpRequest r) {
                        if (headerOf(r, "X-Forwarded-Host") != null) {
                            probed = r.path();
                            return Reply.of(200, "harness-cache-probe.example");
                        }
                        return r.path().equals(probed) ? null
                                : new Reply(200, "page", headers("Cache-Control", "private, no-store"));
                    }
                });
        assertNull(run.submission(), "no Java verdict (\"inconclusive\" used to be posted)");
        assertEquals(3, run.sent().size(), describe(run));
        var o = run.observation().web_cache_poisoning;
        assertTrue(o.probe_received);
        assertTrue(o.probe_reflected);
        assertFalse(o.followup_received);
        assertFalse(o.followup_reflected);
        assertNull(o.followup_cache_status);
    }

    /** A shared cache in front of a page whose script host follows X-Forwarded-Host. */
    private static Function<HttpRequest, Reply> sharedCache(Map<String, String> cache, boolean keyedOnQuery) {
        return r -> {
            String key = keyedOnQuery ? r.path() : r.path().split("\\?")[0];
            String held = cache.get(key);
            if (held != null) return new Reply(200, held, headers("X-Cache", "HIT"));
            String host = headerOf(r, "X-Forwarded-Host");
            cache.put(key, "<script src=//" + (host == null ? "site.test" : host) + "/a.js></script>");
            return new Reply(200, cache.get(key), headers("X-Cache", "MISS"));
        };
    }

    @Test
    @DisplayName("The cache-poisoning arm alters only a cache entry of its own, and still sees the header persist")
    void cachePoisoningArmTouchesOnlyItsOwnEntry() throws Exception {
        Map<String, String> cache = new java.util.HashMap<>();
        Run run = execute("web_cache_poisoning_detection", request("GET", "/home?lang=en", "", Map.of()),
                Reply.of(200, "<html></html>"), sharedCache(cache, true));
        var o = run.observation().web_cache_poisoning;
        assertTrue(o.probe_reflected);
        assertTrue(o.followup_reflected, "the poisoned entry is served without the header");
        assertEquals("HIT", o.followup_cache_status);
        assertEquals("", o.not_run);
        assertTrue(run.sent().stream().allMatch(r -> r.path().startsWith("/home?lang=en&cachebuster=")), describe(run));
        List<HttpRequest> altered = run.sent().stream().filter(r -> headerOf(r, "X-Forwarded-Host") != null).toList();
        assertEquals(1, altered.size());
        assertEquals(altered.get(0).path(), run.sent().get(run.sent().size() - 1).path(), "follow-up reads that entry");
        assertEquals(1, cache.values().stream().filter(v -> v.contains("harness-cache-probe.example")).count());
    }

    @Test
    @DisplayName("The cache-poisoning arm sends no header where our entry cannot be told from a visitor's")
    void cachePoisoningArmStopsWhenTheEntryIsShared() throws Exception {
        List<Function<HttpRequest, Reply>> sites = List.of(
                sharedCache(new java.util.HashMap<>(), false),
                r -> new Reply(200, "page", headers("Cache-Control", "public, max-age=60")),
                r -> new Reply(200, "page", headers("X-Served-By", "cache-1")),
                r -> null);
        for (var site : sites) {
            Run run = execute("web_cache_poisoning_detection", request("GET", "/home", "", Map.of()),
                    Reply.of(200, "<html></html>"), site);
            assertTrue(run.sent().stream().allMatch(r -> headerOf(r, "X-Forwarded-Host") == null), describe(run));
            var o = run.observation().web_cache_poisoning;
            assertFalse(o.not_run.isEmpty());
            assertFalse(o.probe_received);
        }
    }

    @Test
    @DisplayName("Item 12: the header-injection arm posts the probe's marker header and judges nothing")
    void headerInjectionArmPostsTheMarker() throws Exception {
        Run run = execute("header_injection_validation", request("GET", "/go", "", Map.of(), Map.of("url", "/home")),
                Reply.of(302, ""), r -> new Reply(302, "", headers("X-Harness-Crlf-Test", "injected-12345")));
        assertNull(run.submission(), "no Java verdict is submitted");
        assertEquals(1, run.sent().size(), describe(run));
        var o = run.observation().header_injection;
        assertEquals("url", o.parameter);
        assertFalse(o.baseline_has_marker);
        assertTrue(o.response_received);
        assertEquals("injected-12345", o.response_marker_value);
    }

    @Test
    @DisplayName("Item 12: the rate-limit arm posts every send of the burst and judges nothing")
    void rateLimitArmPostsEverySend() throws Exception {
        java.util.concurrent.atomic.AtomicInteger n = new java.util.concurrent.atomic.AtomicInteger();
        Run run = execute("bounded_rate_limit_probe", request("GET", "/api/me", "", Map.of()),
                Reply.of(200, "{}"), r -> n.incrementAndGet() < 4 ? Reply.of(200, "{}")
                        : new Reply(429, "Too many requests", headers("Retry-After", "30")));
        assertNull(run.submission(), "no Java verdict is submitted (a 429 used to be posted as supported 0.82)");
        assertEquals(5, run.sent().size(), describe(run));
        var o = run.observation().rate_limit;
        assertEquals(5, o.burst);
        assertEquals(5, o.sends.size());
        assertEquals(200, o.sends.get(0).status_code);
        assertFalse(o.sends.get(0).retry_after_present);
        assertEquals(429, o.sends.get(4).status_code);
        assertTrue(o.sends.get(4).retry_after_present);
        assertEquals("Too many requests", o.sends.get(4).body);
    }

    @Test
    @DisplayName("Item 12: the websocket arm posts the foreign-Origin handshake status and judges nothing")
    void websocketArmPostsTheHandshakeStatus() throws Exception {
        Run run = execute("websocket_cswsh_validation", request("GET", "/ws", "",
                        Map.of("Upgrade", "websocket", "Connection", "Upgrade", "Cookie", "sid=1")),
                Reply.of(101, ""), r -> Reply.of(101, ""));
        assertNull(run.submission(), "no Java verdict is submitted");
        assertEquals(1, run.sent().size(), describe(run));
        assertEquals("https://evil-harness-probe.example", headerOf(run.sent().get(0), "Origin"));
        var o = run.observation().websocket;
        assertTrue(o.is_websocket_upgrade);
        assertTrue(o.carries_credentials);
        assertEquals(101, o.status_code);

        Run plain = execute("websocket_cswsh_validation", request("GET", "/api", "", Map.of()),
                Reply.of(200, ""), r -> Reply.of(200, ""));
        assertEquals(0, plain.sent().size(), "not a handshake: nothing is sent");
        assertFalse(plain.observation().websocket.is_websocket_upgrade);
    }

    @Test
    @DisplayName("Item 12: the deserialization arm posts the cookie and both bodies, sends nothing, judges nothing")
    void deserializationArmPostsTheCapturedValues() throws Exception {
        Run run = execute("deserialization_format_confirmation", request("POST", "/cart", "a:1:{i:0;s:1:\"x\";}",
                        headers("Cookie", "session=rO0ABXNy; theme=dark")),
                Reply.of(200, "<input name=\"__VIEWSTATE\">"), always(200, "{}"));
        assertNull(run.submission(), "no Java verdict is submitted (a PHP body used to be posted as confirmed)");
        assertEquals(0, run.sent().size(), describe(run));
        var o = run.observation().deserialization;
        assertEquals("session=rO0ABXNy; theme=dark", o.cookie);
        assertEquals("a:1:{i:0;s:1:\"x\";}", o.request_body);
        assertEquals("<input name=\"__VIEWSTATE\">", o.response_body);
    }

    @Test
    @DisplayName("Item 12: the smuggling arm posts the framing probe's answer and judges nothing")
    void smugglingArmPostsTheProbeAnswer() throws Exception {
        Run run = execute("http_request_smuggling_detection", request("POST", "/api", "a=1",
                        headers("Content-Length", "3")), Reply.of(200, "ok"), always(400, "Bad chunk"));
        assertNull(run.submission(), "no Java verdict is submitted (a 400 used to be posted as rejected)");
        assertEquals(1, run.sent().size(), describe(run));
        assertEquals("chunked", headerOf(run.sent().get(0), "Transfer-Encoding"));
        var o = run.observation().smuggling;
        assertEquals(Integer.valueOf(200), o.original_status);
        assertTrue(o.response_received);
        assertEquals(400, o.status_code);
        assertEquals("Bad chunk", o.body);
    }

    @Test
    @DisplayName("Item 12: the SQLi arm posts the boolean pair and its reversed repeat, judges nothing")
    void sqliArmPostsTheBooleanPairTwice() throws Exception {
        Run run = execute("sql_injection_validation", request("GET", "/items", "", Map.of(), Map.of("id", "7")),
                Reply.of(200, "item 7"), r -> paramOf(r, "id").contains("'1'='1'") ? Reply.of(200, "many items here")
                        : Reply.of(200, "none"));
        assertNull(run.submission(), "no Java verdict is submitted (a single quote error used to be posted as confirmed)");
        assertEquals(4, run.sent().size(), describe(run));
        var o = run.observation().sql_injection;
        assertEquals("id", o.parameter);
        assertTrue(o.marker.startsWith("zq") && o.marker.length() == 10, o.marker);
        assertEquals("item 7", o.captured_response_body);
        String t = o.marker + "' OR '1'='1' -- ", f = o.marker + "' OR '1'='2' -- ";
        assertEquals(List.of(t, f, f, t), o.probes.stream().map(p -> p.payload).toList());
        assertEquals(List.of(15, 4, 4, 15), o.probes.stream().map(p -> p.length).toList());
        assertEquals(t, paramOf(run.sent().get(0), "id"));
    }

    @Test
    @DisplayName("Item 12: with no non-cookie parameter the SQLi arm sends nothing")
    void sqliArmWithoutParameterSendsNothing() throws Exception {
        Run run = execute("sql_injection_validation", request("GET", "/items", "", Map.of()),
                Reply.of(200, "x"), always(200, "x"));
        assertNull(run.submission(), describe(run));
        assertEquals(0, run.sent().size(), describe(run));
        assertNull(run.observation().sql_injection.parameter);
    }

    @Test
    @DisplayName("Item 12: with no redirect-shaped parameter the open-redirect and header-injection arms post, send nothing")
    void redirectShapedArmsWithoutParameterPostAnEmptyProbe() throws Exception {
        for (String capability : List.of("open_redirect_validation", "header_injection_validation")) {
            Run run = execute(capability, request("GET", "/page", "", Map.of(), Map.of("q", "x")),
                    Reply.of(200, "ok"), always(200, "ok"));
            assertNull(run.submission(), capability + ": no Java verdict (\"invalid\" used to be posted)");
            assertEquals(0, run.sent().size(), describe(run));
            String parameter = capability.startsWith("open") ? run.observation().open_redirect.parameter
                    : run.observation().header_injection.parameter;
            assertEquals("", parameter, capability);
        }
    }

    @Test
    @DisplayName("Item 12: with no parameter the nosql, ssti and command-injection arms post, send nothing")
    void parameterArmsWithoutParameterPostAnEmptyObservation() throws Exception {
        for (String capability : List.of("nosql_validation", "ssti_validation", "command_injection_validation")) {
            Run run = execute(capability, request("GET", "/page", "", Map.of()),
                    Reply.of(200, "ok"), always(200, "ok"));
            assertNull(run.submission(), capability + ": no Java verdict (\"invalid\" used to be posted)");
            assertEquals(0, run.sent().size(), describe(run));
            switch (capability) {
                case "nosql_validation" -> assertEquals("", run.observation().nosql.parameter);
                case "ssti_validation" -> assertTrue(run.observation().ssti.probes.isEmpty());
                default -> assertEquals("", run.observation().command_injection.parameter);
            }
        }
    }

    @Test
    @DisplayName("Item 12: the race arm posts every concurrent attempt and judges nothing")
    void raceArmPostsEveryAttempt() throws Exception {
        java.util.concurrent.atomic.AtomicInteger n = new java.util.concurrent.atomic.AtomicInteger();
        Run run = execute("race_condition_validation", request("POST", "/redeem", "{\"code\":\"SAVE10\"}",
                        headers("Content-Type", "application/json")),
                Reply.of(200, "{\"ok\":true}"), r -> n.incrementAndGet() <= 2 ? Reply.of(200, "{\"ok\":true}")
                        : Reply.of(409, "already redeemed"));
        assertNull(run.submission(), "no Java verdict is submitted (two 2xx of five used to be posted as confirmed)");
        assertEquals(5, run.sent().size(), describe(run));
        var o = run.observation().race;
        assertEquals("POST", o.method);
        assertEquals("{\"code\":\"SAVE10\"}", o.request_body);
        assertEquals(Integer.valueOf(200), o.original_status);
        assertEquals(5, o.attempts.size());
        assertEquals(2, o.attempts.stream().filter(a -> a.status_code == 200).count());
        assertEquals(3, o.attempts.stream().filter(a -> a.status_code == 409 && a.body.equals("already redeemed")).count());
    }

    @Test
    @DisplayName("Item 12: the CORS arm posts the foreign-Origin probe's CORS headers and judges nothing")
    void corsArmPostsTheAllowHeaders() throws Exception {
        Run run = execute("cors_misconfiguration_detection", request("GET", "/api/me", "", Map.of()),
                Reply.of(200, "{}"), r -> new Reply(200, "{}", headers(
                        "Access-Control-Allow-Origin", headerOf(r, "Origin"), "Access-Control-Allow-Credentials", "true")));
        assertNull(run.submission(), "no Java verdict is submitted");
        assertEquals(1, run.sent().size(), describe(run));
        var o = run.observation().cors;
        assertEquals("https://evil-harness-probe.example", o.probe_origin);
        assertTrue(o.response_received);
        assertEquals(Integer.valueOf(200), o.status_code);
        assertEquals("https://evil-harness-probe.example", o.access_control_allow_origin);
        assertEquals("true", o.access_control_allow_credentials);
    }

    @Test
    @DisplayName("Item 12: the open-redirect arm posts the probe's status and Location and judges nothing")
    void openRedirectArmPostsTheLocation() throws Exception {
        Run run = execute("open_redirect_validation", request("GET", "/go", "", Map.of(), Map.of("url", "/home")),
                Reply.of(302, ""), r -> new Reply(302, "", headers("Location", "https://harness-redirect-probe.example/proof")));
        assertNull(run.submission(), "no Java verdict is submitted");
        assertEquals(1, run.sent().size(), describe(run));
        var o = run.observation().open_redirect;
        assertEquals("url", o.parameter);
        assertEquals("https://harness-redirect-probe.example/proof", o.injected_url);
        assertTrue(o.response_received);
        assertEquals(Integer.valueOf(302), o.status_code);
        assertEquals("https://harness-redirect-probe.example/proof", o.location);
    }

    @Test
    @DisplayName("Item 12: the SSTI arm posts each nonce-wrapped probe and stops at the first clean evaluation")
    void sstiArmPostsItsProbes() throws Exception {
        // The fake engine evaluates only the {{...}} syntax, the first payload sent.
        Run run = execute("ssti_validation", request("GET", "/hello", "", Map.of(), Map.of("name", "bob")),
                Reply.of(200, "hi bob"), r -> {
                    String v = paramOf(r, "name");
                    if (v != null && v.contains("{{89*97}}")) {
                        String nonce = v.substring(0, 6);
                        return Reply.of(200, "hi " + nonce + "8633" + nonce);
                    }
                    return Reply.of(200, "hi " + v);
                });
        assertNull(run.submission(), "no Java verdict is submitted");
        var probes = run.observation().ssti.probes;
        assertEquals(1, probes.size(), describe(run));
        var p = probes.get(0);
        assertEquals("name", p.parameter);
        assertTrue(p.payload.matches("[0-9a-f]{6}\\{\\{89\\*97}}[0-9a-f]{6}"), p.payload);
        assertTrue(p.response_received);
        assertTrue(p.evaluated_in_response);
        assertFalse(p.payload_in_response);
    }

    @Test
    @DisplayName("Item 12: the workflow-replay arm posts the control and the negative-quantity tamper, judges nothing")
    void workflowReplayArmPostsControlAndTamper() throws Exception {
        Run run = execute("workflow_replay_compare",
                request("GET", "/basket/add", "", Map.of(), Map.of("item", "7", "quantity", "3")),
                Reply.of(200, "{}"),
                r -> "3".equals(paramOf(r, "quantity")) ? Reply.of(200, "{\"total\": 30}")
                        : Reply.of(200, "{\"total\": -3000}"));
        assertNull(run.submission(), "no Java verdict (WorkflowReplayLogic used to confirm on a 2xx)");
        assertEquals(2, run.sent().size(), describe(run));
        var o = run.observation().workflow_replay;
        assertEquals("quantity", o.parameter);
        assertEquals("3", o.original_value);
        assertEquals("-300", o.tampered_value);
        assertEquals(200, o.control_status);
        assertEquals(200, o.tamper_status);
        assertEquals("{\"total\": -3000}", o.tamper_body);
    }

    @Test
    @DisplayName("Item 12: with no positive quantity-shaped parameter the workflow-replay arm posts, sends nothing")
    void workflowReplayArmWithoutParameterSendsNothing() throws Exception {
        Run run = execute("workflow_replay_compare",
                request("GET", "/basket/add", "", Map.of(), Map.of("item", "7", "quantity", "0")),
                Reply.of(200, "{}"), always(200, "{}"));
        assertNull(run.submission(), "no Java verdict (\"inconclusive\" used to be posted)");
        assertEquals(0, run.sent().size(), describe(run));
        assertEquals("", run.observation().workflow_replay.parameter);
        assertEquals(-1, run.observation().workflow_replay.control_status);
    }

    @Test
    @DisplayName("Item 12: a reflecting-only SSTI target gets every probe, none evaluated")
    void sstiArmPostsEveryProbeOfAReflectingTarget() throws Exception {
        Run run = execute("ssti_validation", request("GET", "/hello", "", Map.of(), Map.of("name", "bob")),
                Reply.of(200, "hi bob"), r -> Reply.of(200, "hi " + paramOf(r, "name")));
        assertNull(run.submission(), "no Java verdict is submitted");
        var probes = run.observation().ssti.probes;
        assertEquals(6, probes.size(), describe(run));
        for (var p : probes) {
            assertFalse(p.evaluated_in_response, p.payload);
            assertTrue(p.payload_in_response, p.payload);
        }
    }

    @Test
    @DisplayName("Item 12: the NoSQL arm posts the operator probe's status and body and judges nothing")
    void nosqlArmPostsTheProbe() throws Exception {
        Run run = execute("nosql_validation", request("GET", "/login", "", Map.of(), Map.of("user", "bob")),
                Reply.of(401, "denied"), r -> Reply.of(500, "MongoError: unknown operator"));
        assertNull(run.submission(), "no Java verdict is submitted");
        assertEquals(1, run.sent().size(), describe(run));
        var o = run.observation().nosql;
        assertEquals("user", o.parameter);
        assertEquals("{\"$ne\":null}", o.payload);
        assertEquals(401, o.baseline_status);
        assertTrue(o.response_received);
        assertEquals(Integer.valueOf(500), o.status_code);
        assertEquals("MongoError: unknown operator", o.response_body);
    }

    @Test
    @DisplayName("Item 12: the command-injection arm posts a baseline and both timings of two payloads")
    void commandInjectionArmPostsTheTimings() throws Exception {
        Run run = execute("command_injection_validation",
                request("GET", "/ping", "", Map.of(), Map.of("host", "example.test")),
                Reply.of(200, "pong"), always(200, "pong"));
        assertNull(run.submission(), "no Java verdict is submitted");
        assertEquals(5, run.sent().size(), describe(run));
        var o = run.observation().command_injection;
        assertEquals("host", o.parameter);
        assertEquals(2, o.short_seconds);
        assertEquals(6, o.long_seconds);
        assertTrue(o.baseline_received);
        assertTrue(o.baseline_ms >= 0);
        assertEquals(2, o.probes.size());
        assertEquals("; sleep {N} ;", o.probes.get(0).template);
        assertTrue(o.probes.get(0).short_received);
        assertTrue(o.probes.get(1).long_received);
        assertEquals("; sleep 6 ;", paramOf(run.sent().get(2), "host"));
    }

    private static String describe(Run run) {
        return run.sent().stream().map(r -> r.method() + " " + r.path()).toList().toString();
    }
}
