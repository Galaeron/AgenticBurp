package com.harness.llm;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import com.harness.llm.model.AnalysisModels.AnalysisRequest;
import com.harness.llm.model.AnalysisModels.AnalysisResponse;
import com.harness.llm.model.AnalysisModels.EstimateRequest;
import com.harness.llm.model.AnalysisModels.EstimateResponse;
import com.harness.llm.model.AnalysisModels.PrioritizeRequest;
import com.harness.llm.model.AnalysisModels.PrioritizeResponse;
import com.harness.llm.model.AnalysisModels.EffortStatus;
import com.harness.llm.model.AnalysisModels.IdentityInfo;
import com.harness.llm.model.AnalysisModels.SessionInfo;
import com.harness.llm.model.AnalysisModels.ValidationSubmission;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

/**
 * Talks to the local harness server (harness/server.py). Loopback-only by
 * default -- this extension never talks to anything other than the
 * baseUrl the analyst configures, and that should always be localhost
 * unless the analyst has deliberately set up something else.
 */
public class HarnessClient {

    public static class HarnessException extends Exception {
        public HarnessException(String message) { super(message); }
        public HarnessException(String message, Throwable cause) { super(message, cause); }
        private String failureKind = "unspecified";
        private String refusalReason;
        public String getFailureKind() { return failureKind; }
        /** The harness's refusal code for a dispatch or result it refused, or null. */
        public String getRefusalReason() { return refusalReason; }
        private HarnessException(String kind, String message) { super(message); failureKind = kind; }
    }

    private final Gson gson = new Gson();
    private final HttpClient httpClient;
    private volatile String baseUrl;
    private volatile int timeoutSeconds;
    // /analyze is the one endpoint that can involve many real, sequential
    // LLM round-trips -- every other endpoint here (/health, /estimate,
    // /effort, /identities, /sessions, /validation-results) is fast and
    // deterministic, no model call in the loop. Deliberately a separate
    // budget from timeoutSeconds: concurrency.max_parallel_agents (see
    // harness/config.yaml) trades dispatch throughput for staying within
    // a single GPU's VRAM, which means more total wall-clock time for a
    // dispatch involving several agents, not less.
    //
    // Default raised 600 -> 1800s: at the default max_parallel_agents=1,
    // individual qwen3:8b calls of 80-100s on a consumer GPU mean a single
    // exchange that dispatches ~8 agents (or their family calls) can run well
    // past 600s and time the client out mid-run (findings lost, server work
    // wasted). 1800s (30 min) covers a realistic serial curated dispatch;
    // raise concurrency.max_parallel_agents on capable hardware to cut this
    // wall-clock time (see harness/config.yaml and docs/USER_MANUAL.md).
    // Runtime-adjustable via setAnalysisTimeoutSeconds (no rebuild needed).
    /** The one default; the panel's field starts with it. */
    public static final int DEFAULT_ANALYSIS_TIMEOUT_SECONDS = 1800;
    private volatile int analysisTimeoutSeconds = DEFAULT_ANALYSIS_TIMEOUT_SECONDS;
    private volatile String bearerToken;

    public HarnessClient(String baseUrl, int timeoutSeconds) {
        this.baseUrl = validatedBaseUrl(baseUrl);
        this.timeoutSeconds = timeoutSeconds;
        setBearerToken(System.getenv("HARNESS_BEARER_TOKEN"));
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                // Explicitly bypass any system/JVM-wide proxy. This client
                // only ever talks to a local harness process the user
                // configured directly in the URL field -- it should never
                // be subject to Burp's own upstream proxy settings, a
                // corporate/VPN proxy, or any other system-level proxy
                // configuration. Without this, java.net.http.HttpClient
                // falls back to ProxySelector.getDefault(), which DOES
                // route localhost traffic through a configured proxy
                // unless that proxy's own bypass list happens to exempt
                // localhost -- browsers bypass localhost by convention,
                // this client did not, which is why "reachable in Chrome,
                // unreachable in Burp" was possible at all.
                .proxy(HttpClient.Builder.NO_PROXY)
                // Force plain HTTP/1.1. HttpClient's default version
                // preference is HTTP_2, which makes it send a cleartext
                // upgrade attempt (Upgrade: h2c / HTTP2-Settings headers)
                // alongside every request even for plain http:// URLs.
                // Confirmed by direct reproduction against the real
                // harness server: the connection still negotiates down to
                // HTTP/1.1 either way, but uvicorn's request parser
                // silently drops the request BODY when those upgrade
                // headers are present -- Content-Length is correct on the
                // wire, the server just never reads it, and FastAPI/
                // Pydantic reports the body itself as missing (HTTP 422,
                // "loc":["body"], "msg":"Field required"). This local
                // server never needs or benefits from HTTP/2, so there's
                // no reason to ever attempt the upgrade.
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    private static String validatedBaseUrl(String baseUrl) {
        URI uri;
        try {
            uri = URI.create(baseUrl.trim());
        } catch (RuntimeException malformedUrl) {
            throw new IllegalArgumentException("Invalid harness URL; enter a loopback HTTP or HTTPS service origin");
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        boolean loopback = host != null && (host.equalsIgnoreCase("localhost")
                || host.equals("127.0.0.1") || host.equals("[::1]") || host.equals("::1"));
        if (host == null || !("https".equalsIgnoreCase(scheme)
                || ("http".equalsIgnoreCase(scheme) && loopback))
                || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null
                || !(uri.getPath().isEmpty() || uri.getPath().equals("/"))
                || uri.getPort() == 0 || uri.getPort() > 65535) {
            throw new IllegalArgumentException("Harness URL must be loopback HTTP or HTTPS, without credentials, path, query or fragment");
        }
        int port = uri.getPort() == -1 ? ("https".equalsIgnoreCase(scheme) ? 443 : 80) : uri.getPort();
        return scheme.toLowerCase(java.util.Locale.ROOT) + "://"
                + host.toLowerCase(java.util.Locale.ROOT) + ":" + port;
    }

    public synchronized void setBaseUrl(String baseUrl) {
        String normalized = validatedBaseUrl(baseUrl);
        if (!normalized.equals(this.baseUrl)) {
            bearerToken = null;
            unsafeModeStatus = UnsafeModeStatus.UNKNOWN;
            unsafeModeOn = false;
        }
        this.baseUrl = normalized;
    }

    public void setTimeoutSeconds(int timeoutSeconds) {
        this.timeoutSeconds = timeoutSeconds;
    }

    public void setAnalysisTimeoutSeconds(int analysisTimeoutSeconds) {
        this.analysisTimeoutSeconds = analysisTimeoutSeconds;
    }

    public int getAnalysisTimeoutSeconds() {
        return analysisTimeoutSeconds;
    }

    private volatile String lastHealthCheckError = null;
    private volatile String lastReadinessNote = null;
    private volatile UnsafeModeStatus unsafeModeStatus = UnsafeModeStatus.UNKNOWN;
    // Off on every start; only the operator turns it on (setUnsafeMode), and only
    // while the harness reports the switch on with a valid acknowledgement.
    private volatile boolean unsafeModeOn = false;

    /** The unsafe-mode status GET /health/details reported at the last connection check. */
    public UnsafeModeStatus getUnsafeModeStatus() {
        return unsafeModeStatus;
    }

    /** Whether /analyze and /engagement/{host}/run requests carry unsafe_mode: true. */
    public boolean isUnsafeModeOn() {
        return unsafeModeOn;
    }

    /** The operator's unsafe-mode choice. Turning it on is refused (IllegalStateException
     * with the reason) unless the harness reports the switch on and the acknowledgement valid. */
    public synchronized void setUnsafeMode(boolean on) {
        if (on && !unsafeModeStatus.available()) {
            unsafeModeOn = false;
            throw new IllegalStateException("Unsafe mode unavailable: " + unsafeModeStatus.reason());
        }
        unsafeModeOn = on;
    }

    /** A 403 to a request that asked for unsafe mode: the server's reason, cleaned for display. */
    static HarnessException unsafeRefusal(String body) {
        return refusal(body, "the harness refused unsafe mode");
    }

    /** "Refused (403): <the server's detail>", or {@code fallback} when the body names none. */
    static HarnessException refusal(String body, String fallback) {
        String reason = null;
        try {
            var detail = responseObject(body).get("detail");
            if (detail != null && detail.isJsonPrimitive() && detail.getAsJsonPrimitive().isString()) {
                reason = UnsafeModeStatus.clean(detail.getAsString());
            }
        } catch (HarnessException unreadable) {
            reason = null;
        }
        return failed("refused", "Refused (403): " + (reason == null ? fallback : reason));
    }

    static HarnessException failed(String kind, String message) {
        return new HarnessException(kind, message);
    }

    static HarnessException httpFailure(int status) {
        String kind = status == 401 ? "authentication" : status == 429 ? "throttled"
                : status >= 500 ? "server_error" : "http_error";
        String instruction = status == 401 ? " Enter the credential for this service and reconnect; an ephemeral credential changes after restart."
                : status == 429 ? " Service throttled the request; no automatic retry was performed." : " Upstream details withheld.";
        return failed(kind, "Harness request unsuccessful (HTTP " + status + ")." + instruction);
    }

    private HttpResponse<String> sendBounded(HttpRequest request) throws HarnessException {
        try {
            return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (HttpTimeoutException timeout) {
            throw failed("timeout", "Client wait timed out; server completion and cancellation are unknown. No automatic retry was performed.");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw failed("interrupted", "Client wait interrupted; server completion and cancellation are unknown.");
        } catch (IOException disconnected) {
            throw failed("disconnected", "Harness connection failed; server completion is unknown. Transport details withheld.");
        }
    }

    private static com.google.gson.JsonObject responseObject(String body) throws HarnessException {
        var tree = responseValue(body);
        if (!tree.isJsonObject()) throw failed("malformed", "Harness returned unsupported JSON shape; details withheld.");
        return tree.getAsJsonObject();
    }

    private static com.google.gson.JsonElement responseValue(String body) throws HarnessException {
        try {
            if (body == null || body.isBlank() || body.length() > 2_000_000) throw new IllegalArgumentException();
            var reader = new com.google.gson.stream.JsonReader(new java.io.StringReader(body));
            reader.setLenient(false);
            var tree = com.google.gson.internal.Streams.parse(reader);
            if (!(tree.isJsonObject() || tree.isJsonArray()) || reader.peek() != com.google.gson.stream.JsonToken.END_DOCUMENT) throw new IllegalArgumentException();
            return tree;
        } catch (Exception malformed) {
            throw failed("malformed", "Harness returned malformed or unsupported JSON; no successful result is available. Details withheld.");
        }
    }

    private <T> T parseTypedResponse(String body, java.lang.reflect.Type type) throws HarnessException {
        try {
            return gson.fromJson(responseValue(body), type);
        } catch (HarnessException failure) { throw failure; }
        catch (RuntimeException malformed) {
            throw failed("malformed", "Harness returned malformed typed data; details withheld.");
        }
    }

    private static boolean stringField(com.google.gson.JsonObject object, String field) {
        return object.has(field) && object.get(field).isJsonPrimitive() && object.get(field).getAsJsonPrimitive().isString();
    }

    private static void requireAnalysisShape(com.google.gson.JsonObject object) throws HarnessException {
        boolean valid = stringField(object, "coordinator_model") && !object.get("coordinator_model").getAsString().isBlank()
                && stringField(object, "summary") && object.has("dispatched_agents") && object.get("dispatched_agents").isJsonArray()
                && object.has("agent_reports") && object.get("agent_reports").isJsonArray();
        if (valid) {
            for (var agent : object.getAsJsonArray("dispatched_agents"))
                valid &= agent.isJsonPrimitive() && agent.getAsJsonPrimitive().isString();
            for (var report : object.getAsJsonArray("agent_reports")) {
                if (!report.isJsonObject()) { valid = false; break; }
                var row = report.getAsJsonObject();
                if (!stringField(row, "agent") || !stringField(row, "model") || !row.has("findings") || !row.get("findings").isJsonArray()) {
                    valid = false; break;
                }
                for (var finding : row.getAsJsonArray("findings")) {
                    if (!finding.isJsonObject()) { valid = false; break; }
                    var item = finding.getAsJsonObject();
                    for (String field : List.of("vulnerability_class", "summary", "evidence", "suggested_test", "basis"))
                        valid &= stringField(item, field);
                    valid &= item.has("confidence") && item.get("confidence").isJsonPrimitive()
                            && item.get("confidence").getAsJsonPrimitive().isNumber();
                    if (valid) {
                        double confidence = item.get("confidence").getAsDouble();
                        valid &= Double.isFinite(confidence) && confidence >= 0 && confidence <= 1;
                    }
                }
            }
        }
        if (!valid) throw failed("malformed", "Harness analysis response is incomplete or malformed; no successful analysis result is available.");
    }

    /** The exception message from the most recent healthCheck() failure,
     * or null if the last check succeeded or none has run yet. Exists so
     * the UI can show *why* a connection failed instead of just that it
     * did -- "Unreachable" alone gives the user nothing to act on. */
    public String getLastHealthCheckError() {
        return lastHealthCheckError;
    }

    public boolean healthCheck() {
        try {
            HttpRequest req = newRequestBuilder("/health", Duration.ofSeconds(5))
                    .GET()
                    .build();
            HttpResponse<String> resp = sendBounded(req);
            if (resp.statusCode() == 200) {
                var health = responseObject(resp.body());
                if (!stringField(health, "status") || !"ok".equals(health.get("status").getAsString())) {
                    throw failed("malformed", "Harness liveness response is incomplete or malformed.");
                }
                lastHealthCheckError = null;
                return true;
            }
            lastHealthCheckError = httpFailure(resp.statusCode()).getMessage();
            return false;
        } catch (Exception e) {
            lastHealthCheckError = e instanceof HarnessException ? e.getMessage() : "Harness liveness check failed; details withheld.";
            return false;
        }
    }

    /** What the authenticated GET /health/details said after the most
     * recent successful connectionCheck(): null when the model backend is
     * ready and nothing leaves the host, else a short note (backend degraded,
     * cloud model egress on or refused, readiness unavailable). */
    public String getLastReadinessNote() {
        return lastReadinessNote;
    }

    /** Liveness alone does not prove permission to analyze or read results.
     * GET /health is liveness only; once pairing is authenticated,
     * readiness is read from GET /health/details into getLastReadinessNote(). */
    public boolean connectionCheck() {
        lastReadinessNote = null;
        unsafeModeStatus = UnsafeModeStatus.UNKNOWN;
        try {
            return connectionCheckInner();
        } finally {
            if (!unsafeModeStatus.available()) unsafeModeOn = false;
        }
    }

    private boolean connectionCheckInner() {
        if (!healthCheck()) return false;
        try {
            com.google.gson.JsonObject pairing = getJson("/pairing/check", Duration.ofSeconds(5));
            if (!pairing.has("status") || !"authenticated".equals(pairing.get("status").getAsString())) {
                lastHealthCheckError = "Harness pairing response was invalid; check the selected service";
                return false;
            }
            lastHealthCheckError = null;
            lastReadinessNote = readinessNote();
            return true;
        } catch (HarnessException | IllegalArgumentException e) {
            lastHealthCheckError = e.getMessage();
            return false;
        } catch (RuntimeException malformedResponse) {
            lastHealthCheckError = "Harness pairing response was invalid; check the selected service";
            return false;
        }
    }

    /** Readiness from GET /health/details as a UI note (null when ready). It
     * never fails the connection check: liveness and pairing already passed.
     * Server-supplied names are not echoed, only counts and fixed wording. */
    private String readinessNote() {
        try {
            com.google.gson.JsonObject details = getJson("/health/details", Duration.ofSeconds(5));
            unsafeModeStatus = UnsafeModeStatus.fromDetails(details);
            List<String> notes = new java.util.ArrayList<>();
            if (!stringField(details, "status") || !"ok".equals(details.get("status").getAsString())) {
                com.google.gson.JsonObject backend = details.has("ollama") && details.get("ollama").isJsonObject()
                        ? details.getAsJsonObject("ollama") : new com.google.gson.JsonObject();
                int missing = backend.has("missing_models") && backend.get("missing_models").isJsonArray()
                        ? backend.getAsJsonArray("missing_models").size() : 0;
                notes.add(!trueField(backend, "reachable") ? "model backend unreachable"
                        : missing > 0 ? missing + " configured model(s) not pulled"
                        : "model backend degraded");
            }
            if (details.has("model_egress") && details.get("model_egress").isJsonObject()) {
                com.google.gson.JsonObject egress = details.getAsJsonObject("model_egress");
                if (trueField(egress, "egress")) {
                    notes.add("cloud model egress enabled (ollama.allow_cloud_models)");
                }
                if (trueField(egress, "refused")) {
                    notes.add("a configured cloud model will be refused (ollama.allow_cloud_models is off)");
                }
            }
            return notes.isEmpty() ? null : "Not ready: " + String.join("; ", notes) + " -- see GET /health/details";
        } catch (HarnessException e) {
            return "Readiness unavailable: " + e.getMessage();
        } catch (RuntimeException malformed) {
            return "Readiness unavailable: the /health/details response was malformed.";
        }
    }

    private static boolean trueField(com.google.gson.JsonObject object, String field) {
        return object.has(field) && object.get(field).isJsonPrimitive()
                && object.get(field).getAsJsonPrimitive().isBoolean() && object.get(field).getAsBoolean();
    }

    private static void requireAuthenticatedResponse(HttpResponse<String> response) throws HarnessException {
        if (response.statusCode() == 401) {
            throw httpFailure(401);
        }
    }

    /** GET /health/details (authenticated) returns {"agents": [...]}.
     * Returns the live enabled agent names, or an empty list on any error
     * (including before pairing) -- so the "choose agents" menu can offer
     * exactly what this harness actually runs instead of a hardcoded list
     * that drifts out of sync. */
    public List<String> listAgentNames() {
        try {
            HttpRequest req = newRequestBuilder("/health/details", Duration.ofSeconds(5)).GET().build();
            HttpResponse<String> resp = sendBounded(req);
            if (resp.statusCode() != 200) return List.of();
            com.google.gson.JsonObject obj = responseObject(resp.body());
            List<String> out = new java.util.ArrayList<>();
            if (obj.has("agents") && obj.get("agents").isJsonArray()) {
                obj.getAsJsonArray("agents").forEach(el -> out.add(el.getAsString()));
            }
            return out;
        } catch (Exception e) {
            return List.of();
        }
    }

    /** Posts an independently observed validation result back to the control plane. */
    public void submitValidationResult(ValidationSubmission submission) throws HarnessException {
        String body = gson.toJson(submission);
        HttpRequest req = newRequestBuilder("/validation-results", Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) throw planeFailure(resp, "result");
        responseObject(resp.body());
    }

    /**
     * POST /test-plans/{plan_id}/observations. Posts what this plane
     * observed for a dispatched plan; the harness judges it, records the
     * verdict under the dispatch nonce and returns it. Refusals are the same
     * codes as for a result.
     */
    public com.harness.llm.model.AnalysisModels.ObservationVerdict submitObservation(
            String planId, com.harness.llm.model.AnalysisModels.ObservationSubmission observation)
            throws HarnessException {
        if (planId == null || planId.isBlank()) throw failed("invalid_request", "No plan id for the observation.");
        String path = "/test-plans/" + URLEncoder.encode(planId, StandardCharsets.UTF_8).replace("+", "%20") + "/observations";
        HttpRequest req = newRequestBuilder(path, Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(observation)))
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) throw planeFailure(resp, "observation");
        var verdict = gson.fromJson(responseObject(resp.body()),
                com.harness.llm.model.AnalysisModels.ObservationVerdict.class);
        if (verdict == null || verdict.status == null) {
            throw failed("malformed", "Harness reply to the observation carried no verdict.");
        }
        return verdict;
    }

    /**
     * The refusal codes the harness returns from the plan dispatch and
     * result routes, with what each means to the analyst. Only a listed code
     * is surfaced; any other body is withheld like every upstream detail.
     */
    static final java.util.Map<String, String> PLANE_REFUSALS = java.util.Map.ofEntries(
            java.util.Map.entry("unknown_plan", "the harness has no such plan"),
            java.util.Map.entry("target_policy", "the engagement's limits (window, excluded hosts or paths, phase, "
                    + "captured-only) do not allow the plan's request; the harness log and the plan's ledger say which"),
            java.util.Map.entry("not_dispatched", "the plan was not dispatched to Burp"),
            java.util.Map.entry("dispatch_nonce_required", "the result carried no dispatch nonce"),
            java.util.Map.entry("dispatch_nonce_mismatch", "a newer dispatch of this plan superseded this run"),
            java.util.Map.entry("duplicate_submission", "this run's result was already recorded"),
            java.util.Map.entry("plan_terminal", "the plan already holds a verdict"),
            java.util.Map.entry("wrong_execution_plane", "the plan does not run on the Burp plane"),
            java.util.Map.entry("binding_mismatch", "the source request does not match the plan"),
            java.util.Map.entry("executor_mismatch", "the executor does not match the plan's capability"),
            java.util.Map.entry("capability_cannot_confirm", "this capability may record evidence but not a confirmation"),
            java.util.Map.entry("confirmed_status_invalid", "a confirmed result must have status confirmed"),
            java.util.Map.entry("observation_mismatch", "the observation does not fit the plan's capability"),
            java.util.Map.entry("observations_required", "the harness judges this capability from its observations"));

    /** The failure for a non-200 reply from a plane route: its refusal code when the body names a known one. */
    static HarnessException planeFailure(HttpResponse<String> resp, String what) {
        int status = resp.statusCode();
        String reason = null;
        if (status == 404 || status == 409 || status == 422) {
            try {
                var detail = responseObject(resp.body()).get("detail");
                var code = detail != null && detail.isJsonObject() ? detail.getAsJsonObject().get("reason") : null;
                if (code != null && code.isJsonPrimitive() && code.getAsJsonPrimitive().isString()
                        && PLANE_REFUSALS.containsKey(code.getAsString())) {
                    reason = code.getAsString();
                }
            } catch (HarnessException unreadable) {
                reason = null;
            }
        }
        return reason == null ? httpFailure(status) : refused(what, reason, status);
    }

    /** A refusal of `what` ("dispatch" or "result") the harness named with a known code. */
    static HarnessException refused(String what, String reason, int status) {
        if (!PLANE_REFUSALS.containsKey(reason)) throw new IllegalArgumentException("unknown refusal code");
        HarnessException refused = failed("refused", "Harness refused the " + what + ": " + reason
                + " (" + PLANE_REFUSALS.get(reason) + "; HTTP " + status + ").");
        refused.refusalReason = reason;
        return refused;
    }

    /** One dispatch of a plan to this plane -- its nonce and live policy. */
    public static final class PlaneDispatch {
        public final String nonce;
        public final com.harness.llm.logic.PlanePolicy policy;
        /** The traffic marker header every send of the plan carries; both null when it is off. */
        public final String markerHeader;
        public final String markerValue;
        /** The engagement's limits every send of the plan is checked against. */
        public final com.harness.llm.logic.EngagementLimits limits;
        public PlaneDispatch(String nonce, com.harness.llm.logic.PlanePolicy policy) {
            this(nonce, policy, null, null);
        }
        public PlaneDispatch(String nonce, com.harness.llm.logic.PlanePolicy policy,
                             String markerHeader, String markerValue) {
            this(nonce, policy, markerHeader, markerValue, com.harness.llm.logic.EngagementLimits.NONE);
        }
        public PlaneDispatch(String nonce, com.harness.llm.logic.PlanePolicy policy, String markerHeader,
                             String markerValue, com.harness.llm.logic.EngagementLimits limits) {
            this.limits = limits;
            this.nonce = nonce;
            this.policy = policy;
            this.markerHeader = markerHeader;
            this.markerValue = markerValue;
        }
    }

    private static final java.util.regex.Pattern MARKER_HEADER = java.util.regex.Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}");
    private static final java.util.regex.Pattern MARKER_VALUE = java.util.regex.Pattern.compile("[\\x21-\\x7e](?:[\\x20-\\x7e\\t]{0,254}[\\x21-\\x7e])?");

    private static final java.util.regex.Pattern DISPATCH_NONCE = java.util.regex.Pattern.compile("[A-Za-z0-9_-]{16,128}");

    /**
     * POST /test-plans/{plan_id}/dispatch before a plan runs. Returns the
     * single-use nonce the result must carry and the live policy to run it
     * under. Fails closed: a reply without a usable nonce is an error, a
     * missing or non-boolean policy flag reads as off, and a missing or
     * malformed request_budget as zero sends; only an explicit null budget
     * means no ceiling (as runs.max_requests unset does on the harness).
     */
    public PlaneDispatch dispatchPlan(String planId, String sourceExchangeHash) throws HarnessException {
        if (planId == null || planId.isBlank()) throw failed("invalid_request", "No plan id to dispatch.");
        String path = "/test-plans/" + URLEncoder.encode(planId, StandardCharsets.UTF_8).replace("+", "%20") + "/dispatch";
        HttpRequest req = newRequestBuilder(path, shortTimeout())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(java.util.Map.of("source_exchange_hash",
                        sourceExchangeHash == null ? "" : sourceExchangeHash))))
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) {
            HarnessException failure = planeFailure(resp, "dispatch");
            if (resp.statusCode() == 404 && failure.getRefusalReason() == null) {
                // No route at all: a harness from before the dispatch protocol.
                failure = failed("http_error", failure.getMessage()
                        + " The harness may predate plan dispatch; update it to match this extension.");
            }
            throw failure;
        }
        return parseDispatch(responseObject(resp.body()));
    }

    static PlaneDispatch parseDispatch(com.google.gson.JsonObject reply) throws HarnessException {
        var nonce = reply.get("dispatch_nonce");
        if (nonce == null || !nonce.isJsonPrimitive() || !nonce.getAsJsonPrimitive().isString()
                || !DISPATCH_NONCE.matcher(nonce.getAsString()).matches()) {
            throw failed("malformed", "Harness dispatch carried no usable nonce; nothing was sent.");
        }
        var policyEl = reply.get("policy");
        var policy = policyEl != null && policyEl.isJsonObject() ? policyEl.getAsJsonObject() : new com.google.gson.JsonObject();
        int budget = 0;
        var budgetEl = reply.get("request_budget");
        if (budgetEl != null && budgetEl.isJsonNull()) {
            budget = com.harness.llm.logic.PlanePolicy.NO_BUDGET;
        } else if (budgetEl != null && budgetEl.isJsonPrimitive() && budgetEl.getAsJsonPrimitive().isNumber()) {
            try {
                long value = budgetEl.getAsBigDecimal().longValueExact();
                budget = value < 0 ? 0 : (int) Math.min(value, Integer.MAX_VALUE);
            } catch (ArithmeticException fractional) {
                budget = 0;
            }
        }
        String[] marker = parseMarker(reply.get("traffic_marker"));
        return new PlaneDispatch(nonce.getAsString(), new com.harness.llm.logic.PlanePolicy(
                trueField(policy, "active_enabled"), trueField(policy, "allow_mutating_replay"), budget),
                marker[0], marker[1], parseLimits(reply.get("engagement_limits")));
    }

    /**
     * The dispatch's engagement limits; none when the field is absent (an older harness) or
     * null (nothing is set). Limits that cannot be read fail the dispatch: nothing is sent.
     */
    static com.harness.llm.logic.EngagementLimits parseLimits(com.google.gson.JsonElement el) throws HarnessException {
        if (el == null || el.isJsonNull()) return com.harness.llm.logic.EngagementLimits.NONE;
        try {
            var limits = el.getAsJsonObject();
            var window = limits.get("window_seconds");
            var host = limits.get("only_host");
            java.util.List<String> paths = new java.util.ArrayList<>();
            for (var path : limits.get("excluded_path_prefixes").getAsJsonArray()) {
                if (!path.getAsJsonPrimitive().isString() || !path.getAsString().startsWith("/")) {
                    throw new IllegalStateException("not a path");
                }
                paths.add(path.getAsString());
            }
            return new com.harness.llm.logic.EngagementLimits(
                    window.isJsonNull() ? null : (Long) window.getAsBigDecimal().longValueExact(),
                    host.isJsonNull() ? null : host.getAsString(), paths);
        } catch (RuntimeException unreadable) {
            throw failed("malformed", "Harness dispatch carried engagement limits this extension cannot read; nothing was sent.");
        }
    }

    /**
     * The dispatch's traffic marker {header, value}; {null, null} when it is absent
     * or null (the marker is off). One that is present but malformed fails the
     * dispatch: nothing is sent without the marker the harness asked for.
     */
    static String[] parseMarker(com.google.gson.JsonElement el) throws HarnessException {
        if (el == null || el.isJsonNull()) return new String[] {null, null};
        if (el.isJsonObject()) {
            var header = el.getAsJsonObject().get("header");
            var value = el.getAsJsonObject().get("value");
            if (header != null && header.isJsonPrimitive() && header.getAsJsonPrimitive().isString()
                    && value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
                    && MARKER_HEADER.matcher(header.getAsString()).matches()
                    && MARKER_VALUE.matcher(value.getAsString()).matches()) {
                return new String[] {header.getAsString(), value.getAsString()};
            }
        }
        throw failed("malformed", "Harness dispatch carried an unusable traffic marker; nothing was sent.");
    }

    public synchronized void setBearerToken(String token) {
        if (token != null && (token.length() > 4096
                || token.chars().anyMatch(c -> c < 32 || c > 126))) {
            throw new IllegalArgumentException("Pairing token must be printable ASCII without control characters");
        }
        this.bearerToken = (token == null || token.isBlank()) ? null : token.trim();
    }

    /**
     * Builds a request targeting `path` with auth applied correctly.
     *
     * Replaces the old pattern of `.headers(authHeaders())`, which threw
     * `IllegalArgumentException: wrong number, 0, of parameters` on
     * EVERY request whenever no bearer token was configured (the common
     * case) -- java.net.http.HttpRequest.Builder.headers(String...)
     * requires a non-empty, even-length array of name/value pairs, and
     * silently accepts nothing less; passing an empty array wasn't a
     * no-op, it was a guaranteed exception, thrown before the request
     * ever reached the network. This affected all 8 call sites in this
     * class equally -- healthCheck() just happened to be the one a user
     * noticed first, via a "Test Connection" button that made the
     * symptom visible.
     */
    private HttpRequest.Builder newRequestBuilder(String path, Duration timeout) {
        return newRequestBuilder(service(), path, timeout);
    }

    /** A harness URL with its credential, read together: setBaseUrl changes both. */
    private record Service(String url, String token) { }

    private synchronized Service service() { return new Service(baseUrl, bearerToken); }

    private static HttpRequest.Builder newRequestBuilder(Service service, String path, Duration timeout) {
        try {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(service.url() + path))
                .timeout(timeout);
        if (!path.equals("/health") && service.token() != null && !service.token().isBlank()) {
            builder.header("Authorization", "Bearer " + service.token());
        }
        return builder;
        } catch (RuntimeException malformed) {
            throw new IllegalArgumentException("Invalid harness request metadata; details withheld.");
        }
    }

    static final String CANCELLED = "cancelled";
    /** Status reads of one analysis that may fail in a row before it is given up. */
    private static final int MAX_FAILED_POLLS = 5;
    private volatile long analysisPollMillis = 1000;

    /** How often a running analysis is asked for its status (tests shorten it). */
    void setAnalysisPollMillis(long millis) { analysisPollMillis = millis; }

    public AnalysisResponse analyze(AnalysisRequest request) throws HarnessException {
        return analyze(request, () -> false);
    }

    /**
     * Runs one analysis as a job on the harness and waits for its result, up to the
     * analysis timeout. When `cancelled` turns true, the timeout passes or this thread is
     * interrupted, the harness is told to stop the job, so no model works on a reply nobody
     * reads. A harness without POST /analyze/jobs gets the blocking POST /analyze.
     */
    public AnalysisResponse analyze(AnalysisRequest request, java.util.function.BooleanSupplier cancelled)
            throws HarnessException {
        // Absent unless the operator turned unsafe mode on: a safe request is unchanged.
        boolean unsafe = unsafeModeOn;
        request.unsafe_mode = unsafe ? Boolean.TRUE : null;
        long deadline = System.nanoTime() + Duration.ofSeconds(analysisTimeoutSeconds).toNanos();
        // Every call for this job goes where it was started, even if the panel's URL changes.
        Service service = service();
        HttpResponse<String> started = sendBounded(newRequestBuilder(service, "/analyze/jobs",
                Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(request)))
                .build());
        requireAuthenticatedResponse(started);
        if (started.statusCode() == 404 || started.statusCode() == 405) return analyzeBlocking(request, unsafe);
        if (unsafe && started.statusCode() == 403) throw unsafeRefusal(started.body());
        if (started.statusCode() != 200) throw httpFailure(started.statusCode());
        var job = responseObject(started.body());
        if (!stringField(job, "job_id") || !job.get("job_id").getAsString().matches("[A-Za-z0-9_-]{1,64}")) {
            throw failed("malformed", "Harness analysis job is malformed; no result is available.");
        }
        return awaitAnalysis(service, "/analyze/jobs/" + job.get("job_id").getAsString(), deadline, cancelled);
    }

    private AnalysisResponse awaitAnalysis(Service service, String job, long deadline,
                                           java.util.function.BooleanSupplier cancelled) throws HarnessException {
        int failedPolls = 0;
        while (true) {
            if (cancelled.getAsBoolean()) throw stopped(service, job, CANCELLED, "Analysis cancelled.");
            if (System.nanoTime() - deadline >= 0) {
                throw stopped(service, job, "timeout", "Analysis stopped at the client's analysis timeout.");
            }
            com.google.gson.JsonObject state;
            try {
                Thread.sleep(analysisPollMillis);
                HttpResponse<String> reply = sendBounded(newRequestBuilder(service, job,
                        Duration.ofSeconds(timeoutSeconds)).GET().build());
                requireAuthenticatedResponse(reply);
                if (reply.statusCode() == 404) {
                    throw failed("lost", "The harness no longer has this analysis; it was probably restarted. "
                            + "Findings it had already stored are kept.");
                }
                if (reply.statusCode() != 200) throw httpFailure(reply.statusCode());
                state = responseObject(reply.body());
                failedPolls = 0;
            } catch (InterruptedException interrupted) {
                throw interruptedAnalysis(service, job);
            } catch (HarnessException failure) {
                if ("interrupted".equals(failure.getFailureKind())) throw interruptedAnalysis(service, job);
                boolean transientFailure = List.of("timeout", "disconnected", "server_error")
                        .contains(failure.getFailureKind());
                if (!transientFailure) throw failure;
                if (++failedPolls >= MAX_FAILED_POLLS) {
                    throw stopped(service, job, failure.getFailureKind(), failure.getMessage());
                }
                continue;
            }
            String status = stringField(state, "status") ? state.get("status").getAsString() : "";
            switch (status) {
                case "running", "cancelling" -> { }
                case "done" -> {
                    if (!state.has("result") || !state.get("result").isJsonObject()) {
                        throw failed("malformed", "Harness analysis result is malformed; no result is available.");
                    }
                    return analysisResult(state.getAsJsonObject("result"));
                }
                case "cancelled" -> throw failed(CANCELLED, "Analysis cancelled on the harness.");
                case "error" -> throw httpFailure(state.has("error_status") && state.get("error_status").isJsonPrimitive()
                        && state.getAsJsonPrimitive("error_status").isNumber() ? state.get("error_status").getAsInt() : 500);
                default -> throw failed("malformed", "Harness analysis status is malformed; no result is available.");
            }
        }
    }

    /** Stops the job for an interrupted wait (extension unload), then restores the interrupt. */
    private HarnessException interruptedAnalysis(Service service, String job) {
        Thread.interrupted();   // a set flag would fail the cancel request before it is sent
        try {
            return stopped(service, job, "interrupted", "Analysis stopped.");
        } finally {
            Thread.currentThread().interrupt();
        }
    }

    /** Tells the harness to stop the job; the failure to throw, saying whether that arrived. */
    private HarnessException stopped(Service service, String job, String kind, String message) {
        try {
            HttpResponse<String> reply = sendBounded(newRequestBuilder(service, job + "/cancel", Duration.ofSeconds(5))
                    .POST(HttpRequest.BodyPublishers.noBody()).build());
            if (reply.statusCode() == 200) return failed(kind, message);
        } catch (HarnessException undelivered) {
            // reported below
        }
        return failed(kind, message + " The harness did not confirm the stop; it may still be working on it.");
    }

    private AnalysisResponse analyzeBlocking(AnalysisRequest request, boolean unsafe) throws HarnessException {
        String body = gson.toJson(request);
        HttpRequest req = newRequestBuilder("/analyze", Duration.ofSeconds(analysisTimeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        HttpResponse<String> resp = sendBounded(req);

        requireAuthenticatedResponse(resp);
        if (unsafe && resp.statusCode() == 403) throw unsafeRefusal(resp.body());
        if (resp.statusCode() != 200) {
            throw httpFailure(resp.statusCode());
        }

        return analysisResult(responseObject(resp.body()));
    }

    private AnalysisResponse analysisResult(com.google.gson.JsonObject object) throws HarnessException {
        try {
            requireAnalysisShape(object);
            return gson.fromJson(object, AnalysisResponse.class);
        } catch (HarnessException failure) {
            throw failure;
        } catch (RuntimeException malformed) {
            throw failed("malformed", "Harness analysis response is malformed; no successful analysis result is available.");
        }
    }

    /**
     * Projects total token cost for running the full assessment across
     * `urls` -- see harness/effort.py::estimate_for_urls and server.py's
     * POST /estimate. Meant to be called once the analyst has spidered
     * the target (Attack Surface Map populated) and sent at least one
     * real exchange through analyze() already, so the projection is
     * calibrated against real token usage rather than the unmeasured
     * priors effort.py falls back to -- but it works either way; the
     * response's calibrated_from_real_calls field says which happened.
     */
    public EstimateResponse estimate(EstimateRequest request) throws HarnessException {
        String body = gson.toJson(request);
        HttpRequest req = newRequestBuilder("/estimate", Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) {
            throw httpFailure(resp.statusCode());
        }
        EstimateResponse parsed = parseTypedResponse(resp.body(), EstimateResponse.class);
        if (parsed == null) {
            throw new HarnessException("Harness /estimate returned an empty/unparseable response body");
        }
        return parsed;
    }

    /**
     * Structure-only (method/URL/param names, no bodies) LLM triage pass
     * for the Attack Surface Map tab -- see harness/surface_prioritizer.py
     * and server.py's POST /prioritize. The server batches `request.items`
     * into a handful of LLM calls internally; this is a single HTTP call
     * from this side regardless of how many items are in it. Uses a
     * longer timeout than the other short calls here (estimate/effort) --
     * this one genuinely runs LLM inference, potentially several batches
     * of it server-side, unlike those.
     */
    public PrioritizeResponse prioritize(PrioritizeRequest request) throws HarnessException {
        String body = gson.toJson(request);
        HttpRequest req = newRequestBuilder("/prioritize", Duration.ofSeconds(Math.max(timeoutSeconds, 120)))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) {
            throw httpFailure(resp.statusCode());
        }
        PrioritizeResponse parsed = parseTypedResponse(resp.body(), PrioritizeResponse.class);
        if (parsed == null) {
            throw new HarnessException("Harness /prioritize returned an empty/unparseable response body");
        }
        return parsed;
    }

    /** Current cumulative real spend against the configured budget -- see GET /effort. */
    public EffortStatus effortStatus() throws HarnessException {
        HttpRequest req = newRequestBuilder("/effort", Duration.ofSeconds(timeoutSeconds))
                .GET()
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) {
            throw httpFailure(resp.statusCode());
        }
        EffortStatus parsed = parseTypedResponse(resp.body(), EffortStatus.class);
        if (parsed == null) {
            throw new HarnessException("Harness /effort returned an empty/unparseable response body");
        }
        return parsed;
    }

    /**
     * All named identities registered via POST /identities -- see
     * identity.Identity. Used to populate the "which identity is this
     * session" picker when registering a new session, and to resolve
     * identityCompare()'s picker labels alongside sessionsForHost().
     */
    public List<IdentityInfo> listIdentities() throws HarnessException {
        HttpRequest req = newRequestBuilder("/identities", Duration.ofSeconds(timeoutSeconds))
                .GET()
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) {
            throw httpFailure(resp.statusCode());
        }
        List<IdentityInfo> parsed = parseTypedResponse(resp.body(), new TypeToken<List<IdentityInfo>>() {}.getType());
        return parsed == null ? List.of() : parsed;
    }

    /**
     * All sessions registered for `host` -- see harness/store.py's
     * sessions_for_host(), which already JOINs the identity's name/role
     * in (see SessionInfo's field-shape note in AnalysisModels.java).
     * This is what lets identityCompare()'s picker show "Alice (admin)"
     * instead of a bare fingerprint for any candidate exchange that has
     * a registered session.
     */
    public List<SessionInfo> sessionsForHost(String host) throws HarnessException {
        String encodedHost = URLEncoder.encode(host, StandardCharsets.UTF_8);
        HttpRequest req = newRequestBuilder("/hosts/" + encodedHost + "/sessions", Duration.ofSeconds(timeoutSeconds))
                .GET()
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) {
            throw httpFailure(resp.statusCode());
        }
        List<SessionInfo> parsed = parseTypedResponse(resp.body(), new TypeToken<List<SessionInfo>>() {}.getType());
        return parsed == null ? List.of() : parsed;
    }

    /**
     * Registers a session linking `exchangeHash` (the same SHA-256
     * fingerprint ValidationExecutor.exchangeFingerprint() computes --
     * see ExchangeFingerprint for the verified match
     * between this and harness/planner.py::exchange_fingerprint()) to
     * an existing identity. This is the write side that makes
     * sessionsForHost() return anything at all -- without a caller of
     * this method, the read side above has nothing to read.
     */
    public SessionInfo createSession(String identityId, String host, String exchangeHash, String label) throws HarnessException {
        var payload = new java.util.HashMap<String, String>();
        payload.put("identity_id", identityId);
        payload.put("host", host);
        payload.put("exchange_hash", exchangeHash);
        payload.put("label", label == null ? "" : label);
        String body = gson.toJson(payload);
        HttpRequest req = newRequestBuilder("/sessions", Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) {
            throw httpFailure(resp.statusCode());
        }
        // The server's POST /sessions response is a small subset of
        // SessionInfo's fields (id, identity_id, host, exchange_hash,
        // label -- no identity_name/identity_role, since it doesn't
        // re-join at creation time). Parse loosely; callers of
        // createSession don't need the joined fields back, only
        // confirmation the session was created.
        SessionInfo parsed = parseTypedResponse(resp.body(), SessionInfo.class);
        if (parsed == null) {
            throw new HarnessException("Harness /sessions returned an empty/unparseable response body");
        }
        return parsed;
    }

    // ==================================================================
    // Session-3 endpoints: model selection, runtime settings, discovery,
    // active testing, resource governance, tools, and the activity feed.
    //
    // These share two generic helpers (getJson/postJson) rather than each
    // repeating the send/timeout/error boilerplate the older methods above
    // do -- the deep, dynamic response shapes (active-probe transcripts,
    // allocation plans) are returned as raw JsonObject for the UI to render
    // as pretty-printed JSON, while the few shapes that drive a specific
    // widget (models, activity) get a typed parse on top.
    // ==================================================================

    /** GET `path`, returning the parsed JSON object. `timeout` bounds the wait. */
    public com.google.gson.JsonObject getJson(String path, Duration timeout) throws HarnessException {
        HttpRequest req = newRequestBuilder(path, timeout).GET().build();
        return sendForJson(req, path);
    }

    /** POST `body` (serialized to JSON) to `path`, returning the parsed JSON object. */
    public com.google.gson.JsonObject postJson(String path, Object body, Duration timeout) throws HarnessException {
        HttpRequest req = newRequestBuilder(path, timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body)))
                .build();
        return sendForJson(req, path);
    }

    private com.google.gson.JsonObject sendForJson(HttpRequest req, String path) throws HarnessException {
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() != 200) {
            throw httpFailure(resp.statusCode());
        }
        return responseObject(resp.body());
    }

    private Duration shortTimeout() { return Duration.ofSeconds(timeoutSeconds); }
    private Duration longTimeout() { return Duration.ofSeconds(analysisTimeoutSeconds); }

    /** GET /models -- the model choices for the coordinator/agent dropdowns. */
    public com.harness.llm.model.AnalysisModels.ModelsInfo listModels() throws HarnessException {
        com.google.gson.JsonObject o = getJson("/models", shortTimeout());
        return gson.fromJson(o, com.harness.llm.model.AnalysisModels.ModelsInfo.class);
    }

    /** POST /models/select -- set the coordinator and/or agent model. */
    public com.google.gson.JsonObject selectModel(com.harness.llm.model.AnalysisModels.SelectModelRequest req)
            throws HarnessException {
        return postJson("/models/select", req, shortTimeout());
    }

    /** GET /settings -- current throttle + retry-budget values. */
    public com.google.gson.JsonObject getSettings() throws HarnessException {
        return getJson("/settings", shortTimeout());
    }

    /** POST /settings -- retune the throttle and/or default retry budget. */
    public com.google.gson.JsonObject updateSettings(Double throttleRps, java.util.Map<String, Object> retryBudget)
            throws HarnessException {
        return updateSettings(throttleRps, false, retryBudget);
    }

    /** POST /settings -- as above; `confirmUnlimited` is the explicit confirmation
     * the harness requires before a throttle of 0 removes a live throttle. */
    public com.google.gson.JsonObject updateSettings(Double throttleRps, boolean confirmUnlimited,
                                                     java.util.Map<String, Object> retryBudget)
            throws HarnessException {
        return postJson("/settings", settingsBody(throttleRps, confirmUnlimited, retryBudget),
                shortTimeout());
    }

    /** The POST /settings body. A null throttle is left out (unchanged). A throttle
     * of 0 (unlimited) is sent only together with confirm_unlimited: without the
     * confirmation it is left out, never sent bare. */
    public static java.util.Map<String, Object> settingsBody(Double throttleRps, boolean confirmUnlimited,
                                                             java.util.Map<String, Object> retryBudget) {
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        if (throttleRps != null && throttleRps == 0.0) {
            if (confirmUnlimited) {
                body.put("throttle_rps", 0.0);
                body.put("confirm_unlimited", Boolean.TRUE);
            }
        } else if (throttleRps != null) {
            body.put("throttle_rps", throttleRps);
        }
        if (retryBudget != null && !retryBudget.isEmpty()) body.put("retry_budget", retryBudget);
        return body;
    }

    /** POST /settings -- flip the runtime validator toggles the Cross-Identity
     * panel drives. Both are in-memory only server-side (never persisted, gone on
     * restart). Pass null for a toggle to leave it unchanged. `crossIdentity`
     * arms/disarms the Autorize-style validator; `activeEnabled` is the gate that
     * must ALSO be on for any active validator (including cross-identity) to run. */
    public com.google.gson.JsonObject setValidators(Boolean activeEnabled, Boolean crossIdentity)
            throws HarnessException {
        java.util.Map<String, Object> validators = new java.util.HashMap<>();
        if (activeEnabled != null) validators.put("active_enabled", activeEnabled);
        if (crossIdentity != null) validators.put("cross_identity", crossIdentity);
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("validators", validators);
        return postJson("/settings", body, shortTimeout());
    }

    /** GET /settings -- the unsafe agent's limits block: {limits (effective: config plus
     * runtime changes), configured, changes}. Throws when the harness is unreachable or
     * reports no limits, so a caller never shows numbers the server did not just give. */
    public com.google.gson.JsonObject unsafeAgentLimits() throws HarnessException {
        return unsafeAgentBlock(getSettings());
    }

    /** POST /settings {"unsafe_agent": {"limits": ...}} -- change the server's unsafe agent
     * limits for the next run (any value above zero; no upper bound). A 422 carries the
     * server's reason. Returns the updated limits block. */
    public com.google.gson.JsonObject setUnsafeAgentLimits(java.util.Map<String, Number> limits)
            throws HarnessException {
        java.util.Map<String, Object> body = java.util.Map.of("unsafe_agent", java.util.Map.of("limits", limits));
        HttpRequest req = newRequestBuilder("/settings", shortTimeout())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body))).build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() == 422) throw unsafeAgentRejection(422, resp.body());
        if (resp.statusCode() != 200) throw httpFailure(resp.statusCode());
        return unsafeAgentBlock(responseObject(resp.body()));
    }

    private static com.google.gson.JsonObject unsafeAgentBlock(com.google.gson.JsonObject settings)
            throws HarnessException {
        var block = settings == null ? null : settings.get("unsafe_agent");
        if (block == null || !block.isJsonObject() || !block.getAsJsonObject().has("limits")
                || !block.getAsJsonObject().get("limits").isJsonObject()) {
            throw failed("malformed", "the harness reports no unsafe agent limits");
        }
        return block.getAsJsonObject();
    }

    /** POST /identities/session-headers -- supply ANOTHER identity's real session
     * headers for cross-identity (Autorize-style) access-control testing. Held in
     * memory only server-side (never persisted or logged -- see identity_headers.py),
     * exactly like configuring Autorize's low-privilege cookie. Returns the current
     * set of configured identity names for the host. */
    public com.google.gson.JsonObject setSessionHeaders(String host, String name, String role,
                                                        java.util.Map<String, String> headers)
            throws HarnessException {
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("host", host);
        body.put("name", name);
        body.put("role", role == null || role.isBlank() ? "user" : role);
        body.put("headers", headers == null ? java.util.Map.of() : headers);
        return postJson("/identities/session-headers", body, shortTimeout());
    }

    /** POST /crawl -- discover the app's endpoint surface (JS-mined). Network-
     * bound, so uses the longer analysis timeout. */
    public com.google.gson.JsonObject crawl(String baseUrl, java.util.Map<String, String> headers,
                                            int maxPages, int maxDepth) throws HarnessException {
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("base_url", baseUrl);
        if (headers != null) body.put("headers", headers);
        body.put("max_pages", maxPages);
        body.put("max_depth", maxDepth);
        return postJson("/crawl", body, longTimeout());
    }

    /** POST /probe-missing-auth -- fire endpoints auth-stripped, flag substantive 2xx. */
    public com.google.gson.JsonObject probeMissingAuth(java.util.Map<String, Object> body) throws HarnessException {
        return postJson("/probe-missing-auth", body, longTimeout());
    }

    /** POST /crawl-roles -- crawl per role and build the access matrix + IDOR/
     * auth-bypass candidates. `roles` is a list of {role, headers}. Network- and
     * probe-heavy, so the long timeout. */
    public com.google.gson.JsonObject crawlRoles(String baseUrl,
                                                 java.util.List<java.util.Map<String, Object>> roles,
                                                 int maxPages) throws HarnessException {
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("base_url", baseUrl);
        body.put("roles", roles);
        body.put("max_pages", maxPages);
        return postJson("/crawl-roles", body, longTimeout());
    }

    /** POST /active-probe -- run the iterative agent then integrate (F4+F2). LLM
     * in the loop, so the long timeout. */
    public com.google.gson.JsonObject activeProbe(com.harness.llm.model.AnalysisModels.HttpExchange exchange,
                                                  String hypothesis, String specialty, String model, int stepBudget)
            throws HarnessException {
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("exchange", exchange);
        body.put("hypothesis", hypothesis);
        body.put("specialty", specialty);
        body.put("model", model == null ? "" : model);
        body.put("step_budget", stepBudget);
        return postJson("/active-probe", body, longTimeout());
    }

    /** POST /retry-agents -- re-run one specialist up to the per-vuln policy cap. */
    public com.google.gson.JsonObject retryAgents(com.harness.llm.model.AnalysisModels.HttpExchange exchange,
                                                  String agentClass, java.util.Map<String, Object> policyOverrides)
            throws HarnessException {
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("exchange", exchange);
        body.put("agent_class", agentClass);
        if (policyOverrides != null) body.put("policy_overrides", policyOverrides);
        return postJson("/retry-agents", body, longTimeout());
    }

    /** POST /plan-allocation -- prioritize competing vulnerabilities under the
     * remaining budget. use_llm_priority may invoke the cloud model, so long timeout. */
    public com.google.gson.JsonObject planAllocation(java.util.List<java.util.Map<String, Object>> candidates,
                                                     boolean useLlmPriority) throws HarnessException {
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("candidates", candidates);
        body.put("use_llm_priority", useLlmPriority);
        return postJson("/plan-allocation", body, useLlmPriority ? longTimeout() : shortTimeout());
    }

    /** GET /tools (optionally filtered by vulnerability_class). */
    public com.google.gson.JsonObject tools(String vulnerabilityClass) throws HarnessException {
        String path = "/tools";
        if (vulnerabilityClass != null && !vulnerabilityClass.isBlank()) {
            path += "?vulnerability_class=" + URLEncoder.encode(vulnerabilityClass, StandardCharsets.UTF_8);
        }
        return getJson(path, shortTimeout());
    }

    /** POST /tools/recommend -- tools for a finding, with commands templated to its URL. */
    public com.google.gson.JsonObject recommendTools(String vulnerabilityClass, String url) throws HarnessException {
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("vulnerability_class", vulnerabilityClass);
        body.put("url", url == null ? "" : url);
        return postJson("/tools/recommend", body, shortTimeout());
    }

    /** POST /scan/confidential -- deterministic secret/PII/internal-infra scan of a response. */
    public com.google.gson.JsonObject scanConfidential(com.harness.llm.model.AnalysisModels.HttpExchange exchange)
            throws HarnessException {
        return postJson("/scan/confidential", exchange, shortTimeout());
    }

    /** GET /engagement/{host} -- the fused, ranked worklist + pending actions. */
    public com.google.gson.JsonObject engagement(String host, int limit) throws HarnessException {
        String h = URLEncoder.encode(host, StandardCharsets.UTF_8);
        return getJson("/engagement/" + h + "?limit=" + limit, shortTimeout());
    }

    /** POST /engagement/{host}/advance -- re-crawl as the given roles and fold the
     * new surface back into the worklist (the closed loop, tester-driven). */
    public com.google.gson.JsonObject engagementAdvance(String host, String baseUrl,
                                                        java.util.List<java.util.Map<String, Object>> roles)
            throws HarnessException {
        String h = URLEncoder.encode(host, StandardCharsets.UTF_8);
        java.util.Map<String, Object> body = new java.util.HashMap<>();
        body.put("base_url", baseUrl);
        body.put("roles", roles);
        return postJson("/engagement/" + h + "/advance", body, longTimeout());
    }

    /** The POST /engagement/{host}/run body; unsafe_mode is present only when `unsafe`. */
    static java.util.Map<String, Object> engagementRunBody(String baseUrl, int maxTargets, int maxRounds,
                                                           boolean execute, boolean unsafe) {
        java.util.Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("base_url", baseUrl == null ? "" : baseUrl);
        body.put("max_targets", maxTargets);
        body.put("max_rounds", maxRounds);
        body.put("execute", execute);
        if (unsafe) body.put("unsafe_mode", true);
        return body;
    }

    /** POST /engagement/{host}/run -- the engagement driver (plan only unless execute and
     * engagement.driver_execute). Carries unsafe_mode: true only while the operator has it on.
     * Every 403 names the server's reason: the unsafe-mode refusal, or for a safe run the
     * operating-profile / active-traffic denial. */
    public com.google.gson.JsonObject engagementRun(String host, String baseUrl, int maxTargets, int maxRounds,
                                                    boolean execute) throws HarnessException {
        boolean unsafe = unsafeModeOn;
        String path = "/engagement/" + URLEncoder.encode(host, StandardCharsets.UTF_8) + "/run";
        HttpRequest req = newRequestBuilder(path, longTimeout())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(
                        engagementRunBody(baseUrl, maxTargets, maxRounds, execute, unsafe))))
                .build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        if (resp.statusCode() == 403) {
            throw unsafe ? unsafeRefusal(resp.body()) : refusal(resp.body(), "the harness refused the engagement run");
        }
        if (resp.statusCode() != 200) throw httpFailure(resp.statusCode());
        return responseObject(resp.body());
    }

    /** GET /activity?since=N -- the live agent-activity feed (V1). since=0 primes a snapshot. */
    public com.harness.llm.model.AnalysisModels.ActivitySnapshot activitySince(long sinceSeq) throws HarnessException {
        com.google.gson.JsonObject o = getJson("/activity?since=" + sinceSeq, Duration.ofSeconds(5));
        return gson.fromJson(o, com.harness.llm.model.AnalysisModels.ActivitySnapshot.class);
    }

    // ==================================================================
    // The unsafe-mode agent: /unsafe-agent/runs and its run routes. The
    // server admits every call (auth, then unsafe mode on with a valid
    // acknowledgement for the run's target) and answers a refusal with its
    // reason, which these methods carry to the caller as text. No body names
    // an actor: the server takes it from the credential.
    // ==================================================================

    static final String UA_START = "post /unsafe-agent/runs";
    static final String UA_STATUS = "get /unsafe-agent/runs/{run_id}";
    static final String UA_APPROVALS = "get /unsafe-agent/runs/{run_id}/approvals";
    static final String UA_APPROVAL = "get /unsafe-agent/runs/{run_id}/approvals/{request_id}";
    static final String UA_ANSWER = "post /unsafe-agent/runs/{run_id}/approvals/{request_id}";
    static final String UA_STEER = "post /unsafe-agent/runs/{run_id}/steer";
    static final String UA_PAUSE = "post /unsafe-agent/runs/{run_id}/pause";
    static final String UA_RESUME = "post /unsafe-agent/runs/{run_id}/resume";
    static final String UA_CANCEL = "post /unsafe-agent/runs/{run_id}/cancel";

    /** "method path" of each unsafe-agent route this client calls: the only source of their
     * paths (ApiContractDriftTest checks each against api/openapi.json). */
    public static final java.util.List<String> UNSAFE_AGENT_ROUTES = java.util.List.of(
            UA_START, UA_STATUS, UA_APPROVALS, UA_APPROVAL, UA_ANSWER, UA_STEER, UA_PAUSE, UA_RESUME, UA_CANCEL);

    /** The path of `route` for run `runId` (and approval `requestId`), each id path-encoded. */
    static String unsafeAgentPath(String route, String runId, int requestId) {
        String path = route.substring(route.indexOf(' ') + 1);
        if (path.contains("{run_id}")) {
            if (runId == null || runId.isBlank()) throw new IllegalArgumentException("no unsafe agent run id");
            path = path.replace("{run_id}",
                    URLEncoder.encode(runId.trim(), StandardCharsets.UTF_8).replace("+", "%20"));
        }
        return path.replace("{request_id}", Integer.toString(requestId));
    }

    /** POST /unsafe-agent/runs: start a run against the acknowledged target. */
    public com.harness.llm.model.UnsafeAgentModels.RunView unsafeAgentStart(
            com.harness.llm.model.AnalysisModels.UnsafeAgentStartRequest request) throws HarnessException {
        return unsafeAgentCall(UA_START, null, 0, request, com.harness.llm.model.UnsafeAgentModels.RunView.class);
    }

    /** GET /unsafe-agent/runs/{id}: phase, budgets, pause cause, leads by tier. */
    public com.harness.llm.model.UnsafeAgentModels.RunView unsafeAgentStatus(String runId) throws HarnessException {
        return unsafeAgentCall(UA_STATUS, runId, 0, null, com.harness.llm.model.UnsafeAgentModels.RunView.class);
    }

    /** GET /unsafe-agent/runs/{id}/approvals: the confirmations the run waits on. */
    public com.harness.llm.model.UnsafeAgentModels.ApprovalsReply unsafeAgentApprovals(String runId)
            throws HarnessException {
        return unsafeAgentCall(UA_APPROVALS, runId, 0, null,
                com.harness.llm.model.UnsafeAgentModels.ApprovalsReply.class);
    }

    /** GET /unsafe-agent/runs/{id}/approvals/{request_id}: one confirmation with nothing cut out. */
    public com.harness.llm.model.UnsafeAgentModels.PendingApproval unsafeAgentApproval(String runId, int requestId)
            throws HarnessException {
        return unsafeAgentCall(UA_APPROVAL, runId, requestId, null,
                com.harness.llm.model.UnsafeAgentModels.PendingApproval.class);
    }

    /** POST /unsafe-agent/runs/{id}/approvals/{request_id}: one answer, {"approved": bool} only. */
    public com.harness.llm.model.UnsafeAgentModels.AnswerReply unsafeAgentAnswer(String runId, int requestId,
                                                                                boolean approved)
            throws HarnessException {
        var body = new com.harness.llm.model.AnalysisModels.UnsafeAgentAnswer();
        body.approved = approved;
        return unsafeAgentCall(UA_ANSWER, runId, requestId, body,
                com.harness.llm.model.UnsafeAgentModels.AnswerReply.class);
    }

    /** POST /unsafe-agent/runs/{id}/steer: an operator note for the next turn. */
    public com.harness.llm.model.UnsafeAgentModels.SteerReply unsafeAgentSteer(String runId, String note)
            throws HarnessException {
        var body = new com.harness.llm.model.AnalysisModels.UnsafeAgentSteer();
        body.note = note;
        return unsafeAgentCall(UA_STEER, runId, 0, body, com.harness.llm.model.UnsafeAgentModels.SteerReply.class);
    }

    /** POST /unsafe-agent/runs/{id}/pause. */
    public com.harness.llm.model.UnsafeAgentModels.RunView unsafeAgentPause(String runId) throws HarnessException {
        return unsafeAgentCall(UA_PAUSE, runId, 0, null, com.harness.llm.model.UnsafeAgentModels.RunView.class);
    }

    /** POST /unsafe-agent/runs/{id}/resume: continue a paused run from its saved state. */
    public com.harness.llm.model.UnsafeAgentModels.RunView unsafeAgentResume(String runId) throws HarnessException {
        return unsafeAgentCall(UA_RESUME, runId, 0, null, com.harness.llm.model.UnsafeAgentModels.RunView.class);
    }

    /** POST /unsafe-agent/runs/{id}/cancel. */
    public com.harness.llm.model.UnsafeAgentModels.RunView unsafeAgentCancel(String runId) throws HarnessException {
        return unsafeAgentCall(UA_CANCEL, runId, 0, null, com.harness.llm.model.UnsafeAgentModels.RunView.class);
    }

    private <T> T unsafeAgentCall(String route, String runId, int requestId, Object body, Class<T> type)
            throws HarnessException {
        HttpRequest.Builder b = newRequestBuilder(unsafeAgentPath(route, runId, requestId), shortTimeout());
        HttpRequest req = route.startsWith("get ") ? b.GET().build()
                : b.header("Content-Type", "application/json")
                   .POST(HttpRequest.BodyPublishers.ofString(body == null ? "{}" : gson.toJson(body))).build();
        HttpResponse<String> resp = sendBounded(req);
        requireAuthenticatedResponse(resp);
        int status = resp.statusCode();
        if (status == 403) throw refusal(resp.body(), "the harness refused the unsafe agent call");
        if (status == 404 || status == 409 || status == 422) throw unsafeAgentRejection(status, resp.body());
        if (status != 200) throw httpFailure(status);
        T parsed = parseTypedResponse(resp.body(), type);
        if (parsed == null) throw failed("malformed", "Harness returned no unsafe agent reply; details withheld.");
        return parsed;
    }

    /** A 404/409/422 answer: the server's detail (a string, or FastAPI's list of field errors). */
    static HarnessException unsafeAgentRejection(int status, String body) {
        String label = status == 404 ? "Not found (404): " : status == 409 ? "Conflict (409): " : "Rejected (422): ";
        String reason = null;
        try {
            var detail = responseObject(body).get("detail");
            if (detail != null && detail.isJsonPrimitive() && detail.getAsJsonPrimitive().isString()) {
                reason = UnsafeModeStatus.clean(detail.getAsString());
            } else if (detail != null && detail.isJsonArray()) {
                java.util.List<String> parts = new java.util.ArrayList<>();
                for (var item : detail.getAsJsonArray()) {
                    if (!item.isJsonObject()) continue;
                    var o = item.getAsJsonObject();
                    String msg = stringField(o, "msg") ? o.get("msg").getAsString() : null;
                    String loc = o.has("loc") && o.get("loc").isJsonArray() ? o.get("loc").toString() : "";
                    if (msg != null) parts.add((loc.isEmpty() ? "" : loc + " ") + msg);
                }
                reason = parts.isEmpty() ? null : UnsafeModeStatus.clean(String.join("; ", parts));
            }
        } catch (HarnessException unreadable) {
            reason = null;
        }
        return failed(status == 409 ? "conflict" : "rejected",
                label + (reason == null ? "the harness rejected the unsafe agent call" : reason));
    }
}
