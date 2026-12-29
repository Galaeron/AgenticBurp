package com.harness.llm;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.harness.llm.logic.CommandInjectionSleeps;
import com.harness.llm.logic.CsrfForgery;
import com.harness.llm.logic.SubdomainTakeoverLogic;
import com.harness.llm.model.AnalysisModels.CollaboratorObservation;
import com.harness.llm.model.AnalysisModels.IdentityCompareObservation;
import com.harness.llm.model.AnalysisModels.LogoutInvalidationObservation;
import com.harness.llm.model.AnalysisModels.OobInteractionObservation;
import com.harness.llm.model.AnalysisModels.OobPayloadObservation;
import com.harness.llm.model.AnalysisModels.PoolProbeObservation;
import com.harness.llm.model.AnalysisModels.SessionFixationObservation;
import com.harness.llm.model.AnalysisModels.SubdomainTakeoverObservation;
import com.harness.llm.logic.ExchangeFingerprint;
import com.harness.llm.logic.FileUploadProbe;
import com.harness.llm.logic.IdentityCandidateResolver;
import com.harness.llm.logic.IdentityLabelResolver;
import com.harness.llm.logic.JwtProbes;
import com.harness.llm.logic.MassAssignmentProbe;
import com.harness.llm.logic.PlanePolicy;
import com.harness.llm.logic.PoolCandidateResolver;
import com.harness.llm.logic.SsrfCallbackLogic;
import com.harness.llm.logic.UrlIdentifierDiff;
import com.harness.llm.logic.XssPayloads;
import com.harness.llm.logic.XxeCollaboratorLogic;
import com.harness.llm.model.AnalysisModels.TestPlan;
import com.harness.llm.model.AnalysisModels.ValidationSubmission;
import com.harness.llm.model.AnalysisModels.CryptoTransportObservation;
import com.harness.llm.model.AnalysisModels.CspClickjackingObservation;
import com.harness.llm.model.AnalysisModels.HeaderInjectionObservation;
import com.harness.llm.model.AnalysisModels.OpenRedirectObservation;
import com.harness.llm.model.AnalysisModels.CsrfObservation;
import com.harness.llm.model.AnalysisModels.CsrfReadBackObservation;
import com.harness.llm.model.AnalysisModels.CommandInjectionObservation;
import com.harness.llm.model.AnalysisModels.CommandInjectionProbeObservation;
import com.harness.llm.model.AnalysisModels.NoSqlObservation;
import com.harness.llm.model.AnalysisModels.SstiObservation;
import com.harness.llm.model.AnalysisModels.SstiProbeObservation;
import com.harness.llm.model.AnalysisModels.XssObservation;
import com.harness.llm.model.AnalysisModels.XssProbeObservation;
import com.harness.llm.model.AnalysisModels.WebCachePoisoningObservation;
import com.harness.llm.model.AnalysisModels.InfoDisclosureObservation;
import com.harness.llm.model.AnalysisModels.ObservationSubmission;
import com.harness.llm.model.AnalysisModels.ObservationVerdict;
import com.harness.llm.model.AnalysisModels.CorsObservation;
import com.harness.llm.model.AnalysisModels.RateLimitObservation;
import com.harness.llm.model.AnalysisModels.RateLimitSendObservation;
import com.harness.llm.model.AnalysisModels.WebsocketObservation;
import com.harness.llm.model.AnalysisModels.MassAssignmentObservation;
import com.harness.llm.model.AnalysisModels.MassAssignmentSendObservation;
import com.harness.llm.model.AnalysisModels.RaceObservation;
import com.harness.llm.model.AnalysisModels.RaceAttemptObservation;
import com.harness.llm.model.AnalysisModels.FileUploadObservation;
import com.harness.llm.model.AnalysisModels.DeserializationObservation;
import com.harness.llm.model.AnalysisModels.OAuthObservation;
import com.harness.llm.model.AnalysisModels.SmugglingObservation;
import com.harness.llm.model.AnalysisModels.SqlInjectionObservation;
import com.harness.llm.model.AnalysisModels.WorkflowReplayObservation;
import com.harness.llm.model.AnalysisModels.SqlProbeObservation;
import com.harness.llm.model.AnalysisModels.JwtObservation;
import com.harness.llm.model.AnalysisModels.JwtSendObservation;

import javax.swing.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.regex.Pattern;

/**
 * Typed, policy-aware Burp execution plane. Each capability has its own
 * narrowly-scoped executor; there is deliberately no generic "mutate this
 * request" path controlled by model output.
 */
public final class ValidationExecutor {
    private static final int MAX_BURST = 5;
    private final MontoyaApi api;
    private final HarnessClient client;
    private final Map<String, HttpRequestResponse> sources = new ConcurrentHashMap<>();
    private final Map<String, HttpRequestResponse> exchangePool = new ConcurrentHashMap<>();
    // The dispatch (nonce + live policy) each running plan holds, and
    // the plans in flight, so one plan never runs twice at once.
    private final Map<String, HarnessClient.PlaneDispatch> dispatches = new ConcurrentHashMap<>();
    private final Set<String> inFlight = ConcurrentHashMap.newKeySet();
    // The plans whose running dispatch has already submitted a result.
    private final Set<String> submitted = ConcurrentHashMap.newKeySet();

    /** The operator's choice of a captured exchange: an index into `labels`, negative to cancel. */
    interface Picker { int pick(String message, String title, String[] labels); }

    private Picker picker = (message, title, labels) -> JOptionPane.showOptionDialog(null, message, title,
            JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, labels, labels[0]);

    /** Tests answer the dialog. */
    void setPicker(Picker picker) { this.picker = picker; }

    public ValidationExecutor(MontoyaApi api, HarnessClient client) {
        this.api = api;
        this.client = client;
    }

    public void registerExchange(HttpRequestResponse rr) {
        if (rr == null) return;
        try { exchangePool.put(exchangeFingerprint(rr), rr); } catch (Exception ignored) {}
    }

    public void registerSources(HttpRequestResponse rr, Iterable<TestPlan> plans) {
        registerExchange(rr);
        for (TestPlan plan : plans) if (plan != null && plan.id != null) sources.put(plan.id, rr);
    }

    public void execute(TestPlan plan, BiConsumer<String, String> onComplete) {
        if (plan == null || plan.id == null) { onComplete.accept("ERROR", "No test plan supplied."); return; }
        HttpRequestResponse source = sources.get(plan.id);
        if (source == null) { onComplete.accept("ERROR", "Captured exchange is no longer available."); return; }
        if (!"burp".equalsIgnoreCase(plan.execution_plane)) { onComplete.accept("ERROR", "Plan is not assigned to Burp."); return; }
        // An out-of-scope source is refused here and nothing is recorded:
        // "rejected" would read as tested clean, and nothing was tested.
        if (!source.request().isInScope()) { onComplete.accept("REJECTED", "Out-of-scope request refused; nothing was sent or recorded."); return; }
        if (!exchangeFingerprint(source).equals(plan.source_exchange_hash)) { onComplete.accept("REJECTED", "Source request fingerprint does not match the plan."); return; }
        if (!inFlight.add(plan.id)) { onComplete.accept("ERROR", "This plan is already running."); return; }

        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() {
                // The harness dispatches the plan first and hands back the
                // live policy; without a dispatch nothing is sent.
                HarnessClient.PlaneDispatch dispatch;
                try {
                    dispatch = client.dispatchPlan(plan.id, plan.source_exchange_hash);
                } catch (Exception e) {
                    Outcome o = new Outcome(); o.status = "error";
                    o.detail = "The harness did not dispatch this plan; nothing was sent: " + e.getMessage();
                    outcomes.put(plan.id, o);
                    return null;
                }
                dispatches.put(plan.id, dispatch);
                try {
                    switch (plan.capability) {
                        case "reflection_context_validation" -> reflection(plan, source);
                        case "bounded_rate_limit_probe" -> rateLimit(plan, source);
                        case "workflow_replay_compare" -> workflowReplay(plan, source);
                        case "authorization_boundary_compare", "cross_identity_compare" -> identityCompare(plan, source);
                        case "controlled_callback_probe" -> controlledCallbackProbe(plan, source);
                        case "session_fixation_compare" -> sessionFixationCompare(plan, source);
                        case "logout_invalidation_compare" -> logoutInvalidationCompare(plan, source);
                        case "csp_clickjacking_validation" -> cspClickjacking(plan, source);
                        case "info_disclosure_scan" -> infoDisclosureScan(plan, source);
                        case "cors_misconfiguration_detection" -> corsMisconfig(plan, source);
                        case "open_redirect_validation" -> openRedirect(plan, source);
                        case "jwt_validation" -> jwtForgery(plan, source);
                        case "xxe_validation" -> xxeValidation(plan, source);
                        case "csrf_validation" -> csrfValidation(plan, source);
                        case "ssti_validation" -> sstiValidation(plan, source);
                        case "deserialization_format_confirmation" -> deserializationFormatScan(plan, source);
                        case "command_injection_validation" -> commandInjectionTiming(plan, source);
                        case "race_condition_validation" -> raceConditionBurst(plan, source);
                        case "header_injection_validation" -> headerInjection(plan, source);
                        case "api_security_validation" -> apiSecurityMassAssignment(plan, source);
                        case "file_upload_validation" -> fileUploadEicarProbe(plan, source);
                        case "crypto_transport_validation" -> cryptoTransport(plan, source);
                        case "http_request_smuggling_detection" -> httpRequestSmuggling(plan, source);
                        case "nosql_validation" -> nosqlInjection(plan, source);
                        case "oauth_flow_validation" -> oauthFlow(plan, source);
                        case "sql_injection_validation" -> sqlInjection(plan, source);
                        case "subdomain_takeover_detection" -> subdomainTakeover(plan, source);
                        case "web_cache_poisoning_detection" -> webCachePoisoning(plan, source);
                        case "websocket_cswsh_validation" -> websocketCswsh(plan, source);
                        default -> submit(plan, source, "inconclusive", "No typed executor exists for capability '"+plan.capability+"'.");
                    }
                    // An arm that swallowed a refused send and returned without
                    // a result: the refusal is still reported (submit() words it).
                    if (dispatch.policy.refusal() != null && !submitted.contains(plan.id)) {
                        submit(plan, source, "error", "");
                    }
                } catch (Exception e) {
                    Outcome o=new Outcome(); o.status="error"; o.detail="Validation failed: "+e.getMessage();
                    outcomes.put(plan.id, o);
                    submit(plan, source, o.status, o.detail);
                } finally {
                    dispatches.remove(plan.id);
                    submitted.remove(plan.id);
                }
                return null;
            }
            @Override protected void done() { inFlight.remove(plan.id); Outcome o=outcomes.remove(plan.id); if(o==null)o=new Outcome(); onComplete.accept(o.status.toUpperCase(Locale.ROOT), o.detail); }
        }.execute();
    }

    /** `request` carrying the dispatch's traffic marker (any copy it had replaced); unchanged when off. */
    static HttpRequest withMarker(HarnessClient.PlaneDispatch dispatch, HttpRequest request) {
        if (dispatch.markerHeader == null) return request;
        return request.withRemovedHeader(dispatch.markerHeader)
                .withAddedHeader(dispatch.markerHeader, dispatch.markerValue);
    }

    /** A send the plan's live policy, the target scope or a missing probe refused. */
    private static final class PlaneRefusedException extends RuntimeException {
        PlaneRefusedException(String reason) { super(refusalLine(reason)); }
    }

    private static final String OUT_OF_SCOPE = "Out of scope: ";
    private static final String NOT_TESTED = "Not tested: ";

    /** The line a refused run shows: a scope or probe refusal is worded as itself. */
    private static String refusalLine(String reason) {
        return reason.startsWith(OUT_OF_SCOPE) || reason.startsWith(NOT_TESTED) ? reason
                : "Refused by the live plane policy: " + reason;
    }

    /**
     * The one way an executor sends. The request must be in Burp's target scope at this
     * moment, whichever exchange it was built from (an arm may replay one the operator picked
     * from the pool) and inside the engagement's limits; then the plan's dispatch policy decides (mutating methods need
     * active_enabled and allow_mutating_replay; every send counts against the request
     * budget). A redirect is returned, never followed, so no cookie leaves for another host.
     */
    private HttpRequestResponse send(TestPlan plan, HttpRequest request) {
        HarnessClient.PlaneDispatch dispatch = plan == null ? null : dispatches.get(plan.id);
        if (dispatch == null) throw new PlaneRefusedException("the plan was not dispatched");
        if (!request.isInScope()) {
            throw new PlaneRefusedException(dispatch.policy.stop(OUT_OF_SCOPE + netloc(request.url())
                    + " is not in Burp's target scope; the request to it was not sent."));
        }
        String limited = dispatch.limits.refusal(request.url());
        for (HttpHeader h : request.headers()) if (limited == null) limited = dispatch.limits.headerRefusal(h.name(), h.value());
        if (limited != null) throw new PlaneRefusedException(dispatch.policy.stop(limited));
        String refusal = dispatch.policy.authorize(request.method());
        if (refusal != null) throw new PlaneRefusedException(refusal);
        return api.http().sendRequest(withMarker(dispatch, request));
    }

    /**
     * `request` with the header `name: value`, added when it is missing and replacing every
     * copy it had. A request that then does not carry exactly that header ends the run as not
     * tested: an answer to it would say nothing about the probe.
     */
    private HttpRequest withProbeHeader(TestPlan plan, HttpRequest request, String name, String value) {
        HttpRequest probe = request.withRemovedHeader(name).withAddedHeader(name, value);
        List<String> carried = new ArrayList<>();
        for (HttpHeader h : probe.headers()) if (h.name() != null && h.name().equalsIgnoreCase(name)) carried.add(h.value());
        if (carried.equals(List.of(value))) return probe;
        HarnessClient.PlaneDispatch dispatch = dispatches.get(plan.id);
        String reason = NOT_TESTED + "the request could not be given the header " + name + ": " + value
                + "; the probe was not sent.";
        throw new PlaneRefusedException(dispatch == null ? reason : dispatch.policy.stop(reason));
    }

    /** reflection_context_validation posts at most this much response body in all. */
    private static final int XSS_BODY_LIMIT = 65536;
    private static final int XSS_TOTAL_BODY_LIMIT = 1 << 20;
    private static final int XSS_MAX_PROBES = 400;

    /**
     * Sends every XssPayloads template, each with a fresh unique canary, to
     * every mutable parameter (bounded: 4 templates per parameter, at most
     * XSS_MAX_PROBES), and posts what came back. The harness decides whether a
     * reflected payload executes where it landed (proof is bound to the
     * injected payload). A body is posted only
     * when its canary came back, capped per probe and in all; a body not
     * posted in full is marked body_truncated.
     */
    private void reflection(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        List<HttpParameter> targets = new ArrayList<>();
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            targets.add(p);
        }
        XssObservation o = new XssObservation();
        int bodyBudget = XSS_TOTAL_BODY_LIMIT;
        outer:
        for (HttpParameter param : targets) {
            List<String> tried = new ArrayList<>();
            String template;
            while ((template = XssPayloads.nextTemplate(tried)) != null) {
                if (o.probes.size() >= XSS_MAX_PROBES) break outer;
                tried.add(template);
                String canary = "LLMHARNESS_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
                var rr = send(plan, req.withParameter(
                        HttpParameter.parameter(param.name(), XssPayloads.render(template, canary), param.type())));
                String body = rr.response() == null ? null : rr.response().bodyToString();
                XssProbeObservation probe = new XssProbeObservation();
                probe.parameter = param.name();
                probe.template = template;
                probe.canary = canary;
                probe.response_received = body != null;
                probe.canary_in_body = body != null && body.contains(canary);
                if (probe.canary_in_body) {
                    int keep = Math.min(body.length(), Math.min(XSS_BODY_LIMIT, bodyBudget));
                    probe.body = body.substring(0, keep);
                    probe.body_truncated = keep < body.length();
                    bodyBudget -= keep;
                }
                o.probes.add(probe);
            }
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.xss = o;
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // bounded_rate_limit_probe -- replays the captured request MAX_BURST
    // times and posts every send. The harness judges: throttling
    // seen means the endpoint IS limited; none is weak evidence only.
    // ---------------------------------------------------------------
    private static final int RATE_LIMIT_BODY_CAP = 16384;

    private void rateLimit(TestPlan plan, HttpRequestResponse source) {
        RateLimitObservation o = new RateLimitObservation();
        o.burst = MAX_BURST;
        for (int i = 0; i < MAX_BURST; i++) {
            var resp = send(plan, source.request()).response();
            RateLimitSendObservation s = new RateLimitSendObservation();
            if (resp != null) {
                s.status_code = resp.statusCode();
                s.retry_after_present = resp.hasHeader("Retry-After");
                String body = resp.bodyToString();
                s.body = body == null ? "" : body.substring(0, Math.min(body.length(), RATE_LIMIT_BODY_CAP));
            }
            o.sends.add(s);
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.rate_limit = o;
        observe(plan, source, obs);
    }

    /**
     * v4.1 correction. The v4 version of this method confirmed IDOR/authz
     * findings whenever two different captured identities received a
     * similar response for the *same URL* -- which cannot distinguish a
     * real authorization failure from a resource that is simply public
     * (a homepage, a public listing). See harness/identity_compare.py's
     * doc for the full rationale; this method's job is only to gather
     * the four HTTP observations that logic needs and hand off the
     * decision to it, rather than deciding here.
     *
     * For "cross_identity_compare" (object-level IDOR), the candidate
     * must reference a *different* object identifier than the source
     * (found via UrlIdentifierDiff) and the "attempt" is identity A's
     * session replayed with that identifier swapped in. For
     * "authorization_boundary_compare" (no identifier to swap -- e.g.
     * a low-privilege user hitting an admin-only URL) the candidate
     * must share the *same* URL, and the "attempt" is simply identity
     * A's own request replayed as-is.
     */
    private void identityCompare(TestPlan plan, HttpRequestResponse source) {
        identityCompareInternal(plan, source, null);
    }

    /**
     * Headless entry point: resolve the candidate by fingerprint instead of
     * prompting. A null fingerprint falls through to the dialog (identical
     * to identityCompare(plan, source) above); a non-null fingerprint with
     * no exchangePool match is its own distinct "inconclusive" outcome, not
     * silently treated as "no explicit candidate supplied".
     */
    public void identityCompare(TestPlan plan, HttpRequestResponse source, String candidateFingerprint) {
        if (candidateFingerprint == null) { identityCompareInternal(plan, source, null); return; }
        HttpRequestResponse explicit = exchangePool.get(candidateFingerprint);
        if (explicit == null) {
            poolUnavailable(plan, source, "unknown_fingerprint");
            return;
        }
        identityCompareInternal(plan, source, explicit);
    }

    /** Headless entry point for a caller that already holds the candidate HttpRequestResponse. */
    public void identityCompare(TestPlan plan, HttpRequestResponse source, HttpRequestResponse explicitCandidate) {
        identityCompareInternal(plan, source, explicitCandidate);
    }

    private void identityCompareInternal(TestPlan plan, HttpRequestResponse source, HttpRequestResponse explicitCandidate) {
        boolean isIdor = "cross_identity_compare".equals(plan.capability);

        IdentityCandidateResolver.Resolution r =
                IdentityCandidateResolver.resolve(source, exchangePool, isIdor, explicitCandidate);

        HttpRequestResponse candidate;
        UrlIdentifierDiff.Diff diff;
        switch (r.outcome) {
            case NO_CANDIDATES -> {
                poolUnavailable(plan, source, "no_candidates");
                return;
            }
            case NEEDS_PICKER -> {
                List<HttpRequestResponse> candidates = r.pickerCandidates;
                List<UrlIdentifierDiff.Diff> diffs = r.pickerDiffs;

                String host = netloc(source.request().url());
                Map<String, String> sessionLabelsByFingerprint = fetchSessionLookup(host);

                String[] labels = new String[candidates.size()];
                for (int i = 0; i < candidates.size(); i++) {
                    HttpRequestResponse rr = candidates.get(i);
                    String fullFingerprint = exchangeFingerprint(rr);
                    labels[i] = IdentityLabelResolver.labelFor(
                            rr.request().method(), rr.request().url(), fullFingerprint.substring(0, 8),
                            fullFingerprint, sessionLabelsByFingerprint);
                }
                final int[] selected = {-1};
                try {
                    selected[0] = picker.pick(
                            "Select the captured request made as the comparison identity (identity B).\n\n" +
                                    "This assertion is analyst-controlled; the harness will not invent credentials or session state.",
                            "Select comparison identity", labels);
                } catch (Exception e) {
                    poolUnavailable(plan, source, "cancelled");
                    return;
                }
                if (selected[0] < 0) { poolUnavailable(plan, source, "cancelled"); return; }

                candidate = candidates.get(selected[0]);
                diff = diffs.get(selected[0]);
            }
            default -> { // RESOLVED
                candidate = r.candidate;
                diff = r.diff;
            }
        }

        // The harness judges (an IDOR candidate with no differing identifier is
        // invalid there, so nothing is sent for it).
        IdentityCompareObservation o = new IdentityCompareObservation();
        o.identifier_changed = !isIdor || diff != null;
        if (o.identifier_changed) {
            var sourceReplay = send(plan, source.request());
            var candidateReplay = send(plan, candidate.request());
            o.source = poolProbe(sourceReplay);
            o.candidate = poolProbe(candidateReplay);
            if (sourceReplay.response() != null && candidateReplay.response() != null) {
                HttpRequest attemptReq = isIdor ? applyIdentifierSwap(source.request(), diff) : source.request();
                var attemptResp = send(plan, attemptReq);
                o.attempt = poolProbe(attemptResp);
                if (attemptResp.response() != null) {
                    try { o.anon = poolProbe(send(plan, stripIdentityHeaders(attemptReq))); } catch (Exception ignored) {}
                }
            }
        }
        ObservationSubmission s = new ObservationSubmission();
        s.identity_compare = o;
        observe(plan, source, s);
    }

    /**
     * Session fixation: compares a session cookie's value across a
     * pre-login and post-login exchange picked from the exchange pool.
     * No live replay needed -- both observations are already-captured
     * responses, so this is a pure comparison, unlike the other
     * capabilities in this file which send fresh requests.
     *
     * Cookie-name matching is a heuristic: common session-cookie name
     * patterns are tried first (session/sid/token/auth-shaped names,
     * plus the well-known framework defaults), falling back to any
     * cookie name present in both exchanges' Set-Cookie headers if no
     * pattern match is found. This can pick the wrong cookie on an
     * app with multiple stateful cookies -- the plan's raw detail
     * output includes which cookie name was actually compared, so a
     * wrong pick is visible and correctable, not silently wrong.
     */
    private void sessionFixationCompare(TestPlan plan, HttpRequestResponse source) {
        sessionFixationCompareInternal(plan, source, null);
    }

    /** Headless entry point: resolve the candidate by fingerprint instead of
     * prompting. Null falls through to the dialog; a non-null fingerprint
     * with no exchangePool match is its own distinct "inconclusive". */
    public void sessionFixationCompare(TestPlan plan, HttpRequestResponse source, String candidateFingerprint) {
        if (candidateFingerprint == null) { sessionFixationCompareInternal(plan, source, null); return; }
        HttpRequestResponse explicit = exchangePool.get(candidateFingerprint);
        if (explicit == null) {
            poolUnavailable(plan, source, "unknown_fingerprint");
            return;
        }
        sessionFixationCompareInternal(plan, source, explicit);
    }

    private void sessionFixationCompareInternal(TestPlan plan, HttpRequestResponse source, HttpRequestResponse explicitCandidate) {
        PoolCandidateResolver.Resolution r = PoolCandidateResolver.resolve(
                source, exchangePool,
                rr -> { try { return !extractSetCookiePairs(rr).isEmpty(); } catch (Exception e) { return false; } },
                explicitCandidate);

        HttpRequestResponse candidate;
        switch (r.outcome) {
            case NO_CANDIDATES -> {
                poolUnavailable(plan, source, "no_candidates");
                return;
            }
            case NEEDS_PICKER -> {
                List<HttpRequestResponse> candidates = r.pickerCandidates;
                String[] labels = new String[candidates.size()];
                for (int i = 0; i < candidates.size(); i++) {
                    HttpRequestResponse rr = candidates.get(i);
                    labels[i] = rr.request().method() + " " + rr.request().url() + " [" + exchangeFingerprint(rr).substring(0, 8) + "]";
                }
                int selected;
                try {
                    selected = picker.pick(
                            "Select the OTHER captured exchange to compare session cookies against\n"
                                    + "(pick the pre-login response if 'source' is post-login, or vice versa).\n\n"
                                    + "This assertion is analyst-controlled; the harness will not guess which is which.",
                            "Select comparison exchange", labels);
                } catch (Exception e) {
                    poolUnavailable(plan, source, "cancelled");
                    return;
                }
                if (selected < 0) { poolUnavailable(plan, source, "cancelled"); return; }
                candidate = candidates.get(selected);
            }
            default -> candidate = r.candidate; // RESOLVED
        }

        // The harness picks the session cookie both set and compares (nothing sent).
        SessionFixationObservation o = new SessionFixationObservation();
        o.source_cookies = extractSetCookiePairs(source);
        o.other_cookies = extractSetCookiePairs(candidate);
        ObservationSubmission s = new ObservationSubmission();
        s.session_fixation = o;
        observe(plan, source, s);
    }

    /**
     * Logout invalidation: the analyst picks the protected-resource
     * exchange (made using the session BEFORE logout) from the pool;
     * this method replays that SAME request (same cookie, unmodified)
     * now that the logout captured in `source` has already happened,
     * and checks whether the old session still works.
     */
    private void logoutInvalidationCompare(TestPlan plan, HttpRequestResponse source) {
        logoutInvalidationCompareInternal(plan, source, null);
    }

    /** Headless entry point: resolve the candidate by fingerprint instead of
     * prompting. Null falls through to the dialog; a non-null fingerprint
     * with no exchangePool match is its own distinct "inconclusive". */
    public void logoutInvalidationCompare(TestPlan plan, HttpRequestResponse source, String candidateFingerprint) {
        if (candidateFingerprint == null) { logoutInvalidationCompareInternal(plan, source, null); return; }
        HttpRequestResponse explicit = exchangePool.get(candidateFingerprint);
        if (explicit == null) {
            poolUnavailable(plan, source, "unknown_fingerprint");
            return;
        }
        logoutInvalidationCompareInternal(plan, source, explicit);
    }

    private void logoutInvalidationCompareInternal(TestPlan plan, HttpRequestResponse source, HttpRequestResponse explicitCandidate) {
        PoolCandidateResolver.Resolution r = PoolCandidateResolver.resolve(
                source, exchangePool, rr -> true, explicitCandidate);

        HttpRequestResponse protectedResource;
        switch (r.outcome) {
            case NO_CANDIDATES -> {
                poolUnavailable(plan, source, "no_candidates");
                return;
            }
            case NEEDS_PICKER -> {
                List<HttpRequestResponse> candidates = r.pickerCandidates;
                String[] labels = new String[candidates.size()];
                for (int i = 0; i < candidates.size(); i++) {
                    HttpRequestResponse rr = candidates.get(i);
                    labels[i] = rr.request().method() + " " + rr.request().url() + " [" + exchangeFingerprint(rr).substring(0, 8) + "]";
                }
                int selected;
                try {
                    selected = picker.pick(
                            "Select the pre-logout request to a PROTECTED resource, made with the SAME session "
                                    + "as the logout request being validated.\n\n"
                                    + "This assertion is analyst-controlled; the harness will not guess which request that is.",
                            "Select pre-logout protected request", labels);
                } catch (Exception e) {
                    poolUnavailable(plan, source, "cancelled");
                    return;
                }
                if (selected < 0) { poolUnavailable(plan, source, "cancelled"); return; }
                protectedResource = candidates.get(selected);
            }
            default -> protectedResource = r.candidate; // RESOLVED
        }

        LogoutInvalidationObservation o = new LogoutInvalidationObservation();
        o.pre_logout = poolProbe(protectedResource);
        var reuseReplay = send(plan, protectedResource.request());
        o.post_logout = poolProbe(reuseReplay);
        if (reuseReplay.response() != null) {
            try { o.anon = poolProbe(send(plan, stripIdentityHeaders(protectedResource.request()))); } catch (Exception ignored) {}
        }
        ObservationSubmission s = new ObservationSubmission();
        s.logout_invalidation = o;
        observe(plan, source, s);
    }

    /** An identity-pool arm that compared nothing posts why (no_candidates, cancelled, unknown_fingerprint). */
    private void poolUnavailable(TestPlan plan, HttpRequestResponse source, String reason) {
        ObservationSubmission s = new ObservationSubmission();
        switch (plan.capability) {
            case "session_fixation_compare" -> { s.session_fixation = new SessionFixationObservation(); s.session_fixation.unavailable = reason; }
            case "logout_invalidation_compare" -> { s.logout_invalidation = new LogoutInvalidationObservation(); s.logout_invalidation.unavailable = reason; }
            default -> { s.identity_compare = new IdentityCompareObservation(); s.identity_compare.unavailable = reason; }
        }
        observe(plan, source, s);
    }

    private static final int POOL_BODY_LIMIT = 65536;

    private static PoolProbeObservation poolProbe(HttpRequestResponse rr) {
        PoolProbeObservation p = new PoolProbeObservation();
        if (rr != null && rr.response() != null) {
            p.status_code = rr.response().statusCode();
            p.body = capText(rr.response().bodyToString(), POOL_BODY_LIMIT);
        }
        return p;
    }

    /** Parses Set-Cookie response headers into {@code name -> value}, first occurrence wins per name. */
    private static Map<String, String> extractSetCookiePairs(HttpRequestResponse rr) {
        Map<String, String> pairs = new LinkedHashMap<>();
        if (rr == null || rr.response() == null) return pairs;
        for (var header : rr.response().headers()) {
            if (!"Set-Cookie".equalsIgnoreCase(header.name())) continue;
            String value = header.value();
            int semi = value.indexOf(';');
            String nameValue = semi >= 0 ? value.substring(0, semi) : value;
            int eq = nameValue.indexOf('=');
            if (eq <= 0) continue;
            String name = nameValue.substring(0, eq).trim();
            String val = nameValue.substring(eq + 1).trim();
            pairs.putIfAbsent(name, val);
            if (pairs.size() >= 100) break;
        }
        return pairs;
    }

    /**
     * Swap the differing identifier (path segment or query value) into
     * {@code req}, keeping req's own headers/cookies/session -- i.e.
     * identity A's own credentials, pointed at identity B's object.
     * Verified against the Montoya API interface source
     * (HttpRequest.withPath / .withParameter) -- these are the same
     * primitives already used elsewhere in this file for the reflection
     * canary (withParameter) -- withPath is new to this method.
     */
    private static HttpRequest applyIdentifierSwap(HttpRequest req, UrlIdentifierDiff.Diff diff) {
        if (diff.isPathDiff()) {
            String path = req.path(); // path including query, per Montoya's HttpRequest#path()
            String query = "";
            int qIdx = path.indexOf('?');
            if (qIdx >= 0) { query = path.substring(qIdx); path = path.substring(0, qIdx); }
            String[] segments = path.split("/", -1);
            int seen = -1;
            for (int i = 0; i < segments.length; i++) {
                if (segments[i].isEmpty()) continue;
                seen++;
                if (seen == diff.pathSegmentIndex) { segments[i] = diff.valueB; break; }
            }
            return req.withPath(String.join("/", segments) + query);
        }
        return req.withParameter(HttpParameter.parameter(diff.queryKey, diff.valueB, HttpParameterType.URL));
    }

    /** Strip session-identifying headers to build an unauthenticated baseline probe. */
    private static HttpRequest stripIdentityHeaders(HttpRequest req) {
        return req.withRemovedHeader("Cookie").withRemovedHeader("Authorization");
    }

    /**
     * workflow_replay_compare -- replay the captured request untampered (the
     * control), then with the first numeric quantity/amount-shaped parameter
     * (price/amount/quantity/qty/discount/count/total/balance/value) holding a
     * positive value set to a negative one, and post both statuses and the
     * tamper's response body. The harness judges with client_trust_validator's
     * quantity-tamper rule: a 2xx alone never confirms. Cookies are
     * skipped, same reasoning as reflection().
     */
    private static final java.util.regex.Pattern WORKFLOW_QUANTITY_PARAM = java.util.regex.Pattern.compile(
            "(?i)^(price|amount|quantity|qty|discount|count|total|balance|value)$");
    private static final int WORKFLOW_BODY_LIMIT = 65536;

    private void workflowReplay(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        HttpParameter target = null;
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            if (p.name() != null && WORKFLOW_QUANTITY_PARAM.matcher(p.name()).matches() && isPositive(p.value())) {
                target = p;
                break;
            }
        }
        WorkflowReplayObservation o = new WorkflowReplayObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.workflow_replay = o;
        if (target == null) {
            // Nothing sent: the harness judges "no quantity-shaped parameter".
            observe(plan, source, obs);
            return;
        }
        o.parameter = target.name();
        o.original_value = target.value();
        o.tampered_value = negativeOf(target.value());
        o.control_status = status(send(plan, req));
        var tamper = send(plan, req.withParameter(HttpParameter.parameter(target.name(), o.tampered_value, target.type())));
        o.tamper_status = status(tamper);
        if (tamper != null && tamper.response() != null) {
            o.tamper_body = capText(tamper.response().bodyToString(), WORKFLOW_BODY_LIMIT);
        }
        observe(plan, source, obs);
    }

    static boolean isPositive(String s) {
        if (s == null) return false;
        try { double v = Double.parseDouble(s.trim()); return v > 0 && !Double.isInfinite(v); }
        catch (Exception e) { return false; }
    }

    /** A positive value negated and scaled up (x100, at least -100), as an integer when it is one. */
    static String negativeOf(String originalValue) {
        double v = Double.parseDouble(originalValue.trim());
        double tampered = -Math.max(v, 1.0) * 100;
        if (tampered == Math.rint(tampered) && Math.abs(tampered) < 1e15) {
            return Long.toString((long) tampered);
        }
        return Double.toString(tampered);
    }

    /**
     * controlled_callback_probe -- active mode only. Places a unique Burp
     * Collaborator payload (as an http:// URL) in each callback-shaped
     * parameter (at most 3), polls Collaborator up to ~10s and posts the
     * payloads (id, parameter, send time) and every interaction the client
     * returned; the harness binds interactions to payloads and judges. A
     * passive run sends nothing and posts active_mode=false. Needs Burp
     * Suite Professional with a Collaborator server.
     */
    private void controlledCallbackProbe(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        List<HttpParameter> candidates = new ArrayList<>();
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            if (SsrfCallbackLogic.isCallbackCandidateParam(p.name())) {
                candidates.add(p);
                if (candidates.size() >= 3) break;
            }
        }
        CollaboratorObservation o = new CollaboratorObservation();
        o.applicable = !candidates.isEmpty();
        o.active_mode = activeMode(plan);
        CollaboratorClient client = o.applicable && o.active_mode ? collaboratorClient(plan, source) : null;
        if (client != null) {
            try {
                for (HttpParameter p : candidates) o.payloads.add(oobPayload(client.generatePayload(), p.name()));
                o.collaborator_available = true;
            } catch (IllegalStateException e) {
                // generatePayload() throws when Collaborator is disabled.
                o.payloads.clear();
            }
        }
        for (int i = 0; i < o.payloads.size(); i++) {
            HttpParameter p = candidates.get(i);
            OobPayloadObservation payload = o.payloads.get(i);
            String calloutUrl = "http://" + payload.payload_host + "/";
            payload.sent_at_ms = System.currentTimeMillis();
            try {
                send(plan, req.withParameter(HttpParameter.parameter(p.name(), calloutUrl, p.type())));
                payload.sent = true;
            } catch (Exception ignored) {}
        }
        if (client != null && o.collaborator_available) collectInteractions(client, o);
        if (client != null || !o.applicable || !o.active_mode) postCollaborator(plan, source, o);
    }

    /** Whether the plan's dispatch policy has active mode on (Collaborator payloads need it). */
    private boolean activeMode(TestPlan plan) {
        HarnessClient.PlaneDispatch dispatch = dispatches.get(plan.id);
        return dispatch != null && dispatch.policy.activeEnabled();
    }

    /** A Collaborator client, or null after posting why there is none
     *  (unavailable -> observation; any other failure -> plumbing error). */
    private CollaboratorClient collaboratorClient(TestPlan plan, HttpRequestResponse source) {
        try {
            return api.collaborator().createClient();
        } catch (IllegalStateException e) {
            CollaboratorObservation o = new CollaboratorObservation();
            o.applicable = true;
            o.active_mode = true;
            postCollaborator(plan, source, o);
        } catch (Exception e) {
            statusFor(plan, source, "error", "Could not initialize Burp Collaborator: " + e.getMessage());
        }
        return null;
    }

    private static OobPayloadObservation oobPayload(CollaboratorPayload payload, String parameter) {
        OobPayloadObservation o = new OobPayloadObservation();
        o.payload_id = payload.id().toString();
        o.payload_host = payload.toString();
        o.parameter = parameter;
        return o;
    }

    /** Polls up to 5x2s (interactions take a few seconds to register) until an
     *  interaction carries one of our payload ids, then posts every interaction
     *  the client holds (at most 200): the harness decides which are bound. */
    private static void collectInteractions(CollaboratorClient client, CollaboratorObservation o) {
        Set<String> ids = new HashSet<>();
        for (OobPayloadObservation p : o.payloads) if (p.sent) ids.add(p.payload_id);
        if (ids.isEmpty()) return;
        poll(client, seen -> seen.stream().anyMatch(ids::contains));
        keepInteractions(client, o);
    }

    /** Polls up to 5x2s until `enough` holds of the payload ids that were called. */
    private static void poll(CollaboratorClient client, java.util.function.Predicate<Set<String>> enough) {
        for (int round = 0; round <= 5; round++) {
            Set<String> seen = new HashSet<>();
            for (Interaction i : client.getAllInteractions()) seen.add(i.id().toString());
            if (enough.test(seen) || round == 5) return;
            try { Thread.sleep(2000); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); return; }
        }
    }

    /** Every interaction the client holds (at most 200); each payload's first ones come first,
     *  so that a chatty resolver cannot push another payload's out. */
    private static void keepInteractions(CollaboratorClient client, CollaboratorObservation o) {
        o.interactions.clear();
        List<Interaction> all = new ArrayList<>(), rest = new ArrayList<>();
        Set<String> counted = new HashSet<>();
        for (Interaction i : client.getAllInteractions()) {
            (counted.add(i.id().toString() + i.type().name()) ? all : rest).add(i);
        }
        all.addAll(rest);
        for (Interaction i : all) {
            if (o.interactions.size() >= 200) break;
            OobInteractionObservation x = new OobInteractionObservation();
            x.payload_id = i.id().toString();
            x.type = i.type().name();
            x.time_ms = i.timeStamp().toInstant().toEpochMilli();
            o.interactions.add(x);
        }
    }

    private void postCollaborator(TestPlan plan, HttpRequestResponse source, CollaboratorObservation o) {
        ObservationSubmission s = new ObservationSubmission();
        s.collaborator = o;
        observe(plan, source, s);
    }

    private static final class Outcome { String status="inconclusive"; String detail=""; }
    private final Map<String, Outcome> outcomes = new ConcurrentHashMap<>();
    /** A plumbing status (inconclusive or error), shown and posted to /validation-results. */
    private void statusFor(TestPlan p, HttpRequestResponse s, String status, String summary) {
        Outcome o = new Outcome(); o.status = status; o.detail = summary; outcomes.put(p.id, o);
        submit(p, s, status, summary);
    }

    // ---------------------------------------------------------------
    // csp_clickjacking_validation -- passive, no new request. Posts the
    // captured response's framing headers; the harness judges them.
    // ---------------------------------------------------------------
    private void cspClickjacking(TestPlan plan, HttpRequestResponse source) {
        var resp = source.response();
        CspClickjackingObservation o = new CspClickjackingObservation();
        if (resp != null) {
            o.response_status = (int) resp.statusCode();
            o.content_type = resp.headerValue("Content-Type");
            o.content_security_policy = resp.headerValue("Content-Security-Policy");
            o.content_security_policy_report_only = resp.headerValue("Content-Security-Policy-Report-Only");
            o.x_frame_options = resp.headerValue("X-Frame-Options");
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.csp_clickjacking = o;
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // info_disclosure_scan -- passive, no new request. Posts the captured
    // response; the harness scans and judges it.
    // ---------------------------------------------------------------
    private static final int MAX_OBSERVED_BODY = 2_000_000;

    private void infoDisclosureScan(TestPlan plan, HttpRequestResponse source) {
        var resp = source.response();
        InfoDisclosureObservation o = new InfoDisclosureObservation();
        o.response_headers = new java.util.LinkedHashMap<>();
        o.response_body = "";
        if (resp != null) {
            o.response_status = (int) resp.statusCode();
            for (HttpHeader h : resp.headers()) {
                if (h.name() == null) continue;
                o.response_headers.merge(h.name(), h.value() == null ? "" : h.value(), (a, b) -> a + "\n" + b);
            }
            String body = resp.bodyToString();
            if (body != null) o.response_body = body.length() > MAX_OBSERVED_BODY ? body.substring(0, MAX_OBSERVED_BODY) : body;
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.info_disclosure = o;
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // cors_misconfiguration_detection -- adds a foreign Origin header to
    // the captured request and resends once. The harness judges the
    // observation.
    // ---------------------------------------------------------------
    private static final String CORS_PROBE_ORIGIN = "https://evil-harness-probe.example";

    private void corsMisconfig(TestPlan plan, HttpRequestResponse source) {
        HttpRequest probeReq = withProbeHeader(plan, source.request(), "Origin", CORS_PROBE_ORIGIN);
        var resp = send(plan, probeReq).response();
        CorsObservation o = new CorsObservation();
        o.probe_origin = CORS_PROBE_ORIGIN;
        o.response_received = resp != null;
        o.status_code = resp == null ? null : (int) resp.statusCode();
        o.access_control_allow_origin = resp == null ? null : resp.headerValue("Access-Control-Allow-Origin");
        o.access_control_allow_credentials = resp == null ? null : resp.headerValue("Access-Control-Allow-Credentials");
        ObservationSubmission obs = new ObservationSubmission();
        obs.cors = o;
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // open_redirect_validation -- reuses SsrfCallbackLogic's URL/redirect
    // -shaped parameter name heuristic (SSRF and open redirect target
    // near-identically-named parameters) rather than duplicating it.
    // The harness judges the observation.
    // ---------------------------------------------------------------
    private static final String OPEN_REDIRECT_PROBE_URL = "https://harness-redirect-probe.example/proof";

    private void openRedirect(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        HttpParameter target = null;
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            if (SsrfCallbackLogic.isCallbackCandidateParam(p.name())) { target = p; break; }
        }
        OpenRedirectObservation o = new OpenRedirectObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.open_redirect = o;
        if (target == null) {
            // Nothing sent: the harness judges "no redirect-shaped parameter".
            o.parameter = "";
            observe(plan, source, obs);
            return;
        }
        var rr = send(plan, req.withParameter(HttpParameter.parameter(target.name(), OPEN_REDIRECT_PROBE_URL, target.type())));
        var resp = rr.response();
        o.parameter = target.name();
        o.injected_url = OPEN_REDIRECT_PROBE_URL;
        o.response_received = resp != null;
        o.status_code = resp == null ? null : (int) resp.statusCode();
        o.location = resp == null ? null : resp.headerValue("Location");
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // header_injection_validation -- CRLF/HTTP response-header
    // injection. Appends %0d%0a (the transport-safe ENCODED form -- a
    // literal \r\n placed directly into an HttpParameter's value would
    // either get percent-encoded by Montoya before it ever reaches the
    // wire, or break the request Burp sends outright; real attackers
    // send the encoded form for exactly this reason, relying on the
    // TARGET SERVER's own decode-then-reflect code to be what
    // reintroduces the raw newline unsanitized) plus a harness-chosen
    // marker header to the same URL/redirect-shaped parameter
    // open_redirect_validation targets (SsrfCallbackLogic's heuristic, reused).
    // The harness judges the observation.
    // ---------------------------------------------------------------
    private static final String HEADER_INJECTION_MARKER_NAME = "X-Harness-Crlf-Test";
    private static final String HEADER_INJECTION_MARKER_VALUE = "injected-12345";

    private void headerInjection(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        HttpParameter target = null;
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            if (SsrfCallbackLogic.isCallbackCandidateParam(p.name())) { target = p; break; }
        }
        HeaderInjectionObservation o = new HeaderInjectionObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.header_injection = o;
        if (target == null) {
            // Nothing sent: the harness judges "no URL/redirect-shaped parameter".
            o.parameter = "";
            observe(plan, source, obs);
            return;
        }
        o.parameter = target.name();
        o.marker_header = HEADER_INJECTION_MARKER_NAME;
        o.marker_value = HEADER_INJECTION_MARKER_VALUE;
        o.baseline_has_marker = source.response() != null && source.response().headerValue(HEADER_INJECTION_MARKER_NAME) != null;
        String payloadValue = target.value() + "%0d%0a" + HEADER_INJECTION_MARKER_NAME + ": " + HEADER_INJECTION_MARKER_VALUE;
        var rr = send(plan, req.withParameter(HttpParameter.parameter(target.name(), payloadValue, target.type())));
        var resp = rr.response();
        o.response_received = resp != null;
        o.response_marker_value = resp == null ? null : resp.headerValue(HEADER_INJECTION_MARKER_NAME);
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // api_security_validation -- mass-assignment probe. Directly
    // implements the api_security agent's own suggested_test: resend a
    // create/update request with an extra unrequested field ("role":
    // "admin") added to the JSON body, then read the resource back to
    // see whether the field was stored. See MassAssignmentProbe.
    // ---------------------------------------------------------------
    private static final String MASS_ASSIGNMENT_FIELD_NAME = "role";
    private static final String MASS_ASSIGNMENT_FIELD_VALUE_JSON = "\"admin\"";

    private void apiSecurityMassAssignment(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        String method = req.method();
        MassAssignmentObservation o = new MassAssignmentObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.mass_assignment = o;
        o.method = method;
        o.field_name = MASS_ASSIGNMENT_FIELD_NAME;
        o.field_value_json = MASS_ASSIGNMENT_FIELD_VALUE_JSON;
        String originalBody = req.bodyToString();
        o.field_already_in_request = originalBody != null && originalBody.contains("\"" + MASS_ASSIGNMENT_FIELD_NAME + "\"");
        String mutatedBody = MassAssignmentProbe.injectField(originalBody, MASS_ASSIGNMENT_FIELD_NAME, MASS_ASSIGNMENT_FIELD_VALUE_JSON);
        o.body_is_json_object = mutatedBody != null;
        boolean writeMethod = "POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method) || "PATCH".equalsIgnoreCase(method);
        if (!writeMethod || mutatedBody == null || o.field_already_in_request) {
            observe(plan, source, obs);   // not applicable: nothing is sent
            return;
        }
        // Persistence evidence: read the resource before and after the write.
        // An echo of the request in the write's own response proves nothing
        // about what was stored. A create-style write (a POST whose captured
        // response names the object it created, same-origin and not the
        // write path itself) is read back from the created object, not from
        // the collection it was posted to: before, the
        // object the captured request created; after, the one the probe did.
        String writePath = pathOnly(req.path());
        String capturedObject = null;
        if ("POST".equalsIgnoreCase(method) && source.response() != null
                && MassAssignmentProbe.isSuccess(source.response().statusCode())) {
            capturedObject = sameOriginPath(req.url(), MassAssignmentProbe.createdObjectReference(
                    writePath, source.response().headerValue("Location"), source.response().bodyToString()));
            if (capturedObject != null && pathOnly(capturedObject).equals(writePath)) capturedObject = null;
        }
        HttpRequestResponse before = null;
        boolean createStyle = false;
        if (capturedObject != null) {
            before = send(plan, readRequest(req, capturedObject));
            createStyle = MassAssignmentProbe.isSuccess(status(before));
        }
        if (!createStyle) before = send(plan, readRequest(req, req.path()));
        var rr = send(plan, req.withBody(mutatedBody));
        var resp = rr.response();
        o.captured_response_body = maBody(source.response() == null ? null : source.response().bodyToString());
        o.create_style = createStyle;
        o.before = maSend(before);
        o.write = maSend(rr);
        if (resp == null) {
            observe(plan, source, obs);
            return;
        }
        String afterPath = null;
        if (MassAssignmentProbe.isSuccess(resp.statusCode())) {
            afterPath = createStyle
                    ? sameOriginPath(req.url(), MassAssignmentProbe.createdObjectReference(
                            writePath, resp.headerValue("Location"), resp.bodyToString()))
                    : req.path();
        }
        var after = afterPath == null ? null : send(plan, readRequest(req, afterPath));
        String readTargets = createStyle
                ? "create-style: read before GET " + capturedObject + " (object the captured request created), read after "
                        + (afterPath == null ? "not sent (the probe's response named no same-origin object)"
                                             : "GET " + afterPath + " (object the probe created)")
                : "read before/after GET " + req.path();
        o.read_targets = readTargets;
        o.after = maSend(after);
        observe(plan, source, obs);
    }

    private static final int MASS_ASSIGNMENT_BODY_LIMIT = 65536;

    private static String maBody(String body) {
        if (body == null) return "";
        return body.length() <= MASS_ASSIGNMENT_BODY_LIMIT ? body : body.substring(0, MASS_ASSIGNMENT_BODY_LIMIT);
    }

    /** One mass-assignment send as posted; null = not sent. */
    private static MassAssignmentSendObservation maSend(HttpRequestResponse rr) {
        MassAssignmentSendObservation s = new MassAssignmentSendObservation();
        s.sent = rr != null;
        s.status_code = status(rr);
        s.body = rr == null || rr.response() == null ? "" : maBody(rr.response().bodyToString());
        return s;
    }

    // ===============================================================
    // Executors added blind (no JDK on the authoring machine -- hazard #6):
    // these follow the existing "probe (if any) -> pure *Logic.evaluate ->
    // statusFor" pattern exactly, but are UNCOMPILED and UNIT-UNRUN until the
    // maintainer's `gradle shadowJar`. Each delegates its verdict to a
    // Montoya-free Logic class (unit-tested at build time). Safe by
    // construction: no destructive sends; they default to inconclusive/
    // supported/rejected rather than a false CONFIRMED.
    // ===============================================================

    /** Read a request header by name from headers() (request-side headerValue
     * is not used elsewhere in this class, so we avoid depending on it). */
    private static String reqHeader(HttpRequest req, String name) {
        for (HttpHeader h : req.headers()) {
            if (h.name() != null && h.name().equalsIgnoreCase(name)) return h.value();
        }
        return null;
    }

    /** A plain GET of {@code path} with the original request's session
     * headers but none of its body or body-describing headers -- for
     * reading back what a write stored, without repeating the write. */
    private static HttpRequest readRequest(HttpRequest base, String path) {
        return base.withMethod("GET").withPath(path).withBody("")
                .withRemovedHeader("Content-Type").withRemovedHeader("Content-Length");
    }

    /**
     * The path (and query) {@code candidate} names, resolved against
     * {@code requestUrl}, if it is on the same origin -- scheme, host and
     * effective port -- else null. Keeps every read-back on the target the
     * captured request went to.
     */
    static String sameOriginPath(String requestUrl, String candidate) {
        if (requestUrl == null || candidate == null || candidate.isBlank()) return null;
        try {
            URI base = new URI(requestUrl);
            URI target = base.resolve(new URI(candidate.trim()));
            if (base.getHost() == null || target.getHost() == null || target.getScheme() == null) return null;
            if (!target.getScheme().equalsIgnoreCase(base.getScheme())
                    || !target.getHost().equalsIgnoreCase(base.getHost())
                    || effectivePort(target) != effectivePort(base)) return null;
            String path = target.getRawPath() == null || target.getRawPath().isEmpty() ? "/" : target.getRawPath();
            return target.getRawQuery() == null ? path : path + "?" + target.getRawQuery();
        } catch (java.net.URISyntaxException | IllegalArgumentException e) {
            return null;
        }
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() >= 0) return uri.getPort();
        if ("https".equalsIgnoreCase(uri.getScheme())) return 443;
        if ("http".equalsIgnoreCase(uri.getScheme())) return 80;
        return -1;
    }

    private static String pathOnly(String path) {
        if (path == null) return "";
        int query = path.indexOf('?');
        return query < 0 ? path : path.substring(0, query);
    }

    private static int status(HttpRequestResponse rr) {
        return (rr == null || rr.response() == null) ? -1 : rr.response().statusCode();
    }

    private static String responseBody(HttpRequestResponse rr) {
        return (rr == null || rr.response() == null) ? null : rr.response().bodyToString();
    }

    // crypto_transport_validation -- passive. Posts the captured exchange's
    // transport posture (scheme, HSTS, Set-Cookie values, whether the request
    // carried credentials); the harness judges it.
    private void cryptoTransport(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        var resp = source.response();
        CryptoTransportObservation o = new CryptoTransportObservation();
        String url = req.url();
        int colon = url == null ? -1 : url.indexOf(':');
        o.scheme = colon > 0 ? url.substring(0, colon).toLowerCase(Locale.ROOT) : "";
        o.set_cookies = new ArrayList<>();
        if (resp != null) {
            o.strict_transport_security = resp.headerValue("Strict-Transport-Security");
            for (HttpHeader h : resp.headers()) {
                if (h.name() != null && h.name().equalsIgnoreCase("Set-Cookie") && h.value() != null) o.set_cookies.add(h.value());
            }
        }
        o.request_carries_credentials = reqHeader(req, "Authorization") != null || reqHeader(req, "Cookie") != null;
        ObservationSubmission obs = new ObservationSubmission();
        obs.crypto_transport = o;
        observe(plan, source, obs);
    }

    // http_request_smuggling_detection -- one NON-destructive framing-hygiene
    // probe (adds Transfer-Encoding alongside the existing Content-Length) and
    // posts how the server answered it. The harness judges it with
    // http_request_smuggling_validator's rule: an unexpected answer
    // is a candidate only, never a confirmed desync.
    private void httpRequestSmuggling(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        SmugglingObservation o = new SmugglingObservation();
        o.original_status = source.response() == null ? null : (int) source.response().statusCode();
        try {
            var rr = send(plan, withProbeHeader(plan, req, "Transfer-Encoding", "chunked"));
            o.status_code = status(rr);
            o.response_received = rr != null && rr.response() != null;
            if (o.response_received) o.body = capText(rr.response().bodyToString(), RACE_BODY_LIMIT);
        } catch (Exception e) {
            o.error = capText(e.getClass().getSimpleName() + ": " + e.getMessage(), 500);
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.smuggling = o;
        observe(plan, source, obs);
    }

    // nosql_validation -- inject a NoSQL operator value into a candidate
    // parameter and post the response; the harness looks for a driver error
    // or an auth/logic flip.
    private static final String NOSQL_PAYLOAD = "{\"$ne\":null}";
    private static final int NOSQL_BODY_LIMIT = 65536;

    private void nosqlInjection(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        HttpParameter target = null;
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            target = p;
            break;
        }
        NoSqlObservation o = new NoSqlObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.nosql = o;
        if (target == null) {
            // Nothing sent: the harness judges "no parameter".
            o.parameter = "";
            observe(plan, source, obs);
            return;
        }
        var rr = send(plan, req.withParameter(HttpParameter.parameter(target.name(), NOSQL_PAYLOAD, target.type())));
        var resp = rr.response();
        o.parameter = target.name();
        o.payload = NOSQL_PAYLOAD;
        o.baseline_status = status(source);
        o.response_received = resp != null;
        o.status_code = resp == null ? null : (int) resp.statusCode();
        String body = resp == null ? "" : resp.bodyToString();
        o.response_body = body.length() > NOSQL_BODY_LIMIT ? body.substring(0, NOSQL_BODY_LIMIT) : body;
        observe(plan, source, obs);
    }

    // oauth_flow_validation -- resend the authorize request with an extra path
    // segment appended to its redirect parameter (a server doing exact-match
    // validation rejects it; prefix matching still redirects there) and post
    // the captured URL, the probe and its status + Location. The harness runs
    // oauth_validator's checks on them: state, PKCE, token exposure,
    // and whether the Location starts with the tampered redirect_uri.
    static final String OAUTH_PROBE_SEGMENT = "/oauth-validator-probe";

    private void oauthFlow(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        OAuthObservation o = new OAuthObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.oauth = o;
        o.request_url = req.url();
        HttpParameter redirectParam = null;
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            String n = p.name() == null ? "" : p.name().toLowerCase(Locale.ROOT);
            if (n.equals("redirect_uri") || n.equals("redirecturi") || n.equals("redirect")) redirectParam = p;
        }
        if (redirectParam != null) {
            String registered = redirectParam.value() == null ? "" : redirectParam.value();
            o.redirect_parameter = redirectParam.name();
            o.injected_redirect_uri = registered.replaceAll("/+$", "") + OAUTH_PROBE_SEGMENT;
            o.probe_sent = true;
            var rr = send(plan, req.withParameter(
                    HttpParameter.parameter(redirectParam.name(), o.injected_redirect_uri, redirectParam.type())));
            var resp = rr == null ? null : rr.response();
            o.response_received = resp != null;
            o.status_code = status(rr);
            o.location = resp == null ? null : resp.headerValue("Location");
        }
        observe(plan, source, obs);
    }

    // sql_injection_validation -- bounded Burp-plane probe (sqlmap runs
    // harness-side): the harness's boolean pair on the first non-cookie
    // parameter -- a tautology and a contradiction with the same syntax, both
    // led by a fresh marker -- then the pair repeated in reverse order. Every
    // answer is posted; the harness judges them with sqlmap's dependency-free
    // confirmer rule: only a differential the repeat reproduces
    // confirms, a database error alone is a candidate.
    private static final int SQLI_BODY_LIMIT = 65536;

    static String[] sqliPayloads(String marker) {
        return new String[] {marker + "' OR '1'='1' -- ", marker + "' OR '1'='2' -- "};
    }

    private SqlProbeObservation sqliProbe(TestPlan plan, HttpRequest req, HttpParameter target, String payload) {
        SqlProbeObservation probe = new SqlProbeObservation();
        probe.payload = payload;
        var rr = send(plan, req.withParameter(HttpParameter.parameter(target.name(), payload, target.type())));
        probe.status_code = status(rr);
        if (rr != null && rr.response() != null) {
            String body = rr.response().bodyToString();
            body = body == null ? "" : body;
            probe.length = body.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
            probe.body = capText(body, SQLI_BODY_LIMIT);
        }
        return probe;
    }

    private void sqlInjection(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        SqlInjectionObservation o = new SqlInjectionObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.sql_injection = o;
        HttpParameter target = null;
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            target = p;
            break;
        }
        if (target != null) {
            o.parameter = target.name();
            o.marker = "zq" + String.format("%08x", SSTI_NONCES.nextInt());
            o.captured_response_body = source.response() == null ? ""
                    : capText(source.response().bodyToString(), SQLI_BODY_LIMIT);
            String[] pair = sqliPayloads(o.marker);
            for (String payload : new String[] {pair[0], pair[1], pair[1], pair[0]}) {
                o.probes.add(sqliProbe(plan, req, target, payload));
            }
        }
        observe(plan, source, obs);
    }

    // subdomain_takeover_detection -- passive: no request to the target. Posts
    // the captured answer and the host's CNAME chain (DNS only); the harness
    // matches provider fingerprints. See SubdomainTakeoverLogic.
    private void subdomainTakeover(TestPlan plan, HttpRequestResponse source) {
        SubdomainTakeoverObservation o = new SubdomainTakeoverObservation();
        var resp = source.response();
        try { o.host = URI.create(source.request().url()).getHost(); } catch (Exception e) { o.host = null; }
        if (o.host == null) o.host = "";
        o.response_status = resp == null ? null : (int) resp.statusCode();
        o.response_body = resp == null ? "" : capText(resp.bodyToString(), POOL_BODY_LIMIT);
        SubdomainTakeoverLogic.Chain chain = SubdomainTakeoverLogic.resolve(o.host);
        o.dns_resolved = chain != null;
        if (chain != null) {
            o.cname_chain = chain.names();
            o.cname_dangling = chain.dangling();
        }
        ObservationSubmission s = new ObservationSubmission();
        s.subdomain_takeover = o;
        observe(plan, source, s);
    }

    // web_cache_poisoning_detection -- send an unkeyed-header (X-Forwarded-Host)
    // probe, then a CLEAN follow-up, and post whether the marker was reflected
    // in each and the follow-up's cache headers; the harness judges.
    private static final String CACHE_POISON_HOST = "harness-cache-probe.example";

    private static boolean reflectsMarker(HttpRequestResponse rr) {
        var resp = rr == null ? null : rr.response();
        if (resp == null) return false;
        String body = resp.bodyToString();
        if (body != null && body.contains(CACHE_POISON_HOST)) return true;
        String loc = resp.headerValue("Location");
        return loc != null && loc.contains(CACHE_POISON_HOST);
    }

    // A cache that leaves the query out of its key would store the altered page for real
    // visitors. So every request carries a random query value, and the header is sent only
    // once our entry is shown to be a separate one, by the rule of the harness's own leg
    // (web_cache_poisoning_validator._not_separate): the cache served our own address again
    // and then held none of several fresh ones, or no cache shows itself and the page
    // forbids shared caching.
    private static final int CACHE_OWN_READS = 4;
    private static final int CACHE_FRESH_READS = 3;
    private static final long CACHE_SETTLE_MS = 1200;   // for the cache to store, and its Age to reach 1
    private static final Pattern CACHE_VERDICT_HEADER =
            Pattern.compile("(?:^|.*-)cache(?:-status|-hits|-lookup)?", Pattern.CASE_INSENSITIVE);
    private static final Pattern CACHE_HELD =
            Pattern.compile("hit|stale|expired|updating|revalidated", Pattern.CASE_INSENSITIVE);
    private static final Pattern CACHE_NOT_HELD =
            Pattern.compile("miss|bypass|dynamic|pass|fwd=", Pattern.CASE_INSENSITIVE);
    private static final Pattern CACHE_FORBIDDEN =
            Pattern.compile("\\b(?:no-store|private)\\b", Pattern.CASE_INSENSITIVE);
    private static final Set<String> CACHE_INDICATORS = Set.of("age", "x-varnish", "x-served-by", "surrogate-control");
    private static final String CACHE_KEY_IGNORES_QUERY = "the cache answers a new query value from an entry it already "
            + "held, so the query is not part of its key and an altered page would reach other visitors";

    private static HttpRequest withCacheBuster(HttpRequest req) {
        String path = req.path();
        String own = "cachebuster=" + UUID.randomUUID().toString().replace("-", "");
        return req.withPath(path + (path.contains("?") ? "&" : "?") + own);
    }

    private static boolean showsCache(HttpResponse resp) {
        return resp.headers().stream().map(h -> h.name().toLowerCase(Locale.ROOT))
                .anyMatch(n -> CACHE_INDICATORS.contains(n) || CACHE_VERDICT_HEADER.matcher(n).matches());
    }

    /** Whether a cache answered from an entry it already held; null when the headers do not say. */
    private static Boolean heldInCache(HttpResponse resp) {
        Boolean verdict = null;
        for (var h : resp.headers()) {
            String name = h.name().toLowerCase(Locale.ROOT);
            String value = h.value() == null ? "" : h.value();
            List<String> numbers = Pattern.compile("\\d+").matcher(value).results().map(m -> m.group()).toList();
            Boolean held = null;
            if (name.equals("age") || name.endsWith("cache-hits")) {
                if (!numbers.isEmpty()) held = numbers.stream().anyMatch(n -> !n.matches("0+"));
            } else if (name.equals("x-varnish")) {   // a second id names the request that stored the entry
                held = numbers.size() > 1;
            } else if (CACHE_VERDICT_HEADER.matcher(name).matches()) {
                if (CACHE_HELD.matcher(value).find()) held = true;
                else if (CACHE_NOT_HELD.matcher(value).find()) held = false;
            }
            if (Boolean.TRUE.equals(held)) return true;
            if (held != null) verdict = false;
        }
        return verdict;
    }

    private HttpResponse cacheRead(TestPlan plan, HttpRequest req) {
        var rr = send(plan, req);
        return rr == null ? null : rr.response();
    }

    /** Why the unkeyed header must not be sent for this request, or "" when it may be. */
    private String cacheEntryNotSeparate(TestPlan plan, HttpRequest req) {
        String unanswered = "a read that checks the cache key got no response";
        HttpRequest own = withCacheBuster(req);
        HttpResponse first = cacheRead(plan, own);
        if (first == null) return unanswered;
        if (Boolean.TRUE.equals(heldInCache(first))) return CACHE_KEY_IGNORES_QUERY;
        if (!showsCache(first)) {
            String control = first.headerValue("Cache-Control");
            return control != null && CACHE_FORBIDDEN.matcher(control).find() ? ""
                    : "no response header tells whether a shared cache answers this page, so an entry of our own "
                    + "cannot be told from the one other visitors get";
        }
        boolean hit = false;
        for (int i = 1; i < CACHE_OWN_READS && !hit; i++) {
            try {
                Thread.sleep(CACHE_SETTLE_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return "the check was stopped";
            }
            HttpResponse again = cacheRead(plan, own);
            if (again == null) return unanswered;
            hit = Boolean.TRUE.equals(heldInCache(again));
        }
        if (!hit) return "the cache in front of this page reported no hit in " + CACHE_OWN_READS
                + " reads of one address, so it cannot be shown that the query is part of its key";
        for (int i = 0; i < CACHE_FRESH_READS; i++) {
            HttpResponse fresh = cacheRead(plan, withCacheBuster(req));
            if (fresh == null) return unanswered;
            Boolean held = heldInCache(fresh);
            if (held == null) return "the cache in front of this page does not always say whether it answered";
            if (held) return CACHE_KEY_IGNORES_QUERY;
        }
        return "";
    }

    private void webCachePoisoning(TestPlan plan, HttpRequestResponse source) {
        String notRun = cacheEntryNotSeparate(plan, source.request());
        if (!notRun.isEmpty()) {
            WebCachePoisoningObservation skipped = new WebCachePoisoningObservation();
            skipped.marker = CACHE_POISON_HOST;
            skipped.not_run = notRun;
            ObservationSubmission submission = new ObservationSubmission();
            submission.web_cache_poisoning = skipped;
            observe(plan, source, submission);
            return;
        }
        HttpRequest req = withCacheBuster(source.request());
        // 1) poison attempt with an unkeyed header.
        var probe = send(plan, withProbeHeader(plan, req, "X-Forwarded-Host", CACHE_POISON_HOST));
        // 2) clean follow-up (does NOT carry the header) -- did the marker persist?
        var rr = send(plan, req);
        var resp = rr == null ? null : rr.response();
        WebCachePoisoningObservation o = new WebCachePoisoningObservation();
        o.marker = CACHE_POISON_HOST;
        o.probe_received = probe != null && probe.response() != null;
        o.probe_reflected = reflectsMarker(probe);
        // No follow-up response: posted as not received; the harness judges
        // the probe's reflection alone.
        o.followup_received = resp != null;
        o.followup_reflected = reflectsMarker(rr);
        if (resp != null) {
            String cacheStatus = resp.headerValue("X-Cache");
            if (cacheStatus == null) cacheStatus = resp.headerValue("CF-Cache-Status");
            if (cacheStatus == null) cacheStatus = resp.headerValue("X-Cache-Status");
            o.followup_cache_status = cacheStatus;
            o.followup_age = resp.headerValue("Age");
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.web_cache_poisoning = o;
        observe(plan, source, obs);
    }

    // websocket_cswsh_validation -- replay a WebSocket handshake with a foreign
    // Origin and post its status. The harness judges.
    private static final String WS_FOREIGN_ORIGIN = "https://evil-harness-probe.example";

    private void websocketCswsh(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        String upgrade = reqHeader(req, "Upgrade");
        WebsocketObservation o = new WebsocketObservation();
        o.is_websocket_upgrade = upgrade != null && upgrade.toLowerCase(Locale.ROOT).contains("websocket");
        o.carries_credentials = reqHeader(req, "Authorization") != null || reqHeader(req, "Cookie") != null;
        o.probe_origin = WS_FOREIGN_ORIGIN;
        if (o.is_websocket_upgrade) {
            try {
                o.status_code = status(send(plan, withProbeHeader(plan, req, "Origin", WS_FOREIGN_ORIGIN)));
            } catch (Exception e) {
                o.status_code = -1;
            }
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.websocket = o;
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // jwt_validation -- forges an alg:none variant and a garbled-
    // signature variant of the request's JWT (Authorization bearer, another
    // header or a cookie) and resends each with no other credential. Every
    // send is posted; the harness judges them
    // (plane_observations._judge_jwt). The arm decides what to send next
    // from status codes alone, never from a verdict.
    // ---------------------------------------------------------------
    private static final int JWT_BODY_LIMIT = 65536;

    private void jwtForgery(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        List<Map.Entry<String, String>> headerList = new ArrayList<>();
        for (HttpHeader h : req.headers()) headerList.add(Map.entry(h.name(), h.value() == null ? "" : h.value()));
        JwtProbes.Carrier carrier = JwtProbes.findCarrier(headerList);
        JwtObservation o = new JwtObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.jwt = o;
        o.carrier = carrier == null ? "" : carrier.describe();
        if (carrier == null) {
            observe(plan, source, obs);
            return;
        }
        String originalToken = carrier.token();

        // The probes carry no credential but the token under test, in the
        // carrier it came in: every credential header and
        // the cookie are removed first. Otherwise a session cookie or a
        // second token authenticates the request, and a "forged token
        // accepted" or a "no token" control says nothing about the JWT.
        HttpRequest bare = req;
        Set<String> removed = new LinkedHashSet<>();
        for (HttpHeader h : req.headers()) {
            if (JwtProbes.isCredentialHeader(h.name(), h.value()) && removed.add(h.name().toLowerCase(Locale.ROOT))) {
                bare = bare.withRemovedHeader(h.name());
            }
        }
        o.removed_headers = new ArrayList<>(removed);
        var originalResp = source.response();
        o.original_status = originalResp == null ? 0 : originalResp.statusCode();
        o.original_body_length = originalResp == null ? 0 : originalResp.bodyToString().length();

        // The no-token control (the same request with no credential at all) is
        // sent at most once, and only after a forged token got a 2xx.
        String algNone = JwtProbes.forgeAlgNone(originalToken);
        if (algNone != null) {
            o.alg_none = jwtSend("alg:none", send(plan, bare.withAddedHeader(carrier.headerName(), carrier.headerValue(algNone))));
            if (JwtProbes.isSuccess(o.alg_none.status_code)) o.no_token = jwtSend("no token", send(plan, bare));
        }
        String garbled = JwtProbes.forgeGarbledSignature(originalToken);
        o.garbled = jwtSend("garbled signature", send(plan, bare.withAddedHeader(carrier.headerName(), carrier.headerValue(garbled))));
        if (JwtProbes.isSuccess(o.garbled.status_code) && o.no_token == null) o.no_token = jwtSend("no token", send(plan, bare));
        if (o.garbled.status_code >= 0 && !JwtProbes.isSuccess(o.garbled.status_code)) {
            // A refusal is about the token only if the original token alone is
            // accepted. That request is the captured one unless other
            // credentials were removed.
            HttpRequest tokenAlone = bare.withAddedHeader(carrier.headerName(), carrier.headerValue(originalToken));
            o.token_alone_status = sameHeaders(tokenAlone, req) ? o.original_status : status(send(plan, tokenAlone));
            // Refused alone, the token may need a cookie that is no credential
            // (a tenant, a locale): probe again with only those kept.
            String kept = JwtProbes.nonCredentialCookies(cookieHeaders(req), carrier);
            if (!JwtProbes.isSuccess(o.token_alone_status) && kept != null) jwtWithKeptCookies(plan, bare, carrier, kept, o);
        }
        observe(plan, source, obs);
    }

    /**
     * The original token, then each forged token, sent with the request's
     * non-credential cookies kept; the no-token control, sent only after a
     * forged token got a 2xx, is the kept cookies alone. At most four
     * requests.
     */
    private void jwtWithKeptCookies(TestPlan plan, HttpRequest bare, JwtProbes.Carrier carrier, String kept, JwtObservation o) {
        String token = carrier.token();
        for (String pair : kept.split(";")) {
            int eq = pair.indexOf('=');
            o.kept_cookie_names.add((eq < 0 ? pair : pair.substring(0, eq)).trim());
        }
        o.token_with_kept_status = status(send(plan, withKeptCookies(bare, carrier, kept, token)));
        if (!JwtProbes.isSuccess(o.token_with_kept_status)) return;
        String[][] variants = {{"alg:none", JwtProbes.forgeAlgNone(token)}, {"garbled signature", JwtProbes.forgeGarbledSignature(token)}};
        for (String[] variant : variants) {
            if (variant[1] == null) continue;
            JwtSendObservation sent = jwtSend(variant[0] + ", with the kept cookies", send(plan, withKeptCookies(bare, carrier, kept, variant[1])));
            if (sent.status_code < 0) continue;
            o.kept_forged = sent;
            if (JwtProbes.isSuccess(sent.status_code)) {
                o.kept_no_token = jwtSend("kept cookies alone", send(plan, bare.withAddedHeader("Cookie", kept)));
                break;
            }
        }
    }

    private static JwtSendObservation jwtSend(String variant, HttpRequestResponse rr) {
        JwtSendObservation s = new JwtSendObservation();
        s.variant = variant;
        s.status_code = status(rr);
        String body = s.status_code < 0 ? "" : rr.response().bodyToString();
        if (body == null) body = "";
        s.body_length = body.length();
        s.body = body.length() > JWT_BODY_LIMIT ? body.substring(0, JWT_BODY_LIMIT) : body;
        return s;
    }

    private static HttpRequest withKeptCookies(HttpRequest bare, JwtProbes.Carrier carrier, String kept, String token) {
        HttpRequest probe = bare.withAddedHeader("Cookie", JwtProbes.cookieHeaderWith(kept, carrier, token));
        return carrier.cookie() ? probe : probe.withAddedHeader(carrier.headerName(), carrier.headerValue(token));
    }

    /** Every Cookie header's value, joined as one (HTTP/2 may split them), or null if there is none. */
    private static String cookieHeaders(HttpRequest req) {
        List<String> values = new ArrayList<>();
        for (HttpHeader h : req.headers()) if (h.name().equalsIgnoreCase("Cookie") && h.value() != null) values.add(h.value());
        return values.isEmpty() ? null : String.join("; ", values);
    }

    /** True if both requests carry the same headers and values, in any order and any name case. */
    private static boolean sameHeaders(HttpRequest a, HttpRequest b) {
        return headerSet(a).equals(headerSet(b));
    }

    private static List<String> headerSet(HttpRequest r) {
        List<String> out = new ArrayList<>();
        for (HttpHeader h : r.headers()) out.add(h.name().toLowerCase(Locale.ROOT) + ": " + h.value());
        java.util.Collections.sort(out);
        return out;
    }

    // ---------------------------------------------------------------
    // xxe_validation -- active mode only: replaces the XML body with an
    // external-entity document pointing at a unique Collaborator host and
    // posts the payload and the interactions (as controlled_callback_probe).
    // See XxeCollaboratorLogic.
    // ---------------------------------------------------------------
    private void xxeValidation(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        String contentType = null;
        for (HttpHeader h : req.headers()) {
            if (h.name().equalsIgnoreCase("Content-Type")) { contentType = h.value(); break; }
        }
        CollaboratorObservation o = new CollaboratorObservation();
        o.applicable = XxeCollaboratorLogic.isXmlLike(contentType, req.bodyToString());
        o.active_mode = activeMode(plan);
        CollaboratorClient client = o.applicable && o.active_mode ? collaboratorClient(plan, source) : null;
        if (client != null) {
            try {
                o.payloads.add(oobPayload(client.generatePayload(), ""));
                o.collaborator_available = true;
            } catch (IllegalStateException e) {
                o.payloads.clear();
            }
        }
        if (o.collaborator_available) {
            OobPayloadObservation payload = o.payloads.get(0);
            payload.sent_at_ms = System.currentTimeMillis();
            try {
                send(plan, req.withBody(XxeCollaboratorLogic.buildPayload(payload.payload_host)));
                payload.sent = true;
            } catch (Exception ignored) {}
            collectInteractions(client, o);
            if (o.interactions.stream().anyMatch(i -> i.payload_id.equals(payload.payload_id))) {
                xxeClosingProof(plan, req, client, o);
            }
        }
        if (client != null || !o.applicable || !o.active_mode) postCollaborator(plan, source, o);
    }

    /** The entity against the same address where no parser fetches anything, as often and in a
     *  random order. All are sent first, then waited for: up to ~10s for the entity's calls and
     *  ~10s more for a control's. Not started unless the plan's request budget pays for all. */
    private void xxeClosingProof(TestPlan plan, HttpRequest req, CollaboratorClient client, CollaboratorObservation o) {
        HarnessClient.PlaneDispatch dispatch = dispatches.get(plan.id);
        int repeats = XxeCollaboratorLogic.repeats(req.method());
        if (dispatch == null || !dispatch.policy.affords(2 * repeats)) return;
        Set<String> entities = new HashSet<>(), controls = new HashSet<>();
        for (XxeCollaboratorLogic.Document document
                : XxeCollaboratorLogic.closingOrder(repeats, new java.security.SecureRandom())) {
            OobPayloadObservation p;
            try {
                p = oobPayload(client.generatePayload(), "");
            } catch (IllegalStateException e) {
                break;
            }
            p.role = document.isControl() ? "control" : "repeat";
            o.payloads.add(p);
            p.sent_at_ms = System.currentTimeMillis();
            try {
                send(plan, req.withBody(document.build(p.payload_host)));
                p.sent = true;
            } catch (Exception e) {
                break;
            }
            (document.isControl() ? controls : entities).add(p.payload_id);
        }
        poll(client, seen -> seen.containsAll(entities));
        poll(client, seen -> seen.stream().anyMatch(controls::contains));
        keepInteractions(client, o);
    }

    // ---------------------------------------------------------------
    // csrf_validation -- if a CSRF-token-shaped header or body/form
    // parameter is found, sends what a cross-site page could make the
    // browser send (session cookie kept, token removed or invalidated,
    // no header such a page cannot set), a no-cookie control, and reads
    // the state back to see whether the forged request changed it; if
    // no token is found, reports the passive signal without an extra
    // request. See CsrfForgery for the scope note (this only
    // evaluates classic cookie-based session CSRF).
    // ---------------------------------------------------------------
    private static final String CSRF_INVALIDATED_TOKEN = "invalidated-by-harness";

    private void csrfValidation(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        // Only the cookie is ambient: a browser attaches it to a cross-site
        // request by itself, but never an Authorization header.
        String cookie = reqHeader(req, "Cookie");
        boolean cookieAuthPresent = cookie != null && !cookie.isBlank();

        // The forged request is what a cross-site page can make the browser
        // send: every header such a page cannot set is removed -- a token
        // header, and a credential in Authorization or a custom header such
        // as X-Auth-Token -- and every token parameter is
        // invalidated. The cookie stays.
        HttpRequest forged = req;
        List<String> tokenCarriers = new ArrayList<>();
        Set<String> removedHeaders = new LinkedHashSet<>();
        for (HttpHeader h : req.headers()) {
            if (CsrfForgery.looksLikeCsrfTokenName(h.name())) tokenCarriers.add("header " + h.name());
            if (!CsrfForgery.isCrossSiteSendableHeader(h.name()) && removedHeaders.add(h.name().toLowerCase(Locale.ROOT))) {
                forged = forged.withRemovedHeader(h.name());
            }
        }
        // The browser sets Origin, Referer and Fetch Metadata from the page
        // that sends the request, so the forged request carries a foreign
        // page's: a server that checks them refuses the attack.
        boolean capturedFetchMetadata = req.headers().stream()
                .anyMatch(h -> h.name().toLowerCase(Locale.ROOT).startsWith("sec-fetch-"));
        Map<String, String> crossSite = CsrfForgery.crossSiteBrowserHeaders(req.url(), capturedFetchMetadata);
        List<String> sentAs = new ArrayList<>();
        for (Map.Entry<String, String> h : crossSite.entrySet()) {
            forged = forged.withRemovedHeader(h.getKey());
            if (h.getValue() != null) {
                forged = forged.withAddedHeader(h.getKey(), h.getValue());
                sentAs.add(h.getKey() + ": " + h.getValue());
            }
        }
        HttpParameter markable = null;
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            if (CsrfForgery.looksLikeCsrfTokenName(p.name())) {
                forged = forged.withParameter(HttpParameter.parameter(p.name(), CSRF_INVALIDATED_TOKEN, p.type()));
                tokenCarriers.add(p.type().name().toLowerCase(Locale.ROOT) + " parameter " + p.name());
            } else if (markable == null && CsrfForgery.isMarkableField(p.name(), p.value())) {
                markable = p;
            }
        }
        boolean tokenFound = !tokenCarriers.isEmpty();
        // A form sends only POST with a form enctype; any other request reaches
        // the target from a foreign page only after a CORS preflight
        // -- unless the same body sent as text/plain, which a no-cors
        // fetch() can send, is accepted. The harness judges which applies.
        String contentType = reqHeader(req, "Content-Type");
        boolean textPlainFirst = CsrfForgery.canSendAsTextPlain(req.method(), contentType);
        CsrfObservation o = new CsrfObservation();
        o.method = req.method();
        o.content_type = contentType;
        o.cookie_auth_present = cookieAuthPresent;
        o.token_carriers = tokenCarriers;
        o.removed_headers = new ArrayList<>(removedHeaders);
        o.cross_site_headers = sentAs;
        o.set_cookies = source.response() == null ? List.of()
                : source.response().headers().stream().filter(h -> h.name().equalsIgnoreCase("Set-Cookie"))
                        .map(HttpHeader::value).toList();
        o.original_status = status(source);
        o.read_back_note = "the forged request was not sent or not answered with a 2xx";
        if (tokenFound && cookieAuthPresent && !CsrfForgery.isSafeMethod(req.method())
                && CsrfForgery.isSuccess(o.original_status)) {
            // A 2xx is not a state change: the forged
            // request appends a unique marker to one submitted field, and the
            // page that shows that state is read once before it and twice after.
            String marker = null;
            String readTarget = null;
            HttpRequestResponse before = null;
            if (markable != null) {
                marker = CsrfForgery.newChangeMarker(java.util.concurrent.ThreadLocalRandom.current());
                forged = forged.withParameter(HttpParameter.parameter(markable.name(), markable.value() + marker, markable.type()));
                o.marked_field = markable.name();
                for (String candidate : csrfReadTargets(req)) {
                    before = send(plan, readRequest(req, candidate));
                    if (CsrfForgery.isSuccess(status(before))) { readTarget = candidate; break; }
                }
            }
            HttpRequest asCaptured = forged;
            if (textPlainFirst) {
                for (Map.Entry<String, String> h : CsrfForgery.textPlainFetchHeaders(crossSite).entrySet()) {
                    forged = forged.withRemovedHeader(h.getKey()).withAddedHeader(h.getKey(), h.getValue());
                }
            }
            o.forged_status = status(send(plan, forged));
            boolean preflighted = false;
            if (textPlainFirst) {
                o.text_plain_status = o.forged_status;
                if (!CsrfForgery.isSuccess(o.forged_status)) {
                    // Refused as text/plain: send it as captured. That can only be
                    // SUPPORTED, so its effect is not read back, which keeps the
                    // probe within six requests.
                    forged = asCaptured;
                    o.forged_status = status(send(plan, forged));
                    preflighted = true;
                }
            }
            if (CsrfForgery.isSuccess(o.forged_status)) {
                if (preflighted && readTarget != null) {
                    o.read_back_note = "only the request as captured, which needs a CORS preflight, succeeded";
                } else if (readTarget != null) {
                    var after = send(plan, readRequest(req, readTarget));
                    var again = send(plan, readRequest(req, readTarget));
                    CsrfReadBackObservation rb = new CsrfReadBackObservation();
                    rb.target = readTarget;
                    rb.field = markable.name();
                    rb.before_status = status(before);
                    rb.before_has_marker = carries(responseBody(before), marker);
                    rb.after_status = status(after);
                    rb.after_has_marker = carries(responseBody(after), marker);
                    rb.again_status = status(again);
                    rb.again_has_marker = carries(responseBody(again), marker);
                    o.read_back = rb;
                } else {
                    o.read_back_note = markable == null
                            ? "no submitted field could carry a change marker"
                            : "no page showing the state could be read (tried " + String.join(", ", csrfReadTargets(req)) + ")";
                }
                // Control: the same request without the cookie either. If it
                // also succeeds, the action is not gated on the session.
                o.anonymous_status = status(send(plan, forged.withRemovedHeader("Cookie")));
            }
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.csrf = o;
        observe(plan, source, obs);
    }

    private static boolean carries(String body, String marker) {
        return body != null && marker != null && !marker.isEmpty() && body.contains(marker);
    }

    /**
     * Pages that may show the state a CSRF-able write changes, in order: the
     * page the form was submitted from (a same-origin Referer), then the
     * action's own path without its query.
     */
    private static List<String> csrfReadTargets(HttpRequest req) {
        List<String> targets = new ArrayList<>();
        String referer = sameOriginPath(req.url(), reqHeader(req, "Referer"));
        if (referer != null) targets.add(referer);
        String action = pathOnly(req.path());
        if (!action.isEmpty() && !targets.contains(action)) targets.add(action);
        return targets;
    }

    // ---------------------------------------------------------------
    // ssti_validation -- every non-cookie parameter, one probe per template
    // syntax: a per-probe nonce around 89*97, so an engine that evaluates it
    // writes nonce + 8633 + nonce, which ordinary content never carries. The
    // syntaxes match harness/validators/ssti_validator.py. The arm stops at
    // the first response showing that marker without the raw payload; the
    // harness judges the probes.
    // ---------------------------------------------------------------
    private static final String SSTI_EXPR = "89*97";
    private static final String SSTI_PRODUCT = "8633";
    private static final List<String> SSTI_SYNTAXES = List.of(
            "{{%s}}", "${%s}", "#{%s}", "${{%s}}", "<%%= %s %%>", "{%s}");
    private static final java.security.SecureRandom SSTI_NONCES = new java.security.SecureRandom();

    private void sstiValidation(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        List<HttpParameter> targets = new ArrayList<>();
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            targets.add(p);
        }
        SstiObservation o = new SstiObservation();
        // No parameter: nothing is sent and no probe is posted; the harness
        // judges "no parameter".
        outer:
        for (HttpParameter param : targets) {
            for (String syntax : SSTI_SYNTAXES) {
                String nonce = String.format("%06x", SSTI_NONCES.nextInt(0x1000000));
                String payload = nonce + String.format(syntax, SSTI_EXPR) + nonce;
                var rr = send(plan, req.withParameter(HttpParameter.parameter(param.name(), payload, param.type())));
                String body = rr.response() == null ? null : rr.response().bodyToString();
                SstiProbeObservation probe = new SstiProbeObservation();
                probe.parameter = param.name();
                probe.payload = payload;
                probe.response_received = body != null;
                probe.evaluated_in_response = body != null && body.contains(nonce + SSTI_PRODUCT + nonce);
                probe.payload_in_response = body != null && body.contains(payload);
                o.probes.add(probe);
                if (probe.evaluated_in_response && !probe.payload_in_response) break outer;
            }
        }
        ObservationSubmission obs = new ObservationSubmission();
        obs.ssti = o;
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // deserialization_format_confirmation -- passive, no new request.
    // Posts the captured exchange's Cookie header and both bodies; the
    // harness fingerprints them with deserialization_validator's rule
    // A format signature is an observation, never confirmed.
    // ---------------------------------------------------------------
    private static final int DESER_REQUEST_LIMIT = 65536;
    private static final int DESER_RESPONSE_LIMIT = 20000;

    private void deserializationFormatScan(TestPlan plan, HttpRequestResponse source) {
        DeserializationObservation o = new DeserializationObservation();
        for (HttpHeader h : source.request().headers()) {
            if (h.name().equalsIgnoreCase("Cookie")) { o.cookie = capText(h.value(), 16384); break; }
        }
        o.request_body = capText(source.request().bodyToString(), DESER_REQUEST_LIMIT);
        o.response_body = source.response() == null ? ""
                : capText(source.response().bodyToString(), DESER_RESPONSE_LIMIT);
        ObservationSubmission obs = new ObservationSubmission();
        obs.deserialization = o;
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // command_injection_validation -- differential timing probe. Each sleep
    // payload is sent asking for two different delays; the harness compares
    // them with each other rather than one delay against a noisy baseline
    // (see CommandInjectionSleeps). Deliberately bounded to ONE
    // candidate parameter and 2 payload templates (unlike reflection()/
    // sstiValidation(), which try every parameter and payload) -- each
    // attempt costs several real seconds of wall-clock wait time
    // (SHORT_SECONDS + LONG_SECONDS of actual sleep, if the injection works),
    // so "try everything" would make an analyst wait a genuinely long time
    // for one click.
    // ---------------------------------------------------------------
    private static final int COMMAND_INJECTION_MAX_PAYLOADS = 2;

    private void commandInjectionTiming(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        List<HttpParameter> targets = new ArrayList<>();
        for (var p : req.parameters()) {
            if (p.type() == HttpParameterType.COOKIE) continue;
            targets.add(p);
        }
        CommandInjectionObservation o = new CommandInjectionObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.command_injection = o;
        if (targets.isEmpty()) {
            // Nothing sent: the harness judges "no parameter".
            o.parameter = "";
            observe(plan, source, obs);
            return;
        }
        HttpParameter target = targets.get(0);
        o.parameter = target.name();
        o.short_seconds = CommandInjectionSleeps.SHORT_SECONDS;
        o.long_seconds = CommandInjectionSleeps.LONG_SECONDS;
        long baselineStart = System.nanoTime();
        var baseline = send(plan, req);
        o.baseline_ms = (System.nanoTime() - baselineStart) / 1_000_000;
        o.baseline_received = baseline != null && baseline.response() != null;

        for (CommandInjectionSleeps.Payload payload : CommandInjectionSleeps.PAYLOADS) {
            if (o.probes.size() >= COMMAND_INJECTION_MAX_PAYLOADS) break;
            CommandInjectionProbeObservation probe = new CommandInjectionProbeObservation();
            probe.template = payload.template();

            String shortPayload = payload.render(CommandInjectionSleeps.SHORT_SECONDS);
            long shortStart = System.nanoTime();
            var shortRr = send(plan, req.withParameter(HttpParameter.parameter(target.name(), shortPayload, target.type())));
            probe.short_ms = (System.nanoTime() - shortStart) / 1_000_000;
            probe.short_received = shortRr != null && shortRr.response() != null;

            String longPayload = payload.render(CommandInjectionSleeps.LONG_SECONDS);
            long longStart = System.nanoTime();
            var longRr = send(plan, req.withParameter(HttpParameter.parameter(target.name(), longPayload, target.type())));
            probe.long_ms = (System.nanoTime() - longStart) / 1_000_000;
            probe.long_received = longRr != null && longRr.response() != null;
            o.probes.add(probe);
        }
        observe(plan, source, obs);
    }

    // ---------------------------------------------------------------
    // race_condition_validation -- the ONE executor in this file that
    // needs genuine concurrent dispatch, not sequential replay. Every
    // other method's sendRequest() calls happen one after another
    // (appropriately -- none of them depend on overlapping in time).
    // A check-then-act race only opens if multiple requests are
    // actually in flight against the server simultaneously, so this
    // uses a real thread pool plus a two-latch start barrier: every
    // worker thread signals "ready" and then blocks on "go", so none of
    // them fires until all of them are lined up to fire together,
    // rather than however the JVM happens to schedule a simple loop.
    // Every attempt is posted; the harness judges them:
    // repeated success is a lead only, never a confirmation.
    // ---------------------------------------------------------------
    private static final int RACE_BODY_LIMIT = 16384;

    private static String capText(String text, int limit) {
        if (text == null) return "";
        return text.length() <= limit ? text : text.substring(0, limit);
    }

    private static RaceAttemptObservation raceAttempt(HttpRequestResponse rr) {
        RaceAttemptObservation a = new RaceAttemptObservation();
        a.status_code = status(rr);
        a.body = rr == null || rr.response() == null ? "" : capText(rr.response().bodyToString(), RACE_BODY_LIMIT);
        return a;
    }

    private void raceConditionBurst(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        int n = MAX_BURST;
        ExecutorService pool = Executors.newFixedThreadPool(n);
        CountDownLatch ready = new CountDownLatch(n);
        CountDownLatch go = new CountDownLatch(1);
        List<Future<RaceAttemptObservation>> futures = new ArrayList<>();
        try {
            for (int i = 0; i < n; i++) {
                futures.add(pool.submit(() -> {
                    ready.countDown();
                    try { go.await(); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
                    return raceAttempt(send(plan, req));
                }));
            }
            try { ready.await(2, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
            go.countDown();

            RaceObservation o = new RaceObservation();
            o.method = req.method();
            o.request_body = capText(req.bodyToString(), RACE_BODY_LIMIT);
            o.original_status = source.response() == null ? null : (int) source.response().statusCode();
            for (Future<RaceAttemptObservation> f : futures) {
                try { o.attempts.add(f.get(30, TimeUnit.SECONDS)); }
                catch (Exception e) { o.attempts.add(new RaceAttemptObservation()); }
            }
            ObservationSubmission obs = new ObservationSubmission();
            obs.race = o;
            observe(plan, source, obs);
        } finally {
            pool.shutdownNow();
        }
    }

    // ---------------------------------------------------------------
    // file_upload_validation -- EICAR probe. Replaces the content of an
    // existing multipart file part with the industry-standard EICAR
    // antivirus test string (see FileUploadProbe's own doc comment for
    // why EICAR specifically, and why this is deliberately narrower
    // than the specialist agent's own suggested_test payloads), resends,
    // then fetches the file back from a URL/path found in the upload
    // response. Everything observed is posted; the harness judges it
    // Only a copy served back as an active context counts.
    // ---------------------------------------------------------------
    private void fileUploadEicarProbe(TestPlan plan, HttpRequestResponse source) {
        HttpRequest req = source.request();
        FileUploadObservation o = new FileUploadObservation();
        ObservationSubmission obs = new ObservationSubmission();
        obs.file_upload = o;
        o.method = req.method();
        String contentType = null;
        for (HttpHeader h : req.headers()) {
            if (h.name().equalsIgnoreCase("Content-Type")) { contentType = h.value(); break; }
        }
        String boundary = FileUploadProbe.extractBoundary(contentType);
        o.multipart = boundary != null;
        String mutatedBody = boundary == null ? null
                : FileUploadProbe.replaceFileContent(req.bodyToString(), boundary, FileUploadProbe.EICAR_STRING);
        o.file_part_found = mutatedBody != null;
        if (mutatedBody == null) { observe(plan, source, obs); return; }

        var rr = send(plan, req.withBody(mutatedBody));
        var resp = rr.response();
        o.upload_status = status(rr);
        if (resp == null) { observe(plan, source, obs); return; }
        String extractedUrl = FileUploadProbe.extractUrl(resp.bodyToString());
        o.fetch_url = extractedUrl;
        if (extractedUrl != null) {
            try {
                String path = extractedUrl.startsWith("http")
                        ? java.net.URI.create(extractedUrl).getRawPath()
                        : extractedUrl;
                if (path != null && !path.isEmpty()) {
                    o.fetch_sent = true;
                    var fetchRr = send(plan, readRequest(req, path));
                    o.fetch_status = status(fetchRr);
                    if (fetchRr != null && fetchRr.response() != null) {
                        var fetched = fetchRr.response();
                        o.fetch_has_marker = fetched.bodyToString().contains(FileUploadProbe.EICAR_STRING);
                        o.fetch_content_type = fetched.headerValue("Content-Type");
                        o.fetch_content_disposition = fetched.headerValue("Content-Disposition");
                    }
                }
            } catch (Exception ignored) {
                // best-effort fetch-back only: an unparseable URL leaves
                // fetch_sent false, a failed send leaves fetch_status -1;
                // the harness judges neither as a negative
            }
        }
        observe(plan, source, obs);
    }

    /**
     * Post what an arm observed; the harness judges it and records the
     * verdict under this run's dispatch nonce. The panel shows the harness's
     * verdict, never one made here. A send the live policy refused leaves no
     * observation to judge: the refusal is submitted as "error" instead.
     */
    private void observe(TestPlan p, HttpRequestResponse source, ObservationSubmission obs) {
        HarnessClient.PlaneDispatch dispatch = dispatches.get(p.id);
        if (dispatch != null && dispatch.policy.refusal() != null) { submit(p, source, "error", ""); return; }
        submitted.add(p.id);
        obs.executor = "burp:" + p.capability;
        obs.source_exchange_hash = exchangeFingerprint(source);
        obs.dispatch_nonce = dispatch == null ? null : dispatch.nonce;
        Outcome o = new Outcome();
        try {
            ObservationVerdict v = client.submitObservation(p.id, obs);
            o.status = v.status;
            o.detail = v.summary == null ? "" : v.summary;
        } catch (HarnessClient.HarnessException e) {
            api.logging().logToError("Observation submission failed: " + e.getMessage());
            o.status = "error";
            o.detail = "The harness did not judge this observation (NOT PERSISTED: " + e.getMessage() + ")";
        }
        outcomes.put(p.id, o);
    }

    /** Posts a plumbing status to /validation-results (the harness takes no verdict there). */
    private void submit(TestPlan p, HttpRequestResponse source, String status, String summary) {
        String evidence = "";
        HarnessClient.PlaneDispatch dispatch = dispatches.get(p.id);
        submitted.add(p.id);
        String refusal = dispatch == null ? null : dispatch.policy.refusal();
        if (refusal != null) {
            // Once the policy refused a send, the run has no verdict --
            // whatever the arm concluded from a partial run (several swallow a
            // failed send). The refusal is reported instead, as "error", which
            // the coverage report shows as blocked, never as tested clean.
            status = "error";
            summary = refusalLine(refusal);
            evidence = dispatch.policy.sent() + " request(s) sent before the refusal";
            Outcome o = new Outcome(); o.detail = summary;
            o.status = refusal.startsWith(NOT_TESTED) ? "not tested" : "refused";
            outcomes.put(p.id, o);
        }
        ValidationSubmission v=new ValidationSubmission(); v.plan_id=p.id; v.status=status; v.confidence=0; v.confirmed=false;
        v.summary=summary; v.evidence=evidence; v.executor="burp:"+p.capability; v.source_exchange_hash=exchangeFingerprint(source);
        v.dispatch_nonce = dispatch == null ? null : dispatch.nonce;
        try{
            client.submitValidationResult(v);
        }catch(HarnessClient.HarnessException e){
            api.logging().logToError("Validation submission failed: "+e.getMessage());
            // The panel shows the status statusFor() stored; say it was not recorded.
            Outcome o = outcomes.get(p.id);
            if (o != null) { o.detail = o.detail + " (NOT PERSISTED: " + e.getMessage() + ")"; }
        }
    }

    /**
     * Must produce byte-for-byte the same string material that
     * harness/planner.py's exchange_fingerprint() hashes -- that
     * function fingerprints the exchange as the Python server actually
     * received it, which went through headersToMap() (HarnessContextMenu.java)
     * on the way there. headersToMap() merges duplicate header names
     * (e.g. two Cookie headers) into one entry joined by "\n", since the
     * wire format is a plain string map that can't represent duplicate
     * JSON keys. This method used to iterate Burp's raw, non-deduplicated
     * header list directly instead -- meaning ANY request with even one
     * duplicate header name would compute a different hash here than the
     * one computed at plan-creation time, and every validation attempt
     * against it would be rejected with "fingerprint does not match",
     * regardless of the request being byte-identical. Deduplicating the
     * same way here, before sorting and hashing, is what makes the two
     * sides agree.
     */
    public static String exchangeFingerprint(HttpRequestResponse rr){
        // Delegates to logic.ExchangeFingerprint so IdentityCandidateResolver
        // (Montoya-stub-only, headlessly testable) can share this exact
        // algorithm without pulling in this class (needs HarnessClient/Gson
        // to compile) -- see that class own doc comment.
        return ExchangeFingerprint.compute(rr);
    }

    /**
     * Extracts host[:port] from a URL the same way harness/store.py's
     * host_of() does (urlparse(url).netloc) -- needed because
     * sessions_for_host() is keyed on that exact string, and this
     * project has no shared code between the Java and Python sides to
     * guarantee the two stay in sync by construction. If Python's
     * host_of() ever changes its normalization (e.g. starts
     * lowercasing, or stripping default ports), this must be updated
     * to match or session lookups will silently stop matching -- there
     * is no test that could catch that kind of cross-language drift
     * automatically, which is worth naming rather than pretending this
     * pairing is more robust than it is.
     */
    /**
     * Extracts host[:port] from a URL the same way harness/store.py's
     * host_of() does (urlparse(url).netloc) -- needed because
     * sessions_for_host() is keyed on that exact string, and this
     * project has no shared code between the Java and Python sides to
     * guarantee the two stay in sync by construction. If Python's
     * host_of() ever changes its normalization (e.g. starts
     * lowercasing, or stripping default ports), this must be updated
     * to match or session lookups will silently stop matching -- there
     * is no test that could catch that kind of cross-language drift
     * automatically, which is worth naming rather than pretending this
     * pairing is more robust than it is.
     *
     * Public (not private) so HarnessContextMenu's session-registration
     * action can reuse it rather than holding its own copy -- exactly
     * the kind of small duplicated helper that silently drifts apart
     * over time, per this project's own documented history of that
     * exact failure mode (see exchange_text.py's harness-side
     * equivalent fix from an earlier session).
     */
    public static String netloc(String url) {
        try {
            URI uri = URI.create(url);
            String host = uri.getHost();
            if (host == null) return url; // unparseable -- fall back to the raw string rather than throwing
            int port = uri.getPort();
            return port == -1 ? host : host + ":" + port;
        } catch (Exception e) {
            return url;
        }
    }

    /**
     * Fetches sessions for `host` and adapts them into the
     * exchange_hash -> "name (role)" lookup IdentityLabelResolver.labelFor()
     * expects. Never throws -- a harness-server hiccup (not running,
     * network blip, auth misconfigured) must degrade the picker back to
     * its original unlabeled format, not break the identity-compare
     * capability entirely. This is a deliberate fail-open-to-the-OLD-
     * behavior choice, not a safety-relevant fail-closed one: unlike
     * safety_gate.py/safety_proxy_addon.py, nothing here authorizes a
     * mutating action -- worst case on failure is a less-informative
     * picker label, exactly what existed before this feature.
     */
    private Map<String, String> fetchSessionLookup(String host) {
        try {
            var sessions = client.sessionsForHost(host);
            List<IdentityLabelResolver.SessionEntry> entries = new ArrayList<>();
            for (var s : sessions) {
                entries.add(new IdentityLabelResolver.SessionEntry(s.exchange_hash, s.identity_name, s.identity_role));
            }
            return IdentityLabelResolver.buildLookup(entries);
        } catch (Exception e) {
            api.logging().logToError("Could not fetch sessions for " + host + " (picker will show unlabeled candidates): " + e.getMessage());
            return Map.of();
        }
    }
}
