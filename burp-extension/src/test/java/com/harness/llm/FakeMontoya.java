package com.harness.llm;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.logging.Logging;
import com.harness.llm.logic.PlanePolicy;
import com.harness.llm.model.AnalysisModels.TestPlan;
import com.harness.llm.model.AnalysisModels.CsrfObservation;
import com.harness.llm.model.AnalysisModels.ObservationSubmission;
import com.harness.llm.model.AnalysisModels.ObservationVerdict;
import com.harness.llm.model.AnalysisModels.ValidationSubmission;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Function;

/**
 * In-memory Montoya fakes for driving ValidationExecutor.execute() end to end
 * (capability dispatch, fingerprint check, executor, Logic class, submission)
 * without Burp or a network. Ported from the code review 02 javac checks
 * (reviews/2026-10-17-code-review-02/java/ExecutorChecks.java): every request
 * the executor sends is recorded, and a test-supplied responder answers it.
 * Any Montoya method the fakes do not model throws, so an executor that starts
 * depending on more of the API fails loudly instead of reading a null.
 */
final class FakeMontoya {
    static final String ORIGIN = "https://shop.example";

    private FakeMontoya() {}

    record Reply(int status, String body, Map<String, String> headers) {
        static Reply of(int status, String body) { return new Reply(status, body, Map.of()); }
    }

    /** The nonce every fake dispatch issues. */
    static final String NONCE = "fake-dispatch-nonce-0001";

    /** What the fake harness answers to POST /test-plans/{id}/dispatch. */
    interface Dispatcher {
        HarnessClient.PlaneDispatch dispatch(String planId, String sourceExchangeHash) throws HarnessClient.HarnessException;
    }

    /** A dispatch under the given live policy; a fresh PlanePolicy (and send count) per run. */
    static Dispatcher policy(boolean activeEnabled, boolean allowMutatingReplay, int requestBudget) {
        return (planId, hash) -> new HarnessClient.PlaneDispatch(NONCE,
                new PlanePolicy(activeEnabled, allowMutatingReplay, requestBudget));
    }

    /** What the fake harness answers to POST /validation-results or /observations: accept,
     * or throw a refusal. `body` is the ValidationSubmission or ObservationSubmission posted. */
    interface Submitter {
        void submit(Object body) throws HarnessClient.HarnessException;
    }

    /** Active and mutating replay on, no budget: no plan policy limits any arm. */
    static Dispatcher permissive() { return policy(true, true, PlanePolicy.NO_BUDGET); }

    /** The verdict the fake harness returns for every observation. */
    static final String FAKE_VERDICT = "inconclusive";

    /** One completed execute() call: the single result submission (null when none), the single
     * observation (null when none, the harness judges it), the panel outcome, every
     * request sent, and how many results plus observations were posted. */
    record Run(ValidationSubmission submission, ObservationSubmission observation, String outcome,
               String outcomeDetail, List<HttpRequest> sent, int submissions) {
        boolean confirmed() { return submission.confirmed; }
        String status() { return submission != null ? submission.status : outcome.toLowerCase(Locale.ROOT); }
    }

    /** csrf_validation's posted observation (the harness judges it). */
    static CsrfObservation csrfObs(Run run) {
        if (run.observation() == null || run.observation().csrf == null) throw new AssertionError("no csrf observation posted");
        return run.observation().csrf;
    }

    /** The jwt observation a run posted (the harness judges it, Java posts no verdict). */
    static com.harness.llm.model.AnalysisModels.JwtObservation jwtObservation(Run run) {
        if (run.submission() != null) throw new AssertionError("a Java verdict was submitted: " + run.submission().status);
        if (run.observation() == null || run.observation().jwt == null) throw new AssertionError("no jwt observation posted");
        return run.observation().jwt;
    }

    /** The reflection probe a run posted for this template (the harness judges it, Java posts no verdict). */
    static com.harness.llm.model.AnalysisModels.XssProbeObservation xssProbe(Run run, String template) {
        if (run.submission() != null) throw new AssertionError("a Java verdict was submitted: " + run.submission().status);
        if (run.observation() == null || run.observation().xss == null) throw new AssertionError("no xss observation posted");
        for (var probe : run.observation().xss.probes) if (template.equals(probe.template)) return probe;
        throw new AssertionError("no probe posted for " + template);
    }

    private static final java.util.regex.Pattern ROLE_ADMIN = java.util.regex.Pattern.compile("\"role\"\\s*:\\s*\"admin\"");

    /** Whether the mass-assignment arm observed what plane_observations._judge_mass_assignment
     * confirms: a 2xx read before the write without "role":"admin" (nor in the captured response),
     * an accepted (2xx) write, and a 2xx read after it with "role":"admin". */
    static boolean maChange(Run run) {
        var o = run.observation().mass_assignment;
        return ok(o.before.status_code) && !ROLE_ADMIN.matcher(o.before.body).find()
                && !ROLE_ADMIN.matcher(o.captured_response_body).find()
                && ok(o.write.status_code) && ok(o.after.status_code) && ROLE_ADMIN.matcher(o.after.body).find();
    }

    private static boolean ok(int status) { return status >= 200 && status < 300; }

    /** Whether a reflection probe's posted body carries its rendered payload raw (unescaped). */
    static boolean xssRawReflected(com.harness.llm.model.AnalysisModels.XssProbeObservation probe) {
        return probe.body.contains(com.harness.llm.logic.XssPayloads.render(probe.template, probe.canary));
    }

    /** Whether the CSRF probe observed what csrf_validator.judge_csrf_probe confirms, before its
     * preflight cap: the forged request answered 2xx, the no-cookie control refused with a 4xx,
     * and the marker absent before the forged request and read back twice after it. */
    static boolean csrfChangeShown(Run run) {
        CsrfObservation o = csrfObs(run);
        var rb = o.read_back;
        return o.forged_status >= 200 && o.forged_status < 300 && o.anonymous_status >= 400 && o.anonymous_status < 500
                && rb != null && rb.before_status >= 200 && rb.before_status < 300 && !rb.before_has_marker
                && rb.after_status >= 200 && rb.after_status < 300 && rb.after_has_marker
                && rb.again_status >= 200 && rb.again_status < 300 && rb.again_has_marker;
    }

    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<T> type, BiFunction<String, Object[], Object> answer) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (self, method, args) -> {
            switch (method.getName()) {
                case "equals": return self == args[0];
                case "hashCode": return System.identityHashCode(self);
                case "toString": if (args == null) return type.getSimpleName() + "@" + System.identityHashCode(self);
                default: return answer.apply(method.getName(), args == null ? new Object[0] : args);
            }
        });
    }

    static HttpHeader header(String name, String value) {
        return proxy(HttpHeader.class, (m, a) -> switch (m) {
            case "name" -> name;
            case "value" -> value;
            default -> throw new UnsupportedOperationException("HttpHeader." + m);
        });
    }

    static HttpParameter parameter(String name, String value, HttpParameterType type) {
        return proxy(ParsedHttpParameter.class, (m, a) -> switch (m) {
            case "name" -> name;
            case "value" -> value;
            case "type" -> type;
            default -> throw new UnsupportedOperationException("HttpParameter." + m);
        });
    }

    /**
     * Burp installs Montoya's static object factory at runtime; the executor
     * builds probe parameters through HttpParameter.parameter(...), which
     * reads it. Returns the previous factory so a test can restore it.
     */
    static MontoyaObjectFactory installParameterFactory() {
        MontoyaObjectFactory previous = ObjectFactoryLocator.FACTORY;
        ObjectFactoryLocator.FACTORY = proxy(MontoyaObjectFactory.class, (m, a) -> {
            if (m.equals("parameter")) return parameter((String) a[0], (String) a[1], (HttpParameterType) a[2]);
            throw new UnsupportedOperationException("MontoyaObjectFactory." + m);
        });
        return previous;
    }

    static Map<String, String> headers(String... nameValuePairs) {
        Map<String, String> h = new LinkedHashMap<>();
        for (int i = 0; i < nameValuePairs.length; i += 2) h.put(nameValuePairs[i], nameValuePairs[i + 1]);
        return h;
    }

    /** Headers withAddedHeader silently loses, for a test of a probe that never gets on. */
    static final java.util.Set<String> DROPPED_HEADERS = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /** `request` at another origin, in scope while `inScope` says so (asked at every isInScope call). */
    static HttpRequest at(String origin, java.util.function.BooleanSupplier inScope, HttpRequest request) {
        return proxy(HttpRequest.class, (m, a) -> {
            if (m.equals("url")) return origin + request.path();
            if (m.equals("isInScope")) return inScope.getAsBoolean();
            try {
                for (var method : HttpRequest.class.getMethods()) {
                    if (method.getName().equals(m) && method.getParameterCount() == a.length
                            && (a.length == 0 || method.getParameterTypes()[0].isInstance(a[0]))) {
                        Object out = method.invoke(request, a);
                        return out instanceof HttpRequest copy ? at(origin, inScope, copy) : out;
                    }
                }
            } catch (ReflectiveOperationException e) {
                throw new UnsupportedOperationException("HttpRequest." + m, e);
            }
            throw new UnsupportedOperationException("HttpRequest." + m);
        });
    }

    static HttpRequest request(String method, String path, String body, Map<String, String> headers) {
        return request(method, path, body, headers, Map.of());
    }

    /** An immutable request; the with* methods return modified copies, as Montoya's do. */
    static HttpRequest request(String method, String path, String body, Map<String, String> headers,
                               Map<String, String> urlParams) {
        Map<String, String> h = new LinkedHashMap<>(headers);
        Map<String, String> p = new LinkedHashMap<>(urlParams);
        return proxy(HttpRequest.class, (m, a) -> switch (m) {
            case "method" -> method;
            case "path" -> path;
            case "url" -> ORIGIN + path;
            case "bodyToString" -> body;
            case "isInScope" -> true;
            case "headers" -> h.entrySet().stream().map(e -> header(e.getKey(), e.getValue())).toList();
            case "parameters" -> p.entrySet().stream()
                    .map(e -> (ParsedHttpParameter) parameter(e.getKey(), e.getValue(), HttpParameterType.URL)).toList();
            case "withMethod" -> request((String) a[0], path, body, h, p);
            case "withPath" -> request(method, (String) a[0], body, h, p);
            case "withBody" -> request(method, path, (String) a[0], h, p);
            case "withParameter" -> {
                HttpParameter hp = (HttpParameter) a[0];
                Map<String, String> np = new LinkedHashMap<>(p);
                np.put(hp.name(), hp.value());
                yield request(method, path, body, h, np);
            }
            case "withRemovedHeader" -> {
                Map<String, String> nh = new LinkedHashMap<>(h);
                nh.keySet().removeIf(k -> k.equalsIgnoreCase((String) a[0]));
                yield request(method, path, body, nh, p);
            }
            case "withUpdatedHeader" -> {
                // Updates a header the request has; a missing one is not added.
                Map<String, String> nh = new LinkedHashMap<>(h);
                nh.replaceAll((k, v) -> k.equalsIgnoreCase((String) a[0]) ? (String) a[1] : v);
                yield request(method, path, body, nh, p);
            }
            case "withAddedHeader" -> {
                if (DROPPED_HEADERS.contains((String) a[0])) yield request(method, path, body, h, p);
                Map<String, String> nh = new LinkedHashMap<>(h);
                nh.keySet().removeIf(k -> k.equalsIgnoreCase((String) a[0]));
                nh.put((String) a[0], (String) a[1]);
                yield request(method, path, body, nh, p);
            }
            default -> throw new UnsupportedOperationException("HttpRequest." + m);
        });
    }

    static String headerOf(HttpRequest request, String name) {
        for (HttpHeader h : request.headers()) if (h.name().equalsIgnoreCase(name)) return h.value();
        return null;
    }

    static String paramOf(HttpRequest request, String name) {
        for (var p : request.parameters()) if (p.name().equals(name)) return p.value();
        return null;
    }

    static HttpRequestResponse exchange(HttpRequest request, Reply reply) {
        HttpResponse response = reply == null ? null : response(reply);
        return proxy(HttpRequestResponse.class, (m, a) -> switch (m) {
            case "request" -> request;
            case "response" -> response;
            default -> throw new UnsupportedOperationException("HttpRequestResponse." + m);
        });
    }

    private static HttpResponse response(Reply reply) {
        Map<String, String> h = reply.headers();
        return proxy(HttpResponse.class, (m, a) -> switch (m) {
            case "statusCode" -> (short) reply.status();
            case "bodyToString" -> reply.body();
            case "headerValue" -> {
                String wanted = ((String) a[0]).toLowerCase(Locale.ROOT);
                String found = null;
                for (var e : h.entrySet()) if (e.getKey().toLowerCase(Locale.ROOT).equals(wanted)) { found = e.getValue(); break; }
                yield found;
            }
            case "hasHeader" -> h.keySet().stream().anyMatch(k -> k.equalsIgnoreCase((String) a[0]));
            case "headers" -> h.entrySet().stream().map(e -> header(e.getKey(), e.getValue())).toList();
            default -> throw new UnsupportedOperationException("HttpResponse." + m);
        });
    }

    /** An API that only accepts log lines. */
    static MontoyaApi loggingApi() {
        Logging logging = proxy(Logging.class, (m, a) -> null);
        return proxy(MontoyaApi.class, (m, a) -> {
            if (m.equals("logging")) return logging;
            throw new UnsupportedOperationException("MontoyaApi." + m);
        });
    }

    /**
     * Runs one plan through the public ValidationExecutor.execute() path and
     * waits for its completion callback.
     */
    static Run execute(String capability, HttpRequest request, Reply capturedReply,
                       Function<HttpRequest, Reply> responder) throws Exception {
        Run run = executeUnder(permissive(), capability, request, capturedReply, responder);
        if (run.submissions() != 1) throw new AssertionError("expected one submission, got " + run.submissions());
        if ("error".equals(run.status())) throw new AssertionError("executor errored: " + run.outcomeDetail());
        return run;
    }

    /**
     * As execute(), with the harness's dispatch answered by `dispatcher`. Any
     * outcome is returned, including an error or no submission at all.
     */
    static Run executeUnder(Dispatcher dispatcher, String capability, HttpRequest request, Reply capturedReply,
                            Function<HttpRequest, Reply> responder) throws Exception {
        return executeUnder(dispatcher, submission -> { }, capability, request, capturedReply, responder);
    }

    /** As executeUnder(), with the harness's answer to the submission given by `submitter`. */
    static Run executeUnder(Dispatcher dispatcher, Submitter submitter, String capability, HttpRequest request,
                            Reply capturedReply, Function<HttpRequest, Reply> responder) throws Exception {
        return executeWithPool(List.of(), dispatcher, submitter, capability, request, capturedReply, responder);
    }

    /** As executeUnder(), with `pool` already captured: the exchanges an arm can pick from. */
    static Run executeWithPool(List<HttpRequestResponse> pool, Dispatcher dispatcher, Submitter submitter, String capability,
                               HttpRequest request, Reply capturedReply, Function<HttpRequest, Reply> responder) throws Exception {
        List<HttpRequest> sent = new CopyOnWriteArrayList<>();
        List<ValidationSubmission> submissions = new CopyOnWriteArrayList<>();
        List<ObservationSubmission> observations = new CopyOnWriteArrayList<>();
        Http http = proxy(Http.class, (m, a) -> {
            if (!m.equals("sendRequest") || a.length != 1) throw new UnsupportedOperationException("Http." + m);
            HttpRequest r = (HttpRequest) a[0];
            sent.add(r);
            return exchange(r, responder.apply(r));
        });
        Logging logging = proxy(Logging.class, (m, a) -> null);
        MontoyaApi api = proxy(MontoyaApi.class, (m, a) -> switch (m) {
            case "http" -> http;
            case "logging" -> logging;
            default -> throw new UnsupportedOperationException("MontoyaApi." + m);
        });
        HarnessClient client = new HarnessClient("http://127.0.0.1:8000", 1) {
            @Override public void submitValidationResult(ValidationSubmission submission) throws HarnessException {
                submissions.add(submission);
                submitter.submit(submission);
            }
            @Override public ObservationVerdict submitObservation(String planId, ObservationSubmission observation)
                    throws HarnessException {
                observations.add(observation);
                submitter.submit(observation);
                ObservationVerdict v = new ObservationVerdict();
                v.accepted = true; v.plan_id = planId; v.status = FAKE_VERDICT; v.summary = "judged by the fake harness";
                return v;
            }
            @Override public PlaneDispatch dispatchPlan(String planId, String sourceExchangeHash) throws HarnessException {
                return dispatcher.dispatch(planId, sourceExchangeHash);
            }
        };
        ValidationExecutor executor = new ValidationExecutor(api, client);
        HttpRequestResponse source = exchange(request, capturedReply);
        TestPlan plan = new TestPlan();
        plan.id = "plan-" + capability;
        plan.capability = capability;
        plan.execution_plane = "burp";
        plan.source_exchange_hash = ValidationExecutor.exchangeFingerprint(source);
        for (HttpRequestResponse captured : pool) executor.registerExchange(captured);
        if (!pool.isEmpty()) executor.setPicker((message, title, labels) -> 0);
        executor.registerSources(source, List.of(plan));

        CountDownLatch done = new CountDownLatch(1);
        String[] outcome = new String[2];
        executor.execute(plan, (status, detail) -> { outcome[0] = status; outcome[1] = detail; done.countDown(); });
        if (!done.await(30, TimeUnit.SECONDS)) throw new AssertionError("executor did not complete within 30s");
        ValidationSubmission submission = submissions.isEmpty() ? null : submissions.get(0);
        ObservationSubmission observation = observations.isEmpty() ? null : observations.get(0);
        return new Run(submission, observation, outcome[0], outcome[1], new ArrayList<>(sent),
                submissions.size() + observations.size());
    }
}
