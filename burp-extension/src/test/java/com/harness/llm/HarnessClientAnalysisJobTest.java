package com.harness.llm;

import com.harness.llm.model.AnalysisModels.AnalysisRequest;
import com.harness.llm.model.AnalysisModels.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** analyze() as a job on the harness: submit, poll, and stop it whenever the wait ends early. */
public final class HarnessClientAnalysisJobTest {
    private static final String RESULT = "{\"coordinator_model\": \"m\", \"summary\": \"s\","
            + " \"dispatched_agents\": [], \"agent_reports\": []}";
    private static final String RUNNING = "{\"job_id\": \"j1\", \"status\": \"running\"}";
    private static final String DONE = "{\"job_id\": \"j1\", \"status\": \"done\", \"result\": " + RESULT + "}";
    private static final String CANCEL = "POST /analyze/jobs/j1/cancel";

    private record Reply(int status, String body) { }

    private HttpServer server;
    private final List<String> calls = new CopyOnWriteArrayList<>();
    private volatile Reply start = new Reply(200, RUNNING);
    private volatile Reply cancel = new Reply(200, RUNNING);
    /** The reply to the n-th poll, from 1. */
    private volatile IntFunction<Reply> poll = n -> new Reply(200, RUNNING);
    private HarnessClient client;

    @BeforeEach
    void serve() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String call = exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath();
            calls.add(call);
            Reply reply = switch (call) {
                case "POST /analyze/jobs" -> start;
                case "GET /analyze/jobs/j1" -> poll.apply(polls());
                case CANCEL -> cancel;
                case "POST /analyze" -> new Reply(200, RESULT);
                default -> new Reply(404, "{}");
            };
            byte[] body = reply.body().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(reply.status(), body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        client = new HarnessClient("http://127.0.0.1:" + server.getAddress().getPort(), 5);
        client.setBearerToken("pairing-token-for-test");
        client.setAnalysisPollMillis(5);
    }

    @AfterEach
    void stop() { server.stop(0); }

    private int polls() { return (int) calls.stream().filter("GET /analyze/jobs/j1"::equals).count(); }

    private static AnalysisRequest request() {
        AnalysisRequest r = new AnalysisRequest();
        r.exchange = new HttpExchange();
        r.exchange.url = "http://shop.test/a";
        r.exchange.method = "GET";
        return r;
    }

    private HarnessClient.HarnessException fails(BooleanSupplier cancelled) {
        return assertThrows(HarnessClient.HarnessException.class, () -> client.analyze(request(), cancelled));
    }

    @Test
    @DisplayName("the result is polled for; the blocking route and the cancel route are not called")
    void finishes() throws Exception {
        poll = n -> new Reply(200, n < 3 ? RUNNING : DONE);
        assertEquals("s", client.analyze(request()).summary);
        assertEquals(3, polls());
        assertFalse(calls.contains("POST /analyze") || calls.contains(CANCEL), calls.toString());
    }

    @Test
    @DisplayName("the operator's cancel reaches the harness")
    void cancelled() {
        HarnessClient.HarnessException e = fails(() -> polls() >= 2);
        assertEquals(HarnessClient.CANCELLED, e.getFailureKind());
        assertEquals("Analysis cancelled.", e.getMessage());
        assertEquals(CANCEL, calls.get(calls.size() - 1));
    }

    @Test
    @DisplayName("a cancel the harness did not confirm says so")
    void unconfirmedCancel() {
        cancel = new Reply(500, "{}");
        assertTrue(fails(() -> true).getMessage().contains("did not confirm the stop"));
    }

    @Test
    @DisplayName("the analysis timeout stops the job instead of leaving it running")
    void timeout() {
        client.setAnalysisTimeoutSeconds(1);
        assertEquals("timeout", fails(() -> false).getFailureKind());
        assertEquals(CANCEL, calls.get(calls.size() - 1));
    }

    @Test
    @DisplayName("an interrupted wait (extension unload) stops the job and keeps the interrupt")
    void interrupted() throws Exception {
        AtomicReference<HarnessClient.HarnessException> failure = new AtomicReference<>();
        AtomicReference<Boolean> flag = new AtomicReference<>();
        Thread waiting = new Thread(() -> {
            failure.set(fails(() -> false));
            flag.set(Thread.currentThread().isInterrupted());
        });
        waiting.start();
        while (polls() < 2) Thread.sleep(5);
        waiting.interrupt();
        waiting.join(10_000);
        assertEquals("interrupted", failure.get().getFailureKind());
        assertTrue(flag.get());
        assertEquals(CANCEL, calls.get(calls.size() - 1));
    }

    @Test
    @DisplayName("a harness without the job route gets the blocking request")
    void olderHarness() throws Exception {
        start = new Reply(404, "{\"detail\": \"Not Found\"}");
        assertEquals("s", client.analyze(request()).summary);
        assertEquals(List.of("POST /analyze/jobs", "POST /analyze"), calls);
    }

    @Test
    @DisplayName("a few failed polls are ridden out; five in a row stop the job")
    void failedPolls() throws Exception {
        poll = n -> n <= 4 ? new Reply(500, "{}") : new Reply(200, DONE);
        assertEquals("s", client.analyze(request()).summary);
        calls.clear();
        poll = n -> new Reply(500, "{}");
        assertEquals("server_error", fails(() -> false).getFailureKind());
        assertEquals(5, polls());
        assertEquals(CANCEL, calls.get(calls.size() - 1), "given up, but left running");
    }

    @Test
    @DisplayName("a job the harness no longer has, a failed one and one cancelled elsewhere each say so")
    void endings() {
        poll = n -> new Reply(404, "{}");
        assertEquals("lost", fails(() -> false).getFailureKind());
        poll = n -> new Reply(200, "{\"status\": \"error\", \"error\": \"x\", \"error_status\": 409}");
        assertTrue(fails(() -> false).getMessage().contains("HTTP 409"));
        poll = n -> new Reply(200, "{\"status\": \"cancelled\"}");
        assertEquals(HarnessClient.CANCELLED, fails(() -> false).getFailureKind());
        poll = n -> new Reply(200, "{\"status\": \"done\"}");
        assertEquals("malformed", fails(() -> false).getFailureKind());
        assertFalse(calls.contains(CANCEL), "a finished job was cancelled");
    }

    @Test
    @DisplayName("changing the harness URL mid-analysis does not lose the running job")
    void urlChange() throws Exception {
        poll = n -> {
            if (n == 1) client.setBaseUrl("http://127.0.0.1:1");
            return new Reply(200, n < 3 ? RUNNING : DONE);
        };
        assertEquals("s", client.analyze(request()).summary);
    }
}
