package com.harness.llm;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.harness.llm.model.AnalysisModels.AnalysisRequest;
import com.harness.llm.model.AnalysisModels.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unsafe mode on the wire: the status comes from GET /health/details; a
 * request carries unsafe_mode: true only after the operator turned it on
 * while the harness reported the switch on with a valid acknowledgement, and
 * is otherwise byte-identical to a request built before the field existed.
 */
public final class HarnessClientUnsafeModeTest {

    private static final String TOKEN = "pairing-token-for-test";
    private static final String ANALYSIS = "{\"coordinator_model\": \"m\", \"summary\": \"s\","
            + " \"dispatched_agents\": [], \"agent_reports\": []}";
    static final String OFF = "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": false}}";
    static final String ON = "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": true, \"acknowledgement_valid\": true,"
            + " \"problems\": [], \"acknowledgement\": {\"target\": \"http://shop.test\", \"operator\": \"op\","
            + " \"start\": \"2026-12-01T00:00:00+00:00\", \"end\": \"2026-12-31T00:00:00+00:00\"}}}";
    static final String EXPIRED = "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": true, \"acknowledgement_valid\": false,"
            + " \"problems\": [\"engagement_terms.end has passed\"], \"acknowledgement\": {\"target\": \"http://shop.test\","
            + " \"operator\": \"op\", \"start\": null, \"end\": \"2026-01-01T00:00:00+00:00\"}}}";
    private static final String REFUSAL = "refused: unsafe mode is off. A run may ask for unsafe_mode only when "
            + "unsafe_mode.enabled is true in config.local.yaml";

    private HttpServer server;
    private final Map<String, String> bodies = new ConcurrentHashMap<>();
    private final Map<String, Integer> statuses = new ConcurrentHashMap<>();
    private final Map<String, String> received = new ConcurrentHashMap<>();
    private HarnessClient client;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            received.put(path, new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            int status = statuses.getOrDefault(path, bodies.containsKey(path) ? 200 : 404);
            byte[] body = (status == 200 ? bodies.get(path) : bodies.getOrDefault(path + "#error", "{\"detail\": \"no\"}"))
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        bodies.put("/health", "{\"status\": \"ok\"}");
        bodies.put("/pairing/check", "{\"status\": \"authenticated\"}");
        bodies.put("/health/details", OFF);
        bodies.put("/analyze", ANALYSIS);
        bodies.put("/engagement/shop.test/run", "{\"status\": \"planned\"}");
        client = new HarnessClient("http://127.0.0.1:" + server.getAddress().getPort(), 5);
        client.setBearerToken(TOKEN);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static AnalysisRequest request() {
        AnalysisRequest r = new AnalysisRequest();
        r.exchange = new HttpExchange();
        r.exchange.url = "http://shop.test/a";
        r.exchange.method = "GET";
        r.force_agents = List.of("sqli");
        r.attempt_rediscovery = false;
        return r;
    }

    /** The /analyze body as this extension built it before unsafe_mode existed. */
    private static String legacyBody(AnalysisRequest r) {
        Map<String, Object> legacy = new java.util.LinkedHashMap<>();
        legacy.put("exchange", r.exchange);
        legacy.put("force_agents", r.force_agents);
        legacy.put("attempt_rediscovery", r.attempt_rediscovery);
        return new Gson().toJson(legacy);
    }

    private JsonObject sent(String path) {
        return JsonParser.parseString(received.get(path)).getAsJsonObject();
    }

    @Test
    @DisplayName("unsafe mode off: the /analyze body is byte-identical to the request without the field")
    void offRequestIsUnchanged() throws Exception {
        assertTrue(client.connectionCheck());
        client.analyze(request());
        assertEquals(legacyBody(request()), received.get("/analyze"));
        assertFalse(received.get("/analyze").contains("unsafe_mode"));
        client.engagementRun("shop.test", "http://shop.test", 10, 3, false);
        assertEquals("{\"base_url\":\"http://shop.test\",\"max_targets\":10,\"max_rounds\":3,\"execute\":false}",
                received.get("/engagement/shop.test/run"));
    }

    @Test
    @DisplayName("switch off or acknowledgement invalid: turning unsafe mode on is refused, nothing is sent")
    void offOrInvalidRefusesTurningOn() throws Exception {
        assertTrue(client.connectionCheck());
        assertFalse(client.getUnsafeModeStatus().available());
        assertEquals(UnsafeModeStatus.OFF_REASON, client.getUnsafeModeStatus().reason());
        assertThrows(IllegalStateException.class, () -> client.setUnsafeMode(true));
        bodies.put("/health/details", EXPIRED);
        assertTrue(client.connectionCheck());
        assertTrue(client.getUnsafeModeStatus().reason().contains("engagement_terms.end has passed"));
        assertThrows(IllegalStateException.class, () -> client.setUnsafeMode(true));
        assertFalse(client.isUnsafeModeOn());
        client.analyze(request());
        assertFalse(received.get("/analyze").contains("unsafe_mode"));
    }

    @Test
    @DisplayName("switch on and acknowledgement valid: the operator's choice adds unsafe_mode: true to both routes")
    void onAddsTheFlag() throws Exception {
        bodies.put("/health/details", ON);
        assertTrue(client.connectionCheck());
        UnsafeModeStatus status = client.getUnsafeModeStatus();
        assertTrue(status.available());
        assertEquals("http://shop.test", status.target);
        assertEquals("2026-12-31T00:00:00+00:00", status.end);
        assertNull(status.reason());
        client.analyze(request());
        assertFalse(received.get("/analyze").contains("unsafe_mode"), "available is not on: the operator must choose");
        client.setUnsafeMode(true);
        client.analyze(request());
        assertTrue(sent("/analyze").get("unsafe_mode").getAsBoolean());
        client.engagementRun("shop.test", "http://shop.test", 10, 3, true);
        assertTrue(sent("/engagement/shop.test/run").get("unsafe_mode").getAsBoolean());
        client.setUnsafeMode(false);
        client.analyze(request());
        assertEquals(legacyBody(request()), received.get("/analyze"));
    }

    @Test
    @DisplayName("a reconnect that finds the switch off, or a new harness URL, turns unsafe mode off")
    void reconnectOrNewUrlTurnsItOff() throws Exception {
        bodies.put("/health/details", ON);
        assertTrue(client.connectionCheck());
        client.setUnsafeMode(true);
        bodies.put("/health/details", OFF);
        assertTrue(client.connectionCheck());
        assertFalse(client.isUnsafeModeOn());
        bodies.put("/health/details", ON);
        assertTrue(client.connectionCheck());
        client.setUnsafeMode(true);
        client.setBaseUrl("http://127.0.0.1:1");
        assertFalse(client.isUnsafeModeOn());
        assertFalse(client.getUnsafeModeStatus().available());
    }

    @Test
    @DisplayName("a 403 to an unsafe request names the server's reason; a safe request's 403 stays generic")
    void refusalShowsTheServerReason() throws Exception {
        bodies.put("/health/details", ON);
        assertTrue(client.connectionCheck());
        client.setUnsafeMode(true);
        statuses.put("/analyze", 403);
        bodies.put("/analyze#error", new Gson().toJson(Map.of("detail", REFUSAL)));
        HarnessClient.HarnessException e = assertThrows(HarnessClient.HarnessException.class,
                () -> client.analyze(request()));
        assertEquals("Refused (403): " + REFUSAL, e.getMessage());
        statuses.put("/engagement/shop.test/run", 403);
        bodies.put("/engagement/shop.test/run#error", new Gson().toJson(Map.of("detail", REFUSAL)));
        e = assertThrows(HarnessClient.HarnessException.class,
                () -> client.engagementRun("shop.test", "", 10, 3, false));
        assertEquals("Refused (403): " + REFUSAL, e.getMessage());
        client.setUnsafeMode(false);
        e = assertThrows(HarnessClient.HarnessException.class, () -> client.analyze(request()));
        assertFalse(e.getMessage().contains(REFUSAL), e.getMessage());
    }

    @Test
    @DisplayName("an older harness without the field, or a malformed one, reads as unknown and unavailable")
    void missingOrMalformedStatusFailsClosed() throws Exception {
        bodies.put("/health/details", "{\"status\": \"ok\"}");
        assertTrue(client.connectionCheck());
        assertFalse(client.getUnsafeModeStatus().available());
        bodies.put("/health/details", "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": \"true\","
                + " \"acknowledgement_valid\": true}}");
        assertTrue(client.connectionCheck());
        assertEquals(UnsafeModeStatus.OFF_REASON, client.getUnsafeModeStatus().reason());
        bodies.put("/health/details", "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": true,"
                + " \"acknowledgement_valid\": true, \"acknowledgement\": {\"target\": null}}}");
        assertTrue(client.connectionCheck());
        assertFalse(client.getUnsafeModeStatus().available(), "valid without a target and end is not available");
    }
}
