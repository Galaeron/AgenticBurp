package com.harness.llm.ui;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.harness.llm.HarnessClient;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * "Run engagement": the host comes from the selected target, a dry run is the default, an
 * executing run asks first naming the host, unsafe_mode rides only on the LLM Harness tab's
 * switch (HarnessClient's state), and a 403 shows the server's reason.
 */
public final class EngagementRunPanelTest {

    private static final String TOKEN = "pairing-token-for-test";
    private static final String RUN_PATH = "/engagement/shop.test/run";
    private static final String ON = "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": true, \"acknowledgement_valid\": true,"
            + " \"problems\": [], \"acknowledgement\": {\"target\": \"http://shop.test\", \"operator\": \"op\","
            + " \"start\": \"2026-12-01T00:00:00+00:00\", \"end\": \"2099-12-31T00:00:00+00:00\"}}}";
    private static final String REFUSAL = "refused: unsafe mode is off. A run may ask for unsafe_mode only when "
            + "unsafe_mode.enabled is true in config.local.yaml";
    private static final String PROFILE_DENIAL = "operating profile captured-only: the engagement driver may not fetch";

    private HttpServer server;
    private final Map<String, String> bodies = new ConcurrentHashMap<>();
    private final Map<String, Integer> statuses = new ConcurrentHashMap<>();
    private final Map<String, String> received = new ConcurrentHashMap<>();
    private HarnessClient client;
    private EngagementRunPanel panel;
    private final List<String> confirms = new ArrayList<>();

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
        bodies.put("/health/details", "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": false}}");
        bodies.put(RUN_PATH, "{\"host\": \"shop.test\", \"status\": \"planned\", \"executed\": false,"
                + " \"run\": {\"run_id\": \"run-42\"}, \"targets\": []}");
        client = new HarnessClient("http://127.0.0.1:" + server.getAddress().getPort(), 5);
        client.setBearerToken(TOKEN);
        panel = new EngagementRunPanel(client::engagementRun, client::isUnsafeModeOn);
        panel.setTargetSource(() -> List.of("http://shop.test/a?x=1", "http://shop.test/b", "https://other.test:8443/c"));
        panel.refreshTargets();
        panel.targetCombo().setSelectedItem("http://shop.test");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private JsonObject sent() {
        return JsonParser.parseString(received.get(RUN_PATH)).getAsJsonObject();
    }

    private void turnUnsafeOn() throws Exception {
        bodies.put("/health/details", ON);
        assertTrue(client.connectionCheck());
        client.setUnsafeMode(true);
    }

    @Test
    @DisplayName("a run whose targets the model did not review says so before the JSON; a reviewed one says complete")
    void theModelReviewIsShown() {
        var r = panel.pendingRequest();
        var failed = com.google.gson.JsonParser.parseString("{\"executed\": true, \"model_review\": {\"status\": \"failed\","
                + " \"reason\": \"2 of 2 exchange(s) got no model review\", \"cause\": \"model gone\"}}").getAsJsonObject();
        assertTrue(panel.render(r, failed).contains(
                "Model review: NOT REVIEWED: 2 of 2 exchange(s) got no model review. First error: model gone"), panel.render(r, failed));
        var limited = com.google.gson.JsonParser.parseString("{\"model_review\": {\"status\": \"limited\", \"cause\": \"\","
                + " \"reason\": \"reviewed 2 of 9: the limit engagement.capture_review_limit was reached\"}}").getAsJsonObject();
        assertEquals("stopped at a limit: reviewed 2 of 9: the limit engagement.capture_review_limit was reached."
                + " An absent finding is not a clean result.", EngagementRunPanel.reviewLine(limited));
        var complete = com.google.gson.JsonParser.parseString("{\"model_review\": {\"status\": \"complete\"}}").getAsJsonObject();
        assertTrue(panel.render(r, complete).contains("Model review: complete\n"));
        assertNull(EngagementRunPanel.reviewLine(new com.google.gson.JsonObject()));   // a plan reviews nothing
    }

    @Test
    @DisplayName("targets are the site map's distinct origins; a selected target sets the host and the host field is not free-form")
    void hostComesFromTheSelectedTarget() {
        assertEquals(List.of("http://shop.test", "https://other.test:8443"),
                EngagementRunPanel.origins(List.of("http://shop.test/a", "HTTP://Shop.Test/b", "https://other.test:8443/c",
                        "not a url", "ftp://x.test/")));
        assertEquals("other.test:8443", EngagementRunPanel.hostOf("https://other.test:8443"));
        assertEquals("shop.test", panel.host());
        assertFalse(panel.hostInput().isEnabled(), "the host is not typed while a target is selected");
        panel.hostInput().setText("evil.test");
        assertEquals("shop.test", panel.host(), "a typed host never overrides the selected target");
        assertEquals("http://shop.test", panel.baseInput().getText());
        panel.targetCombo().setSelectedItem(EngagementRunPanel.NO_TARGET);
        assertTrue(panel.hostInput().isEnabled());
        panel.hostInput().setText("typed.test");
        assertEquals("typed.test", panel.host(), "free-form only with no target selected");
    }

    @Test
    @DisplayName("default click is a dry run: execute=false with the server's defaults, no unsafe_mode, no confirm")
    void dryRunByDefault() {
        assertFalse(panel.executeBox().isSelected());
        String text = panel.runNow(panel.pendingRequest());
        assertEquals("{\"base_url\":\"http://shop.test\",\"max_targets\":10,\"max_rounds\":3,\"execute\":false}",
                received.get(RUN_PATH));
        assertTrue(text.startsWith("Dry run (plan only, nothing sent to the target) for shop.test"), text);
        assertTrue(text.contains("Job: run-42"), text);
        assertTrue(text.contains("Status: planned"), text);
        assertTrue(panel.unsafeText().startsWith("Unsafe mode: off"), panel.unsafeText());
    }

    @Test
    @DisplayName("execute asks first naming the host; declining sends nothing, accepting sends execute=true")
    void executeNeedsTheConfirm() throws Exception {
        panel.executeBox().setSelected(true);
        panel.setConfirmer(message -> { confirms.add(message); return false; });
        SwingUtilities.invokeAndWait(panel::runClicked);
        assertEquals(1, confirms.size());
        assertTrue(confirms.get(0).contains("against shop.test?"), confirms.get(0));
        assertNull(received.get(RUN_PATH), "a declined confirm sends nothing");
        assertTrue(panel.outputText().startsWith("Cancelled: nothing was sent to shop.test"), panel.outputText());

        panel.setConfirmer(message -> { confirms.add(message); return true; });
        SwingUtilities.invokeAndWait(panel::runClicked);
        long deadline = System.currentTimeMillis() + 5000;
        while ((panel.outputText().equals("Running...") || !received.containsKey(RUN_PATH))
                && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
            SwingUtilities.invokeAndWait(() -> { });
        }
        assertEquals("{\"base_url\":\"http://shop.test\",\"max_targets\":10,\"max_rounds\":3,\"execute\":true}",
                received.get(RUN_PATH));
        assertTrue(panel.outputText().startsWith("Executed run for shop.test"), panel.outputText());
    }

    @Test
    @DisplayName("unsafe_mode rides only on the LLM Harness tab's switch; the panel shows it in red")
    void unsafeFlagComesFromTheSwitch() throws Exception {
        turnUnsafeOn();
        panel.refreshUnsafeLabel();
        assertTrue(panel.unsafeText().startsWith("UNSAFE MODE: on"), panel.unsafeText());
        assertEquals(FindingPresentation.UNSAFE_RED, panel.unsafeColor());
        panel.runNow(panel.pendingRequest());
        assertEquals("{\"base_url\":\"http://shop.test\",\"max_targets\":10,\"max_rounds\":3,\"execute\":false,"
                + "\"unsafe_mode\":true}", received.get(RUN_PATH));
        assertTrue(EngagementRunPanel.confirmMessage(panel.pendingRequest(), true).contains("UNSAFE MODE is on"));

        client.setUnsafeMode(false);
        panel.refreshUnsafeLabel();
        panel.runNow(panel.pendingRequest());
        assertFalse(sent().has("unsafe_mode"), received.get(RUN_PATH));
        assertFalse(panel.unsafeColor().equals(FindingPresentation.UNSAFE_RED));
    }

    @Test
    @DisplayName("a 403 shows the server's reason, for an unsafe run and for a safe one")
    void refusalShowsTheServerReason() throws Exception {
        turnUnsafeOn();
        statuses.put(RUN_PATH, 403);
        bodies.put(RUN_PATH + "#error", new Gson().toJson(Map.of("detail", REFUSAL)));
        assertEquals("ERROR: Refused (403): " + REFUSAL, panel.runNow(panel.pendingRequest()));

        client.setUnsafeMode(false);
        bodies.put(RUN_PATH + "#error", new Gson().toJson(Map.of("detail", PROFILE_DENIAL)));
        assertEquals("ERROR: Refused (403): " + PROFILE_DENIAL, panel.runNow(panel.pendingRequest()));

        bodies.put(RUN_PATH + "#error", "{}");
        assertEquals("ERROR: Refused (403): the harness refused the engagement run", panel.runNow(panel.pendingRequest()));
    }

    @Test
    @DisplayName("with no target and no host nothing is sent")
    void nothingSentWithoutAHost() {
        panel.targetCombo().setSelectedItem(EngagementRunPanel.NO_TARGET);
        panel.hostInput().setText("  ");
        assertNull(panel.pendingRequest());
        assertTrue(panel.outputText().contains("Nothing was sent"), panel.outputText());
        assertNull(received.get(RUN_PATH));
    }
}
