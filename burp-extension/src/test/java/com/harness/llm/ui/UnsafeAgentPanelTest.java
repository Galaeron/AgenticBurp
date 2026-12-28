package com.harness.llm.ui;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.harness.llm.HarnessClient;
import com.harness.llm.UnsafeModeStatus;
import com.harness.llm.model.AnalysisModels.HttpExchange;
import com.harness.llm.model.UnsafeAgentModels.RunView;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import java.awt.*;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The "Unsafe agent" tab against a fake harness: a real HarnessClient over a loopback
 * HttpServer that answers the eight /unsafe-agent routes and /settings, and records every request.
 */
public final class UnsafeAgentPanelTest {

    private static final String OFF = "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": false}}";
    private static final String ON = "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": true, \"acknowledgement_valid\": true,"
            + " \"problems\": [], \"acknowledgement\": {\"target\": \"http://shop.test\", \"operator\": \"op\","
            + " \"start\": \"2026-12-01T00:00:00+00:00\", \"end\": \"2026-12-31T00:00:00+00:00\"}}}";
    private static final String EXPIRED = "{\"status\": \"ok\", \"unsafe_mode\": {\"enabled\": true, \"acknowledgement_valid\": false,"
            + " \"problems\": [\"engagement_terms.end has passed\"], \"acknowledgement\": {\"target\": \"http://shop.test\","
            + " \"operator\": \"op\", \"start\": null, \"end\": \"2026-01-01T00:00:00+00:00\"}}}";
    private static final String RUNS = "/unsafe-agent/runs";
    private static final String RUN = RUNS + "/r1";
    /** GET /settings with server limits that differ from the harness defaults (read, not assumed). */
    private static final String SETTINGS = "{\"throttle\": {}, \"unsafe_agent\": {\"limits\": {\"max_turns\": 60,"
            + " \"max_tokens\": 400000, \"max_sends\": 777, \"wall_clock_seconds\": 3600.0, \"recon_steps\": 12},"
            + " \"configured\": {}, \"changes\": []}}";

    private HttpServer server;
    /** "METHOD path" -> reply body (200), or "METHOD path#status" -> status code. */
    private final Map<String, String> replies = new ConcurrentHashMap<>();
    private final List<String[]> requests = Collections.synchronizedList(new ArrayList<>());
    private final List<String[]> settingsRequests = Collections.synchronizedList(new ArrayList<>());
    private final List<String> confirms = new ArrayList<>();
    private HarnessClient client;
    private UnsafeAgentPanel panel;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            String key = exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath();
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (key.contains("/unsafe-agent/")) requests.add(new String[] {key, body});
            if (key.endsWith("/settings")) settingsRequests.add(new String[] {key, body});
            String code = replies.get(key + "#status");
            int status = code != null ? Integer.parseInt(code) : replies.containsKey(key) ? 200 : 404;
            byte[] reply = replies.getOrDefault(key, "{\"detail\": \"unknown unsafe agent run\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, reply.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(reply);
            }
        });
        server.start();
        replies.put("GET /health", "{\"status\": \"ok\"}");
        replies.put("GET /pairing/check", "{\"status\": \"authenticated\"}");
        replies.put("GET /health/details", ON);
        replies.put("GET /settings", SETTINGS);
        client = new HarnessClient("http://127.0.0.1:" + server.getAddress().getPort(), 5);
        client.setBearerToken("pairing-token-for-test");
        assertTrue(client.connectionCheck());
        panel = new UnsafeAgentPanel(client, client::getUnsafeModeStatus);
        panel.setSynchronous(true);
        panel.setConfirmer(message -> { confirms.add(message); return true; });
        panel.refreshStatus();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static HttpExchange exchange(String url) {
        HttpExchange x = new HttpExchange();
        x.url = url;
        x.method = "GET";
        x.request_headers = Map.of("Host", "shop.test");
        x.request_body = "";
        x.response_status = 200;
        x.response_headers = Map.of();
        x.response_body = "ok";
        return x;
    }

    private static String view(String status, String extra) {
        return "{\"run_id\": \"r1\", \"status\": \"" + status + "\", \"target\": \"http://shop.test\", \"mode\": \"single\","
                + " \"model\": \"gpt-oss:20b\", \"unsafe_mode\": true, \"agent_run_ids\": [\"a1\"], \"phase\": \"recon\","
                + " \"budgets\": {\"turns\": [3, 40], \"tokens\": [1200, 400000], \"sends\": [2, 500],"
                + " \"seconds\": [12.5, 1800.0], \"wrap_up\": false}, \"pause\": null, \"pause_file\": \"\","
                + " \"leads_by_tier\": {\"lead\": 2, \"unsafe-reproduced\": 1, \"confirmed\": 1},"
                + " \"pending_approvals\": 1, \"stop_reason\": null, \"error\": \"\", \"started_at\": 1.0, \"finished_at\": null"
                + extra + "}";
    }

    private static final String PENDING = "{\"run_id\": \"r1\", \"pending\": [{\"request_id\": 7, \"agent\": \"coordinator\","
            + " \"tool\": \"http_send\", \"summary\": \"http_send POST /api/basket/1\"}]}";

    private List<String> keys() {
        List<String> out = new ArrayList<>();
        synchronized (requests) { for (String[] r : requests) out.add(r[0]); }
        return out;
    }

    private String bodyOf(String key) {
        synchronized (requests) {
            for (String[] r : requests) if (r[0].equals(key)) return r[1];
        }
        return null;
    }

    private void runServed() {
        replies.put("POST " + RUNS, view("running", ""));
        replies.put("GET " + RUN, view("running", ""));
        replies.put("GET " + RUN + "/approvals", PENDING);
    }

    @Test
    @DisplayName("refused: off / not valid shows the server's reason, nothing to start, no way to turn unsafe mode on")
    void refusedStateShowsTheReason() throws Exception {
        replies.put("GET /health/details", OFF);
        assertTrue(client.connectionCheck());
        panel.refreshStatus();
        assertEquals("Unavailable: " + UnsafeModeStatus.OFF_REASON, panel.availabilityText());
        assertFalse(panel.startButton().isEnabled());
        assertEquals("", panel.targetText());
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.startClicked();
        assertTrue(panel.outputText().startsWith("Nothing was sent: Unavailable: off"), panel.outputText());
        assertEquals(List.of(), keys(), "nothing reaches the unsafe agent routes");
        assertTrue(confirms.isEmpty());

        replies.put("GET /health/details", EXPIRED);
        client.connectionCheck();
        panel.refreshStatus();
        assertTrue(panel.availabilityText().contains("acknowledgement not valid: engagement_terms.end has passed"),
                panel.availabilityText());
        assertFalse(panel.startButton().isEnabled());

        // The tab has no control that turns unsafe mode on, and never turns it on itself.
        assertEquals(0, count(panel, JCheckBox.class));
        assertFalse(client.isUnsafeModeOn());
    }

    @Test
    @DisplayName("a server refusal (403) on start is shown with its reason")
    void serverRefusalIsShown() {
        replies.put("POST " + RUNS + "#status", "403");
        replies.put("POST " + RUNS, "{\"detail\": \"refused: unsafe mode acknowledgement is not valid now: end passed\"}");
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.startClicked();
        assertEquals("ERROR: Refused (403): refused: unsafe mode acknowledgement is not valid now: end passed",
                panel.outputText());
        assertNull(panel.runId());
    }

    @Test
    @DisplayName("start sends only on-target items inline and says how many were dropped")
    void offTargetItemsAreDroppedAndCounted() {
        runServed();
        assertEquals("http://shop.test", panel.targetText());
        assertFalse(panel.targetEditable(), "the target is the acknowledged one, read-only");
        panel.addCaptured(List.of(exchange("http://shop.test/a"), exchange("http://SHOP.test/b?q=1"),
                exchange("http://shop.test:8080/c"), exchange("https://shop.test/d"), exchange("http://other.test/e")));
        assertEquals(2, panel.onTarget().size());
        assertEquals(3, panel.droppedCount());
        assertTrue(panel.captureText().contains("5 Burp item(s) selected: 2 on the target kept, 3 dropped"),
                panel.captureText());
        panel.startClicked();
        assertTrue(confirms.get(0).contains("Start the unsafe agent against http://shop.test?"), confirms.get(0));
        assertTrue(confirms.get(0).contains("2 captured exchange(s) (3 off-target dropped)"), confirms.get(0));
        JsonObject sent = JsonParser.parseString(bodyOf("POST " + RUNS)).getAsJsonObject();
        assertEquals("http://shop.test", sent.get("target_url").getAsString());
        JsonArray xs = sent.getAsJsonArray("exchanges");
        assertEquals(2, xs.size());
        assertEquals("http://shop.test/a", xs.get(0).getAsJsonObject().get("url").getAsString());
        assertEquals("http://SHOP.test/b?q=1", xs.get(1).getAsJsonObject().get("url").getAsString());
        assertFalse(sent.has("capture_run_id"));
        assertFalse(sent.has("limits"), "blank limits keep the caps");
        assertFalse(sent.has("model"), "blank model: the harness default");
        assertEquals(Set.of("target_url", "exchanges", "mode"), sent.keySet());
        assertEquals("r1", panel.runId());
    }

    @Test
    @DisplayName("nothing on target or no source: nothing sent; an earlier run id is the other capture source")
    void captureSources() {
        runServed();
        panel.addCaptured(List.of(exchange("http://other.test/a")));
        panel.startClicked();
        assertTrue(panel.outputText().contains("no selected Burp item is on http://shop.test (1 dropped)"), panel.outputText());
        assertEquals(List.of(), keys());

        panel.runSourceButton().setSelected(true);
        panel.startClicked();
        assertTrue(panel.outputText().contains("type the earlier unsafe agent run id"), panel.outputText());
        panel.captureRunInput().setText("r0");
        panel.startClicked();
        JsonObject sent = JsonParser.parseString(bodyOf("POST " + RUNS)).getAsJsonObject();
        assertEquals("r0", sent.get("capture_run_id").getAsString());
        assertFalse(sent.has("exchanges"));
    }

    @Test
    @DisplayName("no capture source, chosen on purpose, starts a run that names none")
    void noCaptureSource() {
        runServed();
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.noSourceButton().setSelected(true);
        panel.startClicked();
        assertTrue(confirms.get(0).contains("no capture: the agent crawls the target itself"), confirms.get(0));
        JsonObject sent = JsonParser.parseString(bodyOf("POST " + RUNS)).getAsJsonObject();
        assertEquals(Set.of("target_url", "mode"), sent.keySet());
        assertTrue(List.of(UnsafeAgentPanel.MODES).contains("auto"));
    }

    @Test
    @DisplayName("run limits: zero, fractional turns or text send nothing; any value above zero is sent, no cap")
    void runLimitsHaveNoCap() {
        runServed();
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.limitField("max_turns").setText("ten");
        panel.startClicked();
        assertEquals("Nothing was sent: max_turns must be a number", panel.outputText());
        panel.limitField("max_turns").setText("0");
        panel.startClicked();
        assertEquals("Nothing was sent: max_turns must be above 0", panel.outputText());
        panel.limitField("max_turns").setText("2.5");
        panel.startClicked();
        assertEquals("Nothing was sent: max_turns must be a whole number", panel.outputText());
        assertEquals(List.of(), keys());

        panel.limitField("max_turns").setText("100000");
        panel.limitField("wall_clock_seconds").setText("90.5");
        panel.startClicked();
        JsonObject limits = JsonParser.parseString(bodyOf("POST " + RUNS)).getAsJsonObject().getAsJsonObject("limits");
        assertEquals(Set.of("max_turns", "wall_clock_seconds"), limits.keySet());
        assertEquals(100000.0, limits.get("max_turns").getAsDouble());
        assertEquals(90.5, limits.get("wall_clock_seconds").getAsDouble());
    }

    @Test
    @DisplayName("server limits: the tab shows the values GET /settings returns, with no constant of its own")
    void serverLimitsAreRead() {
        assertEquals("60", panel.serverLimitField("max_turns").getText());
        assertEquals("777", panel.serverLimitField("max_sends").getText());
        assertEquals("3600", panel.serverLimitField("wall_clock_seconds").getText());
        assertTrue(panel.serverLimitsText().contains("max_sends 777"), panel.serverLimitsText());
        assertTrue(panel.applyLimitsButton().isEnabled());
        replies.put("GET /settings", SETTINGS.replace("777", "12345"));
        panel.refreshLimits();
        assertEquals("12345", panel.serverLimitField("max_sends").getText());
    }

    @Test
    @DisplayName("server limits: Apply sends only the changed ones (counts as integers, no cap) and shows the reply")
    void serverLimitsApply() {
        panel.applyLimitsClicked();
        assertEquals("Nothing was sent: no server limit changed.", panel.outputText());
        panel.serverLimitField("max_sends").setText("0");
        panel.applyLimitsClicked();
        assertEquals("Nothing was sent: max_sends must be above 0", panel.outputText());
        panel.serverLimitField("max_sends").setText("2.5");
        panel.applyLimitsClicked();
        assertEquals("Nothing was sent: max_sends must be a whole number", panel.outputText());
        assertEquals(1, settingsRequests.size(), "only the initial GET");

        replies.put("POST /settings", SETTINGS.replace("777", "5000000"));
        panel.serverLimitField("max_sends").setText("5000000");
        panel.serverLimitField("wall_clock_seconds").setText("7200.5");
        panel.applyLimitsClicked();
        String[] post = settingsRequests.get(settingsRequests.size() - 1);
        assertEquals("POST /settings", post[0]);
        JsonObject sent = JsonParser.parseString(post[1]).getAsJsonObject();
        assertEquals(Set.of("unsafe_agent"), sent.keySet());
        JsonObject limits = sent.getAsJsonObject("unsafe_agent").getAsJsonObject("limits");
        assertEquals(Set.of("max_sends", "wall_clock_seconds"), limits.keySet());
        assertEquals("5000000", limits.get("max_sends").toString(), "a count is sent as an integer");
        assertEquals(7200.5, limits.get("wall_clock_seconds").getAsDouble());
        assertEquals("5000000", panel.serverLimitField("max_sends").getText(), "the server's reply is shown");
        assertTrue(panel.outputText().startsWith("Server limits changed for the next run"), panel.outputText());
    }

    @Test
    @DisplayName("server limits: Apply lists each change old -> new and asks; Cancel sends nothing, OK sends exactly the changes")
    void serverLimitsApplyAsksFirst() {
        panel.serverLimitField("max_sends").setText("900");
        panel.serverLimitField("wall_clock_seconds").setText("7200.5");
        panel.setConfirmer(m -> { confirms.add(m); return false; });
        panel.applyLimitsClicked();
        String ask = confirms.get(confirms.size() - 1);
        assertTrue(ask.contains("max_sends 777 -> 900"), ask);
        assertTrue(ask.contains("wall_clock_seconds 3600 -> 7200.5"), ask);
        assertFalse(ask.contains("max_turns"), "an unchanged limit is not listed: " + ask);
        assertEquals("Not applied: nothing was sent.", panel.outputText());
        assertEquals(1, settingsRequests.size(), "Cancel sends nothing (only the initial GET)");

        panel.setConfirmer(m -> { confirms.add(m); return true; });
        replies.put("POST /settings", SETTINGS.replace("777", "900"));
        panel.applyLimitsClicked();
        assertEquals(2, settingsRequests.size());
        String[] post = settingsRequests.get(1);
        assertEquals("POST /settings", post[0]);
        JsonObject limits = JsonParser.parseString(post[1]).getAsJsonObject()
                .getAsJsonObject("unsafe_agent").getAsJsonObject("limits");
        assertEquals(Set.of("max_sends", "wall_clock_seconds"), limits.keySet());
        assertEquals("900", limits.get("max_sends").toString());
        assertEquals(7200.5, limits.get("wall_clock_seconds").getAsDouble());
    }

    private static final String PROOF_PENDING = "{\"run_id\": \"r1\", \"pending\": ["
            + "{\"request_id\": 9, \"agent\": \"harness:proof\", \"tool\": \"http_send\","
            + " \"summary\": \"http_send POST /api/BasketItems\", \"lead_id\": \"L-42\", \"method\": \"POST\","
            + " \"url\": \"http://shop.test/api/BasketItems\", \"sends\": 6},"
            + "{\"request_id\": 7, \"agent\": \"coordinator\", \"tool\": \"http_send\","
            + " \"summary\": \"http_send POST /api/basket/1\"}]}";

    @Test
    @DisplayName("approvals: a harness:proof request is a Harness proof replay with lead, method, URL and writing sends")
    void proofApprovalIsItsOwnKind() {
        runServed();
        replies.put("GET " + RUN + "/approvals", PROOF_PENDING);
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.startClicked();
        panel.pollNow();
        assertEquals(List.of("#9  Harness proof replay  lead L-42, POST http://shop.test/api/BasketItems",
                "#7  Agent tool call  coordinator: http_send"), panel.approvalRowTexts());

        assertTrue(panel.selectApproval(9));
        String text = panel.requestText();
        assertTrue(text.contains("Kind: Harness proof replay\nLead: L-42\nMethod: POST\n"
                + "URL: http://shop.test/api/BasketItems\nWriting sends (at most): 6"), text);
        assertTrue(text.contains("Request: http_send POST /api/BasketItems"), text);
        assertTrue(text.contains("nothing is replayed and the lead stays a lead"), text);

        panel.setConfirmer(m -> { confirms.add(m); return false; });
        panel.answerClicked(true);
        assertTrue(confirms.get(confirms.size() - 1).startsWith(
                "Approve this harness proof replay (up to 6 writing sends)?"), confirms.get(confirms.size() - 1));
        assertFalse(keys().contains("POST " + RUN + "/approvals/9"), "a declined approve sends nothing");
        panel.setConfirmer(m -> { confirms.add(m); return true; });
        replies.put("POST " + RUN + "/approvals/9", "{\"run_id\": \"r1\", \"request_id\": 9, \"approved\": true,"
                + " \"actor\": \"op\"}");
        panel.answerClicked(true);
        assertEquals("{\"approved\":true}", bodyOf("POST " + RUN + "/approvals/9"));

        assertTrue(panel.selectApproval(7));
        String tool = panel.requestText();
        assertTrue(tool.contains("Kind: Agent tool call\nAgent: coordinator"), tool);
        assertFalse(tool.contains("Lead:") || tool.contains("Writing sends"), tool);
        panel.answerClicked(true);
        assertTrue(confirms.get(confirms.size() - 1).startsWith("Approve this request?"), confirms.get(confirms.size() - 1));
    }

    @Test
    @DisplayName("approvals: what a yes lets out is shown to its end, and can be read whole")
    void approvalShowsWhatLeaves() {
        runServed();
        String body = "x".repeat(6000) + "END";
        replies.put("GET " + RUN + "/approvals", "{\"run_id\": \"r1\", \"pending\": [{\"request_id\": 12,"
                + " \"agent\": \"agent\", \"tool\": \"http_send\", \"summary\": \"http_send POST /a?to=all\","
                + " \"detail\": \"POST http://shop.test/a?to=all\\n  body: " + body + "\\u202e\"}]}");
        replies.put("GET " + RUN + "/approvals/12", "{\"request_id\": 12, \"agent\": \"agent\","
                + " \"tool\": \"http_send\", \"summary\": \"s\", \"detail\": \"the whole of it\"}");
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.startClicked();
        panel.pollNow();
        assertTrue(panel.selectApproval(12));
        assertTrue(panel.requestText().contains("POST http://shop.test/a?to=all\n  body: xxx"), panel.requestText());
        assertTrue(panel.requestText().endsWith("END"), "the end of a long body is shown, without format characters");
        panel.wholeClicked();
        assertTrue(panel.requestText().contains("the whole of it"), panel.requestText());
    }

    @Test
    @DisplayName("approvals: a proof replay with missing fields still shows and can be denied")
    void proofApprovalWithMissingFields() {
        runServed();
        replies.put("GET " + RUN + "/approvals", "{\"run_id\": \"r1\", \"pending\": [{\"request_id\": 11,"
                + " \"agent\": \"harness:proof\", \"tool\": \"http_send\", \"summary\": \"http_send PUT /x\"}]}");
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.startClicked();
        panel.pollNow();
        assertEquals(List.of("#11  Harness proof replay  lead -, - -"), panel.approvalRowTexts());
        assertTrue(panel.selectApproval(11));
        assertTrue(panel.requestText().contains("Lead: -\nMethod: -\nURL: -\nWriting sends (at most): -"),
                panel.requestText());
        assertTrue(panel.approveButton().isEnabled());
        replies.put("POST " + RUN + "/approvals/11", "{\"run_id\": \"r1\", \"request_id\": 11, \"approved\": false,"
                + " \"actor\": \"op\"}");
        panel.answerClicked(false);
        assertEquals("{\"approved\":false}", bodyOf("POST " + RUN + "/approvals/11"));
        assertTrue(panel.outputText().startsWith("Denied request #11"), panel.outputText());
    }

    @Test
    @DisplayName("server limits: a 422 shows the server's reason")
    void serverLimitsRejected() {
        replies.put("POST /settings", "{\"detail\": [{\"loc\": [\"body\", \"unsafe_agent\"], \"msg\": \"too odd\"}]}");
        replies.put("POST /settings#status", "422");
        panel.serverLimitField("max_turns").setText("61");
        panel.applyLimitsClicked();
        assertEquals("ERROR: Rejected (422): [\"body\",\"unsafe_agent\"] too odd", panel.outputText());
        assertTrue(panel.serverLimitsText().contains("max_turns 60"), "the server's values stay shown");
    }

    @Test
    @DisplayName("server limits offline: the tab says so, shows no numbers and sends nothing")
    void serverLimitsOffline() {
        replies.put("GET /settings#status", "500");
        panel.refreshLimits();
        assertEquals("", panel.serverLimitField("max_sends").getText());
        assertFalse(panel.applyLimitsButton().isEnabled());
        assertTrue(panel.serverLimitsText().startsWith("Server limits unavailable: the harness could not be reached"),
                panel.serverLimitsText());
        assertTrue(panel.serverLimitsText().contains("no values shown"), panel.serverLimitsText());
        int before = settingsRequests.size();
        panel.applyLimitsClicked();
        assertTrue(panel.outputText().startsWith("Nothing was sent: the server's limits could not be read"),
                panel.outputText());
        assertEquals(before, settingsRequests.size());
        server.stop(0);
        replies.remove("GET /settings#status");
        panel.refreshLimits();
        assertEquals("", panel.serverLimitField("max_turns").getText());
        assertTrue(panel.serverLimitsText().startsWith("Server limits unavailable"), panel.serverLimitsText());
    }

    @Test
    @DisplayName("start -> status -> approve -> steer -> pause -> resume -> cancel; no body names an actor")
    void fullFlow() {
        runServed();
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.startClicked();
        panel.pollNow();
        assertTrue(panel.statusText().contains("Budgets (used / cap): turns 3 / 40; tokens 1200 / 400000; sends 2 / 500;"
                + " seconds 12.5 / 1800;"), panel.statusText());
        assertTrue(panel.statusText().contains("Phase: recon"), panel.statusText());
        assertEquals(1, panel.pendingCount());

        // Approve needs a selected request, shown in full first.
        assertFalse(panel.approveButton().isEnabled());
        panel.answerClicked(true);
        assertTrue(panel.outputText().startsWith("Select a pending approval first"), panel.outputText());
        assertTrue(panel.selectApproval(7));
        assertTrue(panel.requestText().contains("Request: http_send POST /api/basket/1"), panel.requestText());
        assertTrue(panel.approveButton().isEnabled());
        panel.setConfirmer(m -> { confirms.add(m); return false; });
        panel.answerClicked(true);
        assertFalse(keys().contains("POST " + RUN + "/approvals/7"), "a declined approve sends nothing");
        panel.setConfirmer(m -> { confirms.add(m); return true; });
        replies.put("POST " + RUN + "/approvals/7", "{\"run_id\": \"r1\", \"request_id\": 7, \"approved\": true,"
                + " \"actor\": \"api:operator-token:abc123 (op)\"}");
        panel.answerClicked(true);
        assertTrue(confirms.get(confirms.size() - 1).contains("http_send POST /api/basket/1"));
        assertEquals("{\"approved\":true}", bodyOf("POST " + RUN + "/approvals/7"));
        assertTrue(panel.outputText().contains("Approved request #7 (recorded as api:operator-token:abc123 (op))"),
                panel.outputText());

        replies.put("POST " + RUN + "/steer", "{\"run_id\": \"r1\", \"pending_notes\": 1}");
        panel.steerInput().setText("look at the basket ids");
        panel.steerClicked();
        assertEquals("{\"note\":\"look at the basket ids\"}", bodyOf("POST " + RUN + "/steer"));
        assertTrue(panel.outputText().contains("1 pending"), panel.outputText());

        replies.put("POST " + RUN + "/pause", view("paused", "").replace("\"pause\": null",
                "\"pause\": {\"cause\": \"operator_paused\", \"detail\": \"the operator paused the run\"}"));
        panel.controlClicked("pause");
        assertEquals("paused", panel.lastView().status);
        assertTrue(panel.statusText().contains("Paused: operator_paused - the operator paused the run"), panel.statusText());

        replies.put("POST " + RUN + "/resume", view("running", ""));
        panel.controlClicked("resume");
        assertEquals("running", panel.lastView().status);

        panel.setConfirmer(m -> { confirms.add(m); return false; });
        panel.controlClicked("cancel");
        assertFalse(keys().contains("POST " + RUN + "/cancel"), "a declined cancel sends nothing");
        assertTrue(confirms.get(confirms.size() - 1).startsWith("Cancel unsafe agent run r1?"));
        panel.setConfirmer(m -> { confirms.add(m); return true; });
        replies.put("POST " + RUN + "/cancel", view("cancelled", ""));
        panel.controlClicked("cancel");
        assertEquals("cancelled", panel.lastView().status);

        List<String> order = new ArrayList<>(keys());
        order.removeIf(k -> k.endsWith("/approvals") || k.equals("GET " + RUN));
        assertEquals(List.of("POST " + RUNS, "POST " + RUN + "/approvals/7", "POST " + RUN + "/steer",
                "POST " + RUN + "/pause", "POST " + RUN + "/resume", "POST " + RUN + "/cancel"), order);
        synchronized (requests) {
            for (String[] r : requests) assertFalse(r[1].contains("actor"), "the client never sends an actor: " + r[0]);
        }
    }

    @Test
    @DisplayName("tiers: confirmed first, unsafe-reproduced below it and not counted as confirmed")
    void tiersRender() {
        RunView v = new com.google.gson.Gson().fromJson(view("running", ""), RunView.class);
        String text = UnsafeAgentPanel.render(v);
        int confirmed = text.indexOf("  CONFIRMED: 1");
        int unsafe = text.indexOf("  " + FindingPresentation.UNSAFE_REPRODUCED_LABEL + ": 1");
        int lead = text.indexOf("  LEAD (not proven): 2");
        assertTrue(confirmed >= 0 && unsafe > confirmed && lead > unsafe, text);
        assertTrue(text.contains("Confirmed: 1\n"), text);
        v.leads_by_tier = Map.of("unsafe-reproduced", 3);
        String only = UnsafeAgentPanel.render(v);
        assertTrue(only.contains("Confirmed: 0\n"), only);
        assertTrue(only.contains("below confirmed"), only);
    }

    @Test
    @DisplayName("supervisor: each review shows its reason, advice and the agent's next step; nothing while it is off")
    void supervisorReviewsRender() {
        String off = view("running", "");
        assertFalse(UnsafeAgentPanel.render(new com.google.gson.Gson().fromJson(off, RunView.class)).contains("Supervisor"));
        RunView v = new com.google.gson.Gson().fromJson("{\"run_id\":\"r\",\"supervisor\":{}}", RunView.class);
        assertFalse(UnsafeAgentPanel.render(v).contains("Supervisor"));
        v = new com.google.gson.Gson().fromJson("{\"run_id\":\"r\",\"supervisor\":{\"model\":\"m\",\"max_reviews\":3,"
                + "\"turns\":2,\"tokens\":70,\"reviews\":[{\"agent\":\"one\",\"turn\":9,\"reason\":\"6 steps brought nothing new\","
                + "\"decision\":\"change\",\"why\":\"same path\",\"error\":\"\",\"suggestions\":[{\"approach\":\"leave /item\","
                + "\"probe\":\"crawl\\u0007 /admin\",\"tells\":\"a page\"}],\"next_step\":{\"tool\":\"crawl\",\"args\":\"{}\","
                + "\"refused\":\"no\"}},{\"agent\":\"agent\",\"turn\":20,\"reason\":\"again\",\"decision\":\"failed\","
                + "\"error\":\"the call failed\",\"suggestions\":[],\"next_step\":{\"ended\":\"cancelled\"}}]}}", RunView.class);
        String text = UnsafeAgentPanel.render(v);
        for (String part : List.of("2 of at most 3 reviews, model m, 2 turns and 70 tokens",
                "one at turn 9: 6 steps brought nothing new -> change - same path", "probe: crawl",
                "tells: a page", "next: crawl {} -> no", "-> failed - the call failed", "next: none, cancelled")) {
            assertTrue(text.contains(part), part + " in " + text);
        }
        assertFalse(text.contains("\u0007"), "control characters are dropped");
    }

    @Test
    @DisplayName("409 and 422 show the server's detail; server text has control characters dropped")
    void rejectionsAreShown() {
        runServed();
        replies.put("POST " + RUNS + "#status", "409");
        replies.put("POST " + RUNS, "{\"detail\": \"an unsafe agent run is already running\"}");
        panel.addCaptured(List.of(exchange("http://shop.test/a")));
        panel.startClicked();
        assertEquals("ERROR: Conflict (409): an unsafe agent run is already running", panel.outputText());

        replies.put("POST " + RUNS + "#status", "422");
        replies.put("POST " + RUNS, "{\"detail\": [{\"loc\": [\"body\", \"limits\"], \"msg\": \"bad\\u0007 value\"}]}");
        panel.startClicked();
        assertEquals("ERROR: Rejected (422): [\"body\",\"limits\"] bad value", panel.outputText());
        assertEquals("-", UnsafeAgentPanel.clean("\u0000\u001b"));
        assertNotNull(UnsafeAgentPanel.pinnedOf("http://[::1]:8080/x"));
        assertEquals("::1", UnsafeAgentPanel.pinnedOf("http://[::1]:8080/x")[1]);
    }

    private static int count(Container root, Class<?> type) {
        int n = 0;
        for (Component c : root.getComponents()) {
            if (type.isInstance(c)) n++;
            if (c instanceof Container sub) n += count(sub, type);
        }
        return n;
    }
}
