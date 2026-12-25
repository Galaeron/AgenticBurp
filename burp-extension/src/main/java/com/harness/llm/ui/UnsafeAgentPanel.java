package com.harness.llm.ui;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.harness.llm.HarnessClient;
import com.harness.llm.UnsafeModeStatus;
import com.harness.llm.model.AnalysisModels.HttpExchange;
import com.harness.llm.model.AnalysisModels.UnsafeAgentStartRequest;
import com.harness.llm.model.UnsafeAgentModels;
import com.harness.llm.model.UnsafeAgentModels.PendingApproval;
import com.harness.llm.model.UnsafeAgentModels.RunView;

import javax.swing.*;
import java.awt.*;
import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * "Unsafe agent" in the Harness Tools tab: the unsafe-mode agent over /unsafe-agent/runs.
 *
 * <p>Unsafe mode is read-only here. The tab shows the harness's unsafe-mode status (GET
 * /health/details) and, while it is off or the acknowledgement is not valid, the reason and
 * nothing to start: enabling it stays in config.local.yaml on the harness. The target is the
 * acknowledged one, shown read-only. The capture source is the Burp items sent here with
 * "Send to Unsafe agent tab" (only items on the target are kept; the tab says how many were
 * dropped), an earlier unsafe agent run id, or none: the agent then crawls the target itself.
 *
 * <p>Limits. The server's limits (GET /settings, "unsafe_agent") are shown and edited here; Apply
 * lists each change (old -> new) and asks first, then sends the changed ones with POST /settings;
 * they apply to the next run. Any value above zero is
 * accepted, with no upper bound. When the harness cannot be reached the tab says so and shows no
 * numbers. A run may set its own limits (blank keeps the server's).
 *
 * <p>While a run is live the tab polls its status: phase, budgets used / cap, pause cause and leads
 * by tier (confirmed first; unsafe-reproduced is below confirmed and never counted as confirmed).
 * Each pending approval is answered one at a time, after its request is shown in full; there is no
 * "approve all". A lead proof's replay (agent "harness:proof") is shown as "Harness proof replay"
 * with its lead, method, URL and the most writing sends; every other request is an "Agent tool call". Steer note, Pause, Resume, Cancel (asks first). Server text is shown as plain text.
 */
public final class UnsafeAgentPanel extends JPanel {

    /** The limits the server reports and a run may set (their values come from the server). */
    static final List<String> LIMIT_NAMES = List.of("max_turns", "max_tokens", "max_sends",
            "wall_clock_seconds", "recon_steps");
    private static final java.util.Set<String> WHOLE = java.util.Set.of("max_turns", "max_tokens", "max_sends", "recon_steps");
    static final String[] MODES = {"single", "wave", "parallel", "auto"};
    private static final int MAX_TEXT = 2000;
    private static final int POLL_MS = 2000;
    /** The agent name of a lead proof's replay approval (harness.unsafe_agent.approvals.PROOF_AGENT). */
    static final String PROOF_AGENT = "harness:proof";
    static final String PROOF_KIND = "Harness proof replay";
    static final String TOOL_KIND = "Agent tool call";

    private final HarnessClient client;
    private final Supplier<UnsafeModeStatus> statusSource;
    private Predicate<String> confirmer;
    private boolean synchronous;

    private UnsafeModeStatus status = UnsafeModeStatus.UNKNOWN;
    private final List<HttpExchange> captured = new ArrayList<>();
    private String runId;
    private RunView view;
    private final List<PendingApproval> pending = new ArrayList<>();
    private boolean pollInFlight;

    private final JLabel availability = new JLabel();
    private final JTextField targetField = new JTextField("", 30);
    private final JLabel ackLabel = new JLabel();
    private final JRadioButton fromSelection = new JRadioButton("Selected Burp items", true);
    private final JRadioButton fromRun = new JRadioButton("Earlier unsafe agent run id:");
    private final JRadioButton fromNothing = new JRadioButton("None (the agent crawls the target)");
    private final JTextField captureRunField = new JTextField("", 14);
    private final JLabel captureLabel = new JLabel();
    private final JComboBox<String> modeCombo = new JComboBox<>(MODES);
    private final JTextField modelField = new JTextField("", 16);
    private final Map<String, JTextField> limitFields = new LinkedHashMap<>();
    /** The server's limits as last read; null when they could not be read. */
    private Map<String, Double> serverLimits;
    /** Why serverLimits is null. */
    private String limitsProblem = "not read yet";
    private final Map<String, JTextField> serverLimitFields = new LinkedHashMap<>();
    private final JLabel serverLimitsLabel = new JLabel();
    private final JButton applyLimitsBtn = new JButton("Apply server limits");
    private final JButton startBtn = new JButton("Start unsafe agent");
    private final JTextArea statusArea = area();
    private final DefaultListModel<String> approvalRows = new DefaultListModel<>();
    private final JList<String> approvalList = new JList<>(approvalRows);
    private final JTextArea requestArea = area();
    private final JButton approveBtn = new JButton("Approve this request");
    private final JButton denyBtn = new JButton("Deny this request");
    private final JButton wholeBtn = new JButton("Show it whole");
    private final JTextField steerField = new JTextField("", 36);
    private final JButton steerBtn = new JButton("Send steer note");
    private final JButton pauseBtn = new JButton("Pause");
    private final JButton resumeBtn = new JButton("Resume");
    private final JButton cancelBtn = new JButton("Cancel run");
    private final JTextArea out = area();
    private final Timer poller;

    public UnsafeAgentPanel(HarnessClient client, Supplier<UnsafeModeStatus> statusSource) {
        super(new BorderLayout(4, 4));
        this.client = client;
        this.statusSource = statusSource;
        confirmer = message -> JOptionPane.showConfirmDialog(this, scrolled(message), "Unsafe agent",
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION;
        poller = new Timer(POLL_MS, e -> pollTick());
        targetField.setEditable(false);
        availability.setFont(availability.getFont().deriveFont(Font.BOLD));
        ButtonGroup group = new ButtonGroup();
        group.add(fromSelection);
        group.add(fromRun);
        group.add(fromNothing);
        approvalList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        approvalList.addListSelectionListener(e -> showSelectedRequest());

        JButton check = new JButton("Refresh status (last Test Connection)");
        check.addActionListener(e -> refreshStatus());
        JButton clear = new JButton("Clear selected items");
        clear.addActionListener(e -> { captured.clear(); renderCapture(); });
        startBtn.addActionListener(e -> startClicked());
        approveBtn.addActionListener(e -> answerClicked(true));
        denyBtn.addActionListener(e -> answerClicked(false));
        wholeBtn.addActionListener(e -> wholeClicked());
        steerBtn.addActionListener(e -> steerClicked());
        pauseBtn.addActionListener(e -> controlClicked("pause"));
        resumeBtn.addActionListener(e -> controlClicked("resume"));
        cancelBtn.addActionListener(e -> controlClicked("cancel"));

        JPanel north = new JPanel();
        north.setLayout(new BoxLayout(north, BoxLayout.Y_AXIS));
        north.add(row(new JLabel("Unsafe agent (POST /unsafe-agent/runs). Unsafe mode is turned on only in "
                + "config.local.yaml on the harness; this tab cannot turn it on."), check));
        north.add(row(availability));
        north.add(row(new JLabel("Target (acknowledged, read-only):"), targetField, ackLabel));
        north.add(row(new JLabel("Capture source:"), fromSelection, clear, fromRun, captureRunField, fromNothing));
        north.add(row(captureLabel));
        north.add(row(new JLabel("Mode:"), modeCombo, new JLabel("Local model (blank: harness default):"), modelField));
        JButton reloadLimits = new JButton("Reload");
        reloadLimits.addActionListener(e -> refreshLimits());
        applyLimitsBtn.addActionListener(e -> applyLimitsClicked());
        List<Component> server = new ArrayList<>();
        server.add(new JLabel("Server limits (next run):"));
        List<Component> limits = new ArrayList<>();
        limits.add(new JLabel("This run's limits (blank keeps the server's):"));
        for (String name : LIMIT_NAMES) {
            JTextField s = new JTextField("", 7);
            serverLimitFields.put(name, s);
            server.add(new JLabel(name));
            server.add(s);
            JTextField f = new JTextField("", 6);
            limitFields.put(name, f);
            limits.add(new JLabel(name));
            limits.add(f);
        }
        server.add(applyLimitsBtn);
        server.add(reloadLimits);
        north.add(row(server.toArray(new Component[0])));
        north.add(row(serverLimitsLabel));
        north.add(row(limits.toArray(new Component[0])));
        north.add(row(startBtn));
        add(north, BorderLayout.NORTH);

        JPanel approvals = new JPanel(new BorderLayout(4, 4));
        approvals.add(new JLabel("Pending approvals: select one to see its request, then answer it."), BorderLayout.NORTH);
        JSplitPane approvalSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                new JScrollPane(approvalList), new JScrollPane(requestArea));
        approvalSplit.setResizeWeight(0.4);
        approvals.add(approvalSplit, BorderLayout.CENTER);
        approvals.add(row(approveBtn, denyBtn, wholeBtn), BorderLayout.SOUTH);

        JPanel controls = new JPanel();
        controls.setLayout(new BoxLayout(controls, BoxLayout.Y_AXIS));
        controls.add(row(new JLabel("Steer note (next turn):"), steerField, steerBtn));
        controls.add(row(pauseBtn, resumeBtn, cancelBtn));

        JPanel live = new JPanel(new BorderLayout(4, 4));
        live.add(new JScrollPane(statusArea), BorderLayout.CENTER);
        live.add(controls, BorderLayout.SOUTH);
        JSplitPane centre = new JSplitPane(JSplitPane.VERTICAL_SPLIT, live, approvals);
        centre.setResizeWeight(0.55);
        JSplitPane all = new JSplitPane(JSplitPane.VERTICAL_SPLIT, centre, new JScrollPane(out));
        all.setResizeWeight(0.8);
        add(all, BorderLayout.CENTER);
        renderAvailability();
        renderRun();
        renderLimits();
    }

    private static JTextArea area() {
        JTextArea a = new JTextArea();
        a.setEditable(false);
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setLineWrap(true);
        a.setWrapStyleWord(true);
        return a;
    }

    private static JPanel row(Component... parts) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        for (Component c : parts) p.add(c);
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        return p;
    }

    // -- unsafe-mode status and the target -------------------------------------

    /** Shows the unsafe-mode status the harness reported at the last Test Connection
     * (LLM Harness tab); the server checks it again on every call. */
    public void refreshStatus() {
        refreshLimits();
        if (synchronous) { applyStatus(readStatus()); return; }
        new SwingWorker<UnsafeModeStatus, Void>() {
            @Override protected UnsafeModeStatus doInBackground() { return readStatus(); }
            @Override protected void done() {
                try { applyStatus(get()); } catch (Exception e) { applyStatus(UnsafeModeStatus.UNKNOWN); }
            }
        }.execute();
    }

    private UnsafeModeStatus readStatus() {
        try {
            UnsafeModeStatus s = statusSource.get();
            return s == null ? UnsafeModeStatus.UNKNOWN : s;
        } catch (RuntimeException e) {
            return UnsafeModeStatus.UNKNOWN;
        }
    }

    private void applyStatus(UnsafeModeStatus s) {
        status = s;
        renderAvailability();
        renderCapture();
    }

    /** The run's target URL: the acknowledged target when it is an absolute http(s) URL, else null. */
    String targetUrl() {
        if (!status.available()) return null;
        return pinnedOf(status.target) == null ? null : status.target.trim();
    }

    private void renderAvailability() {
        if (!status.available()) {
            availability.setText("Unavailable: " + status.reason());
            availability.setForeground(Color.GRAY);
            targetField.setText("");
            ackLabel.setText("");
        } else if (targetUrl() == null) {
            availability.setText("Unavailable: the acknowledged target " + clean(status.target)
                    + " is not an absolute http(s) URL (engagement_terms.target in config.local.yaml)");
            availability.setForeground(Color.GRAY);
            targetField.setText(clean(status.target));
            ackLabel.setText("");
        } else {
            availability.setText("UNSAFE MODE available: runs only against the acknowledged target");
            availability.setForeground(FindingPresentation.UNSAFE_RED);
            targetField.setText(targetUrl());
            ackLabel.setText("operator " + clean(status.operator) + ", until " + clean(status.end));
        }
        updateButtons();
    }

    // -- the capture source ------------------------------------------------------

    /** Adds Burp items as the capture source (from the context menu). Nothing is sent until Start. */
    public void addCaptured(List<HttpExchange> exchanges) {
        if (exchanges != null) for (HttpExchange x : exchanges) if (x != null) captured.add(x);
        fromSelection.setSelected(true);
        renderCapture();
    }

    /** The selected items on the target (same scheme, host and port: the server's own rule). */
    List<HttpExchange> onTarget() {
        String[] pin = pinnedOf(targetUrl());
        List<HttpExchange> kept = new ArrayList<>();
        if (pin == null) return kept;
        for (HttpExchange x : captured) {
            String[] p = pinnedOf(x.url);
            if (p != null && java.util.Arrays.equals(p, pin)) kept.add(x);
        }
        return kept;
    }

    int droppedCount() {
        return captured.size() - onTarget().size();
    }

    private void renderCapture() {
        String target = targetUrl();
        if (captured.isEmpty()) {
            captureLabel.setText("No Burp items selected (right-click requests: \"Send to Unsafe agent tab\").");
        } else if (target == null) {
            captureLabel.setText(captured.size() + " Burp item(s) selected; the target is not available.");
        } else {
            int kept = onTarget().size();
            captureLabel.setText(captured.size() + " Burp item(s) selected: " + kept + " on the target kept, "
                    + droppedCount() + " dropped (not on " + target + ").");
        }
    }

    /** {scheme, host, port} of an absolute http(s) URL, as the server compares them; null otherwise. */
    static String[] pinnedOf(String url) {
        if (url == null) return null;
        try {
            URI u = new URI(url.trim());
            String scheme = u.getScheme() == null ? null : u.getScheme().toLowerCase(Locale.ROOT);
            String host = u.getHost();
            if (scheme == null || host == null || !(scheme.equals("http") || scheme.equals("https"))) return null;
            host = host.toLowerCase(Locale.ROOT);
            if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
            return new String[] {scheme, host, Integer.toString(u.getPort())};
        } catch (Exception e) {
            return null;
        }
    }

    // -- start -----------------------------------------------------------------

    /** The start body, or null when nothing may be sent (the reason is shown). */
    UnsafeAgentStartRequest startRequest() {
        String target = targetUrl();
        if (target == null) {
            out.setText("Nothing was sent: " + availability.getText());
            return null;
        }
        UnsafeAgentStartRequest req = new UnsafeAgentStartRequest();
        req.target_url = target;
        if (fromRun.isSelected()) {
            String id = captureRunField.getText().trim();
            if (id.isEmpty()) {
                out.setText("Nothing was sent: type the earlier unsafe agent run id.");
                return null;
            }
            req.capture_run_id = id;
        } else if (!fromNothing.isSelected()) {
            List<HttpExchange> kept = onTarget();
            if (kept.isEmpty()) {
                out.setText("Nothing was sent: no selected Burp item is on " + target + " ("
                        + droppedCount() + " dropped).");
                return null;
            }
            req.exchanges = kept;
        }
        req.mode = (String) modeCombo.getSelectedItem();
        String model = modelField.getText().trim();
        req.model = model.isEmpty() ? null : model;
        Map<String, Double> limits = new LinkedHashMap<>();
        for (Map.Entry<String, JTextField> f : limitFields.entrySet()) {
            String text = f.getValue().getText().trim();
            if (text.isEmpty()) continue;
            String problem = limitProblem(f.getKey(), text);
            if (problem != null) {
                out.setText("Nothing was sent: " + problem);
                return null;
            }
            limits.put(f.getKey(), Double.parseDouble(text));
        }
        req.limits = limits.isEmpty() ? null : limits;
        return req;
    }

    /** Why `text` is not a valid limit `name` (a number above zero; whole for counts), or null.
     * There is no upper bound. */
    static String limitProblem(String name, String text) {
        double v;
        try {
            v = Double.parseDouble(text);
        } catch (NumberFormatException e) {
            return name + " must be a number";
        }
        if (Double.isNaN(v) || Double.isInfinite(v) || v <= 0) return name + " must be above 0";
        if (WHOLE.contains(name) && v != Math.floor(v)) return name + " must be a whole number";
        if (WHOLE.contains(name) && v > Long.MAX_VALUE) return name + " is too large to send";
        return null;
    }

    // -- the server's limits -------------------------------------------------------

    /** Reads the server's limits (GET /settings) and shows them, or says they cannot be read. */
    public void refreshLimits() {
        if (synchronous) { applyLimits(readLimits()); return; }
        new SwingWorker<Object, Void>() {
            @Override protected Object doInBackground() { return readLimits(); }
            @Override protected void done() {
                try { applyLimits(get()); } catch (Exception e) { applyLimits(e); }
            }
        }.execute();
    }

    private Object readLimits() {
        try {
            return client.unsafeAgentLimits();
        } catch (Exception e) {
            return e;
        }
    }

    /** `result`: the server's limits block, or the exception reading it. */
    private void applyLimits(Object result) {
        if (result instanceof com.google.gson.JsonObject block) {
            Map<String, Double> values = new LinkedHashMap<>();
            com.google.gson.JsonObject limits = block.getAsJsonObject("limits");
            for (String name : LIMIT_NAMES) {
                JsonElement e = limits.get(name);
                if (e != null && e.isJsonPrimitive() && e.getAsJsonPrimitive().isNumber()) values.put(name, e.getAsDouble());
            }
            serverLimits = values.size() == LIMIT_NAMES.size() ? values : null;
            limitsProblem = serverLimits == null ? "the harness reported incomplete limits" : null;
        } else {
            serverLimits = null;
            Throwable t = result instanceof Throwable th ? th : null;
            limitsProblem = "the harness could not be reached ("
                    + clean(t == null || t.getMessage() == null ? "no reply" : t.getMessage()) + ")";
        }
        renderLimits();
    }

    private void renderLimits() {
        for (String name : LIMIT_NAMES) {
            JTextField f = serverLimitFields.get(name);
            f.setText(serverLimits == null ? "" : number(serverLimits.get(name)));
            f.setEnabled(serverLimits != null);
        }
        applyLimitsBtn.setEnabled(serverLimits != null);
        serverLimitsLabel.setText(serverLimits == null
                ? "Server limits unavailable: " + limitsProblem + "; no values shown."
                : "Server limits (from the harness): " + describe(serverLimits)
                  + ". Any value above 0; applies to the next run.");
    }

    private static String describe(Map<String, Double> values) {
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, Double> e : values.entrySet()) parts.add(e.getKey() + " " + number(e.getValue()));
        return String.join(", ", parts);
    }

    /** The server limits the operator changed, typed for the server (whole numbers as integers);
     * null when a value is invalid (the reason is shown). */
    Map<String, Number> changedServerLimits() {
        Map<String, Number> changed = new LinkedHashMap<>();
        for (String name : LIMIT_NAMES) {
            String text = serverLimitFields.get(name).getText().trim();
            String problem = text.isEmpty() ? name + " must be above 0" : limitProblem(name, text);
            if (problem != null) {
                out.setText("Nothing was sent: " + problem);
                return null;
            }
            double v = Double.parseDouble(text);
            if (serverLimits != null && v == serverLimits.get(name)) continue;
            changed.put(name, WHOLE.contains(name) ? (Number) (long) v : (Number) v);
        }
        return changed;
    }

    void applyLimitsClicked() {
        if (serverLimits == null) {
            out.setText("Nothing was sent: the server's limits could not be read (" + limitsProblem + ").");
            return;
        }
        Map<String, Number> changed = changedServerLimits();
        if (changed == null) return;
        if (changed.isEmpty()) {
            out.setText("Nothing was sent: no server limit changed.");
            return;
        }
        StringBuilder ask = new StringBuilder("Apply these server limits? They apply to the next run.\n");
        for (Map.Entry<String, Number> c : changed.entrySet()) {
            ask.append('\n').append(c.getKey()).append(' ').append(number(serverLimits.get(c.getKey())))
               .append(" -> ").append(number(c.getValue().doubleValue()));
        }
        if (!confirmer.test(ask.toString())) {
            out.setText("Not applied: nothing was sent.");
            return;
        }
        dispatch("Applying server limits...", () -> {
            com.google.gson.JsonObject block = client.setUnsafeAgentLimits(changed);
            return () -> { applyLimits(block); out.setText("Server limits changed for the next run: " + changed + "."); };
        });
    }

    void startClicked() {
        UnsafeAgentStartRequest req = startRequest();
        if (req == null) return;
        String source = req.capture_run_id != null ? "the exchanges of run " + req.capture_run_id
                : req.exchanges == null ? "no capture: the agent crawls the target itself"
                : req.exchanges.size() + " captured exchange(s) (" + droppedCount() + " off-target dropped)";
        if (!confirmer.test("Start the unsafe agent against " + req.target_url + "?\n\nUNSAFE MODE: the agent "
                + "sends traffic to the target and asks you before each gated action.\nCapture source: " + source
                + "\nMode: " + req.mode + (req.limits == null ? "" : "\nLimits: " + req.limits))) {
            out.setText("Cancelled: nothing was sent.");
            return;
        }
        dispatch("Starting...", () -> {
            RunView v = client.unsafeAgentStart(req);
            return () -> { runId = v.run_id; applyView(v, List.of()); out.setText("Started run " + clean(v.run_id) + "."); };
        });
    }

    // -- live view ---------------------------------------------------------------

    private void pollTick() {
        if (runId == null || pollInFlight) return;
        pollInFlight = true;
        dispatch(null, this::pollWork);
    }

    /** Reads the run's status and pending approvals once and shows them. */
    void pollNow() {
        if (runId != null) dispatch(null, this::pollWork);
    }

    private Runnable pollWork() throws Exception {
        String id = runId;
        RunView v = client.unsafeAgentStatus(id);
        List<PendingApproval> p = v.pending_approvals > 0 || isLive(v)
                ? listOf(client.unsafeAgentApprovals(id).pending) : List.of();
        return () -> applyView(v, p);
    }

    private static <T> List<T> listOf(List<T> values) {
        return values == null ? List.of() : values;
    }

    private static boolean isLive(RunView v) {
        return v != null && ("running".equals(v.status) || "cancelling".equals(v.status));
    }

    private void applyView(RunView v, List<PendingApproval> p) {
        view = v;
        Integer selected = selectedRequestId();
        pending.clear();
        pending.addAll(p);
        approvalRows.clear();
        for (PendingApproval a : pending) {
            approvalRows.addElement(rowText(a));
        }
        if (selected != null) selectApproval(selected);
        showSelectedRequest();
        renderRun();
        if (!synchronous) {
            if (isLive(v)) poller.start(); else poller.stop();
        }
    }

    private void renderRun() {
        statusArea.setText(view == null ? "No run started." : render(view));
        statusArea.setCaretPosition(0);
        updateButtons();
    }

    /** The run view as text: budgets used / cap, pause cause, leads by tier (confirmed first). */
    static String render(RunView v) {
        StringBuilder sb = new StringBuilder();
        sb.append("UNSAFE MODE run ").append(clean(v.run_id)).append("  status: ").append(clean(v.status)).append('\n');
        sb.append("Target: ").append(clean(v.target)).append("  mode: ").append(clean(v.mode))
          .append("  model: ").append(clean(v.model)).append('\n');
        sb.append("Phase: ").append(clean(v.phase)).append('\n');
        sb.append("Budgets (used / cap):");
        boolean any = false;
        if (v.budgets != null) {
            for (Map.Entry<String, JsonElement> b : v.budgets.entrySet()) {
                JsonElement e = b.getValue();
                if (e.isJsonArray() && e.getAsJsonArray().size() == 2) {
                    JsonArray pair = e.getAsJsonArray();
                    sb.append(' ').append(clean(b.getKey())).append(' ').append(numberOf(pair.get(0)))
                      .append(" / ").append(numberOf(pair.get(1))).append(';');
                    any = true;
                } else if ("wrap_up".equals(b.getKey()) && e.isJsonPrimitive() && e.getAsJsonPrimitive().isBoolean()
                        && e.getAsBoolean()) {
                    sb.append(" (wrapping up)");
                }
            }
        }
        sb.append(any ? "" : " -").append('\n');
        if (v.pause != null) {
            sb.append("Paused: ").append(clean(v.pause.cause));
            if (v.pause.detail != null && !v.pause.detail.isBlank()) sb.append(" - ").append(clean(v.pause.detail));
            sb.append('\n');
        }
        if (v.pause_file != null && !v.pause_file.isBlank()) sb.append("Pause state: ").append(clean(v.pause_file)).append('\n');
        renderSupervisor(sb, v.supervisor);
        sb.append("Leads by tier (unsafe-reproduced is below confirmed, never counted as confirmed):\n");
        Map<String, Integer> tiers = v.leads_by_tier == null ? Map.of() : v.leads_by_tier;
        List<String> names = new ArrayList<>(tiers.keySet());
        names.sort(Comparator.<String>comparingInt(FindingPresentation::tierRank).thenComparing(Comparator.naturalOrder()));
        if (names.isEmpty()) sb.append("  none yet\n");
        for (String t : names) sb.append("  ").append(FindingPresentation.tierLabel(t)).append(": ").append(tiers.get(t)).append('\n');
        int confirmed = tiers.getOrDefault(FindingPresentation.TIER_CONFIRMED, 0);
        sb.append("Confirmed: ").append(confirmed).append('\n');
        sb.append("Pending approvals: ").append(v.pending_approvals).append('\n');
        if (v.stop_reason != null && !v.stop_reason.isBlank()) sb.append("Stop reason: ").append(clean(v.stop_reason)).append('\n');
        if (v.error != null && !v.error.isBlank()) sb.append("Error: ").append(clean(v.error)).append('\n');
        if (v.agent_run_ids != null && !v.agent_run_ids.isEmpty()) {
            sb.append("Agent run ids: ").append(clean(String.join(", ", v.agent_run_ids))).append('\n');
        }
        return sb.toString();
    }

    /** The supervisor's reviews of stuck agents; nothing while it is off. */
    private static void renderSupervisor(StringBuilder sb, UnsafeAgentModels.Supervisor s) {
        if (s == null || s.reviews == null) return;
        sb.append("Supervisor (advice only): ").append(s.reviews.size()).append(" of at most ").append(s.max_reviews)
          .append(" reviews, model ").append(clean(s.model)).append(", ").append(s.turns).append(" turns and ")
          .append(s.tokens).append(" tokens of the budgets\n");
        for (UnsafeAgentModels.Review r : s.reviews) {
            if (r == null) continue;
            sb.append("  ").append(clean(r.agent)).append(" at turn ").append(r.turn).append(": ")
              .append(clean(r.reason)).append(" -> ").append(clean(r.decision));
            if (r.why != null && !r.why.isBlank()) sb.append(" - ").append(clean(r.why));
            if (r.error != null && !r.error.isBlank()) sb.append(" - ").append(clean(r.error));
            sb.append('\n');
            for (UnsafeAgentModels.Suggestion g : listOf(r.suggestions)) {
                if (g == null) continue;
                sb.append("    try: ").append(clean(g.approach)).append(" | probe: ").append(clean(g.probe))
                  .append(" | tells: ").append(clean(g.tells)).append('\n');
            }
            UnsafeAgentModels.NextStep n = r.next_step;
            if (n != null && n.ended != null) sb.append("    next: none, ").append(clean(n.ended)).append('\n');
            else if (n != null) {
                sb.append("    next: ").append(clean(n.tool)).append(' ').append(clean(n.args));
                if (n.refused != null && !n.refused.isBlank()) sb.append(" -> ").append(clean(n.refused));
                sb.append('\n');
            }
        }
    }

    // -- approvals ---------------------------------------------------------------

    private Integer selectedRequestId() {
        int i = approvalList.getSelectedIndex();
        return i >= 0 && i < pending.size() ? pending.get(i).request_id : null;
    }

    /** Selects the pending approval `requestId` (its request is then shown); false when none. */
    boolean selectApproval(int requestId) {
        for (int i = 0; i < pending.size(); i++) {
            if (pending.get(i).request_id == requestId) {
                approvalList.setSelectedIndex(i);
                showSelectedRequest();
                return true;
            }
        }
        approvalList.clearSelection();
        return false;
    }

    private void showSelectedRequest() {
        PendingApproval a = selectedApproval();
        requestArea.setText(a == null ? "Select a pending approval to see its request." : requestText(a));
        requestArea.setCaretPosition(0);
        updateButtons();
    }

    private PendingApproval selectedApproval() {
        Integer id = selectedRequestId();
        if (id == null) return null;
        for (PendingApproval a : pending) if (a.request_id == id) return a;
        return null;
    }

    static boolean isProof(PendingApproval a) {
        return PROOF_AGENT.equals(a.agent);
    }

    /** "Harness proof replay" for a lead proof's replay, else "Agent tool call". */
    static String kindOf(PendingApproval a) {
        return isProof(a) ? PROOF_KIND : TOOL_KIND;
    }

    /** The approval's row in the list. */
    static String rowText(PendingApproval a) {
        String what = isProof(a) ? "lead " + clean(a.lead_id) + ", " + clean(a.method) + " " + clean(a.url)
                : clean(a.agent) + ": " + clean(a.tool);
        return "#" + a.request_id + "  " + kindOf(a) + "  " + what;
    }

    private static String sendsText(PendingApproval a) {
        return a.sends == null ? "-" : Integer.toString(a.sends);
    }

    /** The request in full: its kind, then (for a proof replay) the lead, method, URL and most
     * writing sends, then agent, tool and the server's summary. A missing field shows as "-". */
    static String requestText(PendingApproval a) {
        StringBuilder sb = new StringBuilder("Request #").append(a.request_id).append("\nKind: ").append(kindOf(a));
        if (isProof(a)) {
            sb.append("\nLead: ").append(clean(a.lead_id)).append("\nMethod: ").append(clean(a.method))
              .append("\nURL: ").append(clean(a.url)).append("\nWriting sends (at most): ").append(sendsText(a));
        }
        sb.append("\nAgent: ").append(clean(a.agent)).append("\nTool: ").append(clean(a.tool))
          .append("\nRequest: ").append(clean(a.summary));
        if (a.detail != null && !a.detail.isBlank()) {
            sb.append("\n\nWhat Approve lets out:\n").append(cleanLines(a.detail));
        }
        if (isProof(a)) {
            sb.append("\n\nThe harness replays this lead to prove it; approving lets the replay send these writes"
                    + " to the target. Denied or unanswered, nothing is replayed and the lead stays a lead.");
        }
        return sb.toString();
    }

    /** The server's text of what a yes lets out: every line of it, each without control characters. */
    static String cleanLines(String text) {
        StringBuilder sb = new StringBuilder();
        for (String line : text.split("\n", -1)) {
            if (sb.length() > 0) sb.append('\n');
            line.codePoints().filter(c -> c >= 32 && c != 127 && Character.getType(c) != Character.FORMAT)
                    .forEach(sb::appendCodePoint);
        }
        return sb.toString();
    }

    /** A dialog message whose long lines wrap and whose end can be scrolled to. */
    private static JScrollPane scrolled(String message) {
        JTextArea text = new JTextArea(message, Math.min(24, 4 + message.length() / 70), 80);
        text.setEditable(false);
        text.setLineWrap(true);
        text.setCaretPosition(0);
        return new JScrollPane(text);
    }

    /** Reads the selected request again with nothing cut out of it (GET .../approvals/{id}). */
    void wholeClicked() {
        PendingApproval a = selectedApproval();
        if (a == null) return;
        String id = runId;
        dispatch(null, () -> {
            PendingApproval whole = client.unsafeAgentApproval(id, a.request_id);
            return () -> requestArea.setText(requestText(whole));
        });
    }

    /** The question Approve asks. */
    static String approveQuestion(PendingApproval a) {
        String q = isProof(a) ? "Approve this harness proof replay (up to " + sendsText(a) + " writing sends)?"
                : "Approve this request?";
        return q + "\n\n" + requestText(a);
    }

    void answerClicked(boolean approve) {
        PendingApproval a = selectedApproval();
        if (a == null) {
            out.setText("Select a pending approval first: its request is shown before you answer.");
            return;
        }
        if (approve && !confirmer.test(approveQuestion(a))) {
            out.setText("Not answered: request #" + a.request_id + " is still pending.");
            return;
        }
        String id = runId;
        dispatch(null, () -> {
            var reply = client.unsafeAgentAnswer(id, a.request_id, approve);
            Runnable then = pollWork();
            return () -> {
                then.run();
                out.setText((reply.approved ? "Approved" : "Denied") + " request #" + reply.request_id
                        + " (recorded as " + clean(reply.actor) + ").");
            };
        });
    }

    // -- steer, pause, resume, cancel --------------------------------------------

    void steerClicked() {
        String note = steerField.getText().trim();
        if (note.isEmpty() || note.length() > MAX_TEXT) {
            out.setText("A steer note needs 1 to " + MAX_TEXT + " characters. Nothing was sent.");
            return;
        }
        String id = runId;
        dispatch(null, () -> {
            var reply = client.unsafeAgentSteer(id, note);
            return () -> { steerField.setText(""); out.setText("Steer note queued (" + reply.pending_notes + " pending)."); };
        });
    }

    void controlClicked(String action) {
        String id = runId;
        if (id == null) return;
        if (action.equals("cancel") && !confirmer.test("Cancel unsafe agent run " + id
                + "?\n\nThe run stops and cannot be resumed.")) {
            out.setText("Not cancelled.");
            return;
        }
        dispatch(null, () -> {
            RunView v = switch (action) {
                case "pause" -> client.unsafeAgentPause(id);
                case "resume" -> client.unsafeAgentResume(id);
                default -> client.unsafeAgentCancel(id);
            };
            List<PendingApproval> p = isLive(v) ? listOf(client.unsafeAgentApprovals(id).pending) : List.of();
            return () -> { applyView(v, p); out.setText(action + ": the run is " + clean(v.status) + "."); };
        });
    }

    private void updateButtons() {
        String s = view == null ? null : view.status;
        boolean running = "running".equals(s);
        startBtn.setEnabled(targetUrl() != null && !isLive(view));
        approveBtn.setEnabled(selectedApproval() != null);
        denyBtn.setEnabled(selectedApproval() != null);
        wholeBtn.setEnabled(selectedApproval() != null);
        steerBtn.setEnabled(running);
        pauseBtn.setEnabled(running);
        resumeBtn.setEnabled("paused".equals(s));
        cancelBtn.setEnabled(running || "paused".equals(s));
    }

    // -- plumbing ------------------------------------------------------------------

    /** Runs `work` off the EDT (inline in tests), then its result on the EDT; an error is shown as text. */
    private void dispatch(String busy, Callable<Runnable> work) {
        if (busy != null) out.setText(busy);
        if (synchronous) {
            try { work.call().run(); } catch (Exception e) { showError(e); } finally { pollInFlight = false; }
            return;
        }
        new SwingWorker<Runnable, Void>() {
            @Override protected Runnable doInBackground() throws Exception { return work.call(); }
            @Override protected void done() {
                try { get().run(); }
                catch (java.util.concurrent.ExecutionException e) { showError(e.getCause()); }
                catch (Exception e) { showError(e); }
                finally { pollInFlight = false; }
            }
        }.execute();
    }

    private void showError(Throwable e) {
        String msg = e == null || e.getMessage() == null ? (e == null ? "unknown" : e.getClass().getSimpleName()) : e.getMessage();
        out.setText("ERROR: " + clean(msg));
        poller.stop();
    }

    /** Server text for display: control characters dropped, bounded, "-" when blank. */
    static String clean(String value) {
        if (value == null) return "-";
        StringBuilder sb = new StringBuilder();
        value.codePoints().filter(c -> c >= 32 && c != 127).limit(MAX_TEXT).forEach(sb::appendCodePoint);
        String text = sb.toString().trim();
        return text.isEmpty() ? "-" : text;
    }

    private static String number(double v) {
        return v == Math.floor(v) && !Double.isInfinite(v) ? Long.toString((long) v) : Double.toString(v);
    }

    private static String numberOf(JsonElement e) {
        try {
            return e.isJsonPrimitive() && e.getAsJsonPrimitive().isNumber() ? number(e.getAsDouble()) : "-";
        } catch (RuntimeException bad) {
            return "-";
        }
    }

    // Test seams.
    void setConfirmer(Predicate<String> confirmer) { this.confirmer = confirmer; }
    void setSynchronous(boolean synchronous) { this.synchronous = synchronous; }
    String runId() { return runId; }
    RunView lastView() { return view; }
    String availabilityText() { return availability.getText(); }
    String targetText() { return targetField.getText(); }
    boolean targetEditable() { return targetField.isEditable(); }
    String captureText() { return captureLabel.getText(); }
    String statusText() { return statusArea.getText(); }
    String requestText() { return requestArea.getText(); }
    String outputText() { return out.getText(); }
    JButton startButton() { return startBtn; }
    JButton approveButton() { return approveBtn; }
    JTextField limitField(String name) { return limitFields.get(name); }
    JTextField serverLimitField(String name) { return serverLimitFields.get(name); }
    String serverLimitsText() { return serverLimitsLabel.getText(); }
    JButton applyLimitsButton() { return applyLimitsBtn; }
    JTextField steerInput() { return steerField; }
    JRadioButton runSourceButton() { return fromRun; }
    JRadioButton noSourceButton() { return fromNothing; }
    JTextField captureRunInput() { return captureRunField; }
    int pendingCount() { return pending.size(); }
    List<String> approvalRowTexts() {
        List<String> rows = new ArrayList<>();
        for (int i = 0; i < approvalRows.size(); i++) rows.add(approvalRows.get(i));
        return rows;
    }
}
