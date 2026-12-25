package com.harness.llm.ui;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import javax.swing.*;
import java.awt.*;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * "Run engagement" in the Harness Tools tab: POST /engagement/{host}/run.
 *
 * <p>The host comes from the selected target (an origin Burp has seen); the free-form host
 * field is used only while no target is selected. A dry run (plan only, nothing sent to the
 * target) is the default; executing asks first, naming the host. This panel has no unsafe-mode
 * control of its own: the request carries {@code unsafe_mode: true} only while the LLM Harness
 * tab's "Unsafe mode" checkbox is on (HarnessClient reads that state), and the panel shows it.
 * The response's run id and status are shown first, then the whole JSON; a 403 shows the
 * server's reason.
 */
public final class EngagementRunPanel extends JPanel {

    /** POST /engagement/{host}/run; HarnessClient::engagementRun in the extension. */
    @FunctionalInterface
    public interface Runner {
        JsonObject run(String host, String baseUrl, int maxTargets, int maxRounds, boolean execute) throws Exception;
    }

    /** RunEngagementRequest's defaults in api/openapi.json. */
    static final int DEFAULT_MAX_TARGETS = 10;
    static final int DEFAULT_MAX_ROUNDS = 3;
    static final String NO_TARGET = "(no target selected: type the host)";

    private final Runner runner;
    private final BooleanSupplier unsafeOn;
    private Supplier<List<String>> targetSource = List::of;
    private Predicate<String> confirmer;
    private final Gson pretty = new GsonBuilder().setPrettyPrinting().create();

    private final JComboBox<String> targets = new JComboBox<>();
    private final JTextField hostField = new JTextField("", 20);
    private final JTextField baseField = new JTextField("", 28);
    private final JTextField maxTargetsField = new JTextField(Integer.toString(DEFAULT_MAX_TARGETS), 4);
    private final JTextField maxRoundsField = new JTextField(Integer.toString(DEFAULT_MAX_ROUNDS), 4);
    private final JCheckBox execute = new JCheckBox("Execute (fetch and analyze the funded targets)", false);
    private final JLabel unsafeLabel = new JLabel();
    private final JButton runBtn = new JButton("Run engagement");
    private final JTextArea out = new JTextArea();

    public EngagementRunPanel(Runner runner, BooleanSupplier unsafeOn) {
        super(new BorderLayout(4, 4));
        this.runner = runner;
        this.unsafeOn = unsafeOn == null ? () -> false : unsafeOn;
        confirmer = message -> JOptionPane.showConfirmDialog(this, message, "Run engagement",
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION;
        out.setEditable(false);
        out.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        out.setLineWrap(true);
        out.setWrapStyleWord(true);
        unsafeLabel.setFont(unsafeLabel.getFont().deriveFont(Font.BOLD));

        targets.addItem(NO_TARGET);
        targets.addActionListener(e -> targetChanged());
        JButton refresh = new JButton("Refresh targets");
        refresh.addActionListener(e -> refreshTargets());
        runBtn.addActionListener(e -> runClicked());

        JPanel north = new JPanel();
        north.setLayout(new BoxLayout(north, BoxLayout.Y_AXIS));
        north.add(row(new JLabel("Engagement driver (POST /engagement/{host}/run): a ranked, budgeted plan; "
                + "dry run by default, nothing is sent to the target.")));
        north.add(row(new JLabel("Target:"), targets, refresh));
        north.add(row(new JLabel("Host:"), hostField, new JLabel("Base URL:"), baseField));
        north.add(row(new JLabel("Max targets:"), maxTargetsField, new JLabel("Max rounds:"), maxRoundsField));
        north.add(row(execute, runBtn));
        north.add(row(unsafeLabel));
        add(north, BorderLayout.NORTH);
        add(new JScrollPane(out), BorderLayout.CENTER);
        targetChanged();
    }

    private static JPanel row(Component... parts) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        for (Component c : parts) p.add(c);
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        return p;
    }

    /** Where the targets come from: the URLs Burp's site map holds. */
    public void setTargetSource(Supplier<List<String>> source) {
        targetSource = source == null ? List::of : source;
    }

    /** The confirm step before an executing run; tests replace the dialog. */
    void setConfirmer(Predicate<String> confirmer) {
        this.confirmer = confirmer;
    }

    /** Reloads the target list from the site map, keeping the selection when it is still there. */
    public void refreshTargets() {
        Object selected = targets.getSelectedItem();
        List<String> origins;
        try {
            origins = origins(targetSource.get());
        } catch (RuntimeException e) {
            origins = List.of();
            out.setText("ERROR reading targets: " + e.getMessage());
        }
        targets.removeAllItems();
        targets.addItem(NO_TARGET);
        for (String o : origins) targets.addItem(o);
        if (selected != null && origins.contains(selected.toString())) targets.setSelectedItem(selected);
        targetChanged();
    }

    /** Distinct origins (scheme://host[:port]) of {@code urls}, in first-seen order; unparsable ones dropped. */
    static List<String> origins(List<String> urls) {
        Set<String> seen = new LinkedHashSet<>();
        if (urls == null) return List.of();
        for (String url : urls) {
            String origin = originOf(url);
            if (origin != null) seen.add(origin);
        }
        return new ArrayList<>(seen);
    }

    static String originOf(String url) {
        if (url == null) return null;
        try {
            URI u = new URI(url.trim());
            String scheme = u.getScheme();
            if (scheme == null || u.getHost() == null) return null;
            scheme = scheme.toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) return null;
            return scheme + "://" + u.getRawAuthority().replaceFirst("^.*@", "").toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    /** The engagement host of an origin: host[:port], as the harness keys engagements (netloc). */
    static String hostOf(String origin) {
        String o = originOf(origin);
        return o == null ? null : o.substring(o.indexOf("://") + 3);
    }

    private String selectedTarget() {
        Object s = targets.getSelectedItem();
        return s == null || NO_TARGET.equals(s) ? null : s.toString();
    }

    private void targetChanged() {
        String target = selectedTarget();
        if (target == null) {
            hostField.setEnabled(true);
            hostField.setToolTipText("No target selected: the host typed here is used.");
        } else {
            hostField.setText(hostOf(target));
            hostField.setEnabled(false);
            hostField.setToolTipText("From the selected target.");
            baseField.setText(target);
        }
        refreshUnsafeLabel();
    }

    /** Shows the unsafe-mode state the request will carry (set only in the LLM Harness tab). */
    public void refreshUnsafeLabel() {
        if (unsafeOn.getAsBoolean()) {
            unsafeLabel.setText("UNSAFE MODE: on (LLM Harness tab); the run asks for unsafe_mode");
            unsafeLabel.setForeground(FindingPresentation.UNSAFE_RED);
        } else {
            unsafeLabel.setText("Unsafe mode: off (turned on only in the LLM Harness tab)");
            unsafeLabel.setForeground(Color.GRAY);
        }
    }

    /** The host the run goes to: the selected target's, else the typed one. */
    String host() {
        String target = selectedTarget();
        return target != null ? hostOf(target) : hostField.getText().trim();
    }

    /** What one click sends; null when nothing may be sent (the reason is shown). */
    record Request(String host, String baseUrl, int maxTargets, int maxRounds, boolean execute) {}

    Request pendingRequest() {
        String host = host();
        if (host == null || host.isBlank()) {
            out.setText("Select a target or type a host. Nothing was sent.");
            return null;
        }
        return new Request(host, baseField.getText().trim(),
                positiveOr(maxTargetsField.getText(), DEFAULT_MAX_TARGETS),
                positiveOr(maxRoundsField.getText(), DEFAULT_MAX_ROUNDS), execute.isSelected());
    }

    static String confirmMessage(Request r, boolean unsafe) {
        return "Execute the engagement run against " + r.host() + "?\n\n"
                + "Base URL: " + (r.baseUrl().isEmpty() ? "-" : r.baseUrl()) + "\n"
                + "Max targets: " + r.maxTargets() + ", max rounds: " + r.maxRounds() + "\n\n"
                + "This fetches and analyzes the funded targets on " + r.host() + " (sends traffic)."
                + (unsafe ? "\nUNSAFE MODE is on: the run asks for unsafe_mode and is marked unsafe." : "");
    }

    void runClicked() {
        refreshUnsafeLabel();
        Request r = pendingRequest();
        if (r == null) return;
        if (r.execute() && !confirmer.test(confirmMessage(r, unsafeOn.getAsBoolean()))) {
            out.setText("Cancelled: nothing was sent to " + r.host() + ".");
            return;
        }
        runBtn.setEnabled(false);
        out.setText("Running...");
        new SwingWorker<String, Void>() {
            @Override protected String doInBackground() { return runNow(r); }
            @Override protected void done() {
                try {
                    out.setText(get());
                } catch (Exception e) {
                    out.setText("ERROR: " + e.getMessage());
                } finally {
                    runBtn.setEnabled(true);
                    out.setCaretPosition(0);
                }
            }
        }.execute();
    }

    /** Calls the harness and renders the reply (or the refusal) as text. */
    String runNow(Request r) {
        try {
            return render(r, runner.run(r.host(), r.baseUrl(), r.maxTargets(), r.maxRounds(), r.execute()));
        } catch (Exception e) {
            String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            return "ERROR: " + msg;
        }
    }

    String render(Request r, JsonObject resp) {
        StringBuilder sb = new StringBuilder();
        sb.append(r.execute() ? "Executed run" : "Dry run (plan only, nothing sent to the target)")
          .append(" for ").append(r.host()).append('\n');
        if (resp != null) {
            JsonObject run = resp.has("run") && resp.get("run").isJsonObject() ? resp.getAsJsonObject("run") : null;
            String jobId = firstString(resp, "job_id", "run_id");
            if (jobId == null && run != null) jobId = firstString(run, "run_id");
            if (jobId != null) sb.append("Job: ").append(jobId).append('\n');
            String status = firstString(resp, "status");
            if (status != null) sb.append("Status: ").append(status).append('\n');
            if (resp.has("executed")) sb.append("Executed: ").append(resp.get("executed")).append('\n');
            String review = reviewLine(resp);
            if (review != null) sb.append("Model review: ").append(review).append('\n');
            sb.append('\n').append(pretty.toJson(resp));
        }
        return sb.toString();
    }

    /** The reply's model_review in one line; null when it has none (a plan, an older server). */
    static String reviewLine(JsonObject resp) {
        if (!resp.has("model_review") || !resp.get("model_review").isJsonObject()) return null;
        JsonObject review = resp.getAsJsonObject("model_review");
        String status = firstString(review, "status");
        if (status == null) return null;
        if (status.equals("complete")) return "complete";
        String cause = firstString(review, "cause");
        return (status.equals("failed") ? "NOT REVIEWED: " : status.equals("limited") ? "stopped at a limit: " : "incomplete: ")
                + firstString(review, "reason")
                + (cause == null || cause.isBlank() ? "" : ". First error: " + cause)
                + ". An absent finding is not a clean result.";
    }

    private static String firstString(JsonObject o, String... keys) {
        for (String k : keys) {
            JsonElement e = o.get(k);
            if (e != null && e.isJsonPrimitive()) return e.getAsString();
        }
        return null;
    }

    private static int positiveOr(String s, int fallback) {
        try {
            int v = Integer.parseInt(s.trim());
            return v > 0 ? v : fallback;
        } catch (Exception e) {
            return fallback;
        }
    }

    // Test seams.
    JComboBox<String> targetCombo() { return targets; }
    JTextField hostInput() { return hostField; }
    JTextField baseInput() { return baseField; }
    JCheckBox executeBox() { return execute; }
    String outputText() { return out.getText(); }
    String unsafeText() { return unsafeLabel.getText(); }
    Color unsafeColor() { return unsafeLabel.getForeground(); }
}
