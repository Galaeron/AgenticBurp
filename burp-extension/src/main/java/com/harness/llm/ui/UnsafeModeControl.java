package com.harness.llm.ui;

import com.harness.llm.UnsafeModeStatus;

import javax.swing.*;
import java.awt.*;
import java.util.function.Consumer;
import java.util.function.Predicate;

/**
 * The "Unsafe mode" checkbox of the LLM Harness tab. Off on every start;
 * disabled, with the server's reason, unless the harness reports the switch
 * on and the acknowledgement valid. Turning it on asks once for a confirm
 * naming the acknowledgement's target and end date; declining unticks it.
 * While on, a red "UNSAFE MODE" label shows. Nothing here turns the server's
 * switch on: only config.local.yaml does.
 */
public final class UnsafeModeControl extends JPanel {

    static final Color UNSAFE_RED = new Color(200, 0, 0);

    private final JCheckBox box = new JCheckBox("Unsafe mode");
    private final JLabel armed = new JLabel("UNSAFE MODE");
    private final JLabel why = new JLabel();
    private UnsafeModeStatus status = UnsafeModeStatus.UNKNOWN;
    private Consumer<Boolean> setter = on -> {};
    private Predicate<String> confirmer;

    public UnsafeModeControl() {
        super(new FlowLayout(FlowLayout.LEFT, 4, 0));
        confirmer = message -> JOptionPane.showConfirmDialog(this, message, "Unsafe mode",
                JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION;
        box.setToolTipText("Read-only here: unsafe mode is turned on, and its acknowledgement (target, dates, "
                + "operator) is set, only in config.local.yaml on the harness.");
        armed.setForeground(UNSAFE_RED);
        armed.setFont(armed.getFont().deriveFont(Font.BOLD));
        armed.setVisible(false);
        why.setForeground(Color.GRAY);
        box.addActionListener(e -> toggled());
        add(box);
        add(armed);
        add(why);
        update(UnsafeModeStatus.UNKNOWN);
    }

    /** Where the operator's choice goes (HarnessClient.setUnsafeMode). */
    public void setSetter(Consumer<Boolean> setter) {
        this.setter = setter == null ? on -> {} : setter;
    }

    /** The confirm step; tests replace the dialog. */
    void setConfirmer(Predicate<String> confirmer) {
        this.confirmer = confirmer;
    }

    /** Shows the status the last connection check read. Unavailable: unticked and disabled. */
    public void update(UnsafeModeStatus next) {
        status = next == null ? UnsafeModeStatus.UNKNOWN : next;
        if (!status.available()) {
            if (box.isSelected()) turnOff();
            box.setEnabled(false);
            why.setText("Unavailable: " + status.reason());
        } else {
            box.setEnabled(true);
            why.setText(box.isSelected() ? "" : "Available under the acknowledgement for " + status.target);
        }
        why.setToolTipText(why.getText());
    }

    private void toggled() {
        if (!box.isSelected()) {
            turnOff();
            update(status);
            return;
        }
        if (!status.available() || !confirmer.test(confirmMessage(status))) {
            box.setSelected(false);
            update(status);
            return;
        }
        try {
            setter.accept(true);
        } catch (IllegalStateException refused) {
            box.setSelected(false);
            why.setText(refused.getMessage());
            return;
        }
        armed.setVisible(true);
        why.setText("");
    }

    private void turnOff() {
        box.setSelected(false);
        armed.setVisible(false);
        setter.accept(false);
    }

    /** The confirm text: the acknowledgement as the harness reported it. */
    static String confirmMessage(UnsafeModeStatus s) {
        return "Send requests in UNSAFE MODE under this acknowledgement (from config.local.yaml)?\n\n"
                + "Target: " + s.target + "\n"
                + "Operator: " + (s.operator == null ? "-" : s.operator) + "\n"
                + "Start: " + (s.start == null ? "-" : s.start) + "\n"
                + "End: " + s.end + "\n\n"
                + "While on, every analysis and engagement run request carries unsafe_mode: true and the run is "
                + "marked unsafe in its manifest, the run manager and its reports. Unsafe mode is off again on "
                + "every start of Burp.";
    }

    boolean isOn() { return box.isSelected(); }
    boolean isToggleEnabled() { return box.isEnabled(); }
    boolean isArmedLabelShown() { return armed.isVisible(); }
    String reasonText() { return why.getText(); }
    JCheckBox checkbox() { return box; }
}
