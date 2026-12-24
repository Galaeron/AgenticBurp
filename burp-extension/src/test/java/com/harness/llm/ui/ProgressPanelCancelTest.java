package com.harness.llm.ui;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.swing.JButton;
import javax.swing.JList;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The progress panel's cancel buttons name the right analyses. */
class ProgressPanelCancelTest {
    private final AnalysisTracker tracker = new AnalysisTracker();
    private final List<String> cancelled = new ArrayList<>();
    private ProgressPanel panel;

    private static <T extends Component> List<T> all(Container root, Class<T> type) {
        List<T> found = new ArrayList<>();
        for (Component c : root.getComponents()) {
            if (type.isInstance(c)) found.add(type.cast(c));
            else if (c instanceof Container inner) found.addAll(all(inner, type));
        }
        return found;
    }

    private JButton button(String text) {
        return all(panel, JButton.class).stream().filter(b -> b.getText().equals(text)).findFirst().orElseThrow();
    }

    private static void settle() throws Exception { SwingUtilities.invokeAndWait(() -> { }); }

    @Test
    @DisplayName("the selection survives a refresh, and each button cancels what it says")
    void buttons() throws Exception {
        SwingUtilities.invokeAndWait(() -> panel = new ProgressPanel(tracker));
        panel.setCancelHandler(cancelled::add);
        settle();
        assertFalse(button("Cancel all").isEnabled(), "nothing to cancel yet");
        tracker.startAnalysis("GET /a", "a", 1);
        tracker.startAnalysis("GET /b", "b", 1);
        settle();
        assertFalse(button("Cancel selected").isEnabled());
        JList<?> list = all(panel, JList.class).get(0);
        SwingUtilities.invokeAndWait(() -> list.setSelectedIndex(1));
        String chosen = ((AnalysisStatus) list.getSelectedValue()).getRequestId();
        tracker.updateStatus("a", AnalysisStatus.Status.ANALYZING);
        settle();
        assertEquals(chosen, ((AnalysisStatus) list.getSelectedValue()).getRequestId(), "a refresh dropped the selection");
        SwingUtilities.invokeAndWait(() -> button("Cancel selected").doClick());
        assertEquals(List.of(chosen), cancelled);
        cancelled.clear();
        SwingUtilities.invokeAndWait(() -> button("Cancel all").doClick());
        assertEquals(List.of("a", "b"), cancelled.stream().sorted().toList());
        tracker.cancelAnalysis("a");
        tracker.cancelAnalysis("b");
        settle();
        assertTrue(!button("Cancel all").isEnabled() && !button("Cancel selected").isEnabled());
    }
}
