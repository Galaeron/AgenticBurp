package com.harness.llm;

import com.harness.llm.model.AnalysisModels.AnalysisRequest;
import com.harness.llm.model.AnalysisModels.AnalysisResponse;
import com.harness.llm.ui.AnalysisTracker;
import com.harness.llm.ui.HarnessPanel;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** The documented analysis timeout is one constant: the client's, the runner's and the panel's. */
final class AnalysisTimeoutDefaultTest {

    /** The timeout the client holds when a runner sends one analysis. */
    private static Integer timeoutUsed(java.util.function.IntSupplier supplier) throws Exception {
        var used = new ArrayBlockingQueue<Integer>(1);
        HarnessClient client = new HarnessClient("http://127.0.0.1:1", 1) {
            private int seconds = -1;
            @Override public void setAnalysisTimeoutSeconds(int value) { seconds = value; }
            @Override public AnalysisResponse analyze(AnalysisRequest request, BooleanSupplier cancelled) {
                used.add(seconds);
                return new AnalysisResponse();
            }
        };
        var runner = new HarnessContextMenu.AnalysisRunner(FakeMontoya.loggingApi(), client, new AnalysisTracker(),
                (label, result) -> { }, (label, error) -> { }, () -> false);
        if (supplier != null) runner.setAnalysisTimeoutSupplier(supplier);
        try {
            runner.submit(FakeMontoya.exchange(FakeMontoya.request("GET", "/item", "", Map.of()),
                    FakeMontoya.Reply.of(200, "ok")), List.of());
            return used.poll(10, TimeUnit.SECONDS);
        } finally {
            runner.shutdown();
        }
    }

    @Test
    @DisplayName("the panel starts with the documented 1800 s, and that is what an analysis gets")
    void oneDefault() throws Exception {
        assertEquals(1800, HarnessClient.DEFAULT_ANALYSIS_TIMEOUT_SECONDS);
        HarnessPanel panel = new HarnessPanel(() -> true, () -> "", new AnalysisTracker());
        assertEquals(1800, panel.getAnalysisTimeoutSeconds());
        assertEquals(1800, timeoutUsed(panel::getAnalysisTimeoutSeconds));   // as the extension wires it
        assertEquals(1800, timeoutUsed(null));                                // a runner nobody gave a supplier
        assertEquals(45, timeoutUsed(() -> 45));                              // control: the operator's value wins
    }
}
