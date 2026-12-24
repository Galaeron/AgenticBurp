package com.harness.llm;

import com.harness.llm.model.AnalysisModels.AnalysisRequest;
import com.harness.llm.model.AnalysisModels.AnalysisResponse;
import com.harness.llm.ui.AnalysisStatus;
import com.harness.llm.ui.AnalysisTracker;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.swing.SwingWorker;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * "Send to LLM Harness" on many requests waits on the extension's own threads. SwingWorker's
 * shared pool has 10, for every worker in the JVM; the fake harness here never answers until
 * the test lets it.
 */
public final class AnalysisPoolTest {
    private static final int SENT = 25;

    private final CountDownLatch answer = new CountDownLatch(1);
    private final CountDownLatch finished = new CountDownLatch(SENT);
    private final AtomicInteger inFlight = new AtomicInteger();
    private final AtomicInteger peak = new AtomicInteger();
    private final AtomicInteger started = new AtomicInteger();
    private final AtomicInteger failures = new AtomicInteger();
    private final AnalysisTracker tracker = new AnalysisTracker();
    private HarnessContextMenu.AnalysisRunner runner;

    @AfterEach
    void release() {
        answer.countDown();
        if (runner != null) runner.shutdown();
    }

    private void sendAll() {
        HarnessClient client = new HarnessClient("http://127.0.0.1:1", 1) {
            @Override public AnalysisResponse analyze(AnalysisRequest request, BooleanSupplier cancelled)
                    throws HarnessException {
                started.incrementAndGet();
                peak.accumulateAndGet(inFlight.incrementAndGet(), Math::max);
                try {
                    while (!answer.await(10, TimeUnit.MILLISECONDS)) {
                        if (cancelled.getAsBoolean()) {
                            throw HarnessClient.failed(HarnessClient.CANCELLED, "cancelled");
                        }
                    }
                } catch (InterruptedException e) {
                    throw new HarnessException("interrupted");
                } finally {
                    inFlight.decrementAndGet();
                }
                return new AnalysisResponse();
            }
        };
        runner = new HarnessContextMenu.AnalysisRunner(FakeMontoya.loggingApi(), client, tracker,
                (label, result) -> finished.countDown(), (label, error) -> failures.incrementAndGet(), () -> false);
        var rr = FakeMontoya.exchange(FakeMontoya.request("GET", "/item", "", Map.of()),
                FakeMontoya.Reply.of(200, "ok"));
        for (int i = 0; i < SENT; i++) runner.submit(rr, List.of());
    }

    private static CountDownLatch otherWorker() {
        CountDownLatch ran = new CountDownLatch(1);
        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() { ran.countDown(); return null; }
        }.execute();
        return ran;
    }

    private static void waitUntil(java.util.function.BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!condition.getAsBoolean()) {
            assertTrue(System.nanoTime() < deadline, "condition not reached in 20 s");
            Thread.sleep(10);
        }
    }

    @Test
    @DisplayName("25 waiting analyses leave other background workers running, and all 25 finish")
    void otherWorkersStillRun() throws Exception {
        sendAll();
        waitUntil(() -> started.get() >= AnalysisPool.MAX_CONCURRENT);
        assertTrue(otherWorker().await(20, TimeUnit.SECONDS), "an unrelated SwingWorker did not start");
        assertEquals(SENT - AnalysisPool.MAX_CONCURRENT, tracker.getActiveAnalyses().stream()
                .filter(a -> a.getStatus() == AnalysisStatus.Status.QUEUED).count(), "the rest are shown as queued");
        answer.countDown();
        assertTrue(finished.await(20, TimeUnit.SECONDS), "every analysis delivers its result");
        assertEquals(SENT, started.get());
        assertEquals(AnalysisPool.MAX_CONCURRENT, peak.get(), "analyses sent at once");
    }

    @Test
    @DisplayName("control: the same number of waiting workers on SwingWorker's own pool blocks another worker")
    void sharedPoolControl() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger waiting = new AtomicInteger();
        for (int i = 0; i < SENT; i++) {
            new SwingWorker<Void, Void>() {
                @Override protected Void doInBackground() throws Exception {
                    waiting.incrementAndGet();
                    release.await();
                    return null;
                }
            }.execute();
        }
        try {
            waitUntil(() -> waiting.get() >= 10);
            assertFalse(otherWorker().await(500, TimeUnit.MILLISECONDS));
        } finally {
            release.countDown();
        }
    }

    private List<String> idsWith(AnalysisStatus.Status status) {
        return tracker.getActiveAnalyses().stream().filter(a -> a.getStatus() == status)
                .map(AnalysisStatus::getRequestId).toList();
    }

    @Test
    @DisplayName("cancelling a queued analysis never sends it; cancelling a sent one ends it; neither is a failure")
    void cancelQueuedAndRunning() throws Exception {
        sendAll();
        waitUntil(() -> idsWith(AnalysisStatus.Status.ANALYZING).size() == AnalysisPool.MAX_CONCURRENT);
        List<String> queued = idsWith(AnalysisStatus.Status.QUEUED);
        queued.forEach(runner::cancel);
        assertTrue(idsWith(AnalysisStatus.Status.QUEUED).isEmpty(), "a queued analysis leaves the list at once");
        String running = idsWith(AnalysisStatus.Status.ANALYZING).get(0);
        runner.cancel(running);
        waitUntil(() -> tracker.getActiveCount() == AnalysisPool.MAX_CONCURRENT - 1);
        assertFalse(idsWith(AnalysisStatus.Status.ANALYZING).contains(running));
        answer.countDown();     // the control: the ones not cancelled still finish
        waitUntil(() -> finished.getCount() == SENT - (AnalysisPool.MAX_CONCURRENT - 1));
        waitUntil(() -> tracker.getActiveCount() == 0);
        assertEquals(AnalysisPool.MAX_CONCURRENT, started.get(), "a cancelled queued analysis was sent");
        assertEquals(0, failures.get(), "a cancel was reported as a failure");
        runner.cancel(running);     // finished: nothing to do
        assertEquals(0, tracker.getActiveCount());
    }

    @Test
    @DisplayName("shutdown interrupts the waiting analyses and drops the queued ones")
    void shutdownStopsEverything() throws Exception {
        sendAll();
        waitUntil(() -> started.get() >= AnalysisPool.MAX_CONCURRENT);
        runner.shutdown();
        waitUntil(() -> inFlight.get() == 0);
        assertEquals(AnalysisPool.MAX_CONCURRENT, started.get(), "no queued analysis was sent after the unload");
    }
}
