package com.harness.llm;

import javax.swing.SwingWorker;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * The threads "Send to LLM Harness" waits on. One analysis holds its thread until the
 * harness has the result (up to the panel's analysis timeout), and SwingWorker.execute() runs
 * every worker in the JVM on one shared pool of 10 threads: with 10 analyses waiting
 * there, no other background task starts, this extension's or another's. These threads
 * are the extension's own.
 *
 * At most {@link #MAX_CONCURRENT} analyses are sent at once; the rest wait in order, shown
 * as queued, and their timeout starts when they are sent.
 */
final class AnalysisPool {
    static final int MAX_CONCURRENT = 4;

    private final ThreadPoolExecutor threads = new ThreadPoolExecutor(
            MAX_CONCURRENT, MAX_CONCURRENT, 30, TimeUnit.SECONDS, new LinkedBlockingQueue<>(), task -> {
                Thread thread = new Thread(task, "llm-harness-analysis");
                thread.setDaemon(true);
                return thread;
            });

    AnalysisPool() { threads.allowCoreThreadTimeOut(true); }

    /** Runs the worker's doInBackground() here; its done() still runs on the event thread. */
    void execute(SwingWorker<?, ?> worker) { threads.execute(worker); }

    /** Drops the queued analyses and interrupts the ones waiting for a reply (extension unload). */
    void shutdown() { threads.shutdownNow(); }
}
