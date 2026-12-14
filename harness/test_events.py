"""Item 19: one Event record and one emitter (harness.events), at the writers' call sites.

Each writer moved onto the emitter (activity feed, telemetry counters, evidence ledger,
audit log) is driven through its own public call and checked two ways: its reader sees
the same data as before, and the one event stream (a tap) sees the event."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from harness import activity_feed, events, telemetry
from harness.audit_logger import AuditEventType, AuditLogger


class _Tapped(unittest.TestCase):
    def setUp(self):
        self.seen: list[events.Event] = []
        self.addCleanup(events.tap(self.seen.append))

    def kinds(self):
        return [e.kind for e in self.seen]


class EmitterTest(_Tapped):
    def test_event_record_and_registered_sink(self):
        got = []
        events.register_sink("unittestfam", got.append)
        self.addCleanup(events._sinks.pop, "unittestfam", None)
        events.emit("src", "unittestfam.x", {"a": 1}, run_id="r1")
        self.assertEqual(len(got), 1)
        ev = got[0]
        self.assertEqual((ev.run_id, ev.source, ev.kind, ev.payload), ("r1", "src", "unittestfam.x", {"a": 1}))
        self.assertIsInstance(ev.time, float)
        self.assertEqual(self.kinds(), ["unittestfam.x"])

    def test_run_id_defaults_to_the_bound_run(self):
        before = events.current_run_id()
        self.addCleanup(events.bind_run, before)
        telemetry.bind_current_run("run-bound")
        events.emit("src", "nosink.x")
        self.assertEqual(self.seen[-1].run_id, "run-bound")

    def test_a_failing_tap_never_breaks_the_writer(self):
        def broken(_ev):
            raise RuntimeError("tap down")
        self.addCleanup(events.tap(broken))
        self.assertIsNotNone(activity_feed.publish("note", "still published"))

    def test_taps_get_a_redacted_payload_and_the_sink_the_original(self):
        """Safety: the audit redaction applies on the new path (the tap copy)."""
        ev = activity_feed.publish("note", "login", password="hunter2", detail_ok="fine")
        self.assertEqual(ev.detail["password"], "hunter2", "the feed's own data changed")
        tapped = self.seen[-1].payload
        self.assertEqual(tapped["password"], "[REDACTED]")
        self.assertEqual(tapped["detail_ok"], "fine")
        # Negative control: no secret key, nothing redacted.
        activity_feed.publish("note", "plain", phase="x")
        self.assertEqual(self.seen[-1].payload, {"message": "plain", "phase": "x"})


class ActivityFeedMovedTest(_Tapped):
    def test_publish_reaches_the_feed_unchanged_and_the_stream(self):
        before = activity_feed.snapshot(1)["latest_seq"]
        ev = activity_feed.publish("agent_done", "xss finished", agent="xss", level="warn", n=2)
        page = activity_feed.since(before)
        self.assertEqual(page["events"][-1], {"seq": ev.seq, "ts": ev.ts, "kind": "agent_done",
                                              "message": "xss finished", "agent": "xss",
                                              "level": "warn", "detail": {"n": 2}})
        self.assertEqual(self.seen[-1].kind, "activity.agent_done")
        self.assertEqual(self.seen[-1].source, "xss")


class TelemetryMovedTest(_Tapped):
    def setUp(self):
        super().setUp()
        telemetry.reset("run-t")

    def test_counters_scoped_by_run_and_on_the_stream(self):
        before = events.current_run_id()
        self.addCleanup(events.bind_run, before)
        telemetry.bind_current_run("run-t")
        telemetry.record_event("scope_denial", 2)
        telemetry.record_swallowed_exception("validator.x", ValueError("boom"))
        self.assertEqual(telemetry.events("run-t"), {"scope_denial": 2})
        self.assertEqual(telemetry.swallowed_exceptions("run-t"),
                         {"validator.x:ValueError": 1, "__total__": 1})
        self.assertEqual(self.kinds()[-2:], ["telemetry.event", "telemetry.swallowed"])
        self.assertTrue(all(e.run_id == "run-t" for e in self.seen[-2:]))
        # Negative control: another run's bucket is untouched.
        self.assertEqual(telemetry.events("run-other"), {})


class EvidenceLedgerMovedTest(_Tapped):
    def test_emit_records_on_the_ledger_and_the_stream(self):
        from unittest import mock
        from harness import evidence_ledger, store
        persisted = []
        patcher = mock.patch.object(store, "write_or_defer",
                                    lambda fn, ev, *a: persisted.append(ev.event_id))
        patcher.start()
        self.addCleanup(patcher.stop)
        led = evidence_ledger.EvidenceLedger()
        ev = evidence_ledger.emit(evidence_ledger.EventType.OBSERVATION, "f-1", "routed",
                                  data={"token": "abc"}, ledger=led)
        self.assertIsNotNone(ev)
        self.assertEqual([e.event_id for e in led.events_for("f-1")], [ev.event_id])
        self.assertEqual(persisted, [ev.event_id], "the durable write was not queued")
        self.assertEqual(self.seen[-1].kind, f"evidence.{evidence_ledger.EventType.OBSERVATION.value}")
        self.assertEqual(self.seen[-1].payload["data"]["token"], "[REDACTED]")
        self.assertEqual(led.events_for("f-1")[0].data["token"], "abc", "the ledger's data changed")
        # Negative control: no finding, nothing recorded and nothing emitted.
        count = len(self.seen)
        self.assertIsNone(evidence_ledger.emit(evidence_ledger.EventType.OBSERVATION, "", "x", ledger=led))
        self.assertEqual(len(self.seen), count)


class AuditMovedTest(_Tapped):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_audit_log_goes_through_the_stream_and_stays_redacted(self):
        path = os.path.join(self.dir, "audit.log")
        logger = AuditLogger(name="events_test", log_file=path)
        self.addCleanup(logger.close)
        logger.log(AuditEventType.CONFIG_CHANGED, service="config",
                   data={"api_key": "sk-live-123", "nested": {"password": "pw"}, "ok": "visible"})
        text = open(path, encoding="utf-8").read()
        self.assertNotIn("sk-live-123", text)
        self.assertNotIn('"pw"', text)
        self.assertIn("visible", text)
        tapped = self.seen[-1]
        self.assertEqual((tapped.kind, tapped.source), ("audit.config.changed", "config"))
        self.assertEqual(tapped.payload["data"]["api_key"], "[REDACTED]")
        self.assertEqual(tapped.payload["data"]["nested"]["password"], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()


class PhaseEventsMergedTest(_Tapped):
    """The phase boundary used to be written twice (the handoff hook and the activity
    note); now one phase.<event> event feeds both."""

    def test_one_event_per_boundary_feeds_hook_and_feed(self):
        from harness.instrumentation import PhaseRecorder
        hooked = []
        rec = PhaseRecorder(on_event=lambda *a: hooked.append(a))
        before = activity_feed.snapshot(1)["latest_seq"]
        with rec.phase("discovery"):
            pass
        rec.skip("final", "deadline gone")
        self.assertEqual(hooked, [("begin", "discovery"), ("end", "discovery"),
                                  ("skip", "final", "deadline gone")])
        notes = [e for e in activity_feed.since(before)["events"] if e["kind"] == "note"]
        self.assertEqual([n["detail"]["phase"] for n in notes], ["discovery"])
        self.assertEqual([k for k in self.kinds() if k.startswith("phase.")],
                         ["phase.begin", "phase.end", "phase.skip"])
        self.assertEqual(rec.timings()[0]["phase"], "discovery")

    def test_control_announce_off_still_calls_the_hook(self):
        from harness.instrumentation import PhaseRecorder
        hooked = []
        rec = PhaseRecorder(on_event=lambda *a: hooked.append(a), announce=False)
        before = activity_feed.snapshot(1)["latest_seq"]
        with rec.phase("p"):
            pass
        self.assertEqual(hooked, [("begin", "p"), ("end", "p")])
        self.assertEqual(activity_feed.since(before)["events"], [])


class StoreWritersMovedTest(_Tapped):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_run_manifest_files_unchanged_and_on_the_stream(self):
        import json
        from pathlib import Path
        from harness.run_manifest import RunManifest
        run = RunManifest.start(run_id="r-ev", target_identifier="t", config={"api_key": "x"},
                                output_dir=self.dir)
        ledger = [json.loads(l) for l in run.ledger_path.read_text().splitlines()]
        self.assertEqual(ledger, [json.loads(Path(run.path).read_text())])
        ev = [e for e in self.seen if e.kind == "manifest.snapshot"]
        self.assertEqual((len(ev), ev[0].run_id), (1, "r-ev"))

    def test_run_journal_put_round_trips_and_the_stream_gets_no_payload(self):
        from harness.run_journal import RunJournal
        journal = RunJournal(os.path.join(self.dir, "j.sqlite"), "root", "ctx")
        journal.put("review:1", {"findings": ["secret-ish"]})
        self.assertEqual(journal.get("review:1"), {"findings": ["secret-ish"]})
        ev = [e for e in self.seen if e.kind == "journal.unit"][-1]
        self.assertEqual(ev.payload, {"root_job_id": "root", "unit": "review:1"})

    def test_job_status_create_update_and_on_the_stream(self):
        import time
        from harness.job_status import JobStatusStore
        store = JobStatusStore(os.path.join(self.dir, "jobs.sqlite"), "owner")
        job = {"job_id": "j1", "status": "running", "started_at": time.time(), "host": "h"}
        saved, created = store.create(dict(job))
        self.assertTrue(created)
        store.update({**job, "status": "done", "finished_at": time.time()})
        self.assertEqual(store.get("j1")["status"], "done")
        self.assertEqual([(e.kind, e.payload["status"]) for e in self.seen if e.kind.startswith("job.")],
                         [("job.create", "running"), ("job.update", "done")])
