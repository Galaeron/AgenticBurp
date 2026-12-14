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
