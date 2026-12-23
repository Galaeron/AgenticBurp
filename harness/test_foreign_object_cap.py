"""The per-finding cap on objects owned by another identity (run_changes.ForeignObjects).

A finding's checks touch at most FOREIGN_OBJECT_CAP distinct foreign objects, reads
and writes alike; one more is not sent and the result names the reason. The ids
touched travel on the ValidationResult and its ProofRecord; a write keeps its
restore record. Each caller-level test has a control that stays under the cap and
keeps its verdict.
"""
import asyncio
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from harness import run_changes
from harness.evidence import ProofRecord, TestCaseRef
from harness.models import Finding, HttpExchange
from harness.run_changes import (FOREIGN_OBJECT_CAP, FOREIGN_OBJECT_CAP_REASON, RESTORE_SEND,
                                 RESTORED, ChangeLog, FindingObjects, ForeignObjects)
from harness.test_b1_write_authz import _Fixture
from harness.testing_fixtures.fake_run import enclosed_case, use_policy
from harness.validators.base import ValidationResult, proof_artifact_kwargs
from harness.validators.idor_read_validator import IdorReadValidator
from harness.testing_fixtures.fake_store import module_temp_store

# Tests here reach the store (ledger events, proof blobs) without a temp_store of their own.
setUpModule, tearDownModule = module_temp_store()


def _finding(cls="idor"):
    return Finding(vulnerability_class=cls, confidence=0.5, summary="s", evidence="e",
                   suggested_test="t", basis="derived")


class CapUnitTests(unittest.TestCase):
    def test_fourth_distinct_object_is_refused_and_a_retouch_is_free(self):
        cap = ForeignObjects()
        self.assertEqual(FOREIGN_OBJECT_CAP, 3)
        self.assertTrue(all(cap.claim("k", o) for o in ("/a/1", "/a/2", "/a/3")))
        self.assertFalse(cap.claim("k", "/a/4"))
        self.assertTrue(cap.claim("k", "/a/2"), "an object already counted is free")
        self.assertEqual(cap.touched("k"), ("/a/1", "/a/2", "/a/3"))

    def test_another_finding_has_its_own_cap(self):
        cap = ForeignObjects()
        for o in ("/a/1", "/a/2", "/a/3"):
            cap.claim("k1", o)
        self.assertTrue(cap.claim("k2", "/a/4"))
        self.assertEqual(cap.touched("k2"), ("/a/4",))

    def test_the_run_change_log_holds_the_cap(self):
        log = ChangeLog("r1")
        self.assertIsInstance(log.foreign_objects, ForeignObjects)
        self.assertIsNot(log.foreign_objects, ChangeLog("r2").foreign_objects)

    def test_issue_key_collapses_object_ids_and_separates_classes_and_methods(self):
        f = _finding()
        a = run_changes.issue_key_of(f, "http://t.test/api/orders/1", "GET")
        self.assertEqual(a, run_changes.issue_key_of(f, "http://t.test/api/orders/2", "GET"))
        self.assertNotEqual(a, run_changes.issue_key_of(f, "http://t.test/api/orders/1", "PUT"))
        self.assertNotEqual(a, run_changes.issue_key_of(_finding("sqli"), "http://t.test/api/orders/1", "GET"))

    def test_stamp_records_ids_and_names_a_refusal(self):
        view = FindingObjects(ForeignObjects(), "k")
        for o in ("/a/1", "/a/2", "/a/3", "/a/4"):
            view.admit(o)
        result = view.stamp(ValidationResult("x", "not_confirmed", "idor", evidence="held"))
        self.assertEqual(result.foreign_object_ids, ("/a/1", "/a/2", "/a/3"))
        self.assertIn(FOREIGN_OBJECT_CAP_REASON, result.evidence)
        self.assertIn("/a/4", result.evidence)
        self.assertIn(FOREIGN_OBJECT_CAP_REASON, result.limitation)
        # Control: under the cap, evidence and limitation stay as the leg wrote them.
        quiet = FindingObjects(ForeignObjects(), "k")
        quiet.admit("/a/1")
        result = quiet.stamp(ValidationResult("x", "not_confirmed", "idor", evidence="held"))
        self.assertEqual((result.evidence, result.limitation), ("held", ""))
        self.assertEqual(result.foreign_object_ids, ("/a/1",))

    def test_ids_travel_to_the_proof_and_back(self):
        result = ValidationResult("idor_read", "not_confirmed", "idor", attack_artifact_id="x1",
                                  control_artifact_ids=("c1",), foreign_object_ids=("/a/1", "/a/2"))
        case = TestCaseRef.make(run_id="r", request_template_id="t", check_id="idor",
                                principal_id="p", finding_ref="f")
        proof = ProofRecord.from_validation_result(
            case=case, validator="idor_read", status=result.status, confirmed=False,
            **proof_artifact_kwargs(result, "http://t.test/a"))
        self.assertEqual(proof.foreign_object_ids, ("/a/1", "/a/2"))
        self.assertEqual(proof.assessment()["foreign_object_ids"], ["/a/1", "/a/2"])
        self.assertEqual(ProofRecord.from_dict(proof.to_dict()).foreign_object_ids, ("/a/1", "/a/2"))
        # Control: a leg that touched no foreign object adds nothing to the proof.
        bare = ValidationResult("idor_read", "not_confirmed", "idor", attack_artifact_id="x1")
        self.assertNotIn("foreign_object_ids", proof_artifact_kwargs(bare))


_RunCase = enclosed_case(["t.test"])


def _denying_app(sent):
    """This principal's own objects at ids 10 and 20, 403 for every other id;
    records every id read."""
    async def app(self, method, url, headers=None, content=None):
        idv = parse_qs(urlsplit(url).query).get("id", [""])[0]
        sent.append(idv)

        class _R:
            headers = {}
        r = _R()
        if idv in ("10", "20"):
            r.status_code, r.text = 200, f"Your account {idv} " + "a" * 60
        else:
            r.status_code, r.text = 403, "Access denied"
        return r
    return app


class IdorReadCapTests(_RunCase, unittest.TestCase):
    def setUp(self):
        use_policy(self, {"active_enabled": True, "allow_mutating_replay": False})

    def _run(self, finding, url, candidate_ids=None, sent=None):
        sent = [] if sent is None else sent
        v = self.leg(IdorReadValidator(allowed_hosts=["t.test"], candidate_ids=candidate_ids))
        ex = HttpExchange(url=url, method="GET", request_headers={}, response_status=200)
        with patch("httpx.AsyncClient.request", _denying_app(sent)):
            return asyncio.run(v.validate(finding, ex)), sent

    def test_fourth_foreign_id_is_not_sent_and_named(self):
        res, sent = self._run(_finding(), "http://t.test/acct?id=10", candidate_ids=["carlos"])
        self.assertEqual(res.status, "not_confirmed")
        self.assertNotIn("carlos", sent, "the 4th foreign object was sent")
        self.assertEqual(len(res.foreign_object_ids), 3)
        self.assertIn(FOREIGN_OBJECT_CAP_REASON, res.evidence)
        self.assertIn("/acct?id=carlos", res.evidence)
        self.assertIn("Tried 3 foreign id(s)", res.evidence)

    def test_three_foreign_ids_keep_the_verdict_and_record_the_ids(self):
        res, sent = self._run(_finding(), "http://t.test/acct?id=10")
        self.assertEqual(res.status, "not_confirmed")
        self.assertEqual(sorted(set(sent) - {"10", "999999987654321"}), ["11", "12", "9"])
        self.assertEqual(set(res.foreign_object_ids), {"/acct?id=11", "/acct?id=9", "/acct?id=12"})
        self.assertNotIn(FOREIGN_OBJECT_CAP_REASON, res.evidence)
        self.assertEqual(res.evidence, "Tried 3 foreign id(s) on the query id 'id'; access control held.")

    def test_the_cap_holds_across_checks_of_one_finding(self):
        finding = _finding()
        first, _ = self._run(finding, "http://t.test/acct?id=10")
        self.assertEqual(first.status, "not_confirmed")
        # The same finding checked again: the three objects already counted are free ...
        again, sent = self._run(finding, "http://t.test/acct?id=10")
        self.assertEqual(again.status, "not_confirmed")
        self.assertIn("11", sent)
        # ... and a new foreign id is not: every new one is refused, so nothing is
        # claimed as held.
        other, sent = self._run(finding, "http://t.test/acct?id=20")
        self.assertEqual(other.status, "inconclusive")
        self.assertIn(FOREIGN_OBJECT_CAP_REASON, other.summary + other.evidence)
        self.assertEqual([i for i in sent if i not in ("20", "999999987654321")], [])

    def test_a_different_finding_has_its_own_cap(self):
        self._run(_finding(), "http://t.test/acct?id=10")
        res, sent = self._run(_finding(), "http://t.test/orders?id=10")
        self.assertEqual(res.status, "not_confirmed")
        self.assertEqual(len(res.foreign_object_ids), 3)
        self.assertNotIn(FOREIGN_OBJECT_CAP_REASON, res.evidence)


class WriteCapTests(_Fixture, unittest.IsolatedAsyncioTestCase):
    """cross_identity's write leg on the loopback object store (test_b1_write_authz)."""

    async def _write(self, pretouched=()):
        reg, run = self.build()
        finding, ex = self.capture()
        view = run_changes.finding_objects(run, finding, ex.url, ex.method)
        for oid in pretouched:   # objects another check of this finding already read
            self.assertTrue(view.admit(oid))
        legs = [v for v in reg.bind_run_context(reg.for_finding(finding, ex), run)
                if v.name == "cross_identity"]
        async with run:
            result = await legs[0].validate(finding, ex)
        return result, run, finding, ex

    async def test_write_under_the_cap_is_confirmed_restored_and_its_id_recorded(self):
        result, run, _f, _ex = await self._write(pretouched=("/objects/1", "/objects/2"))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(result.foreign_object_ids, ("/objects/7",))
        entries = [e for e in run.change_log.entries() if e["capability"] == "cross_identity"]
        self.assertIn(RESTORED, {e["restore_status"] for e in entries})
        self.assertIn(RESTORE_SEND, {e["restore_status"] for e in entries})
        self.assertEqual(self.server.obj, self.original)

    async def test_reads_and_writes_share_the_cap(self):
        before = len(self.server.received)
        result, run, finding, ex = await self._write(
            pretouched=("/objects/1", "/objects/2", "/objects/3"))
        self.assertEqual(result.status, "skipped")
        self.assertIn(FOREIGN_OBJECT_CAP_REASON, result.summary)
        self.assertIn("/objects/7", result.evidence)
        self.assertEqual(self.server.received[before:], [], "a send went out past the cap")
        self.assertEqual(result.foreign_object_ids, ())

    async def test_a_write_counts_against_the_readers_cap(self):
        result, run, finding, ex = await self._write()
        self.assertEqual(result.status, "confirmed", result.summary)
        view = run_changes.finding_objects(run, finding, ex.url, ex.method)
        self.assertTrue(view.admit("/objects/1") and view.admit("/objects/2"))
        self.assertFalse(view.admit("/objects/3"), "the written object was not counted")


if __name__ == "__main__":
    unittest.main()
