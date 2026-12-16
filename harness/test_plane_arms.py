"""Item 12 (batch F2, part 8): the arms judged in harness.plane_arms, through the
route (dispatch -> POST /test-plans/{id}/observations -> recorded verdict).

Each arm: the former Java Logic test's cases, Python's rule where it differs
(the flip named in the test), and negative controls."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from harness import store
from harness.test_plane_observations import _plan, _runs


class ArmRouteBase(unittest.TestCase):
    def setUp(self):
        from harness.test_pairing_contract import PairingCallerTests
        fixture = PairingCallerTests("test_health_is_liveness_and_pairing_requires_credential")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.server = fixture.server
        self.client = fixture.client
        self.client.headers.update(fixture.auth)
        self.server.orchestrator.validator_registry = SimpleNamespace(active_enabled=False)
        self.server.orchestrator.config = {"runs": {}}

    def _run(self, plan_id, capability, finding_class, **observation):
        store.persist_retry_plan(_plan(plan_id, capability, finding_class))
        reply = self.client.post(f"/test-plans/{plan_id}/dispatch", json={"source_exchange_hash": "hash-obs"})
        self.assertEqual(reply.status_code, 200, reply.text)
        body = {"dispatch_nonce": reply.json()["dispatch_nonce"], "executor": f"burp:{capability}",
                "source_exchange_hash": "hash-obs", **observation}
        reply = self.client.post(f"/test-plans/{plan_id}/observations", json=body)
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()


class FileUploadArmTests(ArmRouteBase):
    """file_upload_validation (evidence-only): file_upload_validator's rule."""
    CAP = "file_upload_validation"

    def _upload(self, plan_id, **obs):
        full = {"method": "POST", "multipart": True, "file_part_found": True, "upload_status": 201,
                "fetch_url": "/uploads/eicar.txt", "fetch_sent": True, "fetch_status": 200,
                "fetch_has_marker": True, "fetch_content_type": "text/html", **obs}
        return self._run(plan_id, self.CAP, "File Upload", file_upload=full)

    def test_a_copy_served_as_an_active_context_is_supported_never_confirmed(self):
        # Java posted confirmed 0.85 for any verbatim fetch-back (refused by the plane);
        # Python: an active-context copy is the finding, evidence-only -> supported 0.9.
        body = self._upload("fu-1")
        self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("supported", False, 0.9))
        self.assertEqual(_runs("fu-1"), [("supported", 0)])
        self.assertEqual(self._upload("fu-2", fetch_content_type="image/svg+xml")["status"], "supported")

    def test_a_copy_served_inert_is_a_held_observation(self):
        # FLIP: Java confirmed a verbatim copy whatever its type; Python: served as
        # text/plain or as an attachment is not a dangerous upload -> rejected 0.4.
        for plan_id, extra in (("fu-3", {"fetch_content_type": "text/plain"}),
                               ("fu-4", {"fetch_content_disposition": "attachment; filename=eicar.txt"})):
            body = self._upload(plan_id, **extra)
            self.assertEqual((body["status"], body["confidence"]), ("rejected", 0.4), plan_id)
            self.assertIn("OBSERVATION (not confirmed)", body["summary"])

    def test_refused_or_not_served_back_is_rejected(self):
        # Java: rejected 0.7 for any non-2xx; Python: >= 400, confidence 0.0.
        self.assertEqual((lambda b: (b["status"], b["confidence"]))(self._upload("fu-5", upload_status=403)),
                         ("rejected", 0.0))
        # Java: supported 0.5 when the fetch-back did not carry the file; Python: rejected 0.3.
        self.assertEqual(self._upload("fu-6", fetch_status=404, fetch_has_marker=False)["confidence"], 0.3)
        self.assertEqual(self._upload("fu-7", fetch_has_marker=False)["status"], "rejected")
        # A 3xx upload answer is accepted under Python's rule (Java rejected anything non-2xx).
        self.assertEqual(self._upload("fu-8", upload_status=302)["status"], "supported")

    def test_no_fetch_back_is_no_negative(self):
        # Java: supported 0.4 with no URL found; Python's leg never judges without a
        # fetch-back, so nothing fetched back (or unanswered) is inconclusive.
        self.assertEqual(self._upload("fu-9", fetch_url=None, fetch_sent=False, fetch_status=-1)["status"],
                         "inconclusive")
        self.assertEqual(self._upload("fu-10", fetch_status=-1, fetch_has_marker=False)["status"], "inconclusive")
        self.assertEqual(self._upload("fu-11", upload_status=-1, fetch_sent=False)["status"], "inconclusive")

    def test_not_an_upload_is_invalid(self):
        for plan_id, extra in (("fu-12", {"multipart": False, "file_part_found": False, "upload_status": -1}),
                               ("fu-13", {"file_part_found": False, "upload_status": -1}),
                               ("fu-14", {"method": "GET"})):
            self.assertEqual(self._upload(plan_id, **extra)["status"], "invalid", plan_id)


class ServedActiveTests(unittest.TestCase):
    def test_active_types_unless_an_attachment(self):
        from harness.validators.file_upload_validator import served_active
        self.assertTrue(served_active("text/html; charset=utf-8", ""))
        self.assertTrue(served_active("application/javascript", None))
        self.assertFalse(served_active("text/html", "attachment; filename=x.html"))
        self.assertFalse(served_active("text/plain", ""))
        self.assertFalse(served_active(None, None))


if __name__ == "__main__":
    unittest.main()
