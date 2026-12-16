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


class DeserializationArmTests(ArmRouteBase):
    """deserialization_format_confirmation (evidence-only, passive):
    deserialization_validator's fingerprint over the cookies and both bodies."""
    CAP = "deserialization_format_confirmation"
    JAVA_B64 = "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="

    def _deser(self, plan_id, cookie=None, request_body="", response_body=""):
        return self._run(plan_id, self.CAP, "Insecure Deserialization", deserialization={
            "cookie": cookie, "request_body": request_body, "response_body": response_body})

    def test_a_format_signature_is_an_observation_never_confirmed(self):
        # Former DeserializationFormatLogicTest positives: Java posted confirmed 0.85
        # (refused by the plane); Python: an informational observation, supported 0.2.
        body = self._deser("ds-1", request_body='a:2:{i:0;s:3:"foo";i:1;s:3:"bar";}')
        self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("supported", False, 0.2))
        self.assertIn("NOT confirmed", body["summary"])
        self.assertEqual(_runs("ds-1"), [("supported", 0)])
        self.assertIn("Cookie:session: java", self._deser("ds-2", cookie=f"session={self.JAVA_B64}")["evidence"])
        # Python reads the response body too (Java scanned the request body only).
        self.assertEqual(self._deser("ds-3", response_body='<input name="__VIEWSTATE" value="x">')["status"],
                         "supported")

    def test_a_signature_inside_other_text_is_not_a_format(self):
        # FLIP: Java matched `\b[aOs]:\d+:` and `rO0AB...` anywhere in the body; Python
        # anchors the PHP/Java signatures at the start of a value.
        for plan_id, request_body in (("ds-4", "note=see a:1: below"),
                                      ("ds-5", '{"blob":"' + self.JAVA_B64 + '"}')):
            body = self._deser(plan_id, request_body=request_body)
            self.assertEqual((body["status"], body["confidence"]), ("rejected", 0.05), plan_id)

    def test_nothing_to_fingerprint_is_inconclusive(self):
        # Java: rejected 0.7 for an empty body; Python: nothing to fingerprint is no negative.
        self.assertEqual(self._deser("ds-6")["status"], "inconclusive")
        self.assertEqual(self._deser("ds-7", cookie="theme=dark")["status"], "rejected")


class OAuthArmTests(ArmRouteBase):
    """oauth_flow_validation (evidence-only): oauth_validator's checks."""
    CAP = "oauth_flow_validation"
    AUTHZ = ("https://idp.invalid/authorize?response_type=code&client_id=app&code_challenge=c"
             "&state=abcdefgh1234&redirect_uri=https%3A%2F%2Fclient.invalid%2Fcb")
    TAMPERED = "https://client.invalid/cb/oauth-validator-probe"

    def _oauth(self, plan_id, status=302, location=None, url=AUTHZ, **extra):
        obs = {"request_url": url, "redirect_parameter": "redirect_uri",
               "injected_redirect_uri": "https%3A%2F%2Fclient.invalid%2Fcb/oauth-validator-probe",
               "probe_sent": True, "response_received": status >= 0, "status_code": status,
               "location": location, **extra}
        return self._run(plan_id, self.CAP, "OAuth", oauth=obs)

    def test_a_redirect_to_the_tampered_uri_is_the_finding_never_confirmed(self):
        # Java posted confirmed 0.9 (refused by the plane); Python: 0.75, evidence-only -> supported.
        body = self._oauth("oa-1", location=self.TAMPERED + "?code=x")
        self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("supported", False, 0.75))
        self.assertIn("Redirect URI Validation", body["summary"])
        self.assertEqual(_runs("oa-1"), [("supported", 0)])

    def test_a_same_origin_error_naming_the_uri_is_not_a_redirect_there(self):
        # Former R31 / OAuthFlowLogicTest: parsed, not searched (Python: Location must START with it).
        for plan_id, location in (("oa-2", "/error?rejected_redirect_uri=" + self.TAMPERED),
                                  ("oa-3", "https://idp.invalid/error?uri=" + self.TAMPERED),
                                  ("oa-4", "/error?reason=invalid_redirect"), ("oa-5", None)):
            body = self._oauth(plan_id, location=location)
            self.assertEqual((body["status"], body["confidence"]), ("rejected", 0.2), plan_id)
        # A Location carrying it without a redirect status is not one either (Python: 301/2/3/7/8 only).
        self.assertEqual(self._oauth("oa-6", status=200, location=self.TAMPERED)["status"], "rejected")

    def test_missing_state_is_judged_by_python_on_authorization_requests_only(self):
        # FLIP: Java posted supported 0.55 for a missing state whenever a redirect parameter
        # was present; Python flags it only on an authorization request (response_type +
        # client_id) and calls it an issue (0.75), as it does a short state or missing PKCE.
        no_state = self.AUTHZ.replace("&state=abcdefgh1234", "")
        body = self._oauth("oa-7", status=400, url=no_state)
        self.assertEqual((body["status"], body["confidence"]), ("supported", 0.75))
        self.assertIn("State Parameter", body["summary"])
        self.assertEqual(self._oauth("oa-8", status=400, url="https://app.invalid/login?redirect_uri=x")["status"],
                         "rejected")
        self.assertEqual(self._oauth("oa-9", status=400, url=self.AUTHZ.replace("&code_challenge=c", ""))["status"],
                         "supported")

    def test_unanswered_probe_or_nothing_applicable(self):
        self.assertEqual(self._oauth("oa-10", status=-1)["status"], "inconclusive")
        # An issue found passively still stands when the probe got no answer.
        no_state = self.AUTHZ.replace("&state=abcdefgh1234", "")
        self.assertEqual(self._oauth("oa-11", status=-1, url=no_state)["status"], "supported")
        # Java: invalid without a redirect parameter; Python: invalid only when no check applies.
        nothing = {"redirect_parameter": None, "injected_redirect_uri": None, "probe_sent": False}
        self.assertEqual(self._oauth("oa-12", status=-1, url="https://app.invalid/page", **nothing)["status"],
                         "invalid")
        self.assertEqual(self._oauth("oa-13", status=-1, **nothing)["status"], "rejected")


class SmugglingArmTests(ArmRouteBase):
    """http_request_smuggling_detection (evidence-only): http_request_smuggling_validator's
    anomaly rule. POLARITY FLIP against Java (Python's rule wins)."""
    CAP = "http_request_smuggling_detection"

    def _smuggle(self, plan_id, status, body="ok", original=200, **extra):
        return self._run(plan_id, self.CAP, "HTTP Request Smuggling", smuggling={
            "original_status": original, "response_received": status >= 0, "status_code": status,
            "body": body, **extra})

    def test_an_unexpected_answer_is_a_candidate_never_confirmed(self):
        # FLIP: Java rejected a clean 400/501 at 0.7 ("good hygiene"); Python: a status other
        # than the captured one is an anomaly -> a candidate, supported 0.4.
        body = self._smuggle("hrs-1", 400, "Bad Request")
        self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("supported", False, 0.4))
        self.assertIn("CANDIDATE (not confirmed)", body["summary"])
        self.assertEqual(_runs("hrs-1"), [("supported", 0)])
        self.assertEqual(self._smuggle("hrs-2", 500, "")["status"], "supported")
        self.assertEqual(self._smuggle("hrs-3", 200, "Unhandled exception")["status"], "supported")

    def test_a_clean_answer_is_rejected(self):
        # FLIP: Java called silent acceptance supported 0.45; Python: same status, clean
        # body -> no anomaly, rejected 0.1.
        body = self._smuggle("hrs-4", 200, "welcome")
        self.assertEqual((body["status"], body["confidence"]), ("rejected", 0.1))

    def test_no_response_is_no_negative(self):
        # Java: a transport error was supported 0.5; Python: a send failure is inconclusive.
        body = self._smuggle("hrs-5", -1, "", error="TimeoutException: read timed out")
        self.assertEqual(body["status"], "inconclusive")
        self.assertIn("TimeoutException", body["summary"])


class SqlInjectionArmTests(ArmRouteBase):
    """sql_injection_validation (CONFIRM-CAPABLE): sqlmap's dependency-free boolean
    confirmer. Confirmed only when Python's rule confirms."""
    CAP = "sql_injection_validation"
    MARKER = "zq0badc0de"
    MANY, NONE = "<ul>" + "<li>item</li>" * 20 + "</ul>", "<ul></ul>"

    def _sqli(self, plan_id, a, b, b2=None, a2=None, captured="item 7", **extra):
        t, f = f"{self.MARKER}' OR '1'='1' -- ", f"{self.MARKER}' OR '1'='2' -- "
        b2, a2 = b2 or b, a2 or a

        def probe(payload, answer):
            status, body = answer
            return {"payload": payload, "status_code": status, "length": len(body.encode()), "body": body}
        obs = {"parameter": "id", "marker": self.MARKER, "captured_response_body": captured,
               "probes": [probe(t, a), probe(f, b), probe(f, b2), probe(t, a2)], **extra}
        return self._run(plan_id, self.CAP, "SQL Injection", sql_injection=obs)

    def test_a_reproduced_boolean_differential_is_confirmed(self):
        # Former SqlInjectionLogicTest boolean positive (Java: confirmed 0.82 on one pair).
        body = self._sqli("sq-1", (200, self.MANY), (200, self.NONE))
        self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("confirmed", True, 0.85))
        self.assertEqual(_runs("sq-1"), [("confirmed", 1)])
        self.assertEqual(self._sqli("sq-2", (200, "welcome"), (401, "no"))["status"], "confirmed")

    def test_an_unreproduced_differential_is_not_confirmed(self):
        # BM-2 (Python's rule; Java confirmed on the first pair): the reversed repeat must
        # answer as the first pair did and still differ.
        body = self._sqli("sq-3", (200, self.MANY), (200, self.NONE), b2=(200, self.MANY))
        self.assertEqual((body["status"], body["confirmed"]), ("rejected", False))
        self.assertIn("unstable endpoint", body["evidence"])
        # Both answers carrying a DB error is no differential.
        err = "You have an error in your SQL syntax near"
        self.assertNotEqual(self._sqli("sq-4", (500, err), (200, err + " x" * 40))["status"], "confirmed")

    def test_a_database_error_alone_is_a_candidate(self):
        # FLIP: Java confirmed 0.9 on a quote probe's DB error; Python: an error without a
        # truth-value differential is a candidate, inconclusive 0.3 -- unless the captured
        # response already carried one (then nothing changed: rejected).
        err = "Warning: you have an error in your SQL syntax"
        body = self._sqli("sq-5", (200, err), (200, err))
        self.assertEqual((body["status"], body["confirmed"], body["confidence"]), ("inconclusive", False, 0.3))
        self.assertIn("SQL injection candidate", body["summary"])
        body = self._sqli("sq-6", (200, err + "!"), (200, "Unclosed quotation mark after the character string"))
        self.assertEqual((body["status"], body["confidence"]), ("inconclusive", 0.3))
        self.assertEqual(self._sqli("sq-7", (200, err + "!"), (200, "unclosed quotation mark after the string"),
                                    captured="sqlstate[42000]")["status"], "rejected")

    def test_no_signal_is_rejected(self):
        body = self._sqli("sq-8", (200, "item 7"), (200, "item 7"))
        self.assertEqual((body["status"], body["confidence"]), ("rejected", 0.1))
        # Java's > 32-char rule; Python's: > 20 bytes AND > 5% relative.
        self.assertEqual(self._sqli("sq-9", (200, "x" * 1000), (200, "x" * 1030))["status"], "rejected")

    def test_unanswered_or_wrong_probes(self):
        self.assertEqual(self._sqli("sq-10", (-1, ""), (200, "x"))["status"], "inconclusive")
        self.assertEqual(self._sqli("sq-11", (200, self.MANY), (200, self.NONE), a2=(-1, ""))["status"],
                         "inconclusive")
        self.assertEqual(self._sqli("sq-12", (200, "x"), (200, "x"), parameter=None, probes=[])["status"], "invalid")
        # A probe that is not Python's marker-led pair is not judged (no confirmation by shape).
        self.assertEqual(self._sqli("sq-13", (200, self.MANY), (200, self.NONE), marker="other")["status"],
                         "invalid")


class NoRedirectShapedParameterTests(ArmRouteBase):
    """The open-redirect and header-injection arms' "no URL/redirect-shaped parameter"
    verdict, which Java used to post through /validation-results: now judged here."""

    def test_no_parameter_is_not_applicable(self):
        body = self._run("nrp-1", "open_redirect_validation", "Open Redirect", open_redirect={"parameter": ""})
        self.assertEqual((body["status"], body["confirmed"]), ("invalid", False))
        self.assertIn("redirect-shaped parameter", body["summary"])
        body = self._run("nrp-2", "header_injection_validation", "Header Injection", header_injection={})
        self.assertEqual(body["status"], "invalid")
        self.assertEqual(_runs("nrp-2"), [("invalid", 0)])

    def test_a_probed_parameter_is_still_judged(self):
        # Control: with a parameter and no response the judges are unchanged (inconclusive).
        body = self._run("nrp-3", "open_redirect_validation", "Open Redirect", open_redirect={
            "parameter": "next", "injected_url": "https://harness-redirect-probe.example/proof"})
        self.assertEqual(body["status"], "inconclusive")
        body = self._run("nrp-4", "header_injection_validation", "Header Injection", header_injection={
            "parameter": "next", "marker_header": "X-Harness-Crlf-Test", "marker_value": "injected-12345"})
        self.assertEqual(body["status"], "inconclusive")


class NoParameterTests(ArmRouteBase):
    """The nosql, ssti and command-injection arms' "no parameter" verdict, which Java
    used to post through /validation-results: now judged here (invalid, as before; the
    Python legs skip with "no parameter")."""

    def test_no_parameter_is_not_applicable(self):
        for plan_id, capability, label, obs in (
                ("np-1", "nosql_validation", "NoSQL Injection", {"nosql": {"parameter": ""}}),
                ("np-2", "ssti_validation", "SSTI", {"ssti": {"probes": []}}),
                ("np-3", "command_injection_validation", "Command Injection",
                 {"command_injection": {"parameter": "", "short_seconds": 0, "long_seconds": 0}})):
            body = self._run(plan_id, capability, label, **obs)
            self.assertEqual((body["status"], body["confirmed"]), ("invalid", False), capability)
            self.assertIn("Not applicable", body["summary"], capability)

    def test_a_probed_parameter_is_still_judged(self):
        # Control: with a parameter and no response the judges are unchanged (inconclusive).
        body = self._run("np-4", "nosql_validation", "NoSQL Injection", nosql={
            "parameter": "user", "payload": '{"$ne":null}', "baseline_status": 401})
        self.assertEqual(body["status"], "inconclusive")
        body = self._run("np-5", "command_injection_validation", "Command Injection", command_injection={
            "parameter": "q", "short_seconds": 2, "long_seconds": 5, "baseline_ms": 100,
            "probes": [{"template": "; sleep {N} ;", "short_ms": 9000, "long_ms": 9000}]})
        self.assertEqual(body["status"], "inconclusive")


class WorkflowReplayArmTests(ArmRouteBase):
    """workflow_replay_compare (evidence-only): client_trust_validator's quantity-tamper
    rule. FLIP: Java's WorkflowReplayLogic confirmed an accepted negative value when
    non-numeric junk was refused; a 2xx alone now never confirms."""

    CAP = "workflow_replay_compare"

    def _wr(self, plan_id, **obs):
        return self._run(plan_id, self.CAP, "Business Logic", workflow_replay={
            "parameter": "quantity", "original_value": "3", "tampered_value": "-300", **obs})

    def test_a_negative_computed_amount_is_supported_never_confirmed(self):
        body = self._wr("wr-1", control_status=200, tamper_status=200, tamper_body='{"data": {"total": -900}}')
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertIn("negative amount", body["summary"])
        self.assertEqual(_runs("wr-1"), [("supported", 0)])

    def test_an_accepted_tamper_alone_is_no_verdict(self):
        # FLIP pinned: Java confirmed this shape (0.85); Python's rule needs the effect shown.
        body = self._wr("wr-2", control_status=200, tamper_status=200, tamper_body="<html>ok</html>")
        self.assertEqual(body["status"], "inconclusive")
        body = self._wr("wr-3", control_status=200, tamper_status=201, tamper_body='{"quantity": -300}')
        self.assertEqual((body["status"], body["confirmed"]), ("supported", False))
        self.assertIn("LEAD", body["summary"])

    def test_a_refused_tamper_after_an_accepted_control_is_rejected(self):
        self.assertEqual(self._wr("wr-4", control_status=200, tamper_status=400)["status"], "rejected")

    def test_a_refused_or_unanswered_control_or_tamper_is_not_a_negative(self):
        self.assertEqual(self._wr("wr-5", control_status=403, tamper_status=400)["status"], "inconclusive")
        self.assertEqual(self._wr("wr-6", control_status=-1, tamper_status=400)["status"], "inconclusive")
        self.assertEqual(self._wr("wr-7", control_status=200, tamper_status=-1)["status"], "inconclusive")

    def test_no_parameter_and_a_non_tamper(self):
        body = self._run("wr-8", self.CAP, "Business Logic", workflow_replay={})
        self.assertEqual(body["status"], "inconclusive")
        body = self._wr("wr-9", tampered_value="30000", control_status=200, tamper_status=200)
        self.assertEqual(body["status"], "invalid")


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
