"""Owner answers 2026-12-02: structured impact facts (q42) and boolean-blind
SQL injection kept High (q38).

q42: a leg records what its verdict proved as `ValidationResult.impact_facts`; the proof
carries it into the store row (`proof_impact_facts`), and calibration reads it before
the result wording. The table test pins that, for every existing calibration fixture of
a leg that records structured facts, the wording-derived facts equal the structured
facts, so the calibrated output is unchanged.

q38: a proven boolean differential (the leg's own true/false probe, its false predicate
the held control) is an impact fact, so a boolean-blind SQL injection stays High; a
confirmation without that fact is Medium as before.
"""
import asyncio
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from harness import cvss_profiles, evidence, severity_calibration, store
from harness.testing_fixtures.payload_answers import by_payload
from harness.models import Finding, HttpExchange
from harness.validators.base import ValidationResult, proof_artifact_kwargs
from harness.validators.sqlmap import SqlmapValidator
from harness.testing_fixtures.fake_run import enclosed_case

_HERE = Path(__file__).resolve().parent / "validators"
_RunCase = enclosed_case(["x.test"])


def _row(cls, observed, validator, *, principal="alice", impact=None, severity="high"):
    row = {"url": "https://shop.example.com/api/items?q=1", "method": "GET",
           "vulnerability_class": cls, "severity": severity, "confirmed": True,
           "validator": validator, "principal_id": principal,
           "proof_observed_result": observed}
    if impact is not None:
        row["proof_impact_facts"] = impact
    return row


def _qli(count):
    tail = (f" {count} of the added records are declared to another owner (authz.owners): "
            f"r1, r2." if count else "")
    return ("Query language injection (CWE-943, jsonpath family) in the query input 'status' "
            "of GET /api/items: the always-true value 'x' returned 14 records, 12 of them absent "
            "from the 2-record baseline for 'active', twice; the paired always-false value 'y' "
            "returned 0; the syntax-inert twin 'z' did not broaden." + tail)


def _probe(test, a_status, b_status):
    """The leg's own boolean probe on ?id= (through `test`'s run): the true predicate
    answers a_status, the false one b_status."""
    validator = test.leg(SqlmapValidator(binary="sqlmap"))
    exchange = HttpExchange(url="https://x.test/api/products?id=1", method="GET")
    resp_a = httpx.Response(a_status, request=httpx.Request("GET", exchange.url))
    resp_b = httpx.Response(b_status, request=httpx.Request("GET", exchange.url))
    with patch("httpx.AsyncClient.request", new_callable=AsyncMock,
               side_effect=by_payload(resp_a, resp_b)):
        return asyncio.run(validator._boolean_probe_fallback(
            Finding(vulnerability_class="sqli", confidence=0.5, summary="s", evidence="e",
                    suggested_test="t", basis="derived"), exchange))


# (class, the leg's own result wording, leg, the structured facts the leg records)
FIXTURES = (
    ("sqli", "id: a fresh marker in UNION column 2 of 3 came back as a column value on two "
             "sends; the echo control and the baseline did not return it",
     "sqlmap", {"data_read": True}),
    ("sqli", "Boolean-differential probe confirmed SQL injection via the q parameter: flipping "
             "the injected predicate's truth value changed the response.",
     "sqlmap", {"boolean_differential": True}),
    ("command_injection", "OS command injection confirmed: the query parameter 'host' executed "
                          "a shell command.", "command_injection", {"code_execution": True}),
    ("command_injection", "OS command injection confirmed: a shell payload placed in the query "
                          "parameter 'host' executed on the server.",
     "command_injection", {"code_execution": True}),
    ("deserialization", "Insecure deserialization RCE confirmed: a pickle placed in the cookie "
                        "value 'session' was deserialised and executed on the server.",
     "deserialization_oob", {"code_execution": True}),
    ("ssti", "SSTI confirmed: a template expression in the query parameter 'name' was "
             "evaluated server-side.", "ssti", {"code_execution": True}),
    ("ssti", "Stored SSTI confirmed: the body_form parameter 'bio' was evaluated on a separate "
             "rendered page.", "ssti", {"code_execution": True}),
    ("code_eval", "Server-side code evaluation in the query parameter 'q' of GET /x: a PHP expression inside a "
                  "single-quoted string is evaluated.", "code_eval", {"code_execution": True}),
    ("path_traversal", "Path traversal confirmed: the query parameter 'file' read an arbitrary "
                       "file outside the intended directory.",
     "path_traversal", {"data_read": True}),
    ("xxe", "XXE confirmed (in-band): the XML parser resolved a SYSTEM entity and read a local "
            "file, whose contents were reflected in the response.", "xxe", {"data_read": True}),
    ("query_language_injection", _qli(12), "query_injection", {"records": 12}),
    ("query_language_injection", _qli(3), "query_injection", {"records": 3}),
    ("query_language_injection", _qli(0), "query_injection", {"records": 0}),
    ("ldap_injection", _qli(0).replace("Query language injection (CWE-943, jsonpath",
                                       "Ldap injection (CWE-90, ldap"),
     "query_injection", {"boolean_differential": True}),
    ("xpath_injection", _qli(0).replace("Query language injection (CWE-943, jsonpath",
                                        "Xpath injection (CWE-643, xpath"),
     "query_injection", {"boolean_differential": True}),
    ("info_disclosure", "Credential-secret exposure confirmed: GET https://shop.example.com/api/me "
                        "as alice returns 2 unmasked credential field(s)",
     "api_security_validator", {"field_classes": ["credential"]}),
    ("info_disclosure", "Excessive data exposure via an expansion parameter: GET /api/projects/5 "
                        "with expand=* returns 1 unmasked credential field(s) the unexpanded read "
                        "does not (password)", "authz_reads", {"field_classes": ["credential"]}),
)


class StructuredEqualsWordingTableTests(unittest.TestCase):
    """q42: for every existing fixture, wording-derived facts equal structured facts, and
    the calibrated output is the same either way."""

    def test_each_leg_records_impact_facts(self):
        for leg in ("command_injection_validator", "deserialization_oob_validator",
                    "ssti_validator", "path_traversal_validator", "xxe_validator", "sqlmap",
                    "sqlmap_probes", "query_injection_validator", "api_security_validator",
                    "authz_reads_validator", "inband_injection_validator"):
            self.assertIn("impact_facts", (_HERE / f"{leg}.py").read_text(encoding="utf-8"), leg)

    def test_wording_facts_equal_structured_facts(self):
        for cls, observed, leg, impact in FIXTURES:
            for principal in ("anonymous", "alice"):
                with self.subTest(leg=leg, observed=observed[:50], principal=principal):
                    wording = _row(cls, observed, leg, principal=principal)
                    both = _row(cls, observed, leg, principal=principal, impact=impact)
                    alone = _row(cls, "", leg, principal=principal, impact=impact)
                    from_words = cvss_profiles.proof_facts(wording)
                    self.assertEqual(cvss_profiles.proof_facts(both), from_words)
                    self.assertEqual(
                        set(cvss_profiles.proof_facts(alone)),
                        set(from_words) & cvss_profiles.STRUCTURED_FACTS)
                    self.assertEqual(set(cvss_profiles.structured_facts(
                        impact, validator=leg, cls=cls)),
                        set(from_words) & cvss_profiles.STRUCTURED_FACTS)
                    self.assertEqual(severity_calibration.calibrate(both, confirmed=True),
                                     severity_calibration.calibrate(wording, confirmed=True))

    def test_a_crossing_label_still_comes_from_the_wording(self):
        idor = ("IDOR confirmed: changing the path id 'id' returned another account's protected "
                "object to this session")
        row = _row("idor", idor, "idor_read", impact={})
        self.assertEqual(cvss_profiles.proof_facts(row), ("object_read_crossing",))


class StructuredFirstTests(unittest.TestCase):
    """Calibration reads impact_facts first; with none it falls back to the wording."""

    _UNION = FIXTURES[0][1]

    def test_structured_facts_override_the_wording(self):
        empty = _row("sqli", self._UNION, "sqlmap", impact={})
        self.assertNotIn("sql_query_output", cvss_profiles.proof_facts(empty))
        self.assertEqual(severity_calibration.calibrate(empty, confirmed=True)["to"], "medium")
        blind = _row("sqli", self._UNION, "sqlmap", impact={"boolean_differential": True})
        self.assertEqual(cvss_profiles.proof_facts(blind), ("sql_boolean_differential",))
        many = _row("idor", "", "idor_read", impact={"records": 25})
        self.assertEqual(cvss_profiles.derive(many, confirmed=True).vector.C, "H")
        leak = _row("open_redirect", "Open redirect confirmed: the query parameter 'next' "
                    "controls the Location header", "open_redirect", severity="medium",
                    impact={"token_leak": True})
        self.assertEqual(severity_calibration.calibrate(leak, confirmed=True)["to"], "medium")

    def test_control_no_structured_facts_reads_the_wording(self):
        for impact in (None, "not a dict", ["data_read"]):
            row = _row("sqli", self._UNION, "sqlmap")
            if impact is not None:
                row["proof_impact_facts"] = impact
            self.assertIn("sql_query_output", cvss_profiles.proof_facts(row))
            self.assertEqual(severity_calibration.calibrate(row, confirmed=True)["to"], "high")

    def test_records_below_ten_and_bool_counts_raise_nothing(self):
        for records in (9, True, "12"):
            row = _row("idor", "", "idor_read", impact={"records": records})
            self.assertEqual(cvss_profiles.proof_facts(row), (), records)


class BooleanBlindSqliTests(_RunCase, unittest.TestCase):
    """q38: the leg's own boolean probe, its false predicate the held control."""

    def test_boolean_probe_records_the_differential(self):
        result = _probe(self, 200, 500)
        self.assertEqual(result.status, "confirmed")
        self.assertEqual(result.impact_facts, {"boolean_differential": True})
        self.assertEqual(proof_artifact_kwargs(result)["impact_facts"],
                         {"boolean_differential": True})
        # control: no differential, no confirmation and no fact.
        held = _probe(self, 200, 200)
        self.assertEqual(held.status, "not_confirmed")
        self.assertIsNone(held.impact_facts)

    def test_inband_sql_differential_is_high_by_its_structured_fact(self):
        # The in-band leg's wording names no FACTS phrase: the structured fact decides.
        observed = ("SQL injection in the query parameter 'q' of GET https://x.test/s?q=lamp: "
                    "the AND conditions ...")
        with_fact = _row("sqli", observed, "inband_injection",
                         impact={"boolean_differential": True})
        self.assertEqual(severity_calibration.calibrate(with_fact, confirmed=True)["to"], "high")
        # control: the same confirmation without the fact stays Medium.
        self.assertEqual(severity_calibration.calibrate(
            _row("sqli", observed, "inband_injection"), confirmed=True)["to"], "medium")

    def test_sqlmap_reproduced_boolean_point_carries_the_fact(self):
        validator = self.leg(SqlmapValidator(binary="sqlmap"))
        exchange = HttpExchange(url="https://x.test/api/products?id=1", method="GET")
        repro = ValidationResult("sqlmap", "confirmed", "sqli",
                                 summary="Boolean-differential probe confirmed SQL injection",
                                 impact_facts={"boolean_differential": True})
        output = ("sqlmap identified the following injection point(s) with a total of 46 "
                  "HTTP(s) requests:\n---\nParameter: id (GET)\n    Type: boolean-based blind\n"
                  "    Title: AND boolean-based blind - WHERE or HAVING clause\n    Payload: id=1 AND 1234=1234\n\n---\n")
        finding = Finding(vulnerability_class="sqli", confidence=0.5, summary="s", evidence="e",
                          suggested_test="t", basis="derived")
        with patch.object(SqlmapValidator, "_boolean_probe_fallback", AsyncMock(return_value=repro)):
            result = asyncio.run(validator._sqlmap_confirmation(finding, exchange, output, ["sqlmap"]))
        self.assertEqual(result.status, "confirmed")
        self.assertIn("the harness reproduced a true/false differential", result.summary)
        self.assertEqual(result.impact_facts, {"boolean_differential": True})
        # control: a reproduction that is not confirmed leaves a tool-reported result.
        refuted = ValidationResult("sqlmap", "not_confirmed", "sqli")
        with patch.object(SqlmapValidator, "_boolean_probe_fallback",
                          AsyncMock(return_value=refuted)):
            result = asyncio.run(validator._sqlmap_confirmation(finding, exchange, output, ["sqlmap"]))
        self.assertEqual(result.evidence_source, "tool_reported")
        self.assertIsNone(result.impact_facts)


class StoredProofCallerTests(_RunCase, unittest.TestCase):
    """Leg result -> ProofRecord -> store -> findings row -> calibration."""

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="impact_facts_")
        self._orig = store._DB_PATH
        store._DB_PATH = Path(self._tmp) / "state.db"

    def tearDown(self):
        store._DB_PATH = self._orig
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _store(self, result, url, **finding):
        case = evidence.TestCaseRef(run_id="run-o6", request_template_id=url, check_id="sqli",
                                    principal_id="alice")
        record = evidence.ProofRecord.from_validation_result(
            case=case, validator=result.validator, status=result.status,
            confirmed=result.confirmed, observed_result=result.summary,
            **proof_artifact_kwargs(result))
        ok, why = store.persist_proof_record(record)
        self.assertTrue(ok, why)
        exchange = HttpExchange(url=url, method="GET", request_headers={}, request_body="",
                                response_status=200, response_headers={}, response_body="")
        store.persist_findings(exchange, "sqli", [Finding(
            vulnerability_class="sqli", confidence=0.9, summary="Critical: database dumped",
            evidence="e", suggested_test="t", basis="derived", severity="critical",
            confirmed=True, case_id=case.case_id, proof_id=record.proof_id, **finding)])
        return next(r for r in store.all_host_findings(url) if r["proof_id"] == record.proof_id)

    def test_boolean_blind_with_a_held_control_calibrates_high(self):
        result = _probe(self, 200, 500)
        row = self._store(result, "https://blind.example.com/api/products?id=1")
        self.assertEqual(row["proof_impact_facts"], {"boolean_differential": True})
        calibrated = severity_calibration.calibrate(row, confirmed=True)
        self.assertEqual(calibrated["to"], "high")
        self.assertIn("C:H", calibrated["vector"])
        self.assertEqual(severity_calibration.job_summary(
            [row], {"reporting": {"cvss": True, "severity_calibration": True}}
        )["findings"][0]["calibration"]["to"], "high")

    def test_a_row_keeps_its_impact_facts_and_its_severity_before_a_downgrade(self):
        url = "https://both.example.com/api/products?id=1"
        row = self._store(_probe(self, 200, 500), url, original_severity="info")
        self.assertEqual((row["proof_impact_facts"], row["original_severity"]),
                         ({"boolean_differential": True}, "info"))
        self.assertEqual(severity_calibration.calibrate(row, confirmed=True)["to"], "high")

    def test_control_without_the_differential_fact_is_medium(self):
        result = _probe(self, 200, 500)
        result.impact_facts = None
        result.summary = ("sqlmap reported injection at query:id (error-based); the harness "
                          "reproduced a DB error for a breaking value that a balanced control "
                          "did not produce")
        row = self._store(result, "https://error.example.com/api/products?id=1")
        self.assertNotIn("proof_impact_facts", row)
        self.assertEqual(severity_calibration.calibrate(row, confirmed=True)["to"], "medium")

    def test_proof_record_round_trips_its_impact_facts(self):
        case = evidence.TestCaseRef(run_id="r", request_template_id="t", check_id="c")
        record = evidence.ProofRecord.from_validation_result(
            case=case, validator="v", status="confirmed", confirmed=True,
            impact_facts={"records": 12})
        self.assertEqual(record.to_dict()["impact_facts"], {"records": 12})
        self.assertEqual(evidence.ProofRecord.from_dict(record.to_dict()).impact_facts,
                         {"records": 12})
        hash(record)   # the dict field is left out of the frozen record's hash
        bare = evidence.ProofRecord.from_validation_result(
            case=case, validator="v", status="confirmed", confirmed=True)
        self.assertNotIn("impact_facts", bare.to_dict())


if __name__ == "__main__":
    unittest.main()
