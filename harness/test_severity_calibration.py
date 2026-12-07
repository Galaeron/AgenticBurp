"""cvss-calibration-20261130: CVSS metrics from harness facts, severity calibration, and
where both appear (issue export, Markdown report, SARIF, job result).

Every positive has a negative control: a model's severity, summary, evidence or
confidence changes no metric; a candidate is not calibrated; reporting.cvss off leaves no
CVSS field; the in-run severity and the allocator's inputs are unchanged.
"""
import copy
import shutil
import tempfile
import unittest
from pathlib import Path

from harness import (categories, cvss_profiles, cwe_ids, evidence, report_generator,
                     risk_allocator, sarif_adapter, severity_calibration, store)
from harness.models import AGENT_AUTHORITY_FIELDS, Finding, HttpExchange, sanitize_agent_finding

_IDOR_READ = ("IDOR confirmed: changing the path id 'id' returned another account's "
              "protected object to this session")
_SQL_UNION = ("id: a fresh marker in UNION column 2 of 3 came back as a column value on two "
              "sends; the echo control and the baseline did not return it")
_SQL_BOOL = ("Boolean-differential probe confirmed SQL injection via the q parameter: "
             "flipping the injected predicate's truth value changed the response.")
_REDIRECT = "Open redirect confirmed: the query parameter 'next' controls the Location header"
_NEW_CLASSES = ("query_language_injection", "ldap_injection", "xpath_injection",
                "account_identity_confusion")
ON = severity_calibration.Options(cvss=True, calibrate=True)


def _row(cls, *, observed="", validator="", principal="", severity="high", confirmed=True,
         url="https://shop.example.com/api/items/7", method="GET", **extra):
    return {"url": url, "method": method, "vulnerability_class": cls, "severity": severity,
            "confidence": 0.9, "summary": "s", "evidence": "e", "confirmed": confirmed,
            "finding_id": f"f-{cls}-{principal}-{url}", "validator": validator,
            "principal_id": principal, "proof_observed_result": observed, **extra}


class CoverageTests(unittest.TestCase):
    def test_every_class_is_profiled_or_explicitly_unmapped(self):
        classes = (set(categories.CANONICAL_CATEGORIES) | set(categories.GROUPING_CLASSES)
                   | set(cwe_ids.CWE_BY_CLASS) | set(cwe_ids.UNMAPPED) | set(_NEW_CLASSES))
        missing = sorted(c for c in classes
                         if c not in cvss_profiles.PROFILES and c not in cvss_profiles.UNMAPPED)
        self.assertEqual(missing, [])
        for cls in _NEW_CLASSES:
            self.assertIn(cls, cvss_profiles.PROFILES)

    def test_base_triad_never_exceeds_the_class_default(self):
        rank = {"N": 0, "L": 1, "H": 2}
        for cls, p in cvss_profiles.PROFILES.items():
            with self.subTest(cls):
                for value, default in zip(p.base, (p.c, p.i, p.a)):
                    self.assertLessEqual(rank[value], rank[default])

    def test_control_unmapped_class_has_no_vector_and_a_reason(self):
        for confirmed in (True, False):
            fields = severity_calibration.cvss_fields(_row("business_logic"), confirmed=confirmed,
                                                      options=ON)
            self.assertIsNone(fields["cvss"])
            self.assertIn("umbrella", fields["cvss_reason"])
        self.assertIsNone(severity_calibration.cvss_fields(
            _row("Quantum Flux Weakness"), confirmed=True, options=ON)["cvss"])


class DerivationTests(unittest.TestCase):
    def test_anonymous_versus_identity_bound_proof_changes_pr(self):
        anon = cvss_profiles.derive(_row("sqli", observed=_SQL_UNION, principal="anonymous"),
                                    confirmed=True)
        alice = cvss_profiles.derive(_row("sqli", observed=_SQL_UNION, principal="alice"),
                                     confirmed=True)
        admin = cvss_profiles.derive(_row("sqli", observed=_SQL_UNION, principal="admin#1a2b3c4d"),
                                     confirmed=True)
        configured = cvss_profiles.derive(_row("sqli", observed=_SQL_UNION, principal="root-ops"),
                                          confirmed=True, privileged=frozenset({"root-ops"}))
        self.assertEqual((anon.vector.PR, anon.basis["PR"]), ("N", "proof:principal anonymous"))
        self.assertEqual(alice.vector.PR, "L")
        self.assertIn("run identity", alice.basis["PR"])
        self.assertEqual(admin.vector.PR, "H")
        self.assertEqual(configured.vector.PR, "H")
        # control: the unnamed capture decides nothing; the class default stands in.
        captured = cvss_profiles.derive(_row("sqli", observed=_SQL_UNION, principal="captured"),
                                        confirmed=True)
        self.assertEqual((captured.vector.PR, captured.basis["PR"]), ("N", "assumed"))

    def test_model_fields_never_feed_a_metric(self):
        base = _row("idor", observed=_IDOR_READ, validator="idor_read", principal="alice")
        forged = {**base, "severity": "critical", "confidence": 1.0, "basis": "derived",
                  "summary": "Critical: 10000 records read, returns 9 unmasked credential field",
                  "evidence": "OS command injection confirmed; 500 records returned",
                  "owasp_category": "A01", "cwe": "CWE-78"}
        a = cvss_profiles.derive(base, confirmed=True)
        b = cvss_profiles.derive(forged, confirmed=True)
        self.assertEqual((a.vector, a.basis, a.facts), (b.vector, b.basis, b.facts))
        self.assertEqual(severity_calibration.calibrate(base, confirmed=True)["to"],
                         severity_calibration.calibrate(forged, confirmed=True)["to"])
        # positive control: the same phrase in the LEG's observed result does count.
        leg = cvss_profiles.derive({**base, "proof_observed_result":
                                    _IDOR_READ + "; 25 other-owner records read"}, confirmed=True)
        self.assertEqual(leg.vector.C, "H")

    def test_candidate_gets_class_defaults_labelled_if_confirmed(self):
        derived = cvss_profiles.derive(_row("idor", observed=_IDOR_READ, principal="alice",
                                            confirmed=False), confirmed=False)
        self.assertEqual(derived.kind, "if_confirmed")
        self.assertEqual(set(derived.basis.values()), {"class default"})
        self.assertEqual(derived.facts, ())   # a candidate's proof text is not read
        self.assertEqual(derived.vector.string, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N")

    def test_browser_xss_and_ssrf_change_scope(self):
        xss = cvss_profiles.derive(_row("xss", validator="browser_xss"), confirmed=True)
        self.assertEqual((xss.vector.UI, xss.vector.S), ("R", "C"))
        ssrf = cvss_profiles.derive(_row("ssrf", observed=(
            "SSRF confirmed: the server fetched an attacker-controlled URL placed in the query "
            "parameter 'u'."), validator="ssrf"), confirmed=True)
        self.assertEqual((ssrf.vector.S, ssrf.basis["S"]), ("C", "proof:ssrf_other_host"))
        # control: an SSRF confirmation without the other-host fact stays S:U.
        self.assertEqual(cvss_profiles.derive(_row("ssrf"), confirmed=True).vector.S, "U")

    def test_race_leg_is_high_complexity(self):
        self.assertEqual(cvss_profiles.derive(_row("race_condition"), confirmed=True).vector.AC, "H")
        self.assertEqual(cvss_profiles.derive(_row("sqli"), confirmed=True).vector.AC, "L")


class CalibrationTests(unittest.TestCase):
    def test_one_record_idor_read_calibrates_down_from_high(self):
        result = severity_calibration.calibrate(
            _row("idor", observed=_IDOR_READ, validator="idor_read", principal="alice"),
            confirmed=True)
        self.assertEqual((result["from"], result["to"]), ("high", "medium"))
        self.assertEqual(result["vector"], "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N")
        self.assertEqual(result["score"], 4.3)
        self.assertIn("one other-owner record read", result["reasons"])
        self.assertTrue(severity_calibration.calibration_line(result).startswith(
            "High → Medium: one other-owner record read"))

    def test_injection_with_recorded_data_access_keeps_high(self):
        result = severity_calibration.calibrate(
            _row("sqli", observed=_SQL_UNION, validator="sqlmap", principal="alice"),
            confirmed=True)
        self.assertEqual((result["from"], result["to"]), ("high", "high"))
        # control: a boolean differential only is no data access.
        blind = severity_calibration.calibrate(
            _row("sqli", observed=_SQL_BOOL, validator="sqlmap", principal="alice"),
            confirmed=True)
        self.assertEqual(blind["to"], "medium")

    def test_high_band_without_an_impact_fact_drops_a_level(self):
        # a forge confirmation with no recorded fact proves only its base triad.
        no_fact = severity_calibration.calibrate(_row("jwt", validator="jwt_forge"), confirmed=True)
        self.assertEqual(no_fact["to"], "medium")
        forged = severity_calibration.calibrate(_row("jwt", validator="jwt_forge", observed=(
            "JWT signature not verified: a forged token (alg:none) was accepted")), confirmed=True)
        self.assertEqual(forged["to"], "critical")
        # an XXE file read: high band on an impact fact stands.
        xxe = severity_calibration.calibrate(_row("xxe", observed=(
            "XXE confirmed (in-band): the XML parser resolved a SYSTEM entity and read a local "
            "file"), principal="anonymous"), confirmed=True)
        self.assertEqual(xxe["to"], "high")

    def test_every_fixation_confirmation_keeps_the_session_fixation_fact(self):
        # fixation-20261201: the old-id-after-rotation (F1) and adoption (F2, cookie or URL)
        # confirmations keep the `Session fixation confirmed` prefix the fact keys on.
        for observed in (
                "Session fixation confirmed: the pre-login sid survived login and alone reaches "
                "the authenticated /account.",
                "Session fixation confirmed: the login rotated sid, but the old pre-login id was "
                "not invalidated and alone still reaches the authenticated /account.",
                "Session fixation confirmed: the server adopted a client-chosen session id (sid, "
                "in the cookie) at login, and that made-up id alone reaches the authenticated "
                "/my-account.",
                "Session fixation confirmed: the server adopted a client-chosen session id "
                "(jsessionid, in the URL as jsessionid (a path parameter)) at login, and that "
                "made-up id alone reaches the authenticated /my-account."):
            with self.subTest(observed=observed[:60]):
                result = severity_calibration.calibrate(
                    _row("session_fixation", observed=observed, validator="auth_sequence",
                         principal="anonymous"), confirmed=True)
                self.assertEqual(result["to"], "high")
                self.assertIn("C:H/I:H", result["vector"])
        # control: the URL-id lead's candidate wording is not the fact.
        lead = severity_calibration.calibrate(_row(
            "session_fixation", observed="Candidate only, not confirmed: the session id travels "
            "in the URL as jsessionid (a path parameter) (a lead).", validator="auth_sequence",
            principal="anonymous"), confirmed=True)
        self.assertEqual(lead["to"], "medium")

    def test_open_redirect_is_capped(self):
        result = severity_calibration.calibrate(
            _row("open_redirect", observed=_REDIRECT, severity="medium"), confirmed=True)
        self.assertEqual(result["to"], "low")
        self.assertIn("rubric cap: an open redirect with no token leak", result["reasons"])
        # control: a recorded token leak lifts the cap.
        leak = severity_calibration.calibrate(_row("open_redirect", severity="medium", observed=(
            _REDIRECT + "; the session token leaked through the redirect")), confirmed=True)
        self.assertEqual(leak["to"], "medium")

    def test_rubric_caps_for_headers_enumeration_and_victim_secret(self):
        cases = {"missing_headers": "low", "crypto": "low", "csp": "low"}
        for cls, cap in cases.items():
            self.assertEqual(severity_calibration.calibrate(_row(cls), confirmed=True)["to"], cap)
        enum = severity_calibration.calibrate(_row("auth", observed=(
            "Username enumeration confirmed: valid vs invalid account give different responses")),
            confirmed=True)
        self.assertEqual(enum["to"], "low")
        self.assertIn("rubric cap: enumeration only", enum["reasons"])
        session = severity_calibration.calibrate(_row("session_expiry", severity="critical"),
                                                 confirmed=True)
        self.assertNotIn(session["to"], ("high", "critical"))

    def test_candidate_is_not_calibrated(self):
        row = _row("idor", observed=_IDOR_READ, principal="alice", confirmed=False)
        self.assertIsNone(severity_calibration.calibrate(row, confirmed=False))
        [exp] = report_generator.issue_exports([row], severity_options=ON)
        self.assertFalse(exp["confirmed"])
        self.assertNotIn("calibration", exp)
        self.assertEqual(exp["cvss"]["kind"], "if_confirmed")

    def test_downgrade_does_not_delete_and_keeps_the_label(self):
        rows = [_row("idor", observed=_IDOR_READ, principal="alice"),
                _row("open_redirect", observed=_REDIRECT, url="https://shop.example.com/go")]
        plain = report_generator.issue_exports(copy.deepcopy(rows))
        calibrated = report_generator.issue_exports(copy.deepcopy(rows), severity_options=ON)
        self.assertEqual([e["issue_id"] for e in plain], [e["issue_id"] for e in calibrated])
        self.assertEqual([e["severity"] for e in plain], [e["severity"] for e in calibrated])
        self.assertEqual([e["calibrated_severity"] for e in calibrated], ["medium", "low"])


class AuthzReadsFactTests(unittest.TestCase):
    """authz-reads-20261201: each fact's phrase is the authz_reads leg's own wording."""

    def test_facts_match_the_legs_own_result_templates(self):
        src = (Path(__file__).parent / "validators" / "authz_reads_validator.py").read_text(
            encoding="utf-8")
        for phrase in ("Header identity trust confirmed ({HEADER_CWE}): the ",
                       "Header identity trust confirmed ({HEADER_CWE}), authentication bypass ",
                       "by header: with no credential at all",
                       "a made-up id of the same shape also answered as some other account",
                       "IDOR confirmed (hidden owner filter)", "other-owner records returned",
                       "IDOR confirmed (expansion parameter)", "unmasked credential field(s)"):
            self.assertIn(phrase, src)
        facts = cvss_profiles.proof_facts
        swap = ("Header identity trust confirmed (CWE-290): the X-User-Id request header set to "
                "another run identity's account id made GET /api/me answer as that account (bob) "
                "despite this session's own credentials")
        self.assertEqual(facts({"proof_observed_result": swap}), ("header_identity_swap",))
        bypass = ("Header identity trust confirmed (CWE-290), authentication bypass by header: "
                  "with no credential at all, the X-User-Id request header set to ...")
        self.assertEqual(facts({"proof_observed_result": bypass}), ("header_auth_bypass",))
        many = ("IDOR confirmed (hidden owner filter): the query parameter 'userId' set to another "
                "run identity's account id made GET /api/orders list records this principal's own "
                "read does not (12 other-owner records returned)")
        self.assertEqual(set(facts({"proof_observed_result": many})),
                         {"owner_filter_crossing", "records_read"})
        # control: two records stay below records_read's count of 10.
        self.assertEqual(facts({"proof_observed_result": many.replace("12 other", "2 other")}),
                         ("owner_filter_crossing",))
        self.assertEqual(facts({"proof_observed_result": "IDOR confirmed (expansion parameter): "
                                "expand=* made GET /api/projects/5 return ..."}),
                         ("expansion_crossing",))

    def test_header_trust_bypass_calibrates_high_and_a_swap_medium(self):
        bypass = severity_calibration.calibrate(_row(
            "header_identity_trust", validator="authz_reads", principal="alice",
            observed="Header identity trust confirmed (CWE-290), authentication bypass by header: "
                     "with no credential at all ..."), confirmed=True)
        self.assertIn("C:H/I:H", bypass["vector"])
        swap = severity_calibration.calibrate(_row(
            "header_identity_trust", validator="authz_reads", principal="alice",
            observed="Header identity trust confirmed (CWE-290): the X-User-Id request header ..."),
            confirmed=True)
        self.assertEqual(swap["vector"], "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N")


class InRunUnchangedTests(unittest.TestCase):
    def test_in_run_severity_and_allocator_inputs_are_unchanged(self):
        rows = [_row("idor", observed=_IDOR_READ, principal="alice"),
                _row("sqli", observed=_SQL_BOOL, url="https://shop.example.com/s", severity="critical"),
                _row("open_redirect", observed=_REDIRECT, url="https://shop.example.com/go")]
        snapshot = copy.deepcopy(rows)

        def budget(items):
            return risk_allocator.allocate_retry_budget([risk_allocator.RiskScore(
                category=r["vulnerability_class"], url=r["url"], probability=r["confidence"],
                severity=r["severity"]) for r in items])

        before = budget(rows)
        report_generator.issue_exports(rows, severity_options=ON)
        report_generator.generate_markdown_report("shop.example.com", rows, severity_options=ON)
        severity_calibration.job_summary(rows, {"reporting": {"cvss": True,
                                                              "severity_calibration": True}})
        self.assertEqual(rows, snapshot)
        self.assertEqual(budget(rows), before)
        finding = Finding(vulnerability_class="idor", confidence=0.9, summary="s", evidence="e",
                          suggested_test="t", basis="derived", severity="high", confirmed=True)
        report_generator.generate_markdown_report("shop.example.com", [finding.model_dump()],
                                                  severity_options=ON)
        self.assertEqual(finding.severity, "high")
        self.assertIsNone(finding.calibration)

    def test_in_run_modules_never_read_calibration(self):
        root = Path(__file__).resolve().parent
        for name in ("risk_allocator.py", "task_graph.py", "plan_dispatch.py",
                     "resource_governor.py", "leads.py", "confirmation_gate.py", "store.py",
                     "store_findings.py", "issues.py"):
            text = (root / name).read_text(encoding="utf-8")
            for module in ("severity_calibration", "cvss_profiles", "harness.cvss"):
                self.assertNotIn(module, text, f"{name} reads {module}")

    def test_agent_cannot_set_calibration(self):
        self.assertTrue({"calibration", "cvss"} <= AGENT_AUTHORITY_FIELDS)
        clean = sanitize_agent_finding({"vulnerability_class": "idor", "confidence": 0.9,
                                        "summary": "s", "evidence": "e", "suggested_test": "t",
                                        "basis": "derived", "calibration": {"to": "critical"},
                                        "cvss": {"score": 10.0}})
        self.assertNotIn("calibration", clean)
        self.assertNotIn("cvss", clean)


class SarifTests(unittest.TestCase):
    _ROWS = [_row("idor", observed=_IDOR_READ, principal="alice"),
             _row("sqli", confirmed=False, url="https://shop.example.com/s", severity="medium"),
             _row("business_logic", url="https://shop.example.com/flow")]

    def _doc(self, options):
        return sarif_adapter.export_issues_to_sarif(
            report_generator.issue_exports(copy.deepcopy(self._ROWS), severity_options=options))

    def test_security_severity_on_rules_and_results(self):
        doc = self._doc(severity_calibration.Options(cvss=True))
        self.assertEqual(sarif_adapter.validate_sarif_shape(doc), [])
        run = doc["runs"][0]
        rules = {r["id"]: r["properties"] for r in run["tool"]["driver"]["rules"]}
        results = {r["ruleId"]: r for r in run["results"]}
        self.assertEqual(results["idor"]["properties"]["security-severity"], "4.3")   # proof score
        self.assertEqual(results["sqli"]["properties"]["security-severity"], "5.0")   # label map
        self.assertEqual(results["business_logic"]["properties"]["security-severity"], "7.5")
        self.assertIsNone(results["business_logic"]["properties"]["cvss"])
        for rule_id, props in rules.items():
            self.assertEqual(props["security-severity"],
                             results[rule_id]["properties"]["security-severity"])
        self.assertEqual(results["idor"]["level"], "error")   # calibration off: label's level

    def test_level_follows_the_calibrated_label_when_on(self):
        doc = self._doc(ON)
        results = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        self.assertEqual(results["idor"]["level"], "warning")
        self.assertEqual(results["idor"]["properties"]["originalSeverity"], "high")
        self.assertEqual(results["idor"]["properties"]["calibration"]["to"], "medium")

    def test_export_imports_back_unchanged(self):
        off = sarif_adapter.import_sarif_to_findings(self._doc(severity_calibration.Options()))
        cvss_on = sarif_adapter.import_sarif_to_findings(self._doc(
            severity_calibration.Options(cvss=True)))
        self.assertEqual(off, cvss_on)
        calibrated = sarif_adapter.import_sarif_to_findings(self._doc(ON))
        # only the inert imported_level may follow the calibrated label; severity round-trips.
        strip = [{k: v for k, v in f.items() if k != "imported_level"} for f in calibrated]
        self.assertEqual([{k: v for k, v in f.items() if k != "imported_level"} for f in off], strip)
        self.assertEqual([f["severity"] for f in calibrated], ["high", "medium", "high"])

    def test_control_cvss_off_has_no_cvss_fields_at_all(self):
        doc = self._doc(severity_calibration.Options())
        text = str(doc)
        for key in ("security-severity", "'cvss'", "calibration", "CVSS:3.1"):
            self.assertNotIn(key, text)
        self.assertEqual(doc, sarif_adapter.export_issues_to_sarif(
            report_generator.issue_exports(copy.deepcopy(self._ROWS))))


class MarkdownTests(unittest.TestCase):
    _ROWS = [_row("idor", observed=_IDOR_READ, principal="alice"),
             _row("sqli", confirmed=False, url="https://shop.example.com/s")]

    def _report(self, options):
        return report_generator.generate_markdown_report("shop.example.com",
                                                         copy.deepcopy(self._ROWS),
                                                         severity_options=options)

    def test_vector_and_calibrated_line_when_on(self):
        report = self._report(ON)
        self.assertIn("**CVSS 3.1:** 4.3 (medium) `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`",
                      report)
        self.assertIn("**Calibrated severity:** High → Medium: one other-owner record read", report)
        self.assertIn("**CVSS 3.1 if confirmed (class defaults):** 9.8 (critical)", report)
        self.assertEqual(report.count("**Calibrated severity:**"), 1)   # the candidate has none
        self.assertNotIn("**CVSS band:**", report)

    def test_band_only_when_calibration_off(self):
        report = self._report(severity_calibration.Options(cvss=True))
        self.assertIn("**CVSS band:** medium beside the label high", report)
        self.assertNotIn("**Calibrated severity:**", report)

    def test_control_options_off_render_nothing(self):
        plain = report_generator.generate_markdown_report("shop.example.com",
                                                          copy.deepcopy(self._ROWS))
        self.assertEqual(self._report(None).split("Generated:")[1].split("\n", 1)[1],
                         plain.split("Generated:")[1].split("\n", 1)[1])
        self.assertNotIn("CVSS", plain)


class CallerLevelTests(unittest.TestCase):
    """Seeded store (a confirmed IDOR whose proof ran as alice) -> the API routes and
    the job-result summary, with the server's own config."""

    _URL = "https://cvss.example.com/api/items/7"

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="cvss_cal_")
        self._orig = store._DB_PATH
        store._DB_PATH = Path(self._tmp) / "state.db"
        import importlib
        import harness.server as server_module
        importlib.reload(server_module)
        self.server = server_module
        from fastapi.testclient import TestClient
        self.client = TestClient(server_module.app, base_url="http://localhost", headers={
            "Authorization": f"Bearer {server_module._mutation_token()}"})
        case = evidence.TestCaseRef(run_id="run-cvss", request_template_id="tmpl-cvss",
                                    check_id="idor", principal_id="alice")
        record = evidence.ProofRecord.from_validation_result(
            case=case, validator="idor_read", status="confirmed", confirmed=True,
            observed_result=_IDOR_READ)
        ok, why = store.persist_proof_record(record)
        self.assertTrue(ok, why)
        exchange = HttpExchange(url=self._URL, method="GET", request_headers={}, request_body="",
                                response_status=200, response_headers={}, response_body="")
        store.persist_findings(exchange, "idor", [Finding(
            vulnerability_class="idor", confidence=0.9, summary="Critical mass data breach",
            evidence="e", suggested_test="t", basis="derived", severity="high", confirmed=True,
            case_id=case.case_id, proof_id=record.proof_id)])

    def tearDown(self):
        store._DB_PATH = self._orig
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _reporting(self, **values):
        self.server.config.setdefault("reporting", {}).update(values)

    def test_routes_carry_the_vector_and_calibration(self):
        self._reporting(cvss=True, severity_calibration=True)
        doc = self.client.get("/report/sarif", params={"url": self._URL}).json()
        [result] = doc["runs"][0]["results"]
        self.assertEqual(result["properties"]["security-severity"], "4.3")
        self.assertEqual(result["properties"]["cvss"]["basis"]["PR"],
                         "proof:principal alice is a run identity")
        self.assertEqual(result["level"], "warning")
        markdown = self.client.get("/report", params={"url": self._URL}).text
        self.assertIn("**Calibrated severity:** High → Medium: one other-owner record read", markdown)
        rows = store.all_host_findings(self._URL)
        summary = severity_calibration.job_summary(rows, self.server.config)
        self.assertEqual((summary["confirmed_findings"], summary["recalibrated"]), (1, 1))
        self.assertEqual(store.all_host_findings(self._URL)[0]["severity"], "high")   # unchanged

    def test_shipped_values_match_config_yaml(self):
        import yaml
        with open(Path(__file__).resolve().parent / "config.yaml") as f:
            reporting = yaml.safe_load(f)["reporting"]
        for key, value in severity_calibration.SHIPPED.items():
            self.assertEqual(reporting[key], value, key)
        self.assertEqual(severity_calibration.options_from_config(None),
                         severity_calibration.options_from_config({"reporting": {}}))
        self.assertEqual(report_generator.export_issues_for_host(self._URL),
                         report_generator.export_issues_for_host(self._URL, config=self.server.config))

    def test_control_shipped_defaults_and_cvss_off(self):
        self.assertTrue(self.server.config["reporting"].get("cvss"))
        self.assertFalse(self.server.config["reporting"].get("severity_calibration"))
        markdown = self.client.get("/report", params={"url": self._URL}).text
        self.assertIn("**CVSS band:** medium beside the label high", markdown)
        self._reporting(cvss=False, severity_calibration=False)
        doc = self.client.get("/report/sarif", params={"url": self._URL}).json()
        self.assertNotIn("security-severity", str(doc))
        self.assertIsNone(severity_calibration.job_summary(store.all_host_findings(self._URL),
                                                           self.server.config))



class NewLegFactTests(unittest.TestCase):
    """The qli and identity-drift legs' own result wording feeds their CVSS (merge of the
    Strix batches, 2026-11-30). Each case has a control on the same class."""

    _TAKEOVER_I = ("Account identity confusion (CWE-289): registering run identity 'alice''s "
                   "address as variant 2 (upper-case domain) was accepted and then (i) held -- the "
                   "variant address with its new password logs in as the original principal. The "
                   "observed equivalence is reported as observed; no normaliser or collation is "
                   "named. LEFT CHANGED: ...")
    _LOCKOUT_II = ("Account identity confusion (CWE-289): registering run identity 'alice''s "
                   "address as variant 1 (trailing dot) was accepted and then (ii) held -- the "
                   "original address and password no longer select the original principal. The "
                   "observed equivalence is reported as observed.")

    @staticmethod
    def _qli(other_owner: int) -> str:
        tail = (f" {other_owner} of the added records are declared to another owner "
                f"(authz.owners): r1, r2." if other_owner else "")
        return ("Query language injection (CWE-943, jsonpath family) in the query input 'status' "
                "of GET /api/items: the always-true value 'x' returned 14 records, 12 of them "
                "absent from the 2-record baseline for 'active', twice; the paired always-false "
                "value 'y' returned 0; the syntax-inert twin 'z' did not broaden." + tail)

    def test_the_phrases_are_the_legs_own_wording(self):
        from pathlib import Path
        here = Path(__file__).resolve().parent / "validators"
        drift = (here / "identity_drift_validator.py").read_text(encoding="utf-8")
        for phrase in ("the variant address with its new ", "password logs in as the original",
                       "the original address with the variant's new password selects the ",
                       "Account identity confusion ({cwe})"):
            self.assertIn(phrase, drift)
        qli = (here / "query_injection_validator.py").read_text(encoding="utf-8")
        self.assertIn("of the added records are declared to another ", qli)

    def test_identity_takeover_is_critical_and_needs_no_prior_privilege(self):
        row = _row("account_identity_confusion", observed=self._TAKEOVER_I,
                   validator="identity_drift", principal="alice", method="POST")
        derived = cvss_profiles.derive(row, confirmed=True)
        self.assertIn("account_takeover", derived.impact_facts)
        self.assertEqual(derived.vector.string, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
        # Owner answer 47: a case-only cause is named CWE-178; the takeover fact still holds.
        case_only = dict(row, proof_observed_result=self._TAKEOVER_I.replace("CWE-289", "CWE-178"))
        self.assertIn("account_takeover", cvss_profiles.derive(case_only, confirmed=True).impact_facts)
        self.assertIn("registers its own account", derived.basis["PR"])
        self.assertEqual(severity_calibration.calibrate(row, confirmed=True)["to"], "critical")
        # control: (ii) alone is no takeover, so the base triad stands and it drops.
        lockout = cvss_profiles.derive({**row, "proof_observed_result": self._LOCKOUT_II},
                                       confirmed=True)
        self.assertNotIn("account_takeover", lockout.facts)
        self.assertEqual((lockout.vector.C, lockout.vector.I, lockout.vector.PR), ("L", "L", "N"))

    def test_qli_other_owner_records_raise_confidentiality_from_ten(self):
        many = cvss_profiles.derive(_row("query_language_injection", observed=self._qli(12),
                                         validator="query_injection"), confirmed=True)
        self.assertIn("query_other_owner_records", many.impact_facts)
        self.assertEqual(many.vector.C, "H")
        # controls: fewer than ten, or none, keep the base triad (C:L).
        for count in (3, 0):
            few = cvss_profiles.derive(_row("query_language_injection", observed=self._qli(count),
                                            validator="query_injection"), confirmed=True)
            self.assertEqual(few.vector.C, "L", count)
            self.assertEqual(few.impact_facts, ())


class WorkflowMisuseFactTests(unittest.TestCase):
    """workflow-misuse-20261201: the leg's three confirmation templates are the facts' own
    phrases, and each fact keeps the class's base triad (one object's state)."""

    _SUMMARIES = {
        "workflow_step_skipped": "Workflow circumvention confirmed: skipping the prerequisite "
                                 "step 'pay' of workflow 'order' still reached the end state",
        "workflow_step_repeated": "Workflow circumvention confirmed: the once-only step "
                                  "'confirm' of workflow 'order' took effect twice",
        "workflow_principal_switched": "Workflow circumvention confirmed: another principal "
                                       "('bob') performed the owner-bound step 'confirm'",
    }

    def test_the_phrases_are_the_legs_own_wording(self):
        source = (Path(__file__).resolve().parent / "validators"
                  / "workflow_misuse_validator.py").read_text(encoding="utf-8")
        for phrase in ('f"Workflow circumvention confirmed: skipping the prerequisite step',
                       'f"Workflow circumvention confirmed: the once-only step',
                       'f"Workflow circumvention confirmed: another principal'):
            self.assertIn(phrase, source)

    def test_each_variant_names_its_fact_and_keeps_the_base_triad(self):
        for fact, observed in self._SUMMARIES.items():
            with self.subTest(fact=fact):
                derived = cvss_profiles.derive(_row("workflow_circumvention", observed=observed,
                                                    validator="workflow_misuse",
                                                    principal="alice", method="POST"),
                                               confirmed=True)
                self.assertEqual(derived.facts, (fact,))
                self.assertEqual(derived.vector.string,
                                 "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N")
        # control: a held control's wording names no fact.
        held = cvss_profiles.derive(_row("workflow_circumvention",
                                         observed="workflow_misuse skip pay: the final step "
                                                  "'confirm' was refused", validator="workflow_misuse"),
                                    confirmed=True)
        self.assertEqual(held.facts, ())
        candidate = cvss_profiles.derive(_row("workflow_circumvention"), confirmed=False)
        self.assertEqual(candidate.vector.string, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N")


class GraphQLAuthzFactTests(unittest.TestCase):
    """graphql-authz-20261201: each fact's phrase is the graphql_authz leg's own wording."""

    def test_facts_match_the_legs_own_result_templates(self):
        src = (Path(__file__).parent / "validators" / "graphql_authz_validator.py").read_text(
            encoding="utf-8")
        for phrase in ("IDOR confirmed (GraphQL cross-identity replay): identity ",
                       'f"IDOR confirmed ({label}): ', '"id_swap": "GraphQL id swap"',
                       '"alias_batch": "GraphQL alias batch"'):
            self.assertIn(phrase, src)
        facts = cvss_profiles.proof_facts
        for observed, fact in (
                ("IDOR confirmed (GraphQL cross-identity replay): identity bob replayed ann's "
                 "query Order and data.order returned the protected order 11 ...",
                 "graphql_replay_crossing"),
                ("IDOR confirmed (GraphQL id swap): the id argument of order set to another "
                 "account's id returned another account's protected order 12 to this session",
                 "graphql_id_swap_crossing"),
                ("IDOR confirmed (GraphQL alias batch): one request asking order for this "
                 "session's own id and another account's id as two aliases returned ...",
                 "graphql_alias_crossing")):
            self.assertEqual(facts({"proof_observed_result": observed}), (fact,))
        # control: a held result records no fact.
        self.assertEqual(facts({"proof_observed_result": "GraphQL object authorization held "
                                                          "on POST /graphql Order"}), ())

    def test_one_object_read_calibrates_as_c_low(self):
        row = severity_calibration.calibrate(_row(
            "idor", validator="graphql_authz", principal="ann",
            observed="IDOR confirmed (GraphQL id swap): the id argument of order ..."),
            confirmed=True)
        self.assertEqual(row["vector"], "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N")


class RaceUniqueOtcFactTests(unittest.TestCase):
    """race-unique-otc-20261201: the uniqueness race's and the one-time credential leg's
    confirmation wording is the facts' own phrases (pinned to the source), and each fact keeps
    its class's base triad."""

    _CASES = (
        ("uniqueness_race", "uniqueness_race", "duplicate_unique_value",
         "Uniqueness race confirmed: 5 concurrent creates with one fresh email value were accepted",
         "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N"),
        ("otp_reuse", "one_time_credential", "otp_code_reused",
         "One-time code reuse confirmed: the same code completed the second factor",
         "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N"),
        ("refresh_token_reuse", "one_time_credential", "refresh_token_reused",
         "Refresh token reuse confirmed: the refresh token the server had rotated",
         "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N"),
    )

    def test_the_phrases_are_the_legs_own_wording(self):
        root = Path(__file__).resolve().parent / "validators"
        unique = (root / "uniqueness_race_validator.py").read_text(encoding="utf-8")
        self.assertIn('f"Uniqueness race confirmed: {copies} concurrent creates', unique)
        otc = (root / "one_time_credential_validator.py").read_text(encoding="utf-8")
        for phrase in ('"One-time code reuse confirmed"', '"Refresh token reuse confirmed"',
                       'f"{label}: {what}.'):
            self.assertIn(phrase, otc)

    def test_each_confirmation_names_its_fact_and_keeps_the_base_triad(self):
        for cls, validator, fact, observed, vector in self._CASES:
            with self.subTest(cls=cls):
                derived = cvss_profiles.derive(_row(cls, observed=observed, validator=validator,
                                                    principal="alice", method="POST"),
                                               confirmed=True)
                self.assertEqual(derived.facts, (fact,))
                self.assertEqual(derived.vector.string, vector)
                # control: a held control's wording names no fact.
                held = cvss_profiles.derive(_row(cls, observed="One-time code reuse refused: the "
                                                 "code was refused", validator=validator),
                                            confirmed=True)
                self.assertEqual(held.facts, ())


class OptimisticLockFactTests(unittest.TestCase):
    """optimistic-lock-20261201: the leg's three confirmation templates are the facts' own
    phrases, and each fact keeps the class's base triad (one object's state, AC:H)."""

    _SUMMARIES = {
        "stale_etag_accepted": "Lost update (CWE-362) confirmed at PUT /api/docs/7: a write "
                               "carrying the stale ETag in If-Match was accepted after a newer "
                               "write",
        "stale_version_field_accepted": "Lost update (CWE-362) confirmed at PATCH /api/docs/7: "
                                        "a write carrying the stale version field 'version' "
                                        "was accepted after a newer write",
        "required_token_omitted": "Lost update (CWE-362) confirmed at PUT /api/docs/7: the "
                                  "version token is declared required",
    }

    def test_the_phrases_are_the_legs_own_wording(self):
        source = (Path(__file__).resolve().parent / "validators"
                  / "optimistic_lock_validator.py").read_text(encoding="utf-8")
        for phrase in ('f"Lost update ({CWE}) confirmed at {self.where}: a write carrying the "',
                       'f"stale ETag in If-Match was accepted"',
                       'f"stale version field {self.vkey!r} was accepted"',
                       'f"Lost update ({CWE}) confirmed at {self.where}: the version token is '
                       'declared "'):
            self.assertIn(phrase, source)

    def test_each_form_names_its_fact_and_keeps_the_base_triad(self):
        for fact, observed in self._SUMMARIES.items():
            with self.subTest(fact=fact):
                derived = cvss_profiles.derive(_row("lost_update", observed=observed,
                                                    validator="optimistic_lock",
                                                    principal="alice", method="PUT"),
                                               confirmed=True)
                self.assertEqual(derived.facts, (fact,))
                self.assertEqual(derived.vector.string,
                                 "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N")
        # controls: the held and lead wordings name no fact.
        for observed in ("Optimistic lock enforced at PUT /api/docs/7: the stale-version write "
                         "was refused (HTTP 412)",
                         "Lead, not confirmed: at PUT /api/docs/7 the stale-version write was "
                         "refused (HTTP 412), but a write with the version token removed"):
            held = cvss_profiles.derive(_row("lost_update", observed=observed,
                                             validator="optimistic_lock"), confirmed=True)
            self.assertEqual(held.facts, ())
        candidate = cvss_profiles.derive(_row("lost_update"), confirmed=False)
        self.assertEqual(candidate.vector.string, "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N")


if __name__ == "__main__":
    unittest.main()
