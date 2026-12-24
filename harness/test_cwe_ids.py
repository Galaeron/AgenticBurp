"""cwe-ids-20261129: one class -> CWE table, carried into the issue export, the Markdown
report and SARIF, decided by the harness class (never the model's label or a "cwe" field).

Each positive has a negative control: an unmapped class and a free-text label carry no
CWE; a forged "cwe" field changes nothing; an emptied table leaves verdicts, severity,
issue ids and fingerprints exactly as they were.
"""
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import categories, cwe_ids, issues, report_generator, sarif_adapter, store
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.server_app import make_app, server_of

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

_KNOWN = tuple(categories.CANONICAL_CATEGORIES) + tuple(categories.GROUPING_CLASSES)


def _coverage_problems(classes, mapped, unmapped) -> list[str]:
    problems = [f"{c}: neither mapped nor explicitly unmapped" for c in classes
                if c not in mapped and c not in unmapped]
    problems += [f"{c}: both mapped and unmapped" for c in set(mapped) & set(unmapped)]
    problems += [f"{c}: not a class this taxonomy names" for c in (*mapped, *unmapped)
                 if c not in classes]
    return problems


def _row(cls, url="https://shop.example.com/api/items", **extra):
    return {"url": url, "method": "GET", "vulnerability_class": cls, "severity": "high",
            "confidence": 0.9, "summary": "s", "evidence": "e", "confirmed": True,
            "finding_id": f"f-{cls}", **extra}


class TableTests(unittest.TestCase):
    def test_every_class_is_mapped_or_explicitly_unmapped(self):
        self.assertEqual(_coverage_problems(_KNOWN, cwe_ids.CWE_BY_CLASS, cwe_ids.UNMAPPED), [])

    def test_control_a_new_class_without_a_row_fails_the_check(self):
        problems = _coverage_problems(_KNOWN + ("brand_new_class",), cwe_ids.CWE_BY_CLASS,
                                      cwe_ids.UNMAPPED)
        self.assertEqual(problems, ["brand_new_class: neither mapped nor explicitly unmapped"])
        stale = _coverage_problems(_KNOWN, {**cwe_ids.CWE_BY_CLASS, "gone": cwe_ids.CweRef(1, "x")},
                                   cwe_ids.UNMAPPED)
        self.assertEqual(stale, ["gone: not a class this taxonomy names"])

    def test_brief_examples_and_saml(self):
        expected = {"sqli": 89, "xss": 79, "dom_xss": 79, "idor": 639, "ssrf": 918, "xxe": 611,
                    "jwt": 347, "open_redirect": 601, "cors": 942, "saml_signature_bypass": 347}
        for cls, number in expected.items():
            self.assertEqual(cwe_ids.cwe_for_class(cls).number, number, cls)

    def test_rows_are_well_formed_and_unmapped_rows_give_a_reason(self):
        for cls, ref in cwe_ids.CWE_BY_CLASS.items():
            self.assertGreater(ref.number, 0, cls)
            self.assertTrue(ref.name.strip(), cls)
            self.assertTrue(ref.owasp_2021 == "" or re.fullmatch(r"A(0[1-9]|10):2021-.+",
                                                                  ref.owasp_2021), cls)
            self.assertEqual(ref.sarif_tag, f"external/cwe/cwe-{ref.number}")
        for cls, reason in cwe_ids.UNMAPPED.items():
            self.assertTrue(reason.strip(), cls)
            self.assertIsNone(cwe_ids.cwe_for_class(cls))

    def test_lookup_is_exact_not_a_reading_of_free_text(self):
        for raw in ("SQL Injection", "CWE-89", "sql_injection", "", None, 89):
            self.assertIsNone(cwe_ids.cwe_for_class(raw), raw)


class IssueExportTests(unittest.TestCase):
    def test_label_variants_of_one_class_carry_its_cwe(self):
        for label in ("sqli", "SQL Injection", "sql_injection", "SQL-Injection (boolean)"):
            [exp] = report_generator.issue_exports([_row(label)])
            self.assertEqual(exp["vulnerability_class"], "sqli", label)
            self.assertEqual(exp["cwe"]["id"], "CWE-89", label)
            self.assertEqual(exp["cwe"]["owasp_top10_2021"], "A03:2021-Injection")

    def test_control_unmapped_class_and_free_text_label_carry_none(self):
        for label in ("business_logic", "Quantum Flux Weakness (CWE-89)"):
            [exp] = report_generator.issue_exports([_row(label)])
            self.assertIn("cwe", exp)
            self.assertIsNone(exp["cwe"], label)

    def test_control_a_model_written_cwe_field_is_ignored(self):
        [forged_mapped] = report_generator.issue_exports([_row("sqli", cwe="CWE-1")])
        self.assertEqual(forged_mapped["cwe"]["id"], "CWE-89")
        [forged_unmapped] = report_generator.issue_exports([_row("anomaly", cwe="CWE-79")])
        self.assertIsNone(forged_unmapped["cwe"])

    def test_a_finding_s_leg_decides_between_the_cwes_its_class_allows(self):
        # Owner answer 2026-12-24 (10): identity drift names CWE-178 or CWE-289 per finding.
        def exported(observed, cls="account_identity_confusion", **extra):
            rows = [_row(cls, proof_observed_result=observed, **extra)]
            [exp] = report_generator.issue_exports(rows)
            return exp, sarif_adapter.export_issues_to_sarif([exp])
        case = "Account identity confusion (CWE-178): registering run identity 'kate'"
        exp, doc = exported(case)
        self.assertEqual(exp["cwe"]["id"], "CWE-178")
        self.assertEqual(sarif_adapter.validate_sarif_shape(doc), [])
        [result] = doc["runs"][0]["results"]
        self.assertEqual(result["taxa"], [{"id": "178", "toolComponent": {"name": "CWE", "index": 0}}])
        self.assertEqual([t["id"] for t in doc["runs"][0]["taxonomies"][0]["taxa"]], ["178", "289"])
        text = "\n".join(report_generator._finding_context_lines(report_generator._from_store_dict(
            _row("account_identity_confusion", proof_observed_result=case))))
        self.assertIn("CWE-178", text)
        # Negative controls: the class's own CWE, a CWE the class does not allow, model text
        # saying it, and another class's proof opening with the same words.
        for observed, extra, cls, want in (
                (case.replace("178", "289"), {}, "account_identity_confusion", "CWE-289"),
                (case.replace("178", "79"), {}, "account_identity_confusion", "CWE-289"),
                ("", {"summary": case, "cwe": "CWE-178"}, "account_identity_confusion", "CWE-289"),
                (case, {}, "sqli", "CWE-89")):
            with self.subTest(observed=observed[:40], cls=cls):
                exp, doc = exported(observed, cls, **extra)
                self.assertEqual(exp["cwe"]["id"], want)
                self.assertNotIn("taxa", doc["runs"][0]["results"][0])

    def test_control_emptied_table_changes_nothing_but_the_cwe(self):
        rows = [_row("sqli"), _row("SQL Injection", url="https://shop.example.com/api/other",
                                   confirmed=False, severity="medium"), _row("business_logic")]
        before = report_generator.issue_exports(rows)
        fingerprints = [store.finding_fingerprint("shop.example.com", "GET", r["url"],
                                                  r["vulnerability_class"]) for r in rows]
        keys = [issues.issue_key(r) for r in rows]
        with mock.patch.dict(cwe_ids.CWE_BY_CLASS, clear=True):
            after = report_generator.issue_exports(rows)
            self.assertEqual(fingerprints, [store.finding_fingerprint(
                "shop.example.com", "GET", r["url"], r["vulnerability_class"]) for r in rows])
            self.assertEqual(keys, [issues.issue_key(r) for r in rows])
        self.assertEqual([{k: v for k, v in e.items() if k != "cwe"} for e in before],
                         [{k: v for k, v in e.items() if k != "cwe"} for e in after])
        self.assertTrue(any(e["cwe"] for e in before))
        self.assertFalse(any(e["cwe"] for e in after))

    def test_verdict_and_identity_modules_never_read_the_cwe_table(self):
        root = Path(__file__).resolve().parent
        for name in ("store.py", "store_findings.py", "categories.py", "confirmation_gate.py",
                     "validators/base.py", "finding_dedup.py"):
            path = root / name
            if path.exists():
                self.assertNotIn("cwe_ids", path.read_text(encoding="utf-8"), name)


class SarifTests(unittest.TestCase):
    def _doc(self, rows):
        return sarif_adapter.export_issues_to_sarif(report_generator.issue_exports(rows))

    def test_mapped_rule_has_tag_and_relationship_to_a_held_taxon(self):
        doc = self._doc([_row("SQL Injection"), _row("jwt", url="https://shop.example.com/api/me"),
                         _row("saml_signature_bypass", url="https://shop.example.com/acs")])
        self.assertEqual(sarif_adapter.validate_sarif_shape(doc), [])
        run = doc["runs"][0]
        rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(rules["sqli"]["properties"]["tags"], ["security", "external/cwe/cwe-89"])
        self.assertEqual(rules["sqli"]["relationships"][0]["target"],
                         {"id": "89", "toolComponent": {"name": "CWE", "index": 0}})
        self.assertIn("external/cwe/cwe-347", rules["saml_signature_bypass"]["properties"]["tags"])
        [taxonomy] = run["taxonomies"]
        self.assertEqual(taxonomy["name"], "CWE")
        self.assertEqual([t["id"] for t in taxonomy["taxa"]], ["89", "347"])   # one taxon per CWE

    def test_control_unmapped_rule_carries_no_cwe_and_no_taxonomy(self):
        doc = self._doc([_row("business_logic"), _row("Quantum Flux Weakness",
                                                      url="https://shop.example.com/x")])
        self.assertEqual(sarif_adapter.validate_sarif_shape(doc), [])
        run = doc["runs"][0]
        for rule in run["tool"]["driver"]["rules"]:
            self.assertNotIn("tags", rule["properties"])
            self.assertNotIn("relationships", rule)
        self.assertNotIn("taxonomies", run)

    def test_control_forged_cwe_on_an_export_dict_is_ignored(self):
        [exp] = report_generator.issue_exports([_row("anomaly")])
        exp["cwe"] = {"id": "CWE-79"}
        doc = sarif_adapter.export_issues_to_sarif([exp])
        self.assertNotIn("relationships", doc["runs"][0]["tool"]["driver"]["rules"][0])

    def test_results_are_unchanged_by_the_cwe_rows(self):
        rows = [_row("sqli"), _row("business_logic")]
        before = self._doc(rows)
        with mock.patch.dict(cwe_ids.CWE_BY_CLASS, clear=True):
            after = self._doc(rows)
        self.assertEqual(before["runs"][0]["results"], after["runs"][0]["results"])

    def test_shape_check_flags_a_relationship_to_a_missing_taxon(self):
        doc = self._doc([_row("sqli")])
        doc["runs"][0]["taxonomies"][0]["taxa"] = []
        self.assertTrue(any("taxon '89'" in p for p in sarif_adapter.validate_sarif_shape(doc)))
        del doc["runs"][0]["taxonomies"]
        self.assertTrue(sarif_adapter.validate_sarif_shape(doc))


class MarkdownTests(unittest.TestCase):
    def test_mapped_class_shows_its_cwe_and_unmapped_shows_none(self):
        report = report_generator.generate_markdown_report("shop.example.com", [
            _row("SQL Injection"), _row("business_logic", url="https://shop.example.com/cart")])
        self.assertIn("**CWE:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html)", report)
        self.assertEqual(report.count("**CWE:**"), 1)

    def test_control_free_text_label_and_forged_field_show_none(self):
        report = report_generator.generate_markdown_report("shop.example.com", [
            _row("Quantum Flux Weakness (CWE-89)", cwe="CWE-89")])
        self.assertNotIn("**CWE:**", report)


class CallerLevelTests(unittest.TestCase):
    """Through the API: seeded store -> /report/sarif, /report and the issue export."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._original_db_path = store._DB_PATH
        store._DB_PATH = Path(self._tmpdir.name) / "test_harness_state.db"
        server_module = self.server = server_of(make_app())
        from fastapi.testclient import TestClient
        self.client = TestClient(server_module.app, base_url="http://localhost", headers={
            "Authorization": f"Bearer {server_module._mutation_token()}"})

    def tearDown(self):
        store._DB_PATH = self._original_db_path
        self._tmpdir.cleanup()

    def _seed(self, url, label):
        exchange = HttpExchange(url=url, method="GET", request_headers={}, request_body="",
                                response_status=200, response_headers={}, response_body="")
        store.persist_findings(exchange, "test_agent", [Finding(
            vulnerability_class=label, confidence=0.9, summary=f"{label} here", evidence="e",
            suggested_test="t", basis="derived", severity="high", confirmed=True)])

    def test_sarif_markdown_and_issue_export_carry_the_class_cwe(self):
        self._seed("https://cwe.example.com/api/items", "SQL Injection")
        self._seed("https://cwe.example.com/api/flow", "business_logic")
        url = "https://cwe.example.com/api/items"
        doc = self.client.get("/report/sarif", params={"url": url}).json()
        self.assertEqual(sarif_adapter.validate_sarif_shape(doc), [])
        rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(set(rules), {"sqli", "business_logic"})
        self.assertIn("external/cwe/cwe-89", rules["sqli"]["properties"]["tags"])
        self.assertNotIn("tags", rules["business_logic"]["properties"])   # control
        self.assertEqual([t["id"] for t in doc["runs"][0]["taxonomies"][0]["taxa"]], ["89"])

        markdown = self.client.get("/report", params={"url": url}).text
        self.assertIn("**CWE:** [CWE-89]", markdown)
        self.assertEqual(markdown.count("**CWE:**"), 1)                  # control

        exports = {e["vulnerability_class"]: e for e in report_generator.export_issues_for_host(url)}
        self.assertEqual(exports["sqli"]["cwe"]["id"], "CWE-89")
        self.assertIsNone(exports["business_logic"]["cwe"])              # control


if __name__ == "__main__":
    unittest.main()
