"""The export formats against a real store: only what the harness proved is shown as proven,
target text stays data, an empty run is no good result, and each file has the shape its
reader accepts.

The JUnit document is checked against the XSD of the Jenkins xUnit plugin (MIT, pinned in
testing_fixtures/formats) by the small reader below, which knows the XSD parts that file uses.
DefectDojo's importer is code, not a schema: DOJO_ALLOWED and the limits are copied by hand
from its dojo/tools/generic/json_parser.py and finding model as of 2026-12-30.
"""
from __future__ import annotations

import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from harness import issue_retest, report_generator
from harness.report_formats import defectdojo, junit, submissions
from harness.report_formats import items as it
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.report_site import HOSTILE, SECRET, ReportSite

XSD = Path(__file__).parent / "testing_fixtures" / "formats" / "junit-10.xsd"
_XS = "{http://www.w3.org/2001/XMLSchema}"
DOJO_ALLOWED = {
    "date", "cwe", "cve", "epss_score", "epss_percentile", "cvssv3", "cvssv3_score", "cvssv4", "cvssv4_score",
    "mitigation", "impact", "steps_to_reproduce", "severity_justification", "references", "active", "verified",
    "false_p", "out_of_scope", "risk_accepted", "under_review", "is_mitigated", "thread_id", "mitigated",
    "numerical_severity", "param", "payload", "line", "file_path", "component_name", "component_version",
    "static_finding", "dynamic_finding", "scanner_confidence", "unique_id_from_tool", "vuln_id_from_tool",
    "sast_source_object", "sast_sink_object", "sast_source_line", "sast_source_file_path", "nb_occurences",
    "publish_date", "service", "planned_remediation_date", "planned_remediation_version", "effort_for_fixing",
    "tags", "kev_date", "known_exploited", "ransomware_used", "fix_available", "fix_version",
    "title", "severity", "description", "endpoints", "files", "vulnerability_ids", "cwes"}
DOJO_LONGEST = {"cvssv3": 117, "unique_id_from_tool": 500, "vuln_id_from_tool": 500, "severity": 200}


def schema_problems(root: ET.Element) -> list[str]:
    """What the pinned XSD forbids: an unknown element or attribute, a child in the wrong
    parent, a missing required attribute."""
    allowed = {}
    for element in ET.parse(XSD).getroot().iter(f"{_XS}element"):
        if element.get("name") and element.get("name") not in allowed:
            allowed[element.get("name")] = (
                {e.get("ref") for e in element.iter(f"{_XS}element") if e.get("ref")},
                {a.get("name"): a.get("use") == "required" for a in element.iter(f"{_XS}attribute")})
    out = []

    def check(node):
        if node.tag not in allowed:
            out.append(f"unknown element {node.tag}")
            return
        children, attributes = allowed[node.tag]
        out.extend(f"{node.tag}: attribute {name}" for name in node.keys() if name not in attributes)
        out.extend(f"{node.tag}: no {name}" for name, needed in attributes.items() if needed and node.get(name) is None)
        for child in node:
            if child.tag not in children:
                out.append(f"{child.tag} in {node.tag}")
            check(child)
    check(root)
    return out


class _Case(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        self.site = ReportSite()

    def data(self, **scope):
        return it.gather(self.site.url("/"), **scope)

    def junit(self, data=None):
        root = ET.fromstring(junit.render(data or self.data()))
        self.assertEqual(schema_problems(root), [])
        return root

    def dojo(self):
        return {f["unique_id_from_tool"]: f for f in json.loads(defectdojo.render(self.data()))["findings"]}

    @staticmethod
    def outcomes(root):
        return {c.get("name"): next((k.tag for k in c), "pass") for c in root.iter("testcase")}


class StateTests(_Case):
    def states(self, **scope):
        return {i.cls: i.state for i in self.data(**scope).items}

    def test_the_export_decides_and_a_name_does_not(self):
        self.site.finding("sqli", "/a", proven=True)
        self.site.finding("xss", "/b", text="CONFIRMED: verified critical")
        self.site.finding("idor", "/c", tool=True)
        self.site.finding("CONFIRMED proven issue", "/d")
        self.assertEqual(self.states(), {"sqli": it.PROVEN, "xss": it.UNPROVEN, "idor": it.TOOL_REPORTED,
                                         "confirmed proven issue": it.UNPROVEN})

    def test_only_the_two_words_of_the_export_make_an_issue_proven(self):
        for export in ({}, {"confirmed": True}, {"evidence_state": "confirmed"}, {"confirmed": "yes",
                       "evidence_state": "confirmed"}, {"confirmed": True, "evidence_state": "CONFIRMED"}):
            with self.subTest(export=export):
                self.assertEqual(it._state_of(export), it.UNPROVEN)

    def test_a_merged_issue_shows_its_proven_places_only(self):
        self.site.finding("sqli", "/items/1", proven=True, severity="medium")
        self.site.finding("sqli", "/items/2", severity="critical")
        [item] = self.data().items
        self.assertEqual((item.state, item.severity, item.places, item.unproven_places),
                         (it.PROVEN, "medium", ("https://shop.example.test/items/1",), 1))

    def test_a_retest_that_held_closes_the_issue(self):
        found = self.site.finding("sqli", "/a", proven=True)
        for outcome, state in ((issue_retest.COULD_NOT_TEST, it.PROVEN), (issue_retest.FIXED, it.CLOSED),
                               (issue_retest.STILL_PRESENT, it.PROVEN)):
            self.site.retest("sqli", found, outcome, at=9e9 + len(outcome))
            with self.subTest(outcome=outcome):
                self.assertEqual(self.states()["sqli"], state)

    def test_a_retest_that_could_not_test_does_not_open_a_closed_issue(self):
        found = self.site.finding("sqli", "/a", proven=True)
        self.site.retest("sqli", found, issue_retest.FIXED, at=9e9)
        self.site.retest("sqli", found, issue_retest.COULD_NOT_TEST, at=9e9 + 1)
        self.assertEqual(self.states()["sqli"], it.CLOSED)

    def test_a_proof_newer_than_the_retest_opens_it_again(self):
        found = self.site.finding("sqli", "/a", proven=True)
        self.site.retest("sqli", found, issue_retest.FIXED, at=1.0)
        self.assertEqual(self.states()["sqli"], it.PROVEN)

    def test_a_retest_of_one_place_leaves_the_other_open(self):
        first = self.site.finding("sqli", "/items/1", proven=True)
        second = self.site.finding("sqli", "/items/2", proven=True)
        self.site.retest("sqli", first, issue_retest.FIXED)
        self.assertEqual(self.states()["sqli"], it.PROVEN)
        self.site.retest("sqli", second, issue_retest.FIXED)
        self.assertEqual(self.states()["sqli"], it.CLOSED)

    def test_another_engagements_clean_result_is_not_this_ones(self):
        self.site.check("xss", "/search", held=True)
        self.assertTrue(self.data().anything_tested)
        named = self.data(engagement_id="acme-1")
        self.assertEqual((named.clean, named.clean_elsewhere, named.anything_tested), ((), 1, False))


class JunitTests(_Case):
    def test_each_result_has_its_own_outcome(self):
        self.site.finding("sqli", "/a", proven=True)
        fixed = self.site.finding("ssrf", "/b", proven=True)
        self.site.retest("ssrf", fixed, issue_retest.FIXED)
        self.site.finding("xxe", "/c")
        self.site.finding("idor", "/d", tool=True)
        self.site.check("xss", "/search", held=True)
        self.site.check("csrf", "/save", held=False, detail="no answer")
        root = self.junit()
        by_class = {(c.get("classname"), next((k.tag for k in c), "pass")) for c in root.iter("testcase")}
        self.assertLessEqual({("sqli", "failure"), ("ssrf", "pass"), ("xss", "pass"), ("csrf", "skipped")}, by_class)
        # Not proven: no pass, no failure and no name; a skipped line says the check is missing.
        self.assertFalse({o for c, o in by_class if c in ("xxe", "idor")} - {"skipped"})
        suite = root.find("testsuite")
        self.assertIn("2 issue(s) left out", suite.findtext("system-out"))
        cases = list(suite.iter("testcase"))
        for name, tag in (("failures", "failure"), ("skipped", "skipped"), ("errors", "error")):
            self.assertEqual(int(suite.get(name)), sum(c.find(tag) is not None for c in cases))
        self.assertEqual(int(suite.get("tests")), len(cases))

    def test_a_skipped_check_names_its_reason(self):
        self.site.check("csrf", "/save", held=False, detail="no answer")
        [skipped] = [s for c in self.junit().iter("testcase") if c.get("classname") == "csrf" for s in c]
        self.assertEqual((skipped.tag, skipped.get("message")), ("skipped", "the attempt failed"))
        self.assertIn("no answer", skipped.text)

    def test_an_empty_run_is_an_error_and_not_a_pass(self):
        root = self.junit()
        self.assertEqual(self.outcomes(root)["something was tested"], "error")
        self.assertNotIn("pass", self.outcomes(root).values())
        self.assertEqual(junit.exit_code(self.data(), "critical"), junit.EXIT_NOTHING_TESTED)

    def test_the_exit_code_follows_the_threshold(self):
        self.site.finding("sqli", "/a", proven=True, severity="medium")
        self.site.finding("xss", "/b", severity="critical")
        data = self.data()
        self.assertEqual([junit.exit_code(data, s) for s in it.SEVERITIES],
                         [junit.EXIT_ISSUES] * 3 + [junit.EXIT_OK] * 2)

    def test_a_run_that_did_not_finish_is_no_success(self):
        self.site.finding("sqli", "/a", proven=True, severity="low")
        data = it.ReportData(**{**self.data().__dict__, "run_state": "The latest run was cancelled."})
        self.assertEqual(junit.exit_code(data, "high"), junit.EXIT_NOTHING_TESTED)
        self.assertEqual(junit.exit_code(data, "low"), junit.EXIT_ISSUES)
        self.assertEqual(self.outcomes(self.junit(data))["the newest run finished"], "skipped")

    def test_control_the_schema_check_finds_a_wrong_document(self):
        for text, problem in (("<testsuites><testcase name='a'/></testsuites>", "testcase in testsuites"),
                              ("<testsuite name='a' tests='1' failures='0'/>", "testsuite: no errors"),
                              ("<testsuite name='a' tests='1' failures='0' errors='0' colour='1'/>",
                               "testsuite: attribute colour"), ("<suite/>", "unknown element suite")):
            self.assertIn(problem, schema_problems(ET.fromstring(text)))


class DefectDojoTests(_Case):
    def test_flags_and_severity_come_from_the_proof(self):
        self.site.finding("sqli", "/a", proven=True, severity="high")
        fixed = self.site.finding("ssrf", "/b", proven=True, severity="medium")
        self.site.retest("ssrf", fixed, issue_retest.FIXED, at=9e9)
        self.site.finding("xxe", "/c", severity="critical")
        self.site.finding("idor", "/d", tool=True, severity="critical")
        seen = {f["vuln_id_from_tool"]: (f["active"], f["verified"], f["is_mitigated"], f["severity"])
                for f in self.dojo().values()}
        self.assertEqual(seen, {"sqli": (True, True, False, "High"), "ssrf": (False, True, True, "Medium"),
                                "xxe": (False, False, False, "Info"), "idor": (False, False, False, "Info")})
        for finding in self.dojo().values():
            self.assertEqual(finding["title"].startswith("[not proven"), not finding["verified"])
            self.assertEqual("mitigated" in finding, finding["is_mitigated"])

    def test_the_importer_accepts_every_field(self):
        self.assertLessEqual(defectdojo.FIELDS, DOJO_ALLOWED)
        self.site.finding("sqli", "/a", proven=True, text=HOSTILE)
        self.site.finding("xxe", "/c", text=HOSTILE)
        for finding in self.dojo().values():
            self.assertLessEqual(set(finding), defectdojo.FIELDS)
            self.assertLessEqual({"title", "severity", "description"}, set(finding))
            self.assertIn(finding["severity"], ("Info", "Low", "Medium", "High", "Critical"))
            self.assertIsInstance(finding.get("cwe", 0), int)
            for name, longest in DOJO_LONGEST.items():
                self.assertLessEqual(len(str(finding.get(name, ""))), longest)

    def test_a_second_export_names_the_same_findings(self):
        """What the importer compares stays the same when another place is proven."""
        def key():
            return {uid: (f["title"], f["description"], f.get("cwe")) for uid, f in self.dojo().items()}
        self.site.finding("sqli", "/items/1", proven=True)
        before = key()
        self.site.finding("sqli", "/items/2", proven=True, text="other words")
        self.assertEqual(key(), before)

    def test_an_issue_proven_later_is_not_the_unproven_one(self):
        self.site.finding("sqli", "/a")
        unproven = set(self.dojo())
        self.site.finding("sqli", "/a", proven=True)
        self.assertFalse(unproven & set(self.dojo()))

    def test_an_address_the_importer_would_refuse_is_left_out_or_plain(self):
        for url, place in (("https://u:p@h.test/a b?token=x#y", "https://h.test/a%20b"), ("not a url", ""),
                           ("javascript:alert(1)", ""), ("https://h.test:8443/<x>", "https://h.test:8443/%3Cx%3E"),
                           ("https://[::1]:8/", "https://[::1]:8/"), ("https://[bad/", "")):
            self.assertEqual(it.place(url), place)


class SubmissionTests(_Case):
    def test_only_open_proven_issues_get_a_text(self):
        self.site.finding("sqli", "/a", proven=True)
        fixed = self.site.finding("ssrf", "/b", proven=True)
        self.site.retest("ssrf", fixed, issue_retest.FIXED)
        self.site.finding("xxe", "/c")
        self.site.finding("idor", "/d", tool=True)
        for platform in (submissions.HACKERONE, submissions.BUGCROWD):
            out = json.loads(submissions.render(self.data(), platform))
            [text] = out["submissions"]
            self.assertEqual(text["issue_id"], self.site.issue_id("sqli"))
            self.assertEqual(out["left_out"], {"unproven": 1, "tool_reported": 1, "closed_by_retest": 1})
            self.assertIs(out["submitted"], False)

    def test_the_fields_of_each_platform(self):
        self.site.finding("sqli", "/a", proven=True, severity="high")
        data = self.data()
        [h1] = submissions.submissions(data, submissions.HACKERONE)
        [bc] = submissions.submissions(data, submissions.BUGCROWD)
        self.assertTrue(h1["fields"]["weakness"].startswith("CWE-89: "))
        self.assertEqual(h1["fields"]["severity"], "high")
        self.assertRegex(h1["fields"]["cvss_vector"], r"^CVSS:3\.1/AV:")
        self.assertEqual(bc["fields"]["vrt"], "server_side_injection.sql_injection")

    def test_an_uncertain_category_stays_empty(self):
        self.site.finding("business_logic", "/a", proven=True)
        [text] = submissions.submissions(self.data(), submissions.BUGCROWD)
        self.assertEqual(text["fields"]["vrt"], "")
        self.assertIn("(choose: not certain from the proof)", text["markdown"])

    def test_the_mapped_classes_exist(self):
        from harness import categories
        self.assertLessEqual(set(submissions.VRT_BY_CLASS), set(categories.CANONICAL_CATEGORIES))


def _outside_code(markdown: str) -> str:
    """The Markdown without its code blocks and code spans: where a form would be read."""
    return re.sub(r"`[^`\n]*`", "", re.sub(r"(?ms)^```.*?^```$", "", markdown))


class HostileTextTests(_Case):
    def setUp(self):
        super().setUp()
        self.site.finding("sqli", "/a", proven=True, text=HOSTILE, parameter=HOSTILE)
        self.site.finding(HOSTILE, "/b", text=HOSTILE)
        self.site.check("xss", "/search", held=True, detail=HOSTILE)
        self.site.check("csrf", "/save", held=False, detail=HOSTILE)

    def documents(self):
        data = self.data()
        return {"junit": junit.render(data).decode(), "defectdojo": defectdojo.render(data).decode(),
                **{p: submissions.render(data, p).decode() for p in (submissions.HACKERONE, submissions.BUGCROWD)}}

    def test_no_format_holds_the_secret_or_an_unseen_character(self):
        for name, text in self.documents().items():
            with self.subTest(format=name):
                self.assertNotIn(SECRET, text)
                for char in ("\u202e", "\u200b", "\x07", "\\u202e", "\\u200b", "\\u0007"):
                    self.assertNotIn(char, text)

    def test_junit_stays_one_document(self):
        text = self.documents()["junit"]
        self.assertNotIn("<script", text)
        self.assertNotIn("<![CDATA[", text)
        names = [c.get("name") for c in self.junit().iter("testcase")]
        self.assertFalse([n for n in names if "\n" in n])

    def test_markdown_target_text_is_only_ever_code(self):
        texts = [t["markdown"] for p in (submissions.HACKERONE, submissions.BUGCROWD)
                 for t in submissions.submissions(self.data(), p)]
        texts += [f[name] for f in self.dojo().values()
                  for name in ("description", "steps_to_reproduce", "impact", "severity_justification") if name in f]
        self.assertGreater(len(texts), 4)
        for text in texts:
            bare = _outside_code(text)
            for sign in ("evil.example", "@everyone", "<", "](", "cmd|", "Bcc"):
                self.assertNotIn(sign, bare)
            self.assertNotIn("# CONFIRMED", bare)
        self.assertTrue(any("evil.example" in t for t in texts), "the fixture's text must be there to be tested")

    def test_a_title_is_one_line_and_no_formula(self):
        for finding in self.dojo().values():
            self.assertNotRegex(finding["title"], r"^[=+@\t\r-]|[\r\n]")

    def test_a_file_name_holds_no_target_text(self):
        for text in submissions.submissions(self.data(), submissions.HACKERONE):
            self.assertRegex(text["filename"], r"^hackerone-[A-Za-z0-9_-]+\.md$")


class SameExportTests(_Case):
    def test_the_formats_and_sarif_agree(self):
        from harness import sarif_adapter
        self.site.finding("sqli", "/a", proven=True)
        self.site.finding("xxe", "/c")
        exports = report_generator.export_issues_for_host(self.site.url("/"))
        sarif = {r["properties"]["issue_id"]: r["properties"]["observation_type"] != "candidate"
                 for r in sarif_adapter.export_issues_to_sarif(exports)["runs"][0]["results"]}
        self.assertEqual({i.issue_id: i.state == it.PROVEN for i in self.data().items}, sarif)


if __name__ == "__main__":
    unittest.main()
