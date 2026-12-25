"""The report's heading for a confirmed finding follows its linked proof, not its class.

Findings and proof records go through the real store and are read back through the
Markdown report, the issue export and SARIF."""
from __future__ import annotations

import importlib
import pkgutil
import unittest

import harness.validators as validators
from harness import report_generator, sarif_adapter, store
from harness.evidence import ProofRecord, TestCaseRef
from harness.finding_triage import OBSERVING_LEGS
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.validators.base import Validator

setUpModule, tearDownModule = module_temp_store()
BASE = "https://shop.example.com"
EXPLOIT, OBSERVED, UNLINKED = ("### Confirmed Exploits", "### Confirmed Observations",
                               "### Confirmed Without a Linked Exchange")


class ProofBasisTests(unittest.TestCase):
    def setUp(self):
        temp_store(self)

    def _store(self, cls, leg, *, live=True, source=""):
        case = TestCaseRef.make(run_id="r", request_template_id=cls + leg, check_id=cls)
        roles = dict(executed=True, baseline_artifact_id="b", attack_artifact_id="a",
                     control_artifact_ids=("c",)) if live else {}
        proof = ProofRecord.from_validation_result(case=case, validator=leg, status="confirmed", confirmed=True,
                                                   observed_result="seen", evidence_source=source, **roles)
        ok, why = store.persist_proof_record(proof)
        self.assertTrue(ok, why)
        store.persist_findings(HttpExchange(url=f"{BASE}/{leg}", method="GET"), "a", [Finding(
            vulnerability_class=cls, confidence=0.9, severity="medium", summary=cls, evidence="e", suggested_test="t",
            basis="derived", confirmed=True, proof_id=proof.proof_id, case_id=case.case_id)])

    def _section_of(self, report, leg):
        return report[:report.index(f"{BASE}/{leg}")].rsplit("\n### Confirmed ", 1)[-1].split("\n", 1)[0]

    def test_each_finding_sits_under_the_heading_its_proof_supports(self):
        self._store("nosql", "nosql")                           # a class with no leg tier, proven by an attack
        self._store("business_logic", "business_flow")
        self._store("csp", "csp_validator")                     # read from headers, whoever sent the request
        self._store("sqli", "inband_injection", live=False)     # confirmed, no exchange named
        report = report_generator.generate_report_for_host(BASE)
        for leg, heading in (("nosql", EXPLOIT), ("business_flow", EXPLOIT), ("csp_validator", OBSERVED),
                             ("inband_injection", UNLINKED)):
            self.assertEqual("### Confirmed " + self._section_of(report, leg), heading, leg)
        self.assertIn("**2** are confirmed EXPLOITS", report)
        self.assertNotIn("not a live exploit", report)

    def test_exports_say_the_same(self):
        self._store("nosql", "nosql")
        self._store("csp", "csp_validator")
        self._store("sqli", "sqlmap", live=False, source="tool_reported")
        exports = report_generator.export_issues_for_host(BASE)
        self.assertEqual({e["vulnerability_class"]: (e["proof_kind"], e["evidence_maturity"]) for e in exports
                          if e["confirmed"]},
                         {"nosql": ("live_replay", "confirmed"), "csp": ("observation", "confirmed_observation")})
        results = sarif_adapter.export_issues_to_sarif(exports)["runs"][0]["results"]
        self.assertEqual({r["ruleId"]: (r["properties"]["observation_type"], r["properties"]["proofKind"])
                          for r in results},
                         {"nosql": ("confirmed_exploit", "live_replay"),
                          "csp": ("confirmed_observation", "observation"), "sqli": ("candidate", "tool_reported")})
        report = report_generator.generate_report_for_host(BASE)
        self.assertIn("## Tool-Reported Findings (not reproduced)", report)

    def test_control_only_live_attacks_need_no_split(self):
        self._store("nosql", "nosql")
        report = report_generator.generate_report_for_host(BASE)
        self.assertIn("## Confirmed Findings", report)
        for heading in (EXPLOIT, OBSERVED, UNLINKED):
            self.assertNotIn(heading, report)

    def test_every_passive_validator_is_an_observing_leg(self):
        for module in pkgutil.iter_modules(validators.__path__):
            importlib.import_module(f"harness.validators.{module.name}")
        found, todo = {}, [Validator]
        while todo:
            for sub in todo.pop().__subclasses__():
                todo.append(sub)
                if sub.__module__.startswith("harness.validators."):
                    found[sub.name] = sub.active
        self.assertEqual({n for n, active in found.items() if not active and n != "base"} - OBSERVING_LEGS, set())
        self.assertEqual(OBSERVING_LEGS - set(found), set())


if __name__ == "__main__":
    unittest.main()
