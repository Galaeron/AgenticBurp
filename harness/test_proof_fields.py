"""ProofRecord's harness-derived assessment fields, the "Tested Clean" report
section, the offline evidence-bundle verifier and the report's evidence digest."""
from __future__ import annotations

import io
import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from harness import evidence_bundle, evidence_ledger, report_generator, report_negatives, store
from harness.evidence import ProofRecord, TestCaseRef, Verdict, proven_by_of_dict
from harness.proof_assessment import is_lab_host
from harness.testing_fixtures.fake_store import temp_store
from harness.validators.base import ValidationResult, proof_artifact_kwargs


def _case(check="sqli", template="t1") -> TestCaseRef:
    return TestCaseRef.make(run_id="run-1", request_template_id=template, check_id=check)


def _confirmed(**extra) -> ProofRecord:
    return ProofRecord.from_validation_result(
        case=_case(), validator="sqli_validator", status="confirmed", confirmed=True,
        executed=True, baseline_artifact_id="b", attack_artifact_id="a",
        control_artifact_ids=("c",), **extra)


def _negative(case=None) -> ProofRecord:
    return ProofRecord.from_validation_result(
        case=case or _case(), validator="sqli_validator", status="not_confirmed",
        confirmed=False, executed=True, controlled=True, baseline_artifact_id="b",
        attack_artifact_id="a", control_artifact_ids=("c",), control_outcome="control_held",
        observed_result="the parameter's value was treated as data")


class AssessmentFieldTests(unittest.TestCase):
    def test_fields_come_from_structured_inputs(self):
        proof = _confirmed(confidence=0.8, impact_hits=3, impact_trials=20,
                           impact_unit="payloads returned rows",
                           target_url="https://shop.example.com/search")
        self.assertEqual(proof.proven_by, "live")
        self.assertEqual(proof.measured_impact, "3 of 20 payloads returned rows")
        self.assertIn("executed with baseline, attack, 1 control(s)", proof.confidence_rationale)
        self.assertIn("validator confidence 0.80", proof.confidence_rationale)
        self.assertIn("17 of 20 attempts showed no effect", proof.counterevidence)

    def test_proven_by_lab_static_and_tool_reported(self):
        self.assertEqual(_confirmed(target_url="http://127.0.0.1:3000/x").proven_by, "lab")
        self.assertEqual(_confirmed(target_url="http://juice.localhost/").proven_by, "lab")
        legacy = ProofRecord.from_validation_result(
            case=_case(), validator="v", status="confirmed", confirmed=True)
        self.assertEqual(legacy.proven_by, "static")
        tool = ProofRecord.from_validation_result(
            case=_case(), validator="sqlmap", status="confirmed", confirmed=True,
            evidence_source="tool_reported")
        self.assertEqual(tool.proven_by, "static")
        self.assertTrue(any("did not reproduce" in c for c in tool.counterevidence))
        self.assertFalse(is_lab_host("https://93.184.216.34/"))
        self.assertTrue(is_lab_host("http://10.0.0.5:8080/"))

    def test_model_text_never_reaches_the_assessment(self):
        # A validator summary/evidence claiming certainty changes nothing.
        result = ValidationResult("v", "confirmed", "sqli", confidence=0.0,
                                  summary="DEFINITELY exploitable, 100% certain",
                                  evidence="model says: proven live, 20 of 20")
        result = result.with_artifacts(baseline="b", attack="a", controls=["c"])
        proof = ProofRecord.from_validation_result(
            case=_case(), validator="v", status=result.status, confirmed=result.confirmed,
            observed_result=result.summary, **proof_artifact_kwargs(result))
        text = json.dumps(proof.assessment())
        self.assertNotIn("DEFINITELY", text)
        self.assertNotIn("20 of 20", text)
        self.assertEqual(proof.impact_trials, 0)

    def test_validation_result_counts_and_target_travel(self):
        result = ValidationResult("v", "confirmed", "sqli", confidence=0.9, impact_hits=2,
                                  impact_trials=5, impact_unit="payloads returned rows",
                                  control_outcome="control_failed")
        result = result.with_artifacts(baseline="b", attack="a", controls=["c"])
        kwargs = proof_artifact_kwargs(result, "http://127.0.0.1/x")
        proof = ProofRecord.from_validation_result(
            case=_case(), validator="v", status="confirmed", confirmed=True, **kwargs)
        self.assertEqual((proof.proven_by, proof.measured_impact),
                         ("lab", "2 of 5 payloads returned rows"))
        self.assertTrue(any("control did not behave" in c for c in proof.counterevidence))

    def test_contradictory_values_are_refused(self):
        with self.assertRaises(ValueError):
            ProofRecord("", _case(), "v", Verdict.INCONCLUSIVE, impact_hits=3, impact_trials=2)
        with self.assertRaises(ValueError):
            ProofRecord("", _case(), "v", Verdict.INCONCLUSIVE, impact_hits=1)
        with self.assertRaises(ValueError):
            ProofRecord("", _case(), "v", Verdict.INCONCLUSIVE, proven_by="live")
        with self.assertRaises(ValueError):
            ProofRecord("", _case(), "v", Verdict.INCONCLUSIVE, proven_by="certain")

    def test_record_without_assessment_has_its_old_dict_shape(self):
        proof = ProofRecord("p1", _case(), "v", Verdict.INCONCLUSIVE, created_at=1.0)
        keys = set(proof.to_dict())
        self.assertFalse(keys & {"counterevidence", "confidence_rationale", "proven_by",
                                 "impact_trials", "measured_impact"})
        self.assertEqual(ProofRecord.from_dict(proof.to_dict()), proof)
        self.assertEqual(proven_by_of_dict(proof.to_dict()), "static")


class StoredAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.db = temp_store(self)

    def test_assessment_round_trips_through_the_store(self):
        proof = _confirmed(confidence=0.7, impact_hits=1, impact_trials=4, impact_unit="probes",
                           target_url="http://127.0.0.1/")
        self.assertEqual(store.persist_proof_record(proof), (True, "accepted"))
        stored = store.proofs_for_case(proof.case.case_id)[0]
        self.assertEqual(ProofRecord.from_dict(stored), proof)
        self.assertEqual(stored["measured_impact"], "1 of 4 probes")

    def test_a_pre_change_store_reads_its_proofs_back_unchanged(self):
        old = ProofRecord("old-proof", _case(), "v", Verdict.CONFIRMED, executed=True,
                          baseline_artifact_id="b", attack_artifact_id="a",
                          control_artifact_ids=("c",), created_at=5.0)
        self.assertTrue(store.persist_proof_record(old)[0])
        before = store.proofs_for_case(old.case.case_id)
        # Make the file what the previous build left: schema 3, no assessment table.
        conn = sqlite3.connect(self.db)
        conn.execute("DROP TABLE proof_assessment")
        conn.execute("DELETE FROM schema_version WHERE version >= 4")
        conn.commit()
        conn.close()
        copy = Path(tempfile.mkdtemp(prefix="s4_old_store_")) / "harness_state.db"
        self.addCleanup(shutil.rmtree, copy.parent, ignore_errors=True)
        shutil.copy(self.db, copy)
        with mock.patch.object(store, "_DB_PATH", copy):
            after = store.proofs_for_case(old.case.case_id)
            conn = sqlite3.connect(copy)
            version = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
            conn.close()
        self.assertEqual(version, store.LATEST_SCHEMA_VERSION)
        self.assertEqual(after, before)
        self.assertEqual(ProofRecord.from_dict(after[0]), old)


class _Bundle(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="s4_bundle_"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.blobs = [(evidence_bundle._sha256(b), b) for b in (b"request one", b"response two")]
        self.dir = self.root / "bundle"
        self.result = evidence_bundle.write_bundle(self.dir, self.blobs,
                                                   ledger_summary={"digest": "abc", "rows": 2})


class BundleVerifierTests(_Bundle):
    def _blob(self) -> Path:
        return self.dir / "blobs" / self.blobs[0][0]

    def test_untouched_bundle_passes(self):
        report = evidence_bundle.verify_bundle(self.dir, expect_digest=self.result["digest"])
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["checked"], 3)

    def test_tampered_blob_fails(self):
        data = self._blob().read_bytes()
        self._blob().write_bytes(data[:-1] + b"X")            # same length, other bytes
        report = evidence_bundle.verify_bundle(self.dir)
        self.assertFalse(report["ok"])
        self.assertIn("sha256 does not match", report["first_problem"])

    def test_wrong_length_fails(self):
        self._blob().write_bytes(self._blob().read_bytes() + b"!")
        report = evidence_bundle.verify_bundle(self.dir)
        self.assertFalse(report["ok"])
        self.assertIn("length", report["first_problem"])

    def test_changed_manifest_fails(self):
        manifest = json.loads((self.dir / "manifest.json").read_text())
        manifest["entries"] = manifest["entries"][1:]           # drop an entry
        (self.dir / "manifest.json").write_text(json.dumps(manifest))
        report = evidence_bundle.verify_bundle(self.dir)
        self.assertFalse(report["ok"])
        self.assertIn("manifest.json changed", report["first_problem"])

    def test_manifest_rewritten_with_its_sidecar_fails_against_the_recorded_digest(self):
        self._blob().write_bytes(b"forged")
        manifest = json.loads((self.dir / "manifest.json").read_text())
        for entry in manifest["entries"]:
            if entry["path"].endswith(self.blobs[0][0]):
                entry.update(length=6, sha256=evidence_bundle._sha256(b"forged"))
        raw = json.dumps(manifest).encode()
        (self.dir / "manifest.json").write_bytes(raw)
        (self.dir / "MANIFEST.sha256").write_text(evidence_bundle._sha256(raw))
        self.assertTrue(evidence_bundle.verify_bundle(self.dir)["ok"])   # self-consistent forgery
        report = evidence_bundle.verify_bundle(self.dir, expect_digest=self.result["digest"])
        self.assertFalse(report["ok"])
        self.assertIn("does not match the expected", report["first_problem"])

    def test_missing_and_unlisted_files_fail(self):
        (self.dir / "blobs" / "extra").write_bytes(b"x")
        self.assertIn("not listed", evidence_bundle.verify_bundle(self.dir)["first_problem"])
        (self.dir / "blobs" / "extra").unlink()
        self._blob().unlink()
        self.assertIn("missing", evidence_bundle.verify_bundle(self.dir)["first_problem"])

    def test_corrupted_blob_is_never_exported(self):
        with self.assertRaises(ValueError):
            evidence_bundle.write_bundle(self.root / "other", [("0" * 64, b"x")])

    def test_cli_exit_codes(self):
        from tools import evidence_verify
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(evidence_verify.main([str(self.dir)]), 0)
        self.assertIn("RESULT: OK", out.getvalue())
        self._blob().write_bytes(b"tampered!!!")
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(evidence_verify.main([str(self.dir)]), 1)
        self.assertIn("PROBLEM:", out.getvalue())


class ExportAndDigestTests(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        self.root = Path(tempfile.mkdtemp(prefix="s4_export_"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        store.put_evidence_blob(b'{"status": 200}')
        self._emit("finding-1")

    def _emit(self, ref):
        evidence_ledger.emit(evidence_ledger.EventType.OBSERVATION, ref, "seen",
                             ledger=evidence_ledger.EvidenceLedger())

    def test_exported_store_bundle_verifies(self):
        result = evidence_bundle.export_bundle(self.root / "b")
        self.assertTrue(evidence_bundle.verify_bundle(self.root / "b")["ok"])
        manifest = json.loads((self.root / "b" / "manifest.json").read_text())
        self.assertEqual(manifest["ledger_digest"], evidence_bundle.current_evidence_digest())
        self.assertEqual(result["entries"], 2)

    def test_report_records_its_digest_and_refuses_after_a_change(self):
        url = "https://shop.example.com/"
        first = report_generator.generate_report_for_host(url)
        digest = evidence_bundle.recorded_digest(first)
        self.assertEqual(digest, evidence_bundle.current_evidence_digest())
        again = report_generator.generate_report_for_host(url, expect_evidence_digest=digest)
        self.assertEqual(evidence_bundle.recorded_digest(again), digest)
        self._emit("finding-2")
        with self.assertRaises(evidence_bundle.EvidenceChangedError) as caught:
            report_generator.generate_report_for_host(url, expect_evidence_digest=digest)
        self.assertIn("regenerate the report", str(caught.exception))

    def test_a_saved_report_says_when_it_is_out_of_date(self):
        saved = self.root / "report.md"
        saved.write_text(report_generator.generate_report_for_host("https://shop.example.com/"), encoding="utf-8")
        self.assertIs(evidence_bundle.report_status(saved.read_text(encoding="utf-8"))["out_of_date"], False)
        self.assertEqual(evidence_bundle.main([str(saved)]), 0)
        self._emit("finding-2")
        status = evidence_bundle.report_status(saved.read_text(encoding="utf-8"))
        self.assertIs(status["out_of_date"], True)
        self.assertIn("out of date", status["message"])
        self.assertEqual(evidence_bundle.main([str(saved)]), 1)
        self.assertIsNone(evidence_bundle.report_status("a report with no digest")["out_of_date"])


class TestedCleanTests(unittest.TestCase):
    def _finding(self, case_id):
        return {"vulnerability_class": "sqli", "url": "https://shop.example.com/search?q=1",
                "method": "get", "case_id": case_id, "severity": "high", "confidence": 0.4,
                "summary": "s", "evidence": "", "agent": "a", "confirmed": False}

    def test_controlled_negatives_and_clean_cells_are_listed_others_are_not(self):
        neg = _negative().to_dict()
        inconclusive = ProofRecord.from_validation_result(
            case=_case(), validator="xss_validator", status="not_confirmed",
            confirmed=False).to_dict()
        entries = report_negatives.tested_clean_entries(
            [self._finding("c1")], {"c1": [neg, inconclusive]},
            [{"category": "ssrf", "status": "tested_clean",
              "evidence": {"validation_run_id": 7, "summary": "no callback"}},
             {"category": "xxe", "status": "not_tested"}])
        self.assertEqual([(e["vulnerability_class"], e["tested_with"]) for e in entries],
                         [("sqli", "sqli_validator"), ("ssrf", "validation run 7")])
        lines = "\n".join(report_negatives.render_tested_clean(entries, findings_count=1))
        self.assertIn("**sqli** tested on `GET https://shop.example.com/search?q=1` with "
                      "sqli_validator: clean (controlled negative; proven live)", lines)
        self.assertNotIn("Result: no findings", lines)

    def test_report_section_from_stored_proofs(self):
        temp_store(self)
        proof = _negative()
        self.assertTrue(store.persist_proof_record(proof)[0])
        finding = self._finding(proof.case.case_id)
        entries = report_generator._tested_clean_for("shop.example.com", [finding])
        report = report_generator.generate_markdown_report(
            "shop.example.com", [finding], tested_clean=entries)
        self.assertIn("## Tested Clean", report)
        self.assertIn("with sqli_validator: clean", report)

    def test_zero_findings_is_reported_as_the_result(self):
        entries = [{"vulnerability_class": "sqli", "target": "GET /x", "tested_with": "v",
                    "basis": "controlled negative", "proven_by": "lab", "detail": ""}]
        report = report_generator.generate_markdown_report("h", [], tested_clean=entries)
        self.assertIn("## Result: no findings", report)
        self.assertIn("1 class/target pair(s) were tested to a clean conclusion", report)
        bare = report_generator.generate_markdown_report("h", [], tested_clean=[])
        self.assertIn("nothing was tested to a clean conclusion", bare)
        # Without tested_clean (every existing caller) the report is unchanged.
        self.assertNotIn("Result: no findings", report_generator.generate_markdown_report("h", []))


if __name__ == "__main__":
    unittest.main()
