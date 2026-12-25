"""DELETE /engagement/{host}/evidence: nothing one host answered stays, another host's does.

Two clients share one store. Their requests go through the real run transport, so the
ledger events and the evidence blobs are the ones a run leaves behind."""
from __future__ import annotations

import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from harness import cache, host_wipe, run_handoff, store
from harness.evidence import ProofRecord, TestCaseRef
from harness.evidence_ledger import EventType, emit
from harness.models import AnalysisResponse, Finding, HttpExchange
from harness.principals import OwnershipFact
from harness.run_context import TypedRequest
from harness.testing_fixtures.fake_run import run_for
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.testing_fixtures.server_app import app_server, auth_client, set_section

setUpModule, tearDownModule = module_temp_store()
MINE, OTHER = "client-a.example", "client-b.example"


class HostWipeTests(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.out = self.root / "run-output"
        self.recordings = self.root / "recordings"
        self.recordings.mkdir()
        self.srv = app_server(self)
        set_section(self.srv, "runs", {"output_dir": str(self.out)})
        set_section(self.srv, "ollama", {"record": {"directory": str(self.recordings)}})
        self.srv._WIPE_ENDPOINT_ENABLED = True
        self.client = auth_client(self.srv.app)
        self.cache = cache.ExchangeCache(db_path=self.root / "cache.db")
        patcher = patch.object(cache, "_cache", self.cache)
        patcher.start()
        self.addCleanup(patcher.stop)
        for host in (MINE, OTHER):
            self._leave_evidence(host)

    def _send(self, host, case_ref, handler=None):
        def answer(request):
            return httpx.Response(200, text="BODY-OF-" + request.url.netloc.decode())
        run = run_for(self, [MINE, OTHER], handler=handler or answer)
        return asyncio.run(run.target_transport().execute(
            TypedRequest(method="GET", url=f"https://{host}/account"), capability="probe", case_ref=case_ref))

    def _leave_evidence(self, host):
        # A case that was tried and left no finding: sends, a decision without a URL, a proof.
        case = TestCaseRef.make(run_id=f"run-{host}", request_template_id=host, check_id="idor", finding_ref=f"lead-{host}")
        sent = self._send(host, case.case_id)
        emit(EventType.VALIDATION_DECISION, f"lead-{host}", f"quoted BODY-OF-{host}", data={"evidence": "x"},
             case_ref=case.case_id)
        proof = ProofRecord.from_validation_result(
            case=case, validator="idor_read", status="not_confirmed", confirmed=False, observed_result=f"BODY-OF-{host}",
            attack_artifact_id=sent.artifact_id)
        ok, why = store.persist_proof_record(proof)
        self.assertTrue(ok, why)
        exchange = HttpExchange(url=f"https://{host}/account", method="GET", response_body=f"BODY-OF-{host}")
        store.persist_findings(exchange, "a", [Finding(
            vulnerability_class="idor", confidence=0.5, summary=f"BODY-OF-{host}", evidence="e", suggested_test="t",
            basis="derived", finding_id=f"finding-{host}")])
        store.save_ownership_fact(OwnershipFact(object_ref=f"run:r|app:https://{host}|tenant:?|resource:/o/1",
                                                owner_principal_id="p", provenance=f"BODY-OF-{host}"))
        self.cache.put(exchange, AnalysisResponse(coordinator_model="m", dispatched_agents=[], agent_reports=[],
                                                  summary=f"BODY-OF-{host}"), "m", {})
        # What a finished run leaves beside the store.
        handoff = run_handoff.RunHandoff(f"run-{host}", host=host, base_url=f"https://{host}/", output_dir=self.out)
        handoff.finish("done")
        for name in (f"run-{host}.changes.json", f"run-{host}.egress.jsonl", f"run-{host}.json"):
            (self.out / name).write_text(json.dumps({"note": f"BODY-OF-{host}" if name.count(".") > 2 else ""}))
        (self.recordings / f"run-{host}.jsonl").write_text(f"BODY-OF-{host}\n")
        with (self.out / "lead_outcomes.jsonl").open("a") as index:
            index.write(json.dumps({"host": host, "lead": {"lead_id": host, "url": f"https://{host}/x",
                                                           "note": f"BODY-OF-{host}"}}) + "\n")

    def _dump(self) -> str:
        """Every byte of the store and of the files beside it (the run manifests aside)."""
        parts = []
        for path in (Path(store._DB_PATH), self.root / "cache.db"):
            conn = sqlite3.connect(path)
            try:
                for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
                    for row in conn.execute(f"SELECT * FROM {table}"):
                        parts.append(f"{table}: " + " | ".join(
                            v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v) for v in row))
            finally:
                conn.close()
        parts += [f"{p.name}\n{p.read_text()}" for p in sorted(self.root.rglob("*.json*"))
                  if p.is_file() and p.name.removeprefix("run-").removesuffix(".json") not in (MINE, OTHER)]
        return "\n".join(parts)

    def _wipe(self, host=MINE):
        reply = self.client.delete(f"/engagement/{host}/evidence")
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()

    @staticmethod
    def _lines_of(dump, host):
        return [line for line in dump.splitlines() if host in line]

    def test_nothing_of_the_host_stays_and_the_other_host_is_untouched(self):
        before = self._dump()
        self.assertGreater(len(self._lines_of(before, MINE)), 10)       # control: it was all there
        reply = self._wipe()
        after = self._dump()
        self.assertEqual(self._lines_of(after, MINE), [])
        self.assertEqual(self._lines_of(after, OTHER), self._lines_of(before, OTHER))
        self.assertGreaterEqual(reply["wiped"]["ledger_events"], 2)
        self.assertEqual((reply["wiped"]["evidence_blobs"], reply["wiped"]["proof_records"],
                          reply["wiped"]["ownership_facts"], reply["wiped"]["cache_entries"],
                          reply["wiped"]["indexed_leads"]), (2, 1, 1, 1, 1))
        self.assertEqual(sorted(reply["files"]), sorted(
            f"run-{MINE}.{kind}" for kind in ("handoff.json", "changes.json", "egress.jsonl", "jsonl")))
        self.assertEqual(reply["not_removed"], {"files": [], "running_jobs": []})
        self.assertIn("run manifests", reply["kept"])
        from harness.evidence_ledger import verify_ledger
        self.assertTrue(verify_ledger(store._DB_PATH)["ok"])

    def test_a_blob_both_hosts_name_stays_until_the_second_wipe(self):
        def same(request):
            return httpx.Response(200, text="SHARED-LOGIN-PAGE")
        for host in (MINE, OTHER):
            self._send(host, f"case-shared-{host}", handler=same)
        self._wipe()
        self.assertIn("SHARED-LOGIN-PAGE", self._dump())
        self._wipe(OTHER)
        self.assertNotIn("SHARED-LOGIN-PAGE", self._dump())

    def test_a_request_record_no_event_names_goes_too(self):
        for host in (MINE, OTHER):
            store.put_evidence_blob(json.dumps({"method": "GET", "url": f"https://{host}/orphan"}).encode())
        self._wipe()
        dump = self._dump()
        self.assertNotIn(f"{MINE}/orphan", dump)
        self.assertIn(f"{OTHER}/orphan", dump)

    def test_another_port_is_another_host(self):
        self._send(f"{MINE}:8443", "case-port")
        self._wipe()
        self.assertEqual([line for line in self._lines_of(self._dump(), MINE) if f"{MINE}:8443" not in line], [])
        self.assertTrue(store.ledger_events_for("case-port"))

    def test_a_running_job_keeps_its_files_and_the_answer_says_so(self):
        job = {"job_id": f"run-{MINE}", "host": MINE, "base_url": f"https://{MINE}/", "status": "running"}
        with patch.dict(self.srv._INVESTIGATE_JOBS, {job["job_id"]: job}):
            reply = self._wipe()
        self.assertEqual((reply["files"], reply["not_removed"]["running_jobs"]), ([], [f"run-{MINE}"]))
        self.assertTrue((self.out / f"run-{MINE}.handoff.json").is_file())

    def test_a_run_id_never_leads_out_of_the_folder(self):
        victim = self.root / "victim.handoff.json"
        victim.write_text("{}")
        done = host_wipe.wipe_files(MINE, {"../victim"}, output_dir=self.out, journal_path=self.root / "none.db")
        self.assertEqual(done["files"], [])
        self.assertTrue(victim.is_file())


if __name__ == "__main__":
    unittest.main()
