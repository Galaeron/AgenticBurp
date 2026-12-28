"""The web UI (harness/server_routes_ui.py) through real HTTP routes of a real app.

Auth, the CSRF controls, starting and stopping a run the way the page does it, the
per-run operating profile, and the read routes, each with a negative control. The
investigation itself is a stub that waits to be cancelled; no target or provider I/O."""
import asyncio
import copy
import json
import re
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from pathlib import Path

from harness import activity_feed, events, run_manifest, server_app, server_routes_ui, store, unsafe_mode
from harness.instrumentation import RunInstrumentation
from harness.models import Finding, HttpExchange
from harness.test_pairing_contract import PairingCallerTests
from harness.testing_fixtures.fake_run import stub_marker_start_check
from harness.testing_fixtures.server_app import set_section

HOST = "captured.example"
START = f"/engagement/{HOST}/investigate"
PROFILE_START = f"/ui/api/engagement/{HOST}/investigate"


class WebUiRouteTests(unittest.TestCase):
    POLL_SECONDS = 15.0

    def setUp(self):
        self.fixture = PairingCallerTests("test_health_is_liveness_and_pairing_requires_credential")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.server = self.fixture.server
        self.server.orchestrator.allowed_hosts = [HOST]
        self.server.orchestrator.config = self.server.config
        self.server.orchestrator.validator_registry = SimpleNamespace(active_enabled=True)
        self.server.orchestrator.agent_manager.agents = {}
        set_section(self.server, "runs", {"output_dir": self.fixture.tmp.name})
        self.client = self.fixture.client
        self.auth = dict(self.fixture.auth)
        stub_marker_start_check(self)  # target I/O is forbidden below; the check has its own tests
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        stub_marker_start_check(self)  # target I/O is forbidden below; the check has its own tests
        for target in ("httpx.HTTPTransport.handle_request", "httpx.AsyncHTTPTransport.handle_async_request",
                       "harness.run_context.TargetTransport.execute"):
            guard = patch(target, side_effect=AssertionError("no target or provider I/O"))
            guard.start()
            self.addCleanup(guard.stop)
        git = patch.object(run_manifest, "_git_state", return_value=(None, None))
        git.start()
        self.addCleanup(git.stop)
        self.calls: list[str] = []
        self.server.orchestrator.investigate_engagement = self._waiting("server")

    def _waiting(self, label):
        async def waiting(base_url, roles, **kwargs):
            self.calls.append(label)
            # The job hands the engagement its run; findings name it (no ambient run).
            store.persist_findings(HttpExchange(url=f"https://{HOST}/partial", method="GET"), "synthetic",
                                   [Finding(vulnerability_class="information_disclosure", severity="info",
                                            confidence=0.7, summary=f"UI_{label.upper()}", evidence="ordinary",
                                            suggested_test="Review captured metadata", basis="derived")],
                                   run_id=kwargs["run_context"].run_id)
            await asyncio.Event().wait()
        return waiting

    def poll(self, job_id, expected):
        deadline = time.monotonic() + self.POLL_SECONDS
        while True:
            reply = self.client.get(f"/ui/api/runs/{job_id}", headers=self.auth)
            self.assertEqual(reply.status_code, 200, reply.text)
            if reply.json()["status"] == expected:
                return reply.json()
            if time.monotonic() >= deadline:
                self.fail(f"job did not reach {expected}: {reply.text}")
            time.sleep(0.01)

    def wait_calls(self, n):
        deadline = time.monotonic() + self.POLL_SECONDS
        while len(self.calls) < n and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(self.calls), n)

    def start(self, path=START, **extra):
        body = {"base_url": f"https://{HOST}/", "active_discovery": False, **extra}
        reply = self.client.post(path, json=body, headers=self.auth)
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()

    # -- the page --------------------------------------------------------------

    def test_the_page_is_public_static_and_locked_down(self):
        media_of = {".js": "text/javascript", ".css": "text/css"}
        files = [(path, media_of.get(Path(name).suffix, "text/html"))
                 for path, (name, _) in server_routes_ui.UI_FILES.items()]
        self.assertGreater(len(files), 3, "the scripts are served one file per view")
        for path, media in files:
            with self.subTest(path=path):
                reply = self.client.get(path)
                self.assertEqual(reply.status_code, 200)
                self.assertTrue(reply.headers["content-type"].startswith(media))
                csp = reply.headers["content-security-policy"]
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertIn("script-src 'self'", csp)
                self.assertNotIn("unsafe-inline", csp)
                self.assertEqual(reply.headers["x-content-type-options"], "nosniff")
                self.assertNotIn("synthetic-r02-token", reply.text)
        # No script parses server data as HTML.
        for name in server_routes_ui.UI_SCRIPTS:
            script = self.client.get(f"/ui/{name}").text
            for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                         "new Function", "DOMParser"):
                with self.subTest(script=name, sink=sink):
                    self.assertNotIn(sink, script)
        # The page loads exactly the served scripts, in order, and no inline script.
        page = self.client.get("/ui").text
        self.assertEqual(re.findall(r'<script src="/ui/([^"]+)" defer></script>', page), list(server_routes_ui.UI_SCRIPTS))
        self.assertEqual(page.count("<script"), len(server_routes_ui.UI_SCRIPTS))
        # Control: a script the page does not list is not served.
        self.assertEqual(self.client.get("/ui/other.js").status_code, 401)

    def test_the_script_split_keeps_each_file_small(self):
        for name in server_routes_ui.UI_SCRIPTS:
            with self.subTest(script=name):
                lines = (server_routes_ui.UI_DIR / name).read_text(encoding="utf-8").count("\n")
                self.assertLess(lines, 350)

    def test_tier_badges_keep_unsafe_reproduced_below_confirmed_and_unknown_verbatim(self):
        app = (server_routes_ui.UI_DIR / "app.js").read_text(encoding="utf-8")
        tiers = re.search(r"const TIER = \{(.*?)\};", app, re.S).group(1)
        keys = re.findall(r'"?([A-Z-]+)"?: \{ label: "([^"]+)", kind: "(\w+)" \}', tiers)
        # Report order: confirmed, then unsafe-reproduced in the unsafe red with its own label.
        self.assertEqual([k for k, _, _ in keys], ["CONFIRMED", "UNSAFE-REPRODUCED", "SUSPECTED", "LEAD"])
        self.assertEqual(keys[1][1:], ("UNSAFE-REPRODUCED (below confirmed)", "unsafe"))
        self.assertNotEqual(keys[1][2], keys[0][2])   # never drawn as confirmed
        # snake_case and lowercase states map to the same entry; an unknown tier is its own text, muted.
        self.assertIn('toUpperCase().replace(/_/g, "-")', app)
        self.assertIn('badge((t ? t.label : String(state)) + (suffix || ""), t ? t.kind : "muted")', app)
        # Measured impact shows only with a denominator.
        self.assertIn("trials <= 0", app)
        runs = (server_routes_ui.UI_DIR / "runs.js").read_text(encoding="utf-8")
        self.assertNotIn("const TIER", runs)   # one tier map for the whole page
        for used in ("proofBasis(f.proof)", "exploredLeads(S.findings.explored_leads)",
                     "testedClean(S.findings.tested_clean)"):
            self.assertIn(used, runs)

    def test_public_reads_are_exactly_the_static_files(self):
        self.assertEqual(set(server_routes_ui.UI_FILES), {p for p in server_app._PUBLIC_READS if p.startswith("/ui")})
        # Control: a /ui/api read is not public.
        self.assertEqual(self.client.get("/ui/api/overview").status_code, 401)

    # -- auth ------------------------------------------------------------------

    def test_every_ui_api_read_needs_the_token(self):
        for path in ("/ui/api/overview", "/ui/api/runs", "/ui/api/agents", "/ui/api/catalog",
                     "/ui/api/runs/nojob/events", "/ui/api/runs/nojob/findings",
                     "/ui/api/runs/nojob/reports", "/ui/api/runs/nojob/artifacts/manifest"):
            for headers in ({}, {"Authorization": "Bearer synthetic-wrong-token"}):
                with self.subTest(path=path, headers=bool(headers)):
                    reply = self.client.get(path, headers=headers)
                    self.assertEqual(reply.status_code, 401, reply.text)
                    self.assertNotIn("synthetic-r02-token", reply.text)
        # Control: the same reads with the token.
        for path in ("/ui/api/overview", "/ui/api/runs", "/ui/api/agents", "/ui/api/catalog"):
            self.assertEqual(self.client.get(path, headers=self.auth).status_code, 200, path)

    def test_starting_needs_the_token(self):
        for path in (START, PROFILE_START):
            with self.subTest(path=path):
                body = {"base_url": f"https://{HOST}/", "operating_profile": "workstation"}
                self.assertEqual(self.client.post(path, json=body).status_code, 401)
                self.assertEqual(self.client.post(path, json=body,
                                                  headers={"Authorization": "Bearer wrong"}).status_code, 401)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.server._INVESTIGATE_JOBS, {})

    # -- CSRF ------------------------------------------------------------------

    def test_cross_site_and_cross_origin_requests_are_refused(self):
        body = {"base_url": f"https://{HOST}/", "operating_profile": "workstation"}
        for extra in ({"Sec-Fetch-Site": "cross-site"}, {"Origin": "http://attacker.example"},
                      {"Origin": "null"}):
            for method, path in (("POST", START), ("POST", PROFILE_START), ("GET", "/ui/api/runs")):
                with self.subTest(extra=extra, path=path):
                    headers = {**self.auth, **extra}
                    reply = (self.client.post(path, json=body, headers=headers) if method == "POST"
                             else self.client.get(path, headers=headers))
                    self.assertEqual(reply.status_code, 403, reply.text)
        self.assertEqual(self.calls, [])
        # Control: the page's own same-origin fetch (Origin = the server, same-origin) is let through.
        same = {**self.auth, "Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"}
        self.assertEqual(self.client.get("/ui/api/runs", headers=same).status_code, 200)
        reply = self.client.post(START, json={"base_url": f"https://{HOST}/", "active_discovery": False}, headers=same)
        self.assertEqual(reply.status_code, 200, reply.text)

    # -- start and stop ----------------------------------------------------------

    def test_a_run_started_and_stopped_the_way_the_page_does_it(self):
        job = self.start()
        self.wait_calls(1)
        listed = self.client.get("/ui/api/runs", headers=self.auth).json()["jobs"]
        row = next(j for j in listed if j["job_id"] == job["job_id"])
        self.assertEqual(row["status"], "running")
        # The profile the run's manifest recorded: the server's own.
        self.assertEqual(row["profile"], self.server.config["operating_profile"])
        self.assertEqual(row["source"], "job")
        self.assertIn("requests", row["progress"])
        self.assertIn("elapsed_seconds", row["progress"])
        findings = self.client.get(f"/ui/api/runs/{job['job_id']}/findings", headers=self.auth).json()["findings"]
        self.assertEqual([f["summary"] for f in findings], ["UI_SERVER"])
        cancel = f"{START}/{job['job_id']}/cancel"
        # Negative control: a stop without the token is refused and the run keeps running.
        self.assertEqual(self.client.post(cancel).status_code, 401)
        self.assertEqual(self.client.get(f"/ui/api/runs/{job['job_id']}", headers=self.auth).json()["status"], "running")
        self.assertEqual(self.client.post(cancel, headers=self.auth).status_code, 200)
        done = self.poll(job["job_id"], "cancelled")
        self.assertTrue(done["result"]["partial"])
        self.assertEqual(self.calls, ["server"])

    def test_a_run_outside_scope_is_refused(self):
        reply = self.client.post("/engagement/other.example/investigate",
                                 json={"base_url": "https://other.example/"}, headers=self.auth)
        self.assertEqual(reply.status_code, 403)
        self.assertEqual(self.calls, [])

    # -- per-run operating profile -------------------------------------------------

    def _profile_orchestrator(self, active):
        built = []

        def build(srv, name):
            orch = copy.copy(srv.orchestrator)
            orch.config = dict(srv.config, operating_profile=name)
            orch.validator_registry = SimpleNamespace(active_enabled=active)
            orch.investigate_engagement = self._waiting("profile:" + name)
            built.append(name)
            return orch
        return build, built

    def test_a_per_run_profile_runs_on_its_own_orchestrator_and_stops(self):
        build, built = self._profile_orchestrator(active=True)
        with patch.object(server_routes_ui, "_build_profile_orchestrator", build):
            job = self.start(PROFILE_START, operating_profile="workstation")
            self.wait_calls(1)
            self.assertEqual(self.calls, ["profile:workstation"])
            self.assertEqual(job["profile"], "workstation")
            # Listed and capped with the server's own jobs; stopped by the ordinary route.
            self.assertIn(job["job_id"], self.server._INVESTIGATE_JOBS)
            row = self.client.get(f"/ui/api/runs/{job['job_id']}", headers=self.auth).json()
            self.assertEqual(row["profile"], "workstation")
            self.assertEqual(self.client.post(f"{START}/{job['job_id']}/cancel", headers=self.auth).status_code, 200)
            self.poll(job["job_id"], "cancelled")
            # A second run on the same profile reuses its orchestrator.
            self.start(PROFILE_START, operating_profile="workstation")
            self.assertEqual(built, ["workstation"])

    def test_a_profile_never_bypasses_the_master_switch(self):
        build, built = self._profile_orchestrator(active=True)
        self.server.orchestrator.validator_registry = SimpleNamespace(active_enabled=False)
        with patch.object(server_routes_ui, "_build_profile_orchestrator", build):
            reply = self.client.post(PROFILE_START, json={"base_url": f"https://{HOST}/",
                                                           "operating_profile": "deep-assessment"}, headers=self.auth)
        self.assertEqual(reply.status_code, 403, reply.text)
        self.assertEqual((built, self.calls, self.server._INVESTIGATE_JOBS), ([], [], {}))

    def test_a_profile_without_active_validation_is_refused(self):
        build, built = self._profile_orchestrator(active=False)
        with patch.object(server_routes_ui, "_build_profile_orchestrator", build):
            reply = self.client.post(PROFILE_START, json={"base_url": f"https://{HOST}/",
                                                           "operating_profile": "passive-only"}, headers=self.auth)
        self.assertEqual(reply.status_code, 403, reply.text)
        self.assertEqual(built, ["passive-only"])
        self.assertEqual((self.calls, self.server._INVESTIGATE_JOBS), ([], {}))

    def test_an_unknown_profile_is_refused(self):
        reply = self.client.post(PROFILE_START, json={"base_url": f"https://{HOST}/", "operating_profile": "turbo"},
                                 headers=self.auth)
        self.assertEqual(reply.status_code, 422)
        self.assertEqual(self.calls, [])

    def test_the_real_profile_builder_resolves_the_profile(self):
        from harness.orchestrator import Orchestrator
        srv = SimpleNamespace(config=copy.deepcopy(self.server.config), explicit_keys=frozenset())
        before = copy.deepcopy(srv.config)
        with patch.object(Orchestrator, "__init__", return_value=None) as init:
            server_routes_ui._build_profile_orchestrator(srv, "workstation")
        config = init.call_args.args[0]
        self.assertEqual(config["operating_profile"], "workstation")
        self.assertEqual(srv.config, before)   # the server's own config is not touched
        from harness.config_schema import resolve_operating_profile
        resolved = resolve_operating_profile(config, "workstation", explicit_keys=set())
        self.assertTrue(resolved["validators"]["active_enabled"])
        # Control: an operator key in config.local.yaml wins over the enabling profile.
        kept = resolve_operating_profile(config, "workstation", explicit_keys={"validators.active_enabled"})
        self.assertFalse(kept["validators"]["active_enabled"])

    def test_the_profile_view_reads_the_profile_orchestrators_typed_settings(self):
        # Routes read the typed `srv.settings`: a profile run's view must
        # hand out the profile orchestrator's, not the server's own.
        profile_settings = object()
        orch = SimpleNamespace(config={"operating_profile": "workstation"}, settings=profile_settings)
        view = server_routes_ui._ProfileServer(self.server, orch)
        self.assertIs(view.settings, profile_settings)
        self.assertIs(view.config, orch.config)
        # Control: everything else still reads through to the server.
        self.assertIsNot(self.server.settings, profile_settings)
        self.assertIs(view._INVESTIGATE_JOBS, self.server._INVESTIGATE_JOBS)

    # -- the run manager ---------------------------------------------------------------

    def _past_run(self, run_id, *, profile="laptop", secret=None, unsafe=None):
        """A run an earlier server process (or the CLI) wrote: its manifest and handoff only.
        `unsafe`, when given, is the acknowledgement its manifest records."""
        out = Path(self.server.config["runs"]["output_dir"])
        config = {"operating_profile": profile,
                  **({"password": secret, "note": "token synthetic-r02-token"} if secret else {})}
        (out / f"{run_id}.json").write_text(json.dumps({
            "unsafe_mode": unsafe_mode.manifest_block(unsafe),
            "schema_version": 1, "run_id": run_id, "target_identifier": HOST, "config": config,
            "started_at": 1000.0, "finished_at": 1090.0, "completion_status": "done",
            "request_count": 42, "confirmed_issues": 1,
            "finding_summary": {"records": 3, "unproven_records": 2}}), encoding="utf-8")
        (out / f"{run_id}.handoff.json").write_text(json.dumps({
            "run_id": run_id, "base_url": f"https://{HOST}/app/", "host": HOST,
            "phases": {"begun": ["discovery"], "completed": ["discovery"]},
            "untested": {"endpoints": {"count": 2}}}), encoding="utf-8")

    def _persist_for_run(self, run_id, summary):
        store.persist_findings(HttpExchange(url=f"https://{HOST}/app/x", method="GET"), "synthetic",
                               [Finding(vulnerability_class="information_disclosure", severity="low",
                                        confidence=0.6, summary=summary, evidence="ordinary",
                                        suggested_test="Review", basis="derived")], run_id=run_id)

    def test_the_run_manager_lists_past_and_running_runs_with_counts(self):
        self._past_run("pastrun01")
        out = Path(self.server.config["runs"]["output_dir"])
        (out / "notes.json").write_text(json.dumps({"unrelated": True}), encoding="utf-8")
        job = self.start()
        self.wait_calls(1)
        listed = self.client.get("/ui/api/runs", headers=self.auth).json()
        self.assertEqual([j["job_id"] for j in listed["jobs"]], [job["job_id"]])
        records = {r["job_id"]: r for r in listed["records"]}
        # The running job's own manifest is not listed a second time; a JSON file that
        # is not a run manifest is not a run (negative controls).
        self.assertEqual(set(records), {"pastrun01"})
        past = records["pastrun01"]
        self.assertEqual((past["source"], past["status"], past["profile"], past["host"]),
                         ("record", "done", "laptop", HOST))
        self.assertEqual((past["started_at"], past["finished_at"], past["progress"]["elapsed_seconds"]),
                         (1000.0, 1090.0, 90.0))
        self.assertEqual(past["counts"], {"findings": 3, "unproven": 2, "confirmed_issues": 1, "requests": 42})
        # One past run: its detail (base URL and untested counts from its handoff) and its findings.
        detail = self.client.get("/ui/api/runs/pastrun01", headers=self.auth).json()
        self.assertEqual(detail["base_url"], f"https://{HOST}/app/")
        self.assertEqual(detail["progress"]["untested"], {"endpoints": 2})
        self._persist_for_run("pastrun01", "UI_PAST")
        self._persist_for_run("otherrun", "UI_OTHER")
        found = self.client.get("/ui/api/runs/pastrun01/findings", headers=self.auth).json()
        self.assertEqual([f["summary"] for f in found["findings"]], ["UI_PAST"])
        state = found["findings"][0]["lifecycle_state"]   # as the store gave it
        self.assertEqual(found["counts"]["by_state"], {state: 1})
        self.assertEqual(self.client.get("/ui/api/runs/norun99", headers=self.auth).status_code, 404)
        self.assertEqual(self.client.post(f"{START}/{job['job_id']}/cancel", headers=self.auth).status_code, 200)
        self.poll(job["job_id"], "cancelled")

    def _lead_line(self, run_id, lead_id, state, **lead):
        out = Path(self.server.config["runs"]["output_dir"])
        line = {"run_id": run_id, "host": HOST, "at": "2026-12-22T00:00:00+00:00",
                "lead": {"lead_id": lead_id, "state": state, "vulnerability_class": "sqli", "method": "GET",
                         "url": f"https://{HOST}/{lead_id}", "parameter": {"location": "query", "name": "q"},
                         "impact": {"hits": 0, "trials": 0, "unit": ""}, "counterevidence": [], "proof": {}, **lead}}
        with (out / "lead_outcomes.jsonl").open("a", encoding="utf-8") as index:
            index.write(json.dumps(line) + "\n")

    def test_findings_carry_proof_basis_explored_leads_and_tested_clean(self):
        self._past_run("pastrun05")
        rows = [{"summary": "UI_PROVEN", "lifecycle_state": "CONFIRMED", "case_id": "case-a", "proof_id": "p2",
                 "vulnerability_class": "header_injection", "method": "GET", "url": f"https://{HOST}/h"},
                {"summary": "UI_OLD", "lifecycle_state": "SUSPECTED", "case_id": "case-b", "proof_id": "p3"},
                {"summary": "UI_UNBOUND", "lifecycle_state": "LEAD"}]
        proofs = {"case-a": [{"proof_id": "p1", "verdict": "inconclusive", "validator": "header_injection"},
                             {"proof_id": "p2", "verdict": "confirmed", "validator": "header_injection",
                              "executed": True, "proven_by": "lab", "impact_hits": 1, "impact_trials": 3,
                              "impact_unit": "query parameters injected a response header",
                              "measured_impact": "1 of 3 query parameters injected a response header",
                              "counterevidence": ["one parameter was reflected encoded"],
                              "confidence_rationale": "control held; 1 of 3 probes"}],
                  # A record written before the assessment fields: proven_by from what it did record.
                  "case-b": [{"proof_id": "p3", "verdict": "controlled_negative", "validator": "csrf",
                              "executed": True, "observed_result": "token enforced"}]}
        rows[1].update(vulnerability_class="csrf", method="POST", url=f"https://{HOST}/form")
        self._lead_line("pastrun05", "l-lead", "lead", counterevidence=["baseline missing"])
        self._lead_line("pastrun05", "l-unsafe", "unsafe-reproduced",
                        proof={"verdict": "inconclusive", "validator": "replay", "proven_by": "live"})
        self._lead_line("pastrun05", "l-conf", "confirmed", proof={"verdict": "confirmed", "validator": "sqlmap"})
        self._lead_line("otherrun", "l-other", "confirmed")   # control: another run's lead
        self._lead_line("pastrun05", "l-lead", "lead", counterevidence=["baseline missing", "quote not found"])
        coverage = [{"category": "xss", "status": "tested_clean", "evidence": {"validation_run_id": "v9"}},
                    {"category": "ssrf", "status": "untested"}]
        with patch.object(self.server, "_attempt_findings", return_value=copy.deepcopy(rows)), \
                patch.object(store, "proofs_for_case", side_effect=lambda case: proofs.get(case, [])), \
                patch.object(store, "coverage_report", return_value=coverage):
            found = self.client.get("/ui/api/runs/pastrun05/findings", headers=self.auth).json()
        by_summary = {f["summary"]: f for f in found["findings"]}
        self.assertEqual(by_summary["UI_PROVEN"]["proof"], {
            "proof_id": "p2", "verdict": "confirmed", "validator": "header_injection", "proven_by": "lab",
            "impact_hits": 1, "impact_trials": 3, "impact_unit": "query parameters injected a response header",
            "measured_impact": "1 of 3 query parameters injected a response header",
            "counterevidence": ["one parameter was reflected encoded"],
            "confidence_rationale": "control held; 1 of 3 probes"})
        self.assertEqual(by_summary["UI_OLD"]["proof"],
                         {"proof_id": "p3", "verdict": "controlled_negative", "validator": "csrf", "proven_by": "live"})
        self.assertIsNone(by_summary["UI_UNBOUND"]["proof"])
        self.assertEqual(found["counts"]["by_state"], {"CONFIRMED": 1, "SUSPECTED": 1, "LEAD": 1})
        # Leads: this run's only, newest record per lead, in tier order; unsafe-reproduced is its own count.
        leads = found["explored_leads"]
        self.assertEqual([(l["lead_id"], l["state"]) for l in leads],
                         [("l-conf", "confirmed"), ("l-unsafe", "unsafe-reproduced"), ("l-lead", "lead")])
        self.assertEqual(leads[2]["counterevidence"], ["baseline missing", "quote not found"])
        self.assertEqual(found["counts"]["by_lead_tier"], {"confirmed": 1, "unsafe-reproduced": 1, "lead": 1})
        # Tested clean: the controlled negative and the tested_clean coverage cell, never the untested one.
        self.assertEqual([(e["vulnerability_class"], e["target"], e["basis"]) for e in found["tested_clean"]],
                         [("csrf", f"POST https://{HOST}/form", "controlled negative"),
                          ("xss", "the host", "coverage cell")])

    def test_findings_of_a_run_with_no_leads_or_proofs_have_empty_sections(self):
        self._past_run("pastrun06")
        self._persist_for_run("pastrun06", "UI_PLAIN")
        self._lead_line("otherrun", "l-other", "unsafe-reproduced")   # another run's lead only
        found = self.client.get("/ui/api/runs/pastrun06/findings", headers=self.auth).json()
        self.assertEqual([f["summary"] for f in found["findings"]], ["UI_PLAIN"])
        self.assertIsNone(found["findings"][0]["proof"])
        self.assertEqual((found["explored_leads"], found["counts"]["by_lead_tier"]), ([], {}))
        self.assertEqual(found["tested_clean"], [])
        # No index file at all reads as no leads too.
        (Path(self.server.config["runs"]["output_dir"]) / "lead_outcomes.jsonl").unlink()
        found = self.client.get("/ui/api/runs/pastrun06/findings", headers=self.auth).json()
        self.assertEqual(found["explored_leads"], [])

    def test_reports_link_to_the_existing_report_routes(self):
        job = self.start()
        self.wait_calls(1)
        self.assertEqual(self.client.post(f"{START}/{job['job_id']}/cancel", headers=self.auth).status_code, 200)
        self.poll(job["job_id"], "cancelled")
        reply = self.client.get(f"/ui/api/runs/{job['job_id']}/reports", headers=self.auth).json()
        reports = {r["key"]: r for r in reply["reports"]}
        self.assertFalse(reply["html_report"])
        self.assertEqual(reports["report"]["path"], f"/report?url=https%3A%2F%2F{HOST}%2F")
        self.assertEqual(reports["sarif"]["path"], f"/report/sarif?url=https%3A%2F%2F{HOST}%2F")
        self.assertEqual(reports["result"]["path"], f"{START}/{job['job_id']}")
        self.assertIn(f"manifest:{job['job_id']}", reports)
        for key in ("report", "sarif", "findings", "leads", "writeups", "result", f"manifest:{job['job_id']}"):
            with self.subTest(report=key):
                path = reports[key]["path"]
                got = self.client.get(path, headers=self.auth)
                self.assertEqual(got.status_code, 200, got.text)
                # Negative control: every report route needs the token.
                self.assertEqual(self.client.get(path).status_code, 401)
        self.assertIn("UI_SERVER", self.client.get(reports["report"]["path"], headers=self.auth).text)
        sarif = self.client.get(reports["sarif"]["path"], headers=self.auth).json()
        self.assertEqual(sarif["version"], "2.1.0")
        # A past run known only by its manifest has no job result to link.
        self._past_run("pastrun02")
        past = {r["key"] for r in self.client.get("/ui/api/runs/pastrun02/reports", headers=self.auth).json()["reports"]}
        self.assertNotIn("result", past)
        self.assertTrue({"report", "sarif", "manifest:pastrun02", "handoff:pastrun02"} <= past)

    def test_run_artifacts_are_the_runs_own_files_redacted(self):
        self._past_run("pastrun03", secret="synthetic-secret-value")
        self._past_run("pastrun04")
        manifest = self.client.get("/ui/api/runs/pastrun03/artifacts/manifest", headers=self.auth)
        self.assertEqual(manifest.status_code, 200)
        self.assertEqual(manifest.json()["run_id"], "pastrun03")
        self.assertNotIn("synthetic-secret-value", manifest.text)
        self.assertNotIn("synthetic-r02-token", manifest.text)   # the server's own token
        self.assertEqual(manifest.json()["config"]["operating_profile"], "laptop")
        handoff = self.client.get("/ui/api/runs/pastrun03/artifacts/handoff", headers=self.auth).json()
        self.assertEqual(handoff["untested"], {"endpoints": {"count": 2}})
        # Negative controls: another run's file, an unknown kind, a malformed id, an
        # artifact never written, and no token.
        for path in ("/ui/api/runs/pastrun03/artifacts/manifest?run_id=pastrun04",
                     "/ui/api/runs/pastrun03/artifacts/config",
                     "/ui/api/runs/..%2Fpastrun03/artifacts/manifest",
                     "/ui/api/runs/pastrun03/artifacts/changes"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path, headers=self.auth).status_code, 404)
        self.assertEqual(self.client.get("/ui/api/runs/pastrun03/artifacts/manifest").status_code, 401)

    def test_run_records_reread_only_changed_files(self):
        self._past_run("pastrun05")
        records = server_routes_ui.RunRecords(limit=10)
        out = Path(self.server.config["runs"]["output_dir"])
        reads = []
        real = server_routes_ui._read_json
        with patch.object(server_routes_ui, "_read_json", side_effect=lambda p: reads.append(p) or real(p)):
            self.assertEqual([r["run_id"] for r in records.list(out)], ["pastrun05"])
            self.assertEqual([r["run_id"] for r in records.list(out)], ["pastrun05"])
        self.assertEqual(len(reads), 1)
        # Control: a missing directory is an empty history, not an error.
        self.assertEqual(records.list(out / "missing"), [])

    # -- read routes ---------------------------------------------------------------

    def test_the_run_event_log_is_per_run_and_redacted(self):
        events.emit("synthetic", "activity.note", {"message": "UI_EVENT", "agent": "idor",
                                                   "authorization": "Bearer synthetic-secret-value"},
                    run_id="uirun1")
        events.emit("synthetic", "activity.note", {"message": "OTHER_RUN"}, run_id="uirun2")
        reply = self.client.get("/ui/api/runs/uirun1/events", headers=self.auth).json()
        self.assertEqual([e["payload"]["message"] for e in reply["events"]], ["UI_EVENT"])
        self.assertNotIn("synthetic-secret-value", str(reply))
        latest = reply["events"][-1]["seq"]
        # Control: `since` returns only newer events.
        self.assertEqual(self.client.get(f"/ui/api/runs/uirun1/events?since={latest}", headers=self.auth).json()["events"], [])

    def test_a_real_runs_own_writers_reach_its_event_log(self):
        # The engagement's real writers (the phase recorder, the activity feed) under the
        # run the job hands it, plus the job store's own events.
        async def instrumented(base_url, roles, **kwargs):
            run = kwargs["run_context"]
            self.seen_run_ids.append(run.run_id)
            phases = RunInstrumentation(None, run).phases
            phases.begin("discovery")
            phases.finish()
            activity_feed.publish("note", "UI_RUN_NOTE", run_id=run.run_id)
            # Control: an in-run write that names no run stays out of the run's log.
            activity_feed.publish("note", "UI_UNNAMED_NOTE")
            await self._waiting("server")(base_url, roles, **kwargs)

        self.seen_run_ids: list[str] = []
        self.server.orchestrator.investigate_engagement = instrumented
        job = self.start()
        self.wait_calls(1)
        self.assertEqual(self.seen_run_ids, [job["job_id"]])
        rows = self.client.get(f"/ui/api/runs/{job['job_id']}/events", headers=self.auth).json()["events"]
        kinds = {row["kind"].split(".", 1)[0] for row in rows}
        self.assertTrue({"phase", "activity", "job"} <= kinds, kinds)
        messages = [row["payload"].get("message") for row in rows]
        self.assertIn("UI_RUN_NOTE", messages)
        self.assertNotIn("UI_UNNAMED_NOTE", messages)
        self.assertEqual(self.client.post(f"{START}/{job['job_id']}/cancel", headers=self.auth).status_code, 200)
        self.poll(job["job_id"], "cancelled")

    def test_the_event_log_is_bounded(self):
        log = server_routes_ui.RunEventLog(max_runs=2, per_run=3)
        for run in ("a", "b", "c"):
            for i in range(5):
                log.record(events.Event(time.time(), run, "s", "activity.note", {"i": i}))
        self.assertEqual(log.since("a")["events"], [])
        self.assertEqual([e["payload"]["i"] for e in log.since("c")["events"]], [2, 3, 4])

    def test_the_catalog_marks_live_traffic_and_state_changes(self):
        routes = {(r["method"], r["path"]): r for r in
                  self.client.get("/ui/api/catalog", headers=self.auth).json()["routes"]}
        self.assertTrue(routes[("POST", "/engagement/{host}/investigate")]["active"])
        self.assertTrue(routes[("POST", "/ui/api/engagement/{host}/investigate")]["active"])
        self.assertEqual(routes[("POST", "/engagement/{host}/run")]["active_when"], "execute")
        self.assertTrue(routes[("POST", "/settings")]["mutating"])
        self.assertFalse(routes[("POST", "/settings")]["active"])
        self.assertFalse(routes[("GET", "/health")]["mutating"])
        self.assertNotIn(("GET", "/ui"), routes)

    # -- unsafe mode -------------------------------------------------------------------

    def _unsafe_on(self, **terms):
        """The switch on with a valid acknowledgement, as config.local.yaml would set it."""
        from harness.config_model import build_config
        from harness.test_unsafe_mode import ack_terms, unsafe_overlay
        set_section(self.server, "engagement_terms", ack_terms(**terms))
        section = build_config(unsafe_overlay()).typed.unsafe_mode
        self.server.config["unsafe_mode"] = {"enabled": True}
        for settings in {id(s): s for s in (self.server.settings, self.server.orchestrator.settings)}.values():
            settings.unsafe_mode = section

    def overview_unsafe(self):
        return self.client.get("/ui/api/overview", headers=self.auth).json()["unsafe_mode"]

    def test_overview_says_unsafe_mode_is_off_and_why(self):
        view = self.overview_unsafe()
        self.assertEqual(view, {"enabled": False, "available": False, "reason": server_routes_ui.UNSAFE_OFF_REASON})
        self.assertIn("config.local.yaml", view["reason"])

    def test_overview_offers_unsafe_mode_only_with_a_valid_acknowledgement(self):
        self._unsafe_on()
        view = self.overview_unsafe()
        self.assertTrue(view["enabled"] and view["available"] and view["acknowledgement_valid"])
        self.assertEqual(view["reason"], "")
        self.assertEqual(view["acknowledgement"]["operator"], "Synthetic Operator")
        self.assertEqual(view["acknowledgement"]["target"], HOST)
        # The same status /health/details gives, plus the run-start answer.
        self.assertEqual({k: view[k] for k in ("enabled", "acknowledgement", "acknowledgement_valid", "problems")},
                         unsafe_mode.status(self.server.settings))
        # Control: switch on but the acknowledged start has not come: offered nowhere, with the reason.
        from harness.test_unsafe_mode import _today
        self._unsafe_on(start=_today(5), end=_today(30))
        view = self.overview_unsafe()
        self.assertTrue(view["enabled"])
        self.assertFalse(view["available"])
        self.assertIn("not yet valid", view["reason"])

    def test_an_unsafe_start_while_off_is_refused_403_with_its_reason(self):
        build, built = self._profile_orchestrator(active=True)
        with patch.object(server_routes_ui, "_build_profile_orchestrator", build):
            for path, extra in ((START, {}), (PROFILE_START, {"operating_profile": "workstation"})):
                with self.subTest(path=path):
                    reply = self.client.post(path, json={"base_url": f"https://{HOST}/", "unsafe_mode": True, **extra},
                                             headers=self.auth)
                    self.assertEqual(reply.status_code, 403, reply.text)
                    self.assertIn("unsafe mode is off", reply.json()["detail"])
        self.assertEqual((self.calls, self.server._INVESTIGATE_JOBS), ([], {}))
        out = Path(self.server.config["runs"]["output_dir"])
        self.assertFalse((out / unsafe_mode.INDEX_NAME).exists())

    def test_unsafe_runs_are_marked_and_safe_runs_are_not(self):
        self._unsafe_on()
        unsafe_job = self.start(unsafe_mode=True)
        safe_job = self.start()
        self.wait_calls(2)
        self._past_run("pastsafe1")
        self._past_run("pastunsafe", unsafe={"target": HOST, "operator": "Synthetic Operator",
                                             "start": "2026-12-01", "end": "2026-12-31"})
        self._past_run("pastindexed")
        unsafe_mode.record_run(self.server.config["runs"]["output_dir"], run_id="pastindexed", target=HOST,
                               ack={"target": HOST, "operator": "Indexed Operator"}, kind="investigate")
        listed = self.client.get("/ui/api/runs", headers=self.auth).json()
        rows = {r["job_id"]: r for r in listed["jobs"] + listed["records"]}
        marks = {k: r["unsafe_mode"] for k, r in rows.items()}
        self.assertEqual(marks, {unsafe_job["job_id"]: True, safe_job["job_id"]: False,
                                 "pastsafe1": False, "pastunsafe": True, "pastindexed": True})
        self.assertEqual(rows[unsafe_job["job_id"]]["unsafe_acknowledgement"]["operator"], "Synthetic Operator")
        self.assertIsNone(rows[safe_job["job_id"]]["unsafe_acknowledgement"])
        self.assertEqual(rows["pastindexed"]["unsafe_acknowledgement"]["operator"], "Indexed Operator")
        # The run detail carries the same mark, both ways.
        for job_id, expected in ((unsafe_job["job_id"], True), (safe_job["job_id"], False),
                                 ("pastunsafe", True), ("pastsafe1", False)):
            with self.subTest(job_id=job_id):
                self.assertIs(self.client.get(f"/ui/api/runs/{job_id}", headers=self.auth).json()["unsafe_mode"], expected)
        for job in (unsafe_job, safe_job):
            self.assertEqual(self.client.post(f"{START}/{job['job_id']}/cancel", headers=self.auth).status_code, 200)
            self.poll(job["job_id"], "cancelled")

    def test_the_unsafe_index_is_reread_only_when_it_changes(self):
        out = Path(self.server.config["runs"]["output_dir"])
        index = server_routes_ui.UnsafeRunIndex()
        self.assertEqual(index.runs(out), {})
        unsafe_mode.record_run(out, run_id="r1", target=HOST, ack={}, kind="investigate")
        first = index.runs(out)
        self.assertEqual(set(first), {"r1"})
        self.assertIs(index.runs(out), first)   # unchanged file: the cached map
        with (out / unsafe_mode.INDEX_NAME).open("a", encoding="utf-8") as f:
            f.write("not json\n")
        unsafe_mode.record_run(out, run_id="r2", target=HOST, ack={}, kind="analyze")
        self.assertEqual(set(index.runs(out)), {"r1", "r2"})

    def test_overview_lists_the_agent_runs_only_while_available_and_no_limits(self):
        from harness import server_routes_unsafe_agent as agent_routes
        held = agent_routes.AgentRun(run_id="agentrun1", target_url=f"https://{HOST}/", mode="single", model="m",
                                     limits=None, approver=None, steer=None, handle=None, status="paused")
        agent_routes.runs_of(self.server)["agentrun1"] = held
        self.addCleanup(agent_routes.runs_of(self.server).clear)
        view = self.client.get("/ui/api/overview", headers=self.auth).json()["unsafe_agent"]
        # The limits come from GET /settings only (effective, configured, changes): no second copy here.
        self.assertNotIn("limits", view)
        self.assertEqual(view["runs"], [])   # off: a held run is not listed (every agent route refuses)
        self._unsafe_on()
        view = self.client.get("/ui/api/overview", headers=self.auth).json()["unsafe_agent"]
        self.assertEqual([(r["run_id"], r["status"], r["target"]) for r in view["runs"]],
                         [("agentrun1", "paused", f"https://{HOST}/")])
        self.assertEqual(set(view["runs"][0]), {"run_id", "status", "target", "mode", "started_at", "finished_at"})

    def test_overview_shell_tools_say_on_or_the_first_unmet_condition(self):
        from unittest import mock

        from harness.unsafe_agent import shell
        overview = lambda: self.client.get("/ui/api/overview", headers=self.auth).json()["unsafe_agent"]  # noqa: E731
        self.assertIsNone(overview()["shell_tools"])   # unsafe mode off: nothing checked
        self._unsafe_on()
        # The setting is off by default: that is the first unmet condition, and no sandbox check runs.
        with mock.patch.object(shell, "environment_problem", side_effect=AssertionError("checked")):
            view = overview()["shell_tools"]
        self.assertEqual(view, {"on": False, "setting": False, "target": f"http://{HOST}/", "reason": shell.SETTING_OFF})
        # Setting on: the run's own environment check decides, for the acknowledged host as plain http.
        seen = []
        missing = "refused: no sandbox: the image harness/agent-shell:1 is not built"
        with mock.patch.object(shell, "setting_on", return_value=True), \
                mock.patch.object(shell, "environment_problem", side_effect=lambda t: seen.append(t) or missing):
            view = overview()["shell_tools"]
        self.assertEqual(view, {"on": False, "setting": True, "target": f"http://{HOST}/", "reason": missing})
        self.assertEqual((seen[0].scheme, seen[0].host), ("http", HOST.lower()))
        with mock.patch.object(shell, "setting_on", return_value=True), \
                mock.patch.object(shell, "environment_problem", return_value=""):
            self.assertEqual(overview()["shell_tools"]["on"], True)

    def test_shell_status_reuses_the_runs_checks_and_turns_nothing_on(self):
        from unittest import mock

        from harness.unsafe_agent import shell
        cfg = self.server.loaded_config
        with mock.patch.object(shell, "setting_on", return_value=True):
            # The real environment check: an https target is refused before any Docker call.
            https = shell.status(cfg, f"https://{HOST}/")
            self.assertFalse(https["on"])
            self.assertIn("need a plain http target", https["reason"])
            self.assertIn("not an absolute http(s) URL", shell.status(cfg, HOST)["reason"])
            proof = shell.status(cfg, f"http://{HOST}/", environment=lambda t: shell.environment_problem(
                t, proof_problem=lambda: "no live egress proof is recorded"))
        self.assertIn("The owner runs `python tools/egress_proxy_live_proof.py --build`", proof["reason"])
        self.assertFalse(shell.setting_on(cfg))   # reading the status changed no setting

    def test_no_ui_route_can_change_unsafe_mode(self):
        writes = [(m, r.path) for r in self.server.app.routes
                  if getattr(r, "path", "").startswith("/ui") for m in (getattr(r, "methods", None) or ())
                  if m not in {"GET", "HEAD"}]
        from harness import server_routes_import
        self.assertEqual(writes, [("POST", server_routes_ui.PROFILE_RUN_PATH), ("POST", server_routes_import.PATH)])
        self.assertFalse(any("unsafe" in f for f in server_routes_import.SessionImportRequest.model_fields))
        # The profile run asks for unsafe mode only through the gated request field.
        fields = set(server_routes_ui.ProfileRunRequest.model_fields)
        self.assertEqual(fields - set(server_routes_ui.InvestigateRequest.model_fields), {"operating_profile"})
        self.assertFalse(any("engagement_terms" in f for f in fields))

    def test_overview_and_agents(self):
        overview = self.client.get("/ui/api/overview", headers=self.auth).json()
        self.assertEqual(overview["allowed_hosts"], [HOST])
        self.assertIn("deep-assessment", overview["operating_profiles"]["profiles"])
        self.assertIn("validators.active_enabled",
                      overview["operating_profiles"]["profiles"]["workstation"]["turns_on"])
        self.assertTrue(overview["run_defaults"]["active_discovery"])
        self.server.orchestrator.agent_manager.agents = {"idor": SimpleNamespace(model="m1", specialty="idor")}
        from harness import activity_feed
        activity_feed.publish("agent_done", "UI_AGENT_DONE", agent="idor")
        agents = self.client.get("/ui/api/agents", headers=self.auth).json()
        self.assertEqual(agents["agents"][0]["name"], "idor")
        self.assertEqual(agents["last_activity"]["idor"]["message"], "UI_AGENT_DONE")


if __name__ == "__main__":
    unittest.main()
