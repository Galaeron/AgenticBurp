"""One client's people never see another's data: every read of an account, through the real
handlers and a real store that holds the same kinds of data for three hosts.

For each object an account may ask for by an id: its own answers, another client's answers
exactly like one that does not exist, and so does one of a host without a client. Every list,
count, feed and report over all is searched for the other hosts' markers. The controls: the
operator's token sees the other client's data by the same requests, and an account of that
client does too.
"""
from __future__ import annotations

import re
import unittest
from unittest.mock import patch

from harness import activity_feed, server_routes_ui, store, team_access, team_accounts
from harness.server_team_table import READS, ROUTES
from harness.testing_fixtures.team_world import ACME, BETA, MARK, NOBODY, SOON, TeamWorld, bearer

# path template -> the id a request carries, by the name team_world gives it
_BY_ID = {
    "/ui/api/runs/{job_id}": ("job_id", "past_id"),
    "/ui/api/runs/{job_id}/findings": ("job_id", "past_id"),
    "/ui/api/runs/{job_id}/reports": ("job_id", "past_id"),
    "/ui/api/runs/{job_id}/artifacts/{kind}": ("past_id",),
    "/ui/api/runs/{job_id}/events": ("job_id", "past_id"),
    "/findings/{finding_ref}/evidence": ("finding_ref",),
    "/evidence/pictures/{digest}": ("picture",),
    "/observations/{observation_id}": ("observation_id",),
    "/test-plans/{plan_id}": ("plan_id",),
    "/analyze/jobs/{job_id}": ("analysis_id",),
    "/automation/runs/{job_id}": ("job_id",),
}
_LISTS = ("/ui/api/overview", "/ui/api/agents", "/activity", "/ui/api/runs", "/findings/suppressions",
          "/automation/runs", "/automation/profiles")
_OF_HOST = ("/engagement/{host}", "/engagement/{host}/leads", "/engagement/{host}/handoff", "/engagement/{host}/map",
            "/team/issues/{host}", "/automation/hosts/{host}/issues", "/automation/hosts/{host}/coverage",
            "/engagement/{host}/writeups", "/engagement/{host}/access-matrix", "/engagement/{host}/investigate",
            "/hosts/{host}/sessions", "/issues/{host}/merges", "/report?url=https://{host}/",
            "/report/sarif?url=https://{host}/", "/report/export?url=https://{host}/&format=defectdojo")


class _World(TeamWorld, unittest.TestCase):
    def setUp(self):
        self.build_world()
        activity_feed.feed.clear()
        for host in (ACME, BETA, NOBODY):
            activity_feed.publish("note", f"GET https://{host}/ {MARK[host]}")
        activity_feed.publish("note", "phase one MARK-BETA")
        for host in (ACME, BETA, NOBODY):
            self.server_event(self.ids[host]["job_id"], MARK[host])

    def server_event(self, run_id, text):
        from harness import events
        events.emit("test", "note.test", {"message": text}, run_id=run_id)

    def get(self, path, headers):
        return self.client.get(path, headers=headers)

    def address(self, path, value):
        return re.sub(r"\{(job_id|finding_ref|observation_id|plan_id|digest)\}", value, path).replace("{kind}", "handoff")

    def others(self, host):
        return [mark for other, mark in MARK.items() if other != host]


class IsolationTests(_World):
    def test_the_cases_below_are_every_route_that_reads_by_id_or_lists(self):
        reads = {path for (method, path), rule in ROUTES.items()
                 if method == "GET" and rule.client == READS and rule.role == "reader"}
        self.assertEqual(reads, set(_BY_ID) | set(_LISTS))

    def test_an_object_of_another_client_answers_like_one_that_does_not_exist(self):
        for path, names in _BY_ID.items():
            for name in names:
                with self.subTest(path=path, id=name):
                    own = self.get(self.address(path, self.ids[ACME][name]), self.reader)
                    self.assertEqual(own.status_code, 200, own.text)
                    absent = self.get(self.address(path, "0" * 12), self.reader)
                    self.assertEqual(absent.status_code, 404, absent.text)
                    for host in (BETA, NOBODY):
                        other = self.get(self.address(path, self.ids[host][name]), self.reader)
                        self.assertEqual((other.status_code, other.content), (404, absent.content))
                    # The controls: the id is a real one, for the operator and for its own client.
                    for headers in (self.owner, self.beta):
                        reply = self.get(self.address(path, self.ids[BETA][name]), headers)
                        self.assertEqual(reply.status_code, 200, reply.text)

    def test_nothing_an_account_may_ask_carries_another_clients_text(self):
        seen_own = seen_by_owner = 0
        def requests(host):
            return ([self.address(path, self.ids[host][name]) for path, names in _BY_ID.items() for name in names]
                    + list(_LISTS) + [path.replace("{host}", host) for path in _OF_HOST])
        for path, same_of_beta in zip(requests(ACME), requests(BETA)):
            with self.subTest(path=path):
                reply = self.get(path, self.reader)
                self.assertEqual(reply.status_code, 200, reply.text)
                for text in (*self.others(ACME), BETA, NOBODY, "beta-2027"):
                    self.assertNotIn(text, reply.text)
                seen_own += MARK[ACME] in reply.text
                seen_by_owner += MARK[BETA] in self.get(same_of_beta, self.owner).text
        self.assertGreaterEqual(seen_own, 12)      # the search finds a marker where there is one
        self.assertGreaterEqual(seen_by_owner, 12)

    def test_a_list_counts_only_what_the_account_sees(self):
        runs = self.get("/ui/api/runs", self.reader).json()
        self.assertEqual([j["job_id"] for j in runs["jobs"]], [self.ids[ACME]["job_id"]])
        self.assertEqual([r["job_id"] for r in runs["records"]], [self.ids[ACME]["past_id"]])
        self.assertEqual(runs["records_dir"], "")
        self.assertEqual(len(self.get("/ui/api/runs", self.owner).json()["jobs"]), 3)
        dismissed = self.get("/findings/suppressions", self.reader).json()
        self.assertEqual([d["fingerprint"] for d in dismissed], [self.ids[ACME]["dismissed"]])

    def test_the_manifest_is_the_owners(self):
        path = f"/ui/api/runs/{self.ids[ACME]['past_id']}/artifacts/manifest"
        self.assertEqual(self.get(path, self.reader).status_code, 404)
        self.assertEqual(self.get(path, self.owner).status_code, 200)
        listed = self.get(f"/ui/api/runs/{self.ids[ACME]['past_id']}/reports", self.reader).text
        self.assertIn("handoff", listed)
        self.assertNotIn("artifacts/manifest", listed)

    def test_a_run_going_on_for_another_client_is_not_there(self):
        self.server._INVESTIGATE_JOBS["liverun"] = {
            "job_id": "liverun", "host": BETA, "base_url": f"https://{BETA}/", "status": "running", "started_at": 1.0}
        self.addCleanup(self.server._INVESTIGATE_JOBS.pop, "liverun", None)
        for path in ("/ui/api/runs/liverun", "/ui/api/runs/liverun/events", f"/engagement/{ACME}/investigate/liverun"):
            self.assertEqual(self.get(path, self.reader).status_code, 404, path)
        self.assertNotIn("liverun", self.get("/ui/api/runs", self.reader).text)
        self.assertIn("liverun", self.get("/ui/api/runs", self.owner).text)

    def test_ids_that_are_digests_or_merges_of_the_other_client_lead_nowhere(self):
        for ref in (self.ids[BETA]["fingerprint"], self.ids[BETA]["plan_id"], f"{MARK[BETA]}-a", "0" * 64):
            self.assertEqual(self.get(f"/findings/{ref}/evidence", self.reader).status_code, 404, ref)
        store.record_issue_merge(ACME, f"{MARK[BETA]}-a", "mine")
        self.assertNotIn("beta", self.get(f"/report?url=https://{ACME}/", self.reader).text.lower())


class ReadPlaceTests(_World):
    """The same check where the data is read, without any route in front of it."""

    def reads(self, host):
        ids, jobs = self.ids[host], self.server._job_store()

        def result():
            try:
                return jobs.read_result(ids["job_id"])
            except ValueError:
                return None
        return {
            "findings": store.all_host_findings(f"https://{host}/"), "engagement": store.load_engagement(host),
            "merges": store.all_issue_merges(host), "coverage": store.coverage_report(host),
            "sessions": store.sessions_for_host(host), "observation": store.get_observation(ids["observation_id"]),
            "plan": store.get_test_plan(ids["plan_id"]), "events": store.ledger_events_for(ids["finding_ref"]),
            "many events": store.ledger_events_for_many([ids["finding_ref"]]), "job": jobs.get(ids["job_id"]),
            "job summary": jobs.get_summary(ids["job_id"]), "host's jobs": jobs.list(host), "result": result(),
            "all jobs": [j for j in jobs.summaries() if j["host"] == host],
            "suppressions": [s for s in store.list_suppressions() if s["fingerprint"] == ids["dismissed"]],
        }

    def test_each_read_asks_who_is_asking(self):
        # The control: with nobody bound, every read finds something.
        self.assertEqual([k for k, v in self.reads(BETA).items() if not v], [])
        for role, host, sees in (("reader", ACME, True), ("reader", BETA, False), ("tester", NOBODY, False),
                                 ("owner", BETA, True)):
            access = team_access.Access("1", "a", role, frozenset({"acme-2027"}), dict(team_accounts.hosts()))
            bound = team_access.bind(access)
            try:
                found = self.reads(host)
                with team_access.as_harness():
                    self.assertTrue(all(self.reads(host).values()))
            finally:
                team_access.unbind(bound)
            for name, value in found.items():
                with self.subTest(role=role, host=host, read=name):
                    self.assertEqual(bool(value), sees)


class ChangeTests(_World):
    def test_a_tester_judges_its_clients_findings_only(self):
        for host, expected in ((ACME, 200), (BETA, 404), (NOBODY, 404)):
            body = {"fingerprint": self.ids[host]["fingerprint"], "reason": "seen"}
            self.assertEqual(self.client.post("/findings/suppress", json=body, headers=self.tester).status_code, expected)
            reply = self.client.delete(f"/findings/suppress/{self.ids[host]['dismissed']}", headers=self.tester)
            self.assertEqual(reply.status_code, expected)
        kept = {row["fingerprint"] for row in store.list_suppressions()}
        self.assertIn(self.ids[BETA]["dismissed"], kept)
        self.assertNotIn(self.ids[BETA]["fingerprint"], kept)

    def test_a_tester_changes_no_object_of_another_client(self):
        ids = self.ids[BETA]
        correction = {"expected_revision": 1, "role": "admin"}
        for path, body in ((f"/observations/{ids['observation_id']}/attribution", correction),
                           (f"/test-plans/{ids['plan_id']}/dispatch", {"source_exchange_hash": ids["fingerprint"]}),
                           (f"/analyze/jobs/{ids['analysis_id']}/cancel", None),
                           (f"/issues/{BETA}/merge", {"source_id": "a", "target_id": "b"}),
                           (f"/engagement/{BETA}/investigate/{ids['job_id']}/cancel", None),
                           (f"/engagement/{ACME}/investigate/{ids['job_id']}/cancel", None)):
            with self.subTest(path=path):
                self.assertEqual(self.client.post(path, json=body, headers=self.tester).status_code, 404)
        self.assertIsNone(store.plane_dispatch_policy(ids["plan_id"]))
        own = self.ids[ACME]
        reply = self.client.post(f"/observations/{own['observation_id']}/attribution", json=correction, headers=self.tester)
        self.assertEqual(reply.status_code, 200, reply.text)

    def test_an_analysis_of_another_clients_target_is_refused_before_it_starts(self):
        for host, expected in ((ACME, 200), (BETA, 404), ("never.seen.example", 404)):
            body = {"exchange": {"url": f"https://{host}/", "method": "GET", "response_status": 200, "response_body": "x"}}
            calls = self.server.orchestrator.calls
            self.assertEqual(self.client.post("/analyze", json=body, headers=self.tester).status_code, expected)
            self.assertEqual(self.server.orchestrator.calls - calls, int(expected == 200))
        body["unsafe_mode"] = True
        body["exchange"]["url"] = f"https://{ACME}/"
        self.assertEqual(self.client.post("/analyze", json=body, headers=self.tester).status_code, 403)


class RunStartTests(_World):
    def start(self, headers, host=ACME, **extra):
        body = {"base_url": f"https://{host}/", "active_discovery": False, **extra}
        return self.client.post(f"/engagement/{host}/investigate", json=body, headers=headers)

    def setUp(self):
        super().setUp()
        self.seen = []

        async def investigate(base_url, roles, **kwargs):
            self.seen.append(team_access.current())
            return {"findings": []}
        self.server.orchestrator.investigate_engagement = investigate

    def test_a_tester_starts_a_run_and_the_run_works_for_the_harness(self):
        reply = self.start(self.tester)
        self.assertEqual(reply.status_code, 200, reply.text)
        job = reply.json()["job_id"]
        for _ in range(500):
            if self.get(f"/ui/api/runs/{job}", self.tester).json()["status"] not in ("running", "cancelling"):
                break
        self.assertEqual(self.seen, [None])

    def test_a_run_gives_a_tester_nothing_the_owner_did_not(self):
        for extra in ({"unsafe_mode": True}, {"max_nodes": 100}, {"step_budget": 64}, {"max_chain_rounds": 9},
                      {"discovery_max_probes": 20000}, {"discovery_max_endpoints": 100000},
                      {"protected_paths": ["/admin/**"]}, {"owners": [{"path": "/x", "owner": "a"}]}):
            with self.subTest(extra=extra):
                reply = self.start(self.tester, **extra)
                self.assertEqual(reply.status_code, 403, reply.text)
                self.assertIn(next(iter(extra)), reply.json()["detail"])
        self.assertEqual(self.start(self.tester, max_nodes=2).status_code, 200)

    def test_the_admission_rules_hold_for_a_tester(self):
        self.assertEqual(self.start(self.tester, BETA).status_code, 404)
        self.assertEqual(self.start(self.reader).status_code, 403)
        mixed = self.client.post(f"/engagement/{ACME}/investigate", json={"base_url": f"https://{BETA}/"}, headers=self.tester)
        self.assertEqual(mixed.status_code, 404)
        self.server.orchestrator.allowed_hosts = [BETA]
        self.assertEqual(self.start(self.tester).status_code, 403)
        self.server.orchestrator.allowed_hosts = [ACME]
        self.server.orchestrator.validator_registry.active_enabled = False
        self.assertEqual(self.start(self.tester).status_code, 403)
        self.assertEqual(self.seen, [])

    def test_work_for_one_client_never_lands_on_a_host_of_another(self):
        fresh = "new.acme.example"
        self.server.orchestrator.allowed_hosts = [ACME, BETA, NOBODY, fresh]
        with patch.object(self.server.settings.engagement, "client", "acme-2027"):
            self.assertEqual(self.start(self.owner, BETA).status_code, 409)
            self.assertEqual(self.start(self.owner, NOBODY).status_code, 200)
            self.assertEqual(self.start(self.owner, fresh).status_code, 200)
        self.assertEqual(team_accounts.client_of(fresh), "acme-2027")
        self.assertEqual(team_accounts.client_of(NOBODY), "", "stored data of nobody was given away")


class TokenTests(_World):
    def test_a_revoked_or_expired_token_stops_at_the_next_request(self):
        self.assertEqual(self.get("/ui/api/runs", self.reader).status_code, 200)
        team_accounts.revoke("alice")
        self.assertEqual(self.get("/ui/api/runs", self.reader).status_code, 401)
        ends = next(a.expires_at for a in team_accounts.accounts() if a.name == "tom")
        self.assertEqual(self.get("/ui/api/runs", self.tester).status_code, 200)
        with patch.object(team_accounts, "_now", return_value=ends + 1):
            self.assertEqual(self.get("/ui/api/runs", self.tester).status_code, 401)

    def test_an_answer_being_sent_stops_when_its_account_does(self):
        from starlette.responses import StreamingResponse

        async def pieces():
            yield b"one "
            team_accounts.revoke("alice")
            yield b"two "
            yield b"three"

        async def stream(scope, receive, send):
            await StreamingResponse(pieces())(scope, receive, send)
        route = next(r for r in self.server.app.router.routes if r.path == "/ui/api/runs/{job_id}/events")
        with patch.object(route, "app", stream):
            self.assertEqual(self.get("/ui/api/runs/x/events", self.beta).text, "one two three")
            team_accounts.add("alice", "reader", ["acme-2027"], SOON)
            fresh = bearer(team_accounts.renew("alice", SOON)[1])
            self.assertEqual(self.get("/ui/api/runs/x/events", fresh).text, "one ")

    def test_a_name_used_again_gets_none_of_the_old_rights(self):
        team_accounts.revoke("bob")
        fresh = bearer(team_accounts.add("bob", "reader", ["acme-2027"], SOON)[1])
        self.assertEqual(self.get("/ui/api/runs", self.beta).status_code, 401)
        self.assertEqual(self.get(f"/engagement/{BETA}", fresh).status_code, 404)
        self.assertEqual(self.get(f"/engagement/{ACME}", fresh).status_code, 200)

    def test_a_token_counts_in_the_header_only(self):
        token = self.reader["Authorization"].split()[1]
        for path in (f"/ui/api/runs?token={token}", f"/ui/api/runs?access_token={token}", f"/ui/api/runs?authorization=Bearer%20{token}"):
            self.assertEqual(self.client.get(path).status_code, 401)
        self.assertEqual(self.client.get("/ui/api/runs", cookies={"token": token}).status_code, 401)
        self.assertEqual(self.client.get("/ui/api/runs", headers={"X-Token": token}).status_code, 401)

    def test_a_token_in_an_address_is_not_in_the_servers_own_log(self):
        import logging
        token = self.reader["Authorization"].split()[1]
        with self.assertLogs("uvicorn.access", "INFO") as seen:
            for address in (f"/ui/api/runs?token={token}", f"/engagement/{token}"):
                logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "127.0.0.1:1", "GET", address, "1.1", 401)
        self.assertEqual(len(seen.output), 2)
        self.assertNotIn(token, "".join(seen.output))
        self.assertIn("/ui/api/runs?token=", seen.output[0])
        self.assertEqual(len(seen.records[0].args), 5)      # uvicorn's formatter takes these five

    def test_an_account_file_that_cannot_be_trusted_lets_no_account_in(self):
        path = team_accounts.db_path()
        path.write_bytes(b"not a database, not a database, not a database")
        self.assertEqual(self.get("/ui/api/runs", self.reader).status_code, 401)
        self.assertEqual(self.get("/ui/api/runs", self.owner).status_code, 200)

    def test_what_an_account_is_told_about_itself(self):
        overview = self.get("/ui/api/overview", self.tester).json()
        self.assertEqual(overview["team"], {"name": "tom", "role": "tester", "clients": ["acme-2027"], "tool": False})
        self.assertEqual(overview["allowed_hosts"], [ACME])
        self.assertEqual(self.get("/ui/api/overview", self.owner).json()["team"]["role"], "owner")
        self.server.settings.team.enabled = False
        self.assertFalse("team" in self.get("/ui/api/overview", self.owner).json())
        self.server.settings.team.enabled = True
        self.assertEqual(self.get("/pairing/check", self.reader).json(), {"status": "authenticated"})
        routes = {(r["method"], r["path"]) for r in self.get("/ui/api/catalog", self.reader).json()["routes"]}
        self.assertIn(("GET", "/report"), routes)
        self.assertNotIn(("POST", "/settings"), routes)
        self.assertNotIn(("POST", server_routes_ui.PROFILE_RUN_PATH), routes)


if __name__ == "__main__":
    unittest.main()
