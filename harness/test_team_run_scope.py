"""A run or an analysis on a client's host reaches that client's hosts and no other, whoever starts it
and however: the scope the run's own context gets, what the orchestrator reads, and the transport."""
from __future__ import annotations

import asyncio
import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException

from harness import knowledge, run_context, scope_lock, server_team, store, team_access, team_accounts, team_profiles
from harness.models import HttpExchange
from harness.run_context_requests import TypedRequest
from harness.testing_fixtures.team_world import ACME, BETA, NOBODY, SOON, TeamWorld, bearer

_EXECUTE = run_context.TargetTransport.execute      # before the world's guard replaces it
SECOND = "api.acme.example"


class ScopeTests(TeamWorld, unittest.TestCase):
    def setUp(self):
        self.build_world()
        team_accounts.assign(SECOND, "acme-2027")
        self.whole = [ACME, BETA, SECOND, NOBODY]
        self.runs: list = []
        world = self

        # On the class, so that the view a run gets calls it with itself.
        async def investigate(orchestrator, base_url, roles, **kwargs):
            refused = {}
            for host in world.whole:
                with patch("socket.getaddrinfo", side_effect=OSError("no name service in a test")):
                    outcome = await _EXECUTE(kwargs["run_context"].target_transport(), TypedRequest("GET", f"http://{host}/"), capability="test")
                refused[host] = outcome.outcome
            world.runs.append(SimpleNamespace(context=set(kwargs["run_context"].scope.allowed_hosts), seen=set(orchestrator.allowed_hosts),
                                              orchestrator=orchestrator, sends=refused))
            return {"findings": []}
        own = type(self.server.orchestrator)
        for name, value in (("investigate_engagement", investigate),):
            patcher = patch.object(own, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.server.orchestrator.allowed_hosts = list(self.whole)
        self.server.settings.team.tool_starts_per_hour = 100
        self.tool = bearer(team_accounts.add("helper", "tester", ["acme-2027"], SOON, tool=True)[1])

    def start(self, headers, host=ACME, **extra):
        return self.client.post(f"/engagement/{host}/investigate", headers=headers,
                                json={"base_url": f"https://{host}/", "active_discovery": False, **extra})

    def last_run(self, count=1):
        deadline = time.monotonic() + 10
        while len(self.runs) < count and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(self.runs), count)
        return self.runs[-1]

    def assert_acme_only(self, run):
        self.assertEqual((run.context, run.seen), ({ACME, SECOND}, {ACME, SECOND}))
        for host in (BETA, NOBODY):
            self.assertEqual(run.sends[host], "out_of_scope")
        for host in (ACME, SECOND):     # the control: the same request to an own host is not refused for its scope
            self.assertNotEqual(run.sends[host], "out_of_scope")

    def test_every_way_to_start_a_run_gets_the_scope_of_the_targets_client(self):
        team_profiles.save("acme-ci", {"base_url": f"https://{ACME}/"})
        ways = [lambda: self.start(self.tester), lambda: self.start(self.owner),
                *(lambda h=h: self.client.post("/automation/profiles/acme-ci/start", json={}, headers=h)
                  for h in (self.tool, self.tester, self.owner))]
        for n, way in enumerate(ways, 1):
            with self.subTest(way=n):
                reply = way()
                self.assertEqual(reply.status_code, 200, reply.text)
                self.assert_acme_only(self.last_run(n))
        self.assertEqual(self.server.orchestrator.allowed_hosts, self.whole)      # the server's own is as it was

    def test_a_run_on_a_host_without_a_client_reaches_no_clients_host(self):
        self.assertEqual(self.start(self.owner, NOBODY).status_code, 200)
        self.assertEqual(self.last_run().context, {NOBODY})

    def test_a_resumed_run_gets_it_too(self):
        plan = patch("harness.server_routes_investigate._resume_plan", side_effect=self._resumed)
        with plan as asked:
            self.assertEqual(self.start(self.tester, resume_job_id=self.ids[ACME]["job_id"]).status_code, 200)
            self.assertEqual(asked.call_count, 1)
        self.assert_acme_only(self.last_run())

    async def _resumed(self, *_args):
        from harness.server_routes_investigate import _ResumePlan
        return _ResumePlan(coverage_checkpoint={"context_key": "x"})

    def test_a_scope_that_names_hosts_never_becomes_an_empty_one(self):
        free = "free.example"
        exchange = {"url": f"https://{free}/", "method": "GET", "response_status": 200, "response_body": "x"}
        team_accounts.assign("own.acme.example", "acme-2027")       # visible to the tester, in no scope
        own = {**exchange, "url": "https://own.acme.example/"}
        self.server.orchestrator.allowed_hosts = [ACME, BETA]
        with patch.object(self.server.settings.engagement, "client", "acme-2027"):
            for headers, host, body in ((self.owner, free, exchange), (self.tester, "own.acme.example", own)):
                for path, json_body in (("/analyze", {"exchange": body}), ("/analyze/jobs", {"exchange": body}),
                                        (f"/engagement/{host}/investigate", {"base_url": body["url"]}),
                                        (f"/engagement/{host}/investigate", {"base_url": body["url"], "resume_job_id": self.ids[ACME]["job_id"]})):
                    with self.subTest(path=path, host=host):
                        reply = self.client.post(path, json=json_body, headers=headers)
                        self.assertEqual(reply.status_code, 403, reply.text)
                        if headers is self.tester:
                            self.assertNotIn(BETA, reply.text)
        team_profiles.save("free-ci", {"base_url": f"https://{free}/"})
        self.assertEqual(self.client.post("/automation/profiles/free-ci/start", json={}, headers=self.owner).status_code, 403)
        self.assertEqual((self.server.orchestrator.calls, self.runs), (0, []))
        self.assertEqual(team_accounts.client_of(free), "")         # a refused target is claimed for nobody

    def test_the_passive_question_gets_the_same_answer_from_the_narrowed_list(self):
        for whole in ([ACME, BETA], [NOBODY, BETA], [ACME, SECOND, BETA, NOBODY]):
            self.server.orchestrator.allowed_hosts = list(whole)
            for target in (ACME, BETA, SECOND, NOBODY, "free.example"):
                with self.subTest(whole=whole, target=target):
                    allowed = scope_lock.host_in_scope(f"https://{target}/", whole)
                    self.assertEqual(allowed, target in whole)
                    if not allowed:
                        with self.assertRaises(HTTPException):
                            server_team.work_on(self.server, f"https://{target}/")
                        continue
                    kept = server_team.work_on(self.server, f"https://{target}/").orchestrator.allowed_hosts
                    self.assertTrue(kept)
                    self.assertTrue(scope_lock.host_in_scope(f"https://{target}/", kept))
                    self.assertFalse(scope_lock.host_in_scope("https://free.example/", kept))
        self.server.orchestrator.allowed_hosts = []         # no scope from the start: as it was
        self.assertEqual(server_team.work_on(self.server, "https://free.example/").orchestrator.allowed_hosts, [])

    def test_the_names_of_this_machine_are_one_host(self):
        for given in ("localhost", "127.0.0.1", "::1"):
            team_accounts.assign(given, "acme-2027")
            self.assertEqual({team_accounts.client_of(name) for name in ("http://localhost:3002/", "127.0.0.1", "[::1]:80")}, {"acme-2027"})
            self.assertTrue(team_accounts.unassign("127.0.0.1"))
        team_accounts.assign("localhost", "beta-2027")
        self.server.orchestrator.allowed_hosts = [ACME, "127.0.0.1:3002", "localhost"]
        self.assertEqual(server_team.work_on(self.server, f"https://{ACME}/").orchestrator.allowed_hosts, [ACME])
        self.assertEqual(server_team.work_on(self.server, "http://127.0.0.1:3002/").orchestrator.allowed_hosts, ["127.0.0.1:3002", "localhost"])

    def test_with_the_switch_off_the_scope_is_the_whole_one_and_the_orchestrator_the_same(self):
        self.server.settings.team.enabled = False
        self.assertEqual(self.start(self.owner).status_code, 200)
        run = self.last_run()
        self.assertEqual(run.context, set(self.whole))
        self.assertIs(run.orchestrator, self.server.orchestrator)

    def test_the_view_is_the_live_orchestrator(self):
        view = server_team.work_on(self.server, f"https://{ACME}/").orchestrator
        self.assertIsNot(view, self.server.orchestrator)
        self.assertIsInstance(view, type(self.server.orchestrator))
        self.server.orchestrator.switched_later = "seen"
        self.assertEqual(view.switched_later, "seen")
        with self.assertRaises(AttributeError):
            view.allowed_hosts = [BETA]

    def test_the_real_analysis_makes_its_context_with_the_narrowed_scope(self):
        from harness.orchestrator import Orchestrator
        from harness.testing_fixtures.fake_run import stub_marker_start_check
        stub_marker_start_check(self)
        config = json.loads(json.dumps(self.server.config))
        config["server"]["allowed_hosts"] = self.whole
        real, given = Orchestrator(config), []

        async def inner(*_args, **kwargs):
            given.append(set(kwargs["run_context"].scope.allowed_hosts))
            raise RuntimeError("far enough")
        real._analyze_inner = inner
        self.server.orchestrator = real
        body = {"exchange": {"url": f"https://{ACME}/", "method": "GET", "response_status": 200, "response_body": "x"}}
        self.assertEqual(self.client.post("/analyze", json=body, headers=self.tester).status_code, 500)
        job = self.client.post("/analyze/jobs", json=body, headers=self.tester)
        self.assertEqual(job.status_code, 200, job.text)
        deadline = time.monotonic() + 20
        while len(given) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(given, [{ACME, SECOND}] * 2)

    def test_a_request_that_brings_another_clients_address_is_refused(self):
        seed = {"url": f"https://{BETA}/x", "method": "GET"}
        bad = [{"seed_exchanges": [seed]}, {"seed_exchanges": [{**seed, "url": f"https://{ACME}/", "request_headers": {"Host": BETA}}]}]
        bad += [{"roles": [{"role": "user", **role}]} for role in (
            {"login": {"path": f"https://{BETA}/login"}}, {"login": {"path": f"//{BETA}/login"}}, {"login": {"path": f"\\\\{BETA}\\login"}},
            {"login": {"steps": [{"url": f"http://{BETA}:81/"}]}}, {"headers": {"Host": BETA}}, {"headers": {"Referer": f"https://{BETA}/"}},
            {"login": {"path": f"https://{ACME}@{BETA}/"}})]
        for extra in bad:
            with self.subTest(extra=extra):
                reply = self.start(self.tester, **extra)
                self.assertEqual((reply.status_code, reply.json()), (404, {"detail": "not found"}))
        exchange = {"url": f"https://{ACME}/", "method": "GET", "request_headers": {"host": BETA}, "response_status": 200, "response_body": ""}
        for path in ("/analyze", "/analyze/jobs"):
            self.assertEqual(self.client.post(path, json={"exchange": exchange}, headers=self.tester).status_code, 404)
        self.assertEqual(self.runs, [])
        good = {"seed_exchanges": [{"url": f"https://{SECOND}/x", "method": "GET", "request_headers": {"Host": SECOND, "Referer": "https://search.example/"},
                                    "response_status": 200, "response_body": f"<a href='https://{BETA}/'>"}],
                "roles": [{"role": "user", "headers": {"Cookie": "a=b//c"}, "login": {"path": "/login", "body": {"password": "x//y:z"}}}]}
        reply = self.start(self.tester, **good)
        self.assertEqual(reply.status_code, 200, reply.text)

    def test_a_steering_word_about_another_clients_address(self):
        with patch.object(self.server.settings.engagement, "steering", True):
            self.server._INVESTIGATE_JOBS["live"] = {
                "job_id": "live", "host": ACME, "base_url": f"https://{ACME}/", "status": "running", "started_at": 1.0,
                "run_context": SimpleNamespace(target_policy=SimpleNamespace(left_out=SimpleNamespace(add=lambda _p: None, forms=[])))}
            self.addCleanup(self.server._INVESTIGATE_JOBS.pop, "live", None)
            for endpoint, code in ((f"GET https://{BETA}/x", 404), (f"GET //{BETA}/x", 404), (f"GET /\\\\{BETA}/x", 404),
                                   (f"GET https://{ACME}/x", 422), ("GET /x", 200), ("GET /x?next=//a", 200)):
                reply = self.client.post(f"/engagement/{ACME}/investigate/live/steer", json={"word": "first", "endpoint": endpoint}, headers=self.tester)
                self.assertEqual(reply.status_code, code, (endpoint, reply.text))

    def test_no_path_of_the_operators_machine_in_an_accounts_answer(self):
        started = self.start(self.tester).json()
        self.last_run()
        self.assertIsNone(started["manifest_path"])
        folder = json.dumps(str(self.output))[1:-1]      # as an answer writes it: a Windows path has backslashes
        for path in (f"/engagement/{ACME}/investigate", f"/engagement/{ACME}/investigate/{started['job_id']}", "/ui/api/runs",
                     f"/ui/api/runs/{started['job_id']}"):
            self.assertNotIn(folder, self.client.get(path, headers=self.tester).text, path)
        self.assertIn(folder, self.client.get(f"/engagement/{ACME}/investigate", headers=self.owner).text)


class NoteTests(TeamWorld, unittest.TestCase):
    def setUp(self):
        self.build_world()
        self.exchange = HttpExchange(url=f"https://{ACME}/zebra", method="GET")
        store.save_knowledge_note(["zebra"], "NOTE-SHARED zebra")
        for client in ("acme-2027", "beta-2027"):
            reply = self.client.post("/knowledge", json={"note": f"NOTE-{client} zebra", "tags": ["zebra"], "client": client}, headers=self.owner)
            self.assertEqual(reply.status_code, 200)

    def prompt(self, client, engagement_id=""):
        with team_access.working_for(client):
            return "\n".join(note for note in (
                str(knowledge.retrieve("sqli", self.exchange, top_k=50, engagement_id=engagement_id)),
                knowledge.retrieve_for_family(["sqli"], self.exchange, cap=50, max_chars=99_999, engagement_id=engagement_id)))

    def test_work_for_a_client_reads_its_own_notes_only(self):
        for client, there in ((None, {"NOTE-SHARED"}), ("", {"NOTE-SHARED"}), ("acme-2027", {"NOTE-acme-2027"}), ("beta-2027", {"NOTE-beta-2027"})):
            for name in ("", "client:beta-2027", "client:acme-2027"):       # an engagement's name opens no client's notes
                text = self.prompt(client, name)
                self.assertEqual({n for n in ("NOTE-SHARED", "NOTE-acme-2027", "NOTE-beta-2027") if n in text}, there, (client, name))

    def test_what_a_run_remembers_stays_with_its_client(self):
        with team_access.working_for("acme-2027"):
            knowledge.remember_finding("sqli", f"https://{ACME}/quagga")
        self.assertNotIn("quagga", json.dumps(store.list_knowledge_notes()))
        with team_access.working_for("acme-2027"):
            self.assertIn("quagga", json.dumps(store.list_knowledge_notes()))

    def test_a_run_and_an_analysis_know_their_client(self):
        seen = []

        async def investigate(*_args, **_kwargs):
            seen.append(await asyncio.to_thread(team_access.notes_scope))
            return {"findings": []}

        async def analyze(*_args, **_kwargs):
            seen.append(await asyncio.to_thread(team_access.notes_scope))
            raise RuntimeError
        self.server.orchestrator.investigate_engagement, self.server.orchestrator.analyze = investigate, analyze
        exchange = {"url": f"https://{ACME}/", "method": "GET", "response_status": 200, "response_body": "x"}
        for n, (path, body) in enumerate(((f"/engagement/{ACME}/investigate", {"base_url": f"https://{ACME}/"}),
                                          ("/analyze", {"exchange": exchange}), ("/analyze/jobs", {"exchange": exchange})), 1):
            self.client.post(path, json=body, headers=self.tester)
            deadline = time.monotonic() + 20
            while len(seen) < n and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(seen, ["client:acme-2027"] * 3)


if __name__ == "__main__":
    unittest.main()
