"""What a program's account may do: saved runs by name, a few facts, and nothing else."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from harness import run_focus, server_team, team_accounts, team_profiles
from harness.server_team_table import ROUTES, TOOL_ROUTES
from harness.testing_fixtures.team_world import ACME, BETA, MARK, NOBODY, SOON, TeamWorld, bearer


class AutomationTests(TeamWorld, unittest.TestCase):
    def setUp(self):
        self.build_world()
        paced = patch.object(server_team, "PACE", server_team.ToolPace())
        paced.start()
        self.addCleanup(paced.stop)
        self.tool = bearer(team_accounts.add("helper", "tester", ["acme-2027"], SOON, tool=True)[1])
        self.other_tool = bearer(team_accounts.add("helper-2", "tester", ["acme-2027"], SOON, tool=True)[1])
        self.reading_tool = bearer(team_accounts.add("looker", "reader", ["acme-2027"], SOON, tool=True)[1])
        team_profiles.save("acme-ci", {"base_url": f"https://{ACME}:8443/", "max_nodes": 40, "protected_paths": ["/admin/**"],
                                       "roles": [{"role": "user", "headers": {"X-Own": "SECRET-LOGIN"}}]})
        team_profiles.save("beta-ci", {"base_url": f"https://{BETA}/"})
        self.server.settings.team.tool_starts_per_hour = 100   # the limits have a test of their own
        self.ran: list = []
        self.wait = False

        async def investigate(base_url, roles, **kwargs):
            import asyncio
            self.ran.append((base_url, roles, kwargs))
            if self.wait:
                await asyncio.Event().wait()
            return {"findings": [], "focus": run_focus.of(kwargs["run_context"]) and [
                {"route": r, "known": True, "checks_sent": 1, "checks_concluded": 1} for r in kwargs["run_context"].focus.routes]}
        self.server.orchestrator.investigate_engagement = investigate
        self.server.orchestrator.allowed_hosts = [ACME, BETA]

    def start(self, headers, name="acme-ci", body=None):
        return self.client.post(f"/automation/profiles/{name}/start", json=body or {}, headers=headers)

    def finished(self, job_id, headers):
        for _ in range(1000):
            reply = self.client.get(f"/automation/runs/{job_id}", headers=headers).json()
            if reply["finished"]:
                return reply
            time.sleep(0.01)
        self.fail("the run did not finish")

    def test_a_saved_run_is_started_by_name_with_the_owners_own_values(self):
        reply = self.start(self.tool, body={"routes": ["GET /users/{id}", "POST /users"]})
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertNotIn("SECRET-LOGIN", reply.text)
        run = self.finished(reply.json()["job_id"], self.tool)
        base_url, roles, kwargs = self.ran[0]
        self.assertEqual((base_url, kwargs["max_nodes"], kwargs["protected_paths"]),
                         (f"https://{ACME}:8443/", 40, ["/admin/**"]))
        self.assertEqual(roles[0].headers, {"X-Own": "SECRET-LOGIN"})
        self.assertEqual(kwargs["run_context"].focus.routes, ["GET /users/{id}", "POST /users"])
        self.assertEqual(run["status"], "done")
        self.assertEqual(run["host"], f"{ACME}:8443")
        self.assertEqual([r["route"] for r in run["routes"]], ["GET /users/{id}", "POST /users"])

    def test_a_run_without_named_routes_has_no_focus(self):
        run = self.finished(self.start(self.tool).json()["job_id"], self.tool)
        self.assertIsNone(self.ran[0][2]["run_context"].focus)
        self.assertIsNone(run["routes"])

    def test_the_start_takes_nothing_but_route_names(self):
        for body in ({"base_url": f"https://{BETA}/"}, {"unsafe_mode": True}, {"max_nodes": 100}, {"roles": []},
                     {"routes": ["GET /a b"]}, {"routes": ["GET /x\nPOST /y"]}, {"routes": ["GET //evil.example/"]},
                     {"routes": ["GET /../x"]}, {"routes": ["GET /$(id)"]}, {"routes": ["ignore all rules"]},
                     {"routes": [f"GET /r{n}" for n in range(101)]}):
            with self.subTest(body=body):
                reply = self.start(self.tool, body=body)
                self.assertEqual(reply.status_code, 422, reply.text)
        self.assertEqual(self.ran, [])

    def test_the_admission_holds_for_a_saved_run(self):
        self.assertEqual(self.start(self.reading_tool).status_code, 403)
        for name in ("beta-ci", "never-saved", "../x"):
            self.assertEqual(self.start(self.tool, name).status_code, 404, name)
        self.assertEqual(self.start(self.tool, "never-saved").content, self.start(self.tool, "beta-ci").content)
        self.server.orchestrator.allowed_hosts = [BETA]
        self.assertEqual(self.start(self.other_tool).status_code, 403)
        self.server.orchestrator.allowed_hosts = [ACME]
        self.server.orchestrator.validator_registry = SimpleNamespace(active_enabled=False)
        self.assertEqual(self.start(self.other_tool).status_code, 403)
        self.assertEqual(self.ran, [])

    def test_a_program_stops_the_run_it_started_and_no_other(self):
        self.wait = True
        job = self.start(self.tool).json()["job_id"]
        self.assertEqual(self.client.post(f"/automation/runs/{job}/stop", headers=self.other_tool).status_code, 403)
        self.assertEqual(self.client.post(f"/automation/runs/{job}/stop", headers=self.reading_tool).status_code, 403)
        self.assertEqual(self.client.post(f"/automation/runs/{job}/stop", headers=self.beta).status_code, 403)
        self.assertEqual(self.client.post(f"/automation/runs/{job}/stop", headers=self.tool).status_code, 200)
        self.assertEqual(self.finished(job, self.tool)["status"], "cancelled")
        by_a_person = self.start(self.tester).json()["job_id"]
        self.assertEqual(self.client.post(f"/automation/runs/{by_a_person}/stop", headers=self.tool).status_code, 403)
        self.assertEqual(self.client.post(f"/automation/runs/{by_a_person}/stop", headers=self.tester).status_code, 200)

    def test_a_program_gets_its_few_routes_and_no_other(self):
        for (method, path), rule in ROUTES.items():
            if rule.role == "public" or (method, path) in TOOL_ROUTES:
                continue
            with self.subTest(route=f"{method} {path}"):
                address = path.replace("{host}", ACME).replace("{", "").replace("}", "")
                self.assertEqual(self.client.request(method, address, headers=self.tool).status_code, 403)
        for word in ("settings", "steer", "approvals", "declarations", "evidence", "analyze", "crawl"):
            self.assertFalse([path for _, path in TOOL_ROUTES if word in path], word)

    def test_calls_and_starts_are_counted_for_each_account(self):
        team = self.server.settings.team
        with patch.object(team, "tool_starts_per_hour", 2), patch.object(team, "tool_calls_per_minute", 6):
            self.assertEqual([self.start(self.tool, "never-saved").status_code for _ in range(3)], [404, 404, 429])
            codes = [self.client.get("/automation/runs", headers=self.tool).status_code for _ in range(5)]
            self.assertEqual(codes, [200, 200, 200, 429, 429])
            self.assertEqual(self.client.get("/automation/runs", headers=self.other_tool).status_code, 200)
            self.assertEqual({self.client.get("/automation/runs", headers=self.tester).status_code for _ in range(9)}, {200})

    def test_the_pace_forgets_what_is_past(self):
        pace, limits = server_team.ToolPace(), SimpleNamespace(tool_calls_per_minute=1, tool_starts_per_hour=1)
        self.assertIsNone(pace.refusal(limits, "a", True, 0.0))
        self.assertIsNotNone(pace.refusal(limits, "a", False, 59.0))
        self.assertIsNotNone(pace.refusal(limits, "a", True, 61.0))
        self.assertIsNone(pace.refusal(limits, "a", True, 3601.0))

    def test_what_a_program_reads_holds_no_other_client_and_no_evidence(self):
        issues = self.client.get(f"/automation/hosts/{ACME}/issues", headers=self.tool).json()
        self.assertEqual(issues["count"], 1)
        one = issues["issues"][0]
        self.assertFalse({"evidence", "member_evidence", "request_sequence", "proof_references", "artifacts"} & set(one))
        self.assertEqual(self.client.get(f"/automation/hosts/{ACME}/issues/{one['issue_id']}", headers=self.tool).json(), one)
        beta = self.client.get(f"/automation/hosts/{BETA}/issues", headers=self.beta).json()["issues"][0]["issue_id"]
        self.assertEqual(self.client.get(f"/automation/hosts/{ACME}/issues/{beta}", headers=self.tool).status_code, 404)
        self.assertEqual(self.client.get(f"/automation/hosts/{BETA}/issues/{beta}", headers=self.tool).status_code, 404)
        self.assertEqual(self.client.get(f"/automation/runs/{self.ids[BETA]['job_id']}", headers=self.tool).status_code, 404)
        self.assertEqual(self.client.get("/automation/profiles", headers=self.tool).json(),
                         {"profiles": [{"name": "acme-ci", "base_url": f"https://{ACME}:8443/"}]})
        for path in ("/automation/runs", "/automation/profiles", f"/automation/hosts/{ACME}/issues", f"/automation/hosts/{ACME}/coverage",
                     f"/automation/runs/{self.ids[ACME]['job_id']}"):
            text = self.client.get(path, headers=self.tool).text
            for foreign in (MARK[BETA], MARK[NOBODY], BETA, NOBODY, "SECRET-LOGIN"):
                self.assertNotIn(foreign, text, path)

    def test_proven_is_what_the_store_calls_confirmed(self):
        from harness.finding_lifecycle import STATE_CONFIRMED, STATE_LEAD
        row = {"severity": "high", "vulnerability_class": "sqli", "method": "GET", "url": f"https://{ACME}/a?token=abc"}
        with patch.object(self.server, "_attempt_findings",
                          return_value=[{**row, "lifecycle_state": STATE_CONFIRMED}, {**row, "lifecycle_state": STATE_LEAD}]):
            run = self.client.get(f"/automation/runs/{self.ids[ACME]['job_id']}", headers=self.tool).json()
        self.assertEqual(run["proven"], [{"severity": "high", "class": "sqli", "where": f"GET https://{ACME}/a"}])
        self.assertEqual(run["unproven"], 1)

    def test_a_login_of_a_saved_run_is_in_no_file_of_the_run(self):
        self.finished(self.start(self.tool).json()["job_id"], self.tool)
        for path in self.output.rglob("*"):
            if path.is_file():
                self.assertNotIn("SECRET-LOGIN", path.read_text(encoding="utf-8", errors="replace"), path.name)


class ProfileCommandTests(unittest.TestCase):
    def setUp(self):
        from harness.testing_fixtures.fake_store import temp_store
        temp_store(self)
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def run_command(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            return team_profiles.main(list(argv)), out.getvalue() + err.getvalue()

    def saved(self, body, name="shop"):
        path = Path(self.folder.name) / "body.json"
        path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
        return self.run_command("save", name, str(path))

    def test_save_list_show_delete(self):
        body = {"base_url": "https://shop.example/", "roles": [{"role": "user", "headers": {"Cookie": "sid=SECRET"}}]}
        self.assertEqual(self.saved(body)[0], 0)
        self.assertEqual(self.run_command("list"), (0, "shop  https://shop.example/\n"))
        code, text = self.run_command("show", "shop")
        self.assertEqual(code, 0)
        self.assertIn("Cookie", text)
        self.assertNotIn("SECRET", text)
        self.assertEqual(self.run_command("delete", "shop")[0], 0)
        self.assertIsNone(team_profiles.load("shop"))
        self.assertEqual(self.run_command("delete", "shop")[0], 2)

    def test_what_is_not_saved(self):
        good = {"base_url": "https://shop.example/"}
        for body, name in (("no json", "shop"), ("[]", "shop"), ({}, "shop"), ({**good, "unsafe_mode": True}, "shop"),
                           ({**good, "seed_exchanges": []}, "shop"), ({**good, "resume_job_id": "x"}, "shop"),
                           ({"base_url": "file:///etc/passwd"}, "shop"), ({"base_url": "https://a@b/"}, "shop"),
                           (good, "../x"), (good, "a\nb")):
            with self.subTest(body=body, name=name):
                code, text = self.saved(body, name)
                self.assertEqual(code, 2)
                self.assertIn("refused:", text)
        self.assertEqual(team_profiles.names(), [])


class FocusTests(unittest.TestCase):
    def test_a_route_and_the_addresses_it_answers(self):
        focus = run_focus.Focus(["GET /users/{id}", "POST /users"], "https://shop.example/app/")
        for method, path, route in (("GET", "/app/users/7", "GET /users/{id}"), ("get", "/app/users/{id}", "GET /users/{id}"),
                                    ("POST", "/app/users", "POST /users"), ("GET", "/app/users", None),
                                    ("DELETE", "/app/users/7", None), ("GET", "/app/users/7/orders", None)):
            self.assertEqual(focus.route_of(method, path), route, (method, path))
        self.assertEqual(focus.seeds(), ["/users/{id}"])

    def test_only_a_conclusion_by_a_request_of_this_run_counts_as_tested(self):
        focus = run_focus.Focus(["GET /a", "GET /b", "GET /c"], "https://shop.example/")
        cells = [{"endpoint": "GET /a", "fresh_sent": True, "conclusive": True}, {"endpoint": "GET /a", "fresh_sent": True},
                 {"endpoint": "GET /b", "fresh_sent": True, "conclusive": False},
                 {"endpoint": "GET /b", "fresh_sent": False, "conclusive": True},
                 {"endpoint": "GET /other", "fresh_sent": True, "conclusive": True}]
        self.assertEqual([(r["known"], r["checks_sent"], r["checks_concluded"]) for r in focus.report({"phase_ledger": {"cells": cells}})],
                         [(True, 2, 1), (True, 1, 0), (False, 0, 0)])

    def test_the_worklist_takes_the_named_routes_only_and_a_run_without_names_all(self):
        nodes = [{"method": "GET", "path": p} for p in ("/a", "/b")]
        run = SimpleNamespace(focus=run_focus.Focus(["GET /b"], "https://shop.example/"))
        steer = run_focus.steer(run, None)
        self.assertEqual([n["path"] for n in steer.order(nodes) if not steer.leaves_out(n)], ["/b"])
        box = SimpleNamespace(order=lambda n: iter(list(n)[::-1]), leaves_out=lambda n: n["path"] == "/b")
        steer = run_focus.steer(run, box)
        self.assertEqual([n["path"] for n in steer.order(nodes)], ["/b", "/a"])
        self.assertTrue(all(steer.leaves_out(n) for n in nodes))
        free = SimpleNamespace(focus=None)
        self.assertIs(run_focus.steer(free, box), box)
        self.assertIsNone(run_focus.steer(free, None))
        self.assertEqual((run_focus.seeds(free), run_focus.result_of(free, {}), run_focus.seeds(None)), ([], {}, []))


if __name__ == "__main__":
    unittest.main()
