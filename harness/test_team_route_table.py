"""Every route has a least role, and the guard keeps to it for every route.

The table (server_team_table.ROUTES) is compared with the application's real routes, so a
new route without an entry fails here by name. Then, over all routes with their handlers
replaced by a stub: with the switch off each answers exactly as it does for the one operator
today and the guard is never entered; with it on, each role reaches its routes and no other.
"""
from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from harness import server_app, server_team, server_team_table, team_access
from harness.server_team_table import HOST, PUBLIC, ROUTES, URL
from harness.testing_fixtures.team_world import ACME, BETA, TeamWorld



def _address(path: str, host: str) -> str:
    values = {"host": host, "kind": "handoff"}
    out = path
    for name in ("host", "kind", "job_id", "finding_ref", "fingerprint", "observation_id", "plan_id", "run_id",
                 "request_id", "source_id"):
        out = out.replace("{" + name + "}", values.get(name, "x1"))
    return out + (f"?url=https://{host}/" if path.startswith("/report") else "")


async def _stub(scope, receive, send):
    """Stands in for every handler: says it was reached and who was bound."""
    access = team_access.current()
    await JSONResponse({"reached": True, "as": access.role if access else None})(scope, receive, send)


class _EveryRoute(TeamWorld, unittest.TestCase):
    ENABLED = True

    def setUp(self):
        self.build_world(enabled=self.ENABLED)
        for route in self.server.app.router.routes:
            route.app = _stub

    def ask(self, method, path, headers=None, host=ACME):
        return self.client.request(method, _address(path, host), headers=headers or {}, follow_redirects=False)


class RouteTableTests(unittest.TestCase):
    def _routes(self):
        from harness.testing_fixtures.server_app import make_app
        return list(make_app().routes)

    def test_every_route_of_the_application_has_a_least_role(self):
        problems = server_team_table.problems(self._routes())
        self.assertEqual(problems, [], "\n" + "\n".join(problems))

    def test_a_new_route_without_an_entry_is_named_with_the_line_to_add(self):
        router = APIRouter()
        router.add_api_route("/report/pdf", lambda: None, methods=["GET"])
        problems = server_team_table.problems([*self._routes(), *router.routes])
        self.assertEqual(len(problems), 1)
        self.assertIn('add "GET /report/pdf" to ROUTES in harness/server_team_table.py', problems[0])

    def test_a_route_the_guard_cannot_check_is_named(self):
        router = APIRouter()
        router.add_api_websocket_route("/live", lambda socket: None)
        problems = server_team_table.problems([*self._routes(), *router.routes])
        self.assertEqual(len(problems), 1)
        self.assertIn("/live", problems[0])

    def test_an_entry_without_a_route_is_named(self):
        routes = [r for r in self._routes() if r.path != "/report"]
        self.assertEqual(server_team_table.problems(routes), ["GET /report: in ROUTES, but the application has no such route"])

    def test_what_needs_no_token_is_what_needed_none_before(self):
        self.assertEqual({path for (method, path), rule in ROUTES.items() if rule.role == PUBLIC},
                         set(server_app._PUBLIC_READS) - {"/pairing/check"})


class SwitchOffTests(_EveryRoute):
    ENABLED = False

    def test_every_route_answers_the_one_operator_as_before_and_no_account(self):
        with patch.object(server_team, "guard", side_effect=AssertionError("the guard ran with the switch off")):
            for method, path in ROUTES:
                with self.subTest(route=f"{method} {path}"):
                    reached = self.ask(method, path, self.owner)
                    self.assertEqual(reached.status_code, 200)
                    if method != "HEAD":
                        self.assertEqual(reached.json(), {"reached": True, "as": None})
                    open_route = method in ("GET", "HEAD") and path in server_app._PUBLIC_READS
                    for headers in ({}, self.reader, {"Authorization": "Bearer wrong"}):
                        self.assertEqual(self.ask(method, path, headers).status_code, 200 if open_route else 401)


class SwitchOnTests(_EveryRoute):
    def test_the_operators_token_reaches_every_route(self):
        for method, path in ROUTES:
            with self.subTest(route=f"{method} {path}"):
                for host in (ACME, BETA):
                    self.assertEqual(self.ask(method, path, self.owner, host).status_code, 200)

    def test_no_token_reaches_the_public_routes_only(self):
        for (method, path), rule in ROUTES.items():
            with self.subTest(route=f"{method} {path}"):
                expected = 200 if rule.role == PUBLIC else 401
                for headers in ({}, {"Authorization": "Bearer avt_wrong"}, {"Authorization": "bearer"}):
                    self.assertEqual(self.ask(method, path, headers).status_code, expected)

    def test_each_role_reaches_its_routes_and_no_other(self):
        for (method, path), rule in ROUTES.items():
            for name, headers in (("reader", self.reader), ("tester", self.tester)):
                with self.subTest(route=f"{method} {path}", role=name):
                    allowed = rule.role == PUBLIC or rule.role == "reader" or rule.role == name
                    reply = self.ask(method, path, headers)
                    self.assertEqual(reply.status_code, 200 if allowed else 403)
                    if allowed and rule.role != PUBLIC:
                        self.assertEqual(reply.json()["as"], name)

    def test_another_clients_host_and_a_host_nobody_knows_get_the_same_answer(self):
        for (method, path), rule in ROUTES.items():
            if rule.client not in (HOST, URL) or rule.role == "owner":
                continue
            with self.subTest(route=f"{method} {path}"):
                other = self.ask(method, path, self.tester, BETA)
                unknown = self.ask(method, path, self.tester, "never.seen.example")
                self.assertEqual((other.status_code, other.content), (404, b'{"detail":"not found"}'))
                self.assertEqual((other.status_code, other.content), (unknown.status_code, unknown.content))

    def test_a_route_missing_in_the_table_is_refused_for_everybody(self):
        table = {key: rule for key, rule in ROUTES.items() if key != ("GET", "/report")}
        with patch.object(server_team, "ROUTES", table):
            for headers in ({}, self.reader, self.owner):
                reply = self.ask("GET", "/report", headers)
                self.assertEqual(reply.status_code, 403)
                self.assertIn("access table", reply.json()["detail"])

    def test_an_address_no_route_answers(self):
        self.assertEqual(self.ask("GET", "/no/such/route", self.reader).status_code, 404)
        self.assertEqual(self.ask("GET", "/no/such/route").status_code, 401)
        self.assertEqual(self.ask("GET", "/no/such/route", self.owner).status_code, 404)

    def test_a_host_written_to_pass_for_another_is_no_host(self):
        for host in (f"{ACME}@{BETA}", f"{BETA}%40{ACME}", f"{ACME}%5C@{BETA}", f"{ACME}%20", f"{ACME}%0A", "%00" + ACME):
            with self.subTest(host=host):
                self.assertEqual(self.ask("GET", "/engagement/{host}", self.reader, host).status_code, 404)
        self.assertEqual(self.client.get("/report", params=[("url", f"https://{ACME}/"), ("url", f"https://{BETA}/")],
                                         headers=self.reader).status_code, 404)
        for host in (ACME.upper(), f"{ACME}:8443", f"{ACME}."):
            with self.subTest(host=host):
                self.assertEqual(self.ask("GET", "/engagement/{host}", self.reader, host).status_code, 200)


if __name__ == "__main__":
    unittest.main()
