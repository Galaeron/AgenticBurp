"""No speculative request goes to an address that looks state-changing
(destructive_urls, engagement.discovery_state_changing).

The callers are driven for real against a loopback application that changes state on GET:
build_engagement (crawler, discovery, access matrix), crawler.crawl and the feature crawl.
Each case has its control: the ordinary links and routes are still requested, and with the
switch on the action address is requested and is in the run's change log."""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlsplit

from harness import api_surface_discovery as asd
from harness import crawler, destructive_urls, feature_workflow, js_api_harvest, role_crawl
from harness import spa_navigation
from harness.engagement_builder import build_engagement, register_role_sessions
from harness.run_context import RunContext
from harness.tool_proxy import ToolProxy

_PAD = "<p>" + "private content of this page, long enough to be substantive " * 3 + "</p>"
_LOGOUTS = ("/logout.php", "/users/sign_out", "/account?action=logout", "/doLogout", "/Account/LogOff")
_ACTIONS = ("disable", "revoke", "lock", "cancel", "approve")


class _App:
    """A signed-in application that acts on GET. `pages` maps a path (with its query) to
    (content type, body). A logout ends the only session; /api/users/1/<action> acts."""

    def __init__(self, pages=None, *, dies_at=""):
        self.requests: list[tuple[str, str, bool]] = []    # (method, path?query, signed in)
        self.acted: list[str] = []
        self.alive = True
        app = self
        base_pages = {
            "/": ("text/html", "<html><a href='/api/users'>users</a>" + _PAD),
            "/api/users": ("application/json", '[{"id":1,"name":"alice"},{"id":2,"name":"bob"}]'),
            "/api/users/1": ("application/json", json.dumps({"id": 1, "bio": "x" * 90})),
            "/api/users/1/comments": ("application/json", json.dumps([{"text": "y" * 90}])),
            **(pages or {})}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, ctype, body, **headers):
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def do_OPTIONS(self):
                app.requests.append(("OPTIONS", self.path, app.alive))
                self.answer(200, "text/plain", "", Allow="GET")

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                app.requests.append(("POST", self.path, app.alive))
                self.answer(200, "text/html", "saved")

            def do_GET(self):
                signed_in = app.alive and self.headers.get("Cookie") == "sid=good"
                app.requests.append(("GET", self.path, signed_in))
                parts = urlsplit(self.path)
                if self.path in _LOGOUTS or self.path == dies_at:
                    app.alive = False
                    return self.answer(200, "text/html", "bye")
                if not signed_in:
                    return self.answer(401, "application/json", '{"error":"login"}')
                if parts.path.startswith("/api/users/1/") and parts.path.rsplit("/", 1)[1] in _ACTIONS:
                    app.acted.append(parts.path)
                    return self.answer(200, "application/json", '{"ok":true}')
                page = base_pages.get(self.path) or (None if parts.query and parts.path == "/item"
                                                     else base_pages.get(parts.path))
                if page is None:
                    return self.answer(404, "application/json", '{"error":"not found"}')
                self.answer(200, *page)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self):
        return {path for _method, path, _ in self.requests}


def _links(*hrefs):
    return ("text/html", "<html>" + "".join(f'<a href="{h}">x</a>' for h in hrefs) + _PAD)


class _Case(unittest.TestCase):
    def app(self, pages=None, **kw):
        app = _App(pages, **kw)
        self.addCleanup(app.close)
        return app

    def run_context(self, *, on=False, mutating=False):
        config = {"engagement": {"discovery_state_changing": True}} if on else None
        return RunContext.create(allowed_hosts=["127.0.0.1"], config=config, gate_config={
            "active_enabled": True, "allow_mutating_replay": mutating})

    def engagement(self, app, *, on=False, nouns=("users", "comments", "disable-2fa"), max_probes=300):
        """(state, crawl result, run) of build_engagement with the shipped action verbs."""
        run = self.run_context(on=on)
        roles = [role_crawl.RoleSession(role="admin", headers={"Cookie": "sid=good"}, name="root")]

        async def go():
            async with run:
                return await build_engagement(app.base, roles, allowed_hosts=["127.0.0.1"],
                                              run_context=run, discovery_max_probes=max_probes)
        with patch.object(asd, "DEFAULT_NOUNS", list(nouns)), \
                patch.object(asd, "DEFAULT_PREFIXES", ["/api/"]), \
                patch.object(asd, "DEFAULT_COLLECTIONS", ["users"]), \
                patch.object(asd, "DEFAULT_SENSITIVE_FILES", []):
            state, result = asyncio.run(go())
        return state, result, run

    def crawl(self, app, *, on=False):
        run = self.run_context(on=on)
        roles = [role_crawl.RoleSession(role="user", headers={"Cookie": "sid=good"}, name="alice")]

        async def go():
            async with run:
                refs = register_role_sessions(run, app.base, roles)
                return await crawler.crawl(app.base, headers=roles[0].headers, session_ref=refs[0],
                                           allowed_hosts=["127.0.0.1"], run_context=run)
        return asyncio.run(go()), run


class DiscoveryGuessTests(_Case):
    def test_engagement_guesses_no_action_by_default(self):
        app = self.app()
        _state, result, run = self.engagement(app)
        self.assertEqual(app.acted, [])
        self.assertEqual({p for p in app.paths() if destructive_urls.state_change(p, guessed=True)}, set())
        rows = {e.path: e.by_role for e in result.endpoints}
        self.assertEqual(rows.get("/api/users"), {"admin": 200})             # controls: reads
        self.assertEqual(rows.get("/api/users/{id}/comments"), {"admin": 200})
        self.assertTrue(any(n.startswith("state-changing addresses") for n in result.discovery_bounds))
        self.assertEqual(run.change_log.entries(), [])

    def test_switch_on_guesses_actions_and_logs_each_one(self):
        app = self.app()
        _state, _result, run = self.engagement(app, on=True)
        self.assertIn("/api/users/1/disable", app.acted)
        logged = [(e["method"], e["path"]) for e in run.change_log.entries()]
        self.assertEqual(sorted(p for m, p in logged if m == "GET"), sorted(app.acted))
        self.assertIn(("OPTIONS", "/api/users/1/disable"), logged)
        self.assertIn("surface_discovery", {e["capability"] for e in run.change_log.entries()})

    def test_the_shipped_word_lists_ask_for_nothing_state_changing(self):
        asked = []

        class Recorded(asd.SurfaceDiscovery):
            async def _probe(self, method, path):
                asked.append(path)
                return (200, '[{"id":1}]', "") if path in ("/api/users", "/api/users/1") else (404, "", "")

        def sweep(**kw):
            asked.clear()
            asyncio.run(Recorded("http://target.test", use_ffuf=False, max_probes=200000, **kw).discover())
            return [p for p in asked if destructive_urls.state_change(p, guessed=True)]
        self.assertEqual(sweep(), [])
        self.assertIn("/api/users/1/comments", asked)         # controls: read nouns stay
        self.assertIn("/api/admin/settings", asked)
        self.assertIn("/api/users/1/disable", sweep(state_changing=True))

    def test_in_run_ffuf_words_are_filtered_by_the_proxy(self):
        app = self.app()
        run = self.run_context()
        disc = asd.SurfaceDiscovery(app.base, allowed_hosts=["127.0.0.1"], run_context=run)

        async def ask(proxy, path):
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
            writer.write(f"GET {path} HTTP/1.1\r\nHost: x\r\nCookie: sid=good\r\n\r\n".encode())
            answer = await reader.read()
            writer.close()
            return int(answer.split()[1])

        async def go():
            async with run, ToolProxy(run, app.base, capability="surface_discovery_ffuf",
                                      withhold=disc._withhold_url) as proxy:
                return (await ask(proxy, "/api/users/1/disable"), await ask(proxy, "/api/users"),
                        dict(proxy.refused))
        refused, served, reasons = asyncio.run(go())
        self.assertEqual((refused, served), (404, 200))
        self.assertEqual(reasons, {"state_changing": 1})
        self.assertEqual(app.paths(), {"/api/users"})


class RevealedRouteTests(_Case):
    _SPEC = json.dumps({"openapi": "3.0.0", "paths": {
        "/api/users/{id}/approve": {"get": {}}, "/user/logout": {"get": {}},
        "/api/users": {"get": {}}}})

    def test_spec_routes_are_listed_not_requested(self):
        app = self.app({"/openapi.json": ("application/json", self._SPEC)})
        _state, result, _run = self.engagement(app)
        self.assertEqual(app.acted, [])
        self.assertEqual([p for p in app.paths() if "approve" in p or "logout" in p], [])
        held = {(w["method"], w["path"]): w["reason"] for w in result.withheld_operations}
        self.assertEqual(held.get(("GET", "/api/users/{id}/approve")), "state_changing_not_requested")
        self.assertEqual(held.get(("GET", "/user/logout")), "state_changing_not_requested")
        self.assertIn("/api/users", {e.path for e in result.endpoints})      # control

    def test_switch_on_requests_the_action_but_never_the_logout(self):
        app = self.app({"/openapi.json": ("application/json", self._SPEC)})
        _state, result, run = self.engagement(app, on=True)
        self.assertIn("/api/users/1/approve", app.acted)
        self.assertIn("role_crawl", {e["capability"] for e in run.change_log.entries()
                                     if e["path"] == "/api/users/1/approve"})
        self.assertNotIn("/user/logout", app.paths())
        self.assertIn(("GET", "/user/logout"),
                      {(w["method"], w["path"]) for w in result.withheld_operations})

    def test_matrix_holds_a_query_that_names_the_action(self):
        form = ("text/html", "<form action='/item' method='get'><input name='id' value='1'>"
                             "<input type='hidden' name='op' value='cancel'></form>"
                             "<a href='/item?id=1'>item</a>" + _PAD)
        app = self.app({"/": form, "/item": _links()})
        _state, result, _run = self.engagement(app)
        self.assertEqual([p for p in app.paths() if "cancel" in p], [])
        self.assertIn("/item", {urlsplit(p).path for p in app.paths()})      # control


    def test_script_harvest_does_not_probe_an_action_path(self):
        app = self.app()
        run = self.run_context()
        script = "fetch('/api/users/1/revoke'); fetch('/api/users');"

        async def go():
            async with run:
                return await js_api_harvest.harvest([(app.base + "/main.js", script)],
                                                    start_url=app.base + "/", run_context=run,
                                                    config=js_api_harvest.HarvestConfig())
        result = asyncio.run(go())
        self.assertEqual(app.paths(), {"/api/users"})
        reasons = {p["path"]: p["reason"] for p in result.probes}
        self.assertEqual(reasons.get("/api/users/{id}/revoke"), "state_changing_not_requested")


class CrawlerTests(_Case):
    def test_logout_and_delete_links_are_not_followed(self):
        deletes = ("/delete.php?id=1", "/deleteUser?id=1", "/item?action=delete&id=1", "/users/1/delete")
        for held in (*_LOGOUTS, *deletes):
            with self.subTest(link=held):
                app = self.app({"/": _links(held, "/billing", "/orders?sort=date"),
                                "/billing": _links("/"), "/orders": _links("/")})
                result, _run = self.crawl(app)
                self.assertNotIn(held, app.paths())
                self.assertTrue(app.alive)
                self.assertIn(held, result.suppressed_navigation)
                self.assertTrue(result.suppressed_reasons[held])
                self.assertNotIn(held, result.endpoints)
                self.assertLessEqual({"/billing", "/orders?sort=date"}, app.paths())   # controls
                self.assertLessEqual({"/billing", "/orders?sort=date"}, result.endpoints)

    def test_switch_on_follows_an_action_link_and_logs_it(self):
        pages = {"/": _links("/api/users/1/disable", "/logout.php", "/billing"), "/billing": _links("/")}
        app = self.app(pages)
        result, run = self.crawl(app, on=True)
        self.assertEqual(app.acted, ["/api/users/1/disable"])
        self.assertEqual([e["path"] for e in run.change_log.entries()], ["/api/users/1/disable"])
        self.assertIn("/logout.php", result.suppressed_navigation)
        off = self.app(pages)
        self.crawl(off)
        self.assertEqual(off.acted, [])
        self.assertIn("/billing", off.paths())

    def test_forms_and_script_calls(self):
        app = self.app({"/": ("text/html", """<html>
            <form action='/delete.php?id=1' method='post'><input name='csrf' value='t'></form>
            <form action='/bulk' method='post'><select name='action'><option value='delete_selected'>D</option>
              </select></form>
            <form action='/orders/1/approve' method='post'><input name='note'></form>
            <form action='/profile' method='post'><input name='bio'>
              <input type='submit' name='go' value='Save'></form>
            <script>fetch('/api/orders/1/cancel', {method: 'POST'}); fetch('/api/sessions/logout', {method: 'POST'});
            </script>""" + _PAD)})
        result, _run = self.crawl(app)
        # A write is judged by the run's mutating policy, so an ordinary action form is kept.
        self.assertEqual({urlsplit(f.action).path for f in result.forms}, {"/orders/1/approve", "/profile"})
        self.assertIn(app.base + "/delete.php?id=1", result.suppressed_navigation)
        shapes = {(s.method.upper(), s.path) for s in result.call_shapes}
        self.assertNotIn(("POST", "/api/sessions/logout"), shapes)
        self.assertTrue(any(p.endswith("/cancel") for _m, p in shapes), shapes)

    def test_feature_crawl_submits_no_delete_form_and_keeps_its_session(self):
        app = self.app({"/": ("text/html", "<html><a href='/users/sign_out'>o</a><a href='/orders'>o</a>"
                              "<form action='/delete.php?id=1' method='post'><input name='x' value='1'></form>"
                              "<form action='/comment' method='post'><input name='text'></form>" + _PAD),
                        "/orders": _links("/orders/1/cancel")})
        run = self.run_context(mutating=True)

        async def go():
            async with run:
                run.sessions.register("u", "u", {"Cookie": "sid=good"}, allowed_origins=[app.base])
                return await feature_workflow.crawl_features(
                    app.base, "user", {"Cookie": "sid=good"}, allowed_hosts=["127.0.0.1"],
                    fetch_fn=feature_workflow.run_context_fetch_fn(run, "u"), submit_forms=True)
        result = asyncio.run(go())
        self.assertTrue(app.alive)
        self.assertEqual({p for m, p, _ in app.requests if m == "POST"}, {"/comment"})
        self.assertIn("/orders", app.paths())
        self.assertEqual({urlsplit(u.split(" ")[-1]).path for u in result.suppressed_navigation},
                         {"/users/sign_out", "/delete.php", "/orders/1/cancel"})


    def test_browser_crawl_opens_no_action_path(self):
        class Adapter:
            pass
        walk = spa_navigation._ViewWalk(Adapter(), "http://t.test/", in_scope=lambda url: True,
                                        max_captured=10, declared_views=0, route_probes=0, uploads=0)
        for url in ("http://t.test/orders/1/approve", "http://t.test/users/sign_out",
                    "http://t.test/#/logout", "http://t.test/orders", "http://t.test/#/basket"):
            walk.admit(url, 1)
        self.assertEqual([url for url, _depth, _declared in walk.queue[1:]],
                         ["http://t.test/orders", "http://t.test/#/basket"])


class SessionEndTests(_Case):
    def test_a_session_that_dies_during_the_run_is_reported(self):
        # /api/bye does not look like a logout, so it is requested and ends the session.
        app = self.app(dies_at="/api/bye")
        _state, result, _run = self.engagement(app, nouns=("users", "comments", "bye"))
        self.assertFalse(app.alive)
        notes = [n for n in result.discovery_bounds if "may have ended" in n]
        self.assertTrue(notes, result.errors)
        self.assertIn("'root'", notes[0])

    def test_a_live_session_is_not_reported(self):
        _state, result, _run = self.engagement(self.app())
        self.assertEqual([n for n in result.errors if "may have ended" in n], [])


class ClassifierTests(unittest.TestCase):
    HELD = {
        "/logout": "session_end", "/users/sign_out": "session_end", "/logout.php": "session_end",
        "/a?action=logout": "session_end", "/doLogout": "session_end", "/Account/LogOff": "session_end",
        "/log%6fut": "session_end", "/index.php?page=logout": "session_end", "/saml/slo": "session_end",
        "/logout-help": "session_end",
        "/delete.php?id=1": "delete", "/deleteuser": "delete", "/x?_method=DELETE": "delete",
        "/x?delete=5": "delete", "/deleted-items": "delete",
        "/users/1/disable": "action", "/users/{id}/BAN": "action", "/disableUser": "action",
        "/orders/1/archive": "action", "/send-invoice?id=3": "action", "/cart/clear": "action",
        "https://t.test/orders/7/approve": "action", "/x?do=lock": "action", "/x?_method=PUT": "action",
    }
    READ = ("/", "/blockchain", "/catalog", "/log-outline", "/cancellation-policy", "/archive/2024/01",
            "/history", "/settings", "/submissions", "/search?q=delete", "/search?submit=Submit&q=a",
            "/pay?cancel_url=/x", "/login?reset_token=a", "/x?delete=0", "/static/logout.js",
            "/composer.lock", "/users/{deleteId}", "https://logout.example.test/home", "/users/1/edit",
            "/change-password", "/api/generateReport", "/block/5")

    def test_held(self):
        for url, kind in self.HELD.items():
            with self.subTest(url=url):
                found = destructive_urls.state_change(url)
                self.assertIsNotNone(found)
                self.assertEqual(found.kind, kind)

    def test_ordinary_reads(self):
        for url in self.READ:
            with self.subTest(url=url):
                self.assertIsNone(destructive_urls.state_change(url))

    def test_a_guess_is_judged_more_strictly(self):
        for path in ("/api/run", "/api/change-password", "/api/webhook-test"):
            self.assertIsNone(destructive_urls.state_change(path))
            self.assertIsNotNone(destructive_urls.state_change(path, guessed=True))
        for path in ("/api/reports", "/static/archive"):
            self.assertIsNone(destructive_urls.state_change(path, guessed=True))
        self.assertIsNotNone(destructive_urls.state_change("/api/reports/1/archive", guessed=True))

    def test_the_switch_never_admits_a_logout_or_a_delete(self):
        for url, kind in self.HELD.items():
            with self.subTest(url=url):
                allowed = destructive_urls.withheld(url, allow_actions=True) is None
                self.assertEqual(allowed, kind == "action")

    def test_writes_are_held_on_the_short_list_only(self):
        for path in ("/logout.php", "/deleteUser", "/users/1/disable", "/reset-password"):
            self.assertIsNotNone(destructive_urls.withheld(path, "POST"))
        for path in ("/orders/1/approve", "/orders/1/cancel", "/orders"):
            self.assertIsNone(destructive_urls.withheld(path, "POST"))


if __name__ == "__main__":
    unittest.main()
