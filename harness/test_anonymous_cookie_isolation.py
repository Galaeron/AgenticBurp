"""The run's anonymous principal never carries a cookie an earlier response set
(run_context_cookies; the SAML batch's deviation 3, 2026-11-29).

A loopback app on 127.0.0.1 owned by this test:
  POST /login            200 + Set-Cookie sid=<SID> (a cookie-based login)
  GET  /login-redirect   302 -> /private + Set-Cookie sid=<SID>
  GET  /private          200 "account-page" with sid=<SID>, else 401
  GET  /open             200 JSON to anyone (a route that is really unauthenticated)
  GET  /form             sets pre=<random> on a first visit and renders a form whose
                         hidden csrf token is bound to that cookie
  POST /form             200 when the token matches the request's pre cookie, else 403

Covered, each with a negative control:
  - reproduction: an anonymous send after a login response is denied and carries no
    cookie (the route does honour the cookie when it is sent);
  - a redirect chain inside ONE send keeps its own hop's cookie; the next send does not;
  - neither an identity nor the anonymous principal keeps a cookie past its call;
  - the run's registered "anonymous" session (no credential) keeps none either; a
    check's own ephemeral session keeps its private jar;
  - the named opt-in flow (anonymous_cookie_flow) carries a pre-session cookie from a
    form read to its submit; without it the submit is refused; nothing leaks after it;
  - callers: session_freshness.login_refresher (an anonymous cookie login) leaves no
    session for later anonymous sends; missing_auth_probe's anonymous replay after an
    anonymous login is denied (an open route is still reported); form_capture.submit_baselines submits an
    anonymous CSRF-bound form through its flow (refused when the flow is disabled).
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import secrets
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from harness.run_context import RunContext, TypedRequest
from harness.run_context_cookies import anonymous_cookie_flow
from harness.testing_fixtures.fake_store import module_temp_store

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

SID = "sid-" + secrets.token_hex(8)
ALICE = {"Authorization": "Bearer alice-" + secrets.token_hex(6)}   # an identity's credential


def _token(pre: str) -> str:
    return hashlib.sha256(f"csrf:{pre}".encode()).hexdigest()[:16]


def _cookies(header: str | None) -> dict:
    out = {}
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name:
            out[name] = value
    return out


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _reply(self, status, body=b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _record(self, body=""):
        self.server.received.append({"method": self.command, "path": urlsplit(self.path).path,
                                     "cookie": self.headers.get("Cookie"), "body": body})

    def do_GET(self):
        self._record()
        path = urlsplit(self.path).path
        jar = _cookies(self.headers.get("Cookie"))
        if path == "/login-redirect":
            return self._reply(302, b"", {"Location": "/private",
                                          "Set-Cookie": f"sid={SID}; Path=/; HttpOnly"})
        if path == "/private":
            if jar.get("sid") == SID:
                return self._reply(200, b"account-page", {"Content-Type": "text/plain"})
            return self._reply(401, b"login required", {"Content-Type": "text/plain"})
        if path == "/open":
            return self._reply(200, b'{"report": "quarterly figures"}',
                               {"Content-Type": "application/json"})
        if path == "/form":
            headers = {"Content-Type": "text/html; charset=utf-8"}
            pre = jar.get("pre")
            if not pre:
                pre = secrets.token_hex(6)
                headers["Set-Cookie"] = f"pre={pre}; Path=/"
            page = (f"<html><body><form method='post' action='/form'>"
                    f"<input type='hidden' name='csrf' value='{_token(pre)}'>"
                    f"<input name='title' value='{self.server.title}'>"
                    "<button type='submit'>Save</button></form></body></html>")
            return self._reply(200, page.encode(), headers)
        self._reply(404, b"")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode() if length else ""
        self._record(body)
        path = urlsplit(self.path).path
        if path == "/login":
            return self._reply(200, b'{"ok": true}', {"Content-Type": "application/json",
                                                     "Set-Cookie": f"sid={SID}; Path=/; HttpOnly"})
        if path == "/form":
            form = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
            pre = _cookies(self.headers.get("Cookie")).get("pre")
            if not pre or form.get("csrf") != _token(pre):
                return self._reply(403, b"bad token", {"Content-Type": "text/plain"})
            self.server.title = form.get("title", "")
            return self._reply(200, b"<html><body>saved</body></html>",
                               {"Content-Type": "text/html"})
        self._reply(404, b"")


class _App:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.received = []
        self.httpd.title = "Quarterly notes"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def last(self, method, path):
        return [r for r in self.httpd.received if (r["method"], r["path"]) == (method, path)][-1]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _ctx():
    return RunContext.create(allowed_hosts=["127.0.0.1"],
                             gate_config={"active_enabled": True, "allow_mutating_replay": True})


class _Base(unittest.TestCase):
    def setUp(self):
        self.app = _App()
        self.ctx = _ctx()

    def tearDown(self):
        self.app.close()

    def drive(self, fn):
        """Run `fn()` and close the run's clients in the same event loop."""
        async def go():
            try:
                return await fn()
            finally:
                await self.ctx.aclose()
        return asyncio.run(go())

    def send(self, method, path, *, session_ref=None, body=None, headers=None, max_redirects=0):
        return self.ctx.executor().execute(
            TypedRequest(method, f"{self.app.base}{path}", headers=dict(headers or {}), body=body),
            capability="probe", session_ref=session_ref, max_redirects=max_redirects)

    def run_steps(self, *coros_fns):
        async def go():
            return [await fn() for fn in coros_fns]
        return self.drive(go)


class AnonymousSendCarriesNoEarlierCookieTest(_Base):
    def test_reproduction_anonymous_read_after_a_login_response_is_denied(self):
        login, private = self.run_steps(lambda: self.send("POST", "/login", body="u=a&p=b"),
                                        lambda: self.send("GET", "/private"))
        self.assertEqual(login.status, 200)
        self.assertIn("sid=", login.headers.get("set-cookie", ""))
        # Before the fix the default client's jar kept sid and this read was a 200.
        self.assertEqual(private.status, 401, private.body)
        self.assertIsNone(self.app.last("GET", "/private")["cookie"])

    def test_negative_control_the_route_does_honour_the_session_cookie(self):
        # The denial above is the anonymous principal's, not a fixture that never
        # authenticates: the same read with the cookie sent explicitly is a 200.
        async def go():
            return await self.ctx.executor().send_creds(
                "GET", f"{self.app.base}/private", capability="probe",
                headers={"Cookie": f"sid={SID}"})
        out = self.drive(go)
        self.assertEqual((out.status, out.body), (200, "account-page"))

    def test_the_default_clients_jar_stores_nothing(self):
        async def go():
            await self.send("POST", "/login", body="x")
            return len(self.ctx.default_client(destination=self.app.base).cookies)
        self.assertEqual(self.drive(go), 0)

    def test_a_redirect_chain_inside_one_send_keeps_its_own_cookie_only(self):
        chained, later = self.run_steps(
            lambda: self.send("GET", "/login-redirect", max_redirects=5),
            lambda: self.send("GET", "/private"))
        # One send: the 302's cookie reaches its own next hop, as a browser's would.
        self.assertEqual((chained.status, chained.body), (200, "account-page"))
        # Negative control: the next send is a new anonymous visitor.
        self.assertEqual(later.status, 401)
        self.assertIsNone(self.app.last("GET", "/private")["cookie"])


class IdentityCookiesTest(_Base):
    def test_neither_an_identity_nor_the_anonymous_principal_keeps_a_set_cookie(self):
        # FIX-COOKIE (2026-12-10) superseded the per-identity jar: an identity sends
        # only its session's credential headers.
        self.ctx.sessions.register("s1", "alice", ALICE, allowed_origins=[self.app.base])
        _login, mine, anon = self.run_steps(
            lambda: self.send("POST", "/login", session_ref="s1", body="u=alice"),
            lambda: self.send("GET", "/private", session_ref="s1"),
            lambda: self.send("GET", "/private"))
        self.assertEqual((mine.status, anon.status), (401, 401))
        reads = [r["cookie"] for r in self.app.httpd.received if r["path"] == "/private"]
        self.assertEqual(reads, [None, None])

    def test_a_flow_never_receives_an_identitys_cookie(self):
        self.ctx.sessions.register("s1", "alice", ALICE, allowed_origins=[self.app.base])

        async def go():
            with anonymous_cookie_flow("probe") as flow:
                await self.send("POST", "/login", session_ref="s1", body="u=alice")
                anon = await self.send("GET", "/private")
                return flow, anon
        flow, anon = self.drive(go)
        self.assertEqual(anon.status, 401)
        self.assertEqual(len(flow.jar), 0)


class AnonymousSessionTest(_Base):
    """The run's "anonymous" session (engagement_builder / orchestrator_detect_steps
    register one with no credential; cross_identity's anonymous baseline and the
    anonymous role's crawl send through it) is the anonymous principal too."""

    def test_reproduction_the_registered_anonymous_session_keeps_no_cookie(self):
        self.ctx.sessions.register("anonymous", "anonymous", allowed_origins=[self.app.base])
        _login, private = self.run_steps(
            lambda: self.send("POST", "/login", session_ref="anonymous", body="u=a"),
            lambda: self.send("GET", "/private", session_ref="anonymous"))
        # Before the fix its own persistent jar kept sid and this read was a 200.
        self.assertEqual(private.status, 401, private.body)
        self.assertIsNone(self.app.last("GET", "/private")["cookie"])

    def test_negative_control_a_checks_ephemeral_session_keeps_its_own_jar(self):
        # nosql's pre-auth login registers an ephemeral, credential-less session as its
        # own private jar (page read, then the login post): that explicit jar stays.
        self.ctx.sessions.register("nosql-login-x", "nosql-login-x",
                                   allowed_origins=[self.app.base], ephemeral=True)
        _login, own, anon = self.run_steps(
            lambda: self.send("POST", "/login", session_ref="nosql-login-x", body="u=a"),
            lambda: self.send("GET", "/private", session_ref="nosql-login-x"),
            lambda: self.send("GET", "/private"))
        self.assertEqual((own.status, own.body), (200, "account-page"))
        self.assertEqual(anon.status, 401)


class AnonymousCookieFlowTest(_Base):
    async def _steps(self, *, flow: bool):
        ctx = anonymous_cookie_flow("csrf_form") if flow else contextlib.nullcontext()
        with ctx:
            page = await self.send("GET", "/form")
            token = page.body.split("name='csrf' value='", 1)[1].split("'", 1)[0]
            return await self.send(
                "POST", "/form", body=f"csrf={token}&title=Quarterly+notes",
                headers={"Content-Type": "application/x-www-form-urlencoded"})

    def _read_then_submit(self, *, flow: bool):
        return self.drive(lambda: self._steps(flow=flow))

    def test_opt_in_flow_carries_the_pre_session_cookie_to_the_submit(self):
        out = self._read_then_submit(flow=True)
        self.assertEqual(out.status, 200, out.body)
        self.assertIn("pre=", self.app.last("POST", "/form")["cookie"] or "")

    def test_negative_control_without_the_flow_the_submit_is_refused(self):
        out = self._read_then_submit(flow=False)
        self.assertEqual(out.status, 403)
        self.assertIsNone(self.app.last("POST", "/form")["cookie"])

    def test_nothing_leaks_after_the_flow_ends(self):
        submitted, _after = self.run_steps(lambda: self._steps(flow=True),
                                           lambda: self.send("GET", "/form"))
        self.assertEqual(submitted.status, 200)
        self.assertIsNone(self.app.last("GET", "/form")["cookie"])

    def test_a_flow_needs_a_name(self):
        with self.assertRaises(ValueError):
            with anonymous_cookie_flow(""):
                pass


class CallerLevelTest(_Base):
    def test_cookie_login_refresh_leaves_no_session_for_anonymous_sends(self):
        from harness.session_freshness import login_refresher
        refresh = login_refresher(self.ctx, {"method": "POST", "path": "/login",
                                             "body": {"u": "alice"}, "cookie": "sid"},
                                  self.app.base)

        async def go():
            fresh = await refresh()
            anon = await self.send("GET", "/private")
            return fresh, anon
        fresh, anon = self.drive(go)
        self.assertEqual(fresh, {"Cookie": f"sid={SID}"})   # the refresh itself still works
        self.assertEqual(anon.status, 401)
        self.assertIsNone(self.app.last("GET", "/private")["cookie"])

    def _missing_auth(self, path):
        from harness import missing_auth_probe

        async def go():
            await self.send("POST", "/login", body="u=owned")    # an owned_login-style login
            return await missing_auth_probe.probe(
                self.app.base, ("GET", path), allowed_hosts=["127.0.0.1"],
                run_context=self.ctx, send_garbage_token=False, expected_protected=True)
        return self.drive(go)

    def test_missing_auth_probe_after_an_anonymous_login_is_denied_not_a_finding(self):
        # Before the fix the "anonymous" replay rode the login's sid: a 200 account page,
        # i.e. a false missing-auth candidate on a route that does require the session.
        out = self._missing_auth("/private")
        self.assertEqual(out.unauth_status, 401)
        self.assertIsNone(out.finding)
        self.assertIsNone(self.app.last("GET", "/private")["cookie"])

    def test_negative_control_missing_auth_probe_still_reports_an_open_route(self):
        out = self._missing_auth("/open")
        self.assertEqual(out.unauth_status, 200)
        self.assertEqual(out.classification, "missing_auth")
        self.assertIsNotNone(out.finding)

    def _baseline(self):
        from harness import form_capture
        from harness.models import HttpExchange

        async def go():
            page = await self.send("GET", "/form")
            source = HttpExchange(url=f"{self.app.base}/form", method="GET", request_headers={},
                                  response_status=page.status,
                                  response_headers=dict(page.headers), response_body=page.body)
            capture = form_capture.mine_templates([source], base_url=self.app.base)
            self.assertEqual([m.label for m in capture.mined], ["POST /form"])
            await form_capture.submit_baselines(capture, self.ctx)
            return capture.baselines
        return self.drive(go)

    def test_form_baseline_submits_an_anonymous_csrf_bound_form_through_its_flow(self):
        baselines = self._baseline()
        self.assertEqual(len(baselines), 1)
        self.assertEqual((baselines[0]["outcome"], baselines[0]["status"],
                          baselines[0]["restore"]), ("submitted", 200, "restored"), baselines)
        self.assertIn("pre=", self.app.last("POST", "/form")["cookie"] or "")

    def test_negative_control_form_baseline_without_its_flow_is_refused(self):
        import harness.run_context_cookies as cookies_mod
        with mock.patch.object(cookies_mod, "anonymous_cookie_flow",
                               lambda name: contextlib.nullcontext()):
            baselines = self._baseline()
        self.assertEqual((baselines[0]["outcome"], baselines[0]["status"]),
                         ("answered", 403), baselines)


if __name__ == "__main__":
    unittest.main()
