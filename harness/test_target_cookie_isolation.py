"""FIX-COOKIE: the run's target clients keep no cookies between sends.

Before the fix, `run_context._target_client` built every run client with an httpx
jar: a login's Set-Cookie was stored and sent on every later send of that client,
so an "anonymous" control after a login still carried the session (Juice Shop
answered such a control with the authenticated page). Every test drives a
production caller against an owned loopback app that records the Cookie header of
each request it receives.

  - positive: inside a run, the logout-invalidation check's anonymous control
    carries no cookie, so its verdict is the app's real behaviour (before: the
    control carried the fresh login's sid, was "not denied", and the check stopped
    inconclusive); the anonymous sends of the IDOR reader and the missing-auth
    probe after a login carry no Cookie; a bearer session never sends a cookie
    the target set.
  - negative controls: an explicit Cookie (send_creds, a cookie session) is sent
    exactly as given; the run with an invalidating logout stays not confirmed.
  - Set-Cookie stays visible to the checks that read it (the login refresher,
    the logout check's fresh-login read, a GatedAsyncClient response).
  - the two kept carries: one execute() redirect chain, one GatedAsyncClient
    conversation; neither reaches a later or a separate send.
"""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import httpx

import harness.run_context as rc
from harness import global_throttle
from harness.models import AgentReport
from harness.safety_gate import GatedAsyncClient
from harness.target_cookies import CookieCarry, set_cookie_values
from harness.test_auth_logout_invalidation import _Base, _login
from harness.test_confirmation_soundness_rve import _finding, _verdicts
from harness.validators.auth_sequence_validator import AuthSequenceValidator


class _CookieApp:
    """POST /login sets sid=LOGIN (200); POST /login-redirect sets sid=HOP and 302s
    to /whoami; GET /set sets conv=C1; GET /track sets track=T; every other path
    answers 200 with the Cookie header it received."""

    def __init__(self):
        app = self
        self.received: list[tuple[str, str, str | None]] = []
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _answer(self, status, headers=(), body=""):
                data = body.encode()
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                path = urlsplit(self.path).path
                with lock:
                    app.received.append((self.command, path, self.headers.get("Cookie")))
                if path == "/login":
                    return self._answer(200, [("Set-Cookie", "sid=LOGIN; Path=/; HttpOnly"),
                                              ("Set-Cookie", "pref=dark; Path=/; "
                                                             "Expires=Wed, 09 Jun 2027 10:18:14 GMT")],
                                        json.dumps({"ok": True}))
                if path == "/login-redirect":
                    return self._answer(302, [("Location", "/whoami"),
                                              ("Set-Cookie", "sid=HOP; Path=/")])
                if path == "/set":
                    return self._answer(200, [("Set-Cookie", "conv=C1; Path=/")], "set")
                if path == "/track":
                    return self._answer(200, [("Set-Cookie", "track=T; Path=/")], "tracked")
                return self._answer(200, body=json.dumps({"cookie": self.headers.get("Cookie")}))

            do_GET = do_POST = _handle

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def cookies_for(self, path):
        return [c for _m, p, c in self.received if p == path]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(5)


class _TransportCase(unittest.TestCase):
    def setUp(self):
        st = global_throttle.throttle.stats()
        prev = (st["rate_per_second"] if st["enabled"] else 0.0, st["burst"] if st["enabled"] else None)
        self.addCleanup(lambda: global_throttle.configure(*prev))
        global_throttle.configure(0)
        self.app = _CookieApp()
        self.addCleanup(self.app.close)

    def _in_run(self, body):
        ctx = rc.RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50,
                                   gate_config={"active_enabled": True,
                                                "allow_mutating_replay": True})

        async def go():
            async with ctx:
                return await body(ctx)
        return asyncio.run(go())


class AnonymousAfterLoginTests(_TransportCase):
    def _login(self, ctx):
        from harness.session_freshness import login_refresher
        refresh = login_refresher(ctx, {"method": "POST", "path": "/login",
                                        "body": {"u": "alice", "p": "pw"}, "cookie": "sid"},
                                  self.app.base)
        return refresh()

    def test_missing_auth_probe_anonymous_send_carries_no_login_cookie(self):
        from harness import missing_auth_probe

        async def body(ctx):
            fresh = await self._login(ctx)
            status, _ = await missing_auth_probe._send("GET", self.app.base + "/account", {},
                                                       run_context=ctx)
            return fresh, status
        fresh, status = self._in_run(body)
        # The login refresher still read the Set-Cookie (a check that reads it sees it).
        self.assertEqual({"Cookie": "sid=LOGIN"}, fresh)
        self.assertEqual(200, status)
        self.assertEqual([None], self.app.cookies_for("/account"))

    def test_idor_reader_anonymous_get_carries_no_login_cookie(self):
        from harness.validators.idor_read_validator import IdorReadValidator

        async def body(ctx):
            await self._login(ctx)
            v = IdorReadValidator(allowed_hosts=["127.0.0.1"], run_context=ctx)
            return await v._get(self.app.base + "/api/orders/2", {})
        got = self._in_run(body)
        self.assertEqual(200, got[0])
        self.assertEqual([None], self.app.cookies_for("/api/orders/2"))

    def test_bearer_session_never_sends_a_cookie_the_target_set(self):
        async def body(ctx):
            ctx.sessions.register("s1", "alice", {"Authorization": "Bearer A"},
                                  allowed_origins=[self.app.base])
            tt = ctx.target_transport()
            await tt.send("GET", self.app.base + "/track", capability="t", session_ref="s1")
            await tt.send("GET", self.app.base + "/me", capability="t", session_ref="s1")
        self._in_run(body)
        self.assertEqual([None], self.app.cookies_for("/me"))


class ExplicitCookieTests(_TransportCase):
    """Negative control: a cookie the caller passes is sent, exactly as given."""

    def test_explicit_cookie_is_sent_exactly_after_a_login_set_another(self):
        async def body(ctx):
            tt = ctx.target_transport()
            await tt.send("POST", self.app.base + "/login", capability="t", max_redirects=0)
            out = await tt.send_creds("GET", self.app.base + "/account", capability="t",
                                      headers={"Cookie": "sid=OPERATOR"})
            ctx.sessions.register("c1", "bob", {"Cookie": "sid=BOB"},
                                  allowed_origins=[self.app.base])
            await tt.send("GET", self.app.base + "/track", capability="t", session_ref="c1")
            await tt.send("GET", self.app.base + "/bob", capability="t", session_ref="c1")
            return out
        out = self._in_run(body)
        self.assertEqual(200, out.status)
        self.assertEqual(["sid=OPERATOR"], self.app.cookies_for("/account"))
        self.assertEqual(["sid=BOB"], self.app.cookies_for("/bob"))

    def test_set_cookie_stays_visible_in_the_response(self):
        async def body(ctx):
            out = await ctx.target_transport().send("POST", self.app.base + "/login",
                                                    capability="t", max_redirects=0)
            async with GatedAsyncClient(ctx.gate, "t", follow_redirects=False) as client:
                resp = await client.request("POST", self.app.base + "/login")
            return out, resp
        out, resp = self._in_run(body)
        self.assertEqual(["sid=LOGIN", "pref=dark"],
                         [v.split(";")[0] for v in set_cookie_values(out.headers)])
        self.assertEqual(["sid=LOGIN", "pref=dark"],
                         [v.split(";")[0] for v in set_cookie_values(resp.headers)])


class KeptCarryTests(_TransportCase):
    """The two flows that need a cookie the target just set keep it, and only there."""

    def test_redirect_chain_carries_its_hop_cookie_within_one_call(self):
        async def body(ctx):
            tt = ctx.target_transport()
            out = await tt.send("POST", self.app.base + "/login-redirect", capability="t",
                                max_redirects=1)
            await tt.send("GET", self.app.base + "/whoami", capability="t", max_redirects=0)
            return out
        out = self._in_run(body)
        self.assertEqual(200, out.status)
        self.assertEqual(["sid=HOP", None], self.app.cookies_for("/whoami"))

    def test_gated_client_conversation_carries_its_own_cookie_only(self):
        async def body(ctx):
            async with GatedAsyncClient(ctx.gate, "t", follow_redirects=False) as client:
                await client.request("GET", self.app.base + "/set")
                await client.request("POST", self.app.base + "/step")
                await client.request("GET", self.app.base + "/explicit",
                                     headers={"Cookie": "sid=GIVEN"})
            async with GatedAsyncClient(ctx.gate, "t", follow_redirects=False) as anon:
                await anon.request("GET", self.app.base + "/step")
        self._in_run(body)
        self.assertEqual(["conv=C1", None], self.app.cookies_for("/step"))
        self.assertEqual(["sid=GIVEN"], self.app.cookies_for("/explicit"))


class CookieCarryUnitTests(unittest.TestCase):
    def test_joined_set_cookie_values_split_outside_expires(self):
        joined = {"set-cookie": "a=1; Path=/; Expires=Wed, 09 Jun 2027 10:18:14 GMT, b=2; Path=/"}
        self.assertEqual(["a=1; Path=/; Expires=Wed, 09 Jun 2027 10:18:14 GMT", "b=2; Path=/"],
                         set_cookie_values(joined))
        self.assertEqual(["a=1", "b=2"],
                         set_cookie_values(httpx.Headers([("set-cookie", "a=1"),
                                                          ("set-cookie", "b=2")])))

    def test_a_deleting_set_cookie_removes_the_carried_cookie(self):
        carry = CookieCarry()
        carry.observe("http://h:1/x", {"Set-Cookie": "sid=A; Path=/"})
        self.assertEqual({"Cookie": "sid=A"}, carry.apply("http://h:1/y", {}))
        self.assertEqual({}, carry.apply("http://h:2/y", {}))       # another origin
        carry.observe("http://h:1/x", {"Set-Cookie": "sid=; Max-Age=0"})
        self.assertEqual({}, carry.apply("http://h:1/y", {}))


class LogoutCheckInsideARunTests(_Base, unittest.TestCase):
    """The logout-invalidation check, through Orchestrator._validate_findings, inside
    an entered run: the GatedAsyncClients send through the run transport, where the
    shared jar used to live."""

    def _run_in_ctx(self, app):
        ctx = rc.RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=100,
                                   gate_config={"active_enabled": True,
                                                "allow_mutating_replay": True,
                                                "allowed_hosts": ["127.0.0.1"]})
        orch = self._orch(hosts=("127.0.0.1",))
        orch.validator_registry.validators = {
            "auth_sequence": AuthSequenceValidator(allowed_hosts=["127.0.0.1"])}

        async def go():
            async with ctx:
                return await orch._validate_findings(
                    _login(app), [AgentReport(agent="auth_sequence", model="fake",
                                              findings=[_finding("session_timeout")])])
        reports, _proofs = asyncio.run(go())
        return reports

    def _anonymous_account_reads(self, app):
        return [r for r in app.received if r["method"] == "GET" and r["path"] == "/my-account"
                and not r["sid"]]

    def test_client_side_only_logout_confirms_with_a_cookieless_anonymous_control(self):
        app = self._app(invalidates=False)
        reports = self._run_in_ctx(app)
        self.assertEqual(["confirmed"], [r.status for r in reports], _verdicts(reports))
        self.assertTrue(self._anonymous_account_reads(app), app.received)

    def test_invalidating_logout_stays_not_confirmed(self):
        app = self._app(invalidates=True)
        reports = self._run_in_ctx(app)
        self.assertEqual(["not_confirmed"], [r.status for r in reports], _verdicts(reports))
        self.assertTrue(self._anonymous_account_reads(app), app.received)


if __name__ == "__main__":
    unittest.main()
