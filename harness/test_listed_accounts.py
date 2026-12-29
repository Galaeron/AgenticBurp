"""An account of engagement_terms.password_accounts gets logins from the password check alone, whoever sends."""
import asyncio
import json
import unittest
from types import SimpleNamespace

from harness import global_throttle, listed_accounts, wire_raw
from harness.engagement_terms import EngagementTerms
from harness.models import HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.password_app import OWN, PasswordApp
from harness.testing_fixtures.session_app import FORM, finding
from harness.unsafe_agent import tools_recon
from harness.unsafe_agent.http_send import CAPABILITY as AGENT
from harness.unsafe_agent.loop import SYSTEM_PROMPT
from harness.validators.auth_sequence_validator import AuthSequenceValidator
from harness.validators.owned_login import owned_logins
from harness.validators.rate_limit_validator import RateLimitValidator


class SocketTests(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        stats = global_throttle.throttle.stats()
        self.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                        stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)

    def run_with(self, act, listed=("admin",), own=True):
        app = PasswordApp()

        async def go():
            run = RunContext.create(
                allowed_hosts=["127.0.0.1"], max_requests=500,
                config={"engagement_terms": {"password_accounts": [
                    {"login": app.base + "/login", "account": n, **({"email": "chief@t.test"} if n == "admin" else {})} for n in listed]}},
                gate_config={"active_enabled": True, "allow_mutating_replay": True, "max_burst_size": 10,
                             "mutating_ceiling_by_check": {"auth_sequence": 20, "rate_limit": 20}})
            run.sessions.register("identity:tester", OWN[0], allowed_origins=[app.base], name=OWN[0])
            if own:
                run.sessions.set_login("identity:tester", {"path": "/login", "content_type": FORM, "cookie": "sid",
                                                           "body": {"username": OWN[0], "password": OWN[1]}}, app.base)
            async with run:
                return await act(run, app)
        with LoopbackApp(app) as server:
            app.base = server.base
            return asyncio.run(go()), app

    def test_checks_that_log_in_leave_a_listed_account_alone_and_no_other(self):
        for leg, label in ((AuthSequenceValidator, "username_enumeration"), (AuthSequenceValidator, "session_fixation"),
                           (RateLimitValidator, "rate_limit")):
            def ask(who, leg=leg, label=label):
                async def act(run, app):
                    exchange = HttpExchange(url=app.base + "/login", method="POST", request_headers={"Content-Type": FORM},
                                            request_body=f"username={who}&password=wrong", response_status=401, response_headers={},
                                            response_body="wrong name or password")
                    check = leg(allowed_hosts=["127.0.0.1"])
                    check.run_context = run
                    return await check.validate(finding(label), exchange)
                return act
            with self.subTest(label):
                result, app = self.run_with(ask("admin"), own=False)
                self.assertEqual([p for who, p in app.tried if who == "admin"], [])
                self.assertNotEqual(result.status, "confirmed", result.summary)
                self.assertIn(result.status, ("inconclusive", "skipped", "error"), result.summary)
                _, app = self.run_with(ask("root"), own=False)
                self.assertTrue([p for who, p in app.tried if who == "root"])

    def test_every_client_of_the_transport_is_refused_and_the_own_login_is_not(self):
        async def act(run, app):
            send, out = run.target_transport().send, []
            for body, kind in (("username=admin&password=x", FORM), ("username=%41dmin%20&password=x", FORM),
                               (json.dumps({"user": {"email": "CHIEF@t.test"}, "password": "x"}), "application/json")):
                for path in ("/login", "/login/", "/%6cogin"):
                    out.append(await send("POST", app.base + path, capability=AGENT, headers={"Content-Type": kind}, body=body))
            out.append(await send("GET", app.base + "/login?username=admin&password=x", capability=AGENT))
            for password in (OWN[1], "wrong"):
                out.append(await send("POST", app.base + "/login", capability="x", headers={"Content-Type": FORM},
                                      body=f"username={OWN[0]}&password={password}"))
            return out
        out, app = self.run_with(act, listed=("admin", OWN[0]))
        self.assertEqual([o.executed for o in out], [False] * 10 + [True, False])
        self.assertIn("password check alone", out[0].error)
        self.assertEqual(app.tried, [OWN])


    def test_a_byte_exact_send_and_a_page_the_agent_opens_are_refused_too(self):
        async def act(run, app):
            for who in ("admin", "root"):
                send = wire_raw._sends(run, [wire_raw.WireRequest("POST", app.base + "/login", (("Content-Type", FORM),),
                                                                  f"username={who}&password=x".encode())],
                                       capability="x", session_ref=None, case_ref="f-1")[0]
                try:
                    wire_raw._admit(send)
                    refused.append("")
                except wire_raw._Refused as why:
                    refused.append(str(why.error))
            agent = SimpleNamespace(run_context=run, target=SimpleNamespace(owns=lambda url: True),
                                    tool_gate=SimpleNamespace(sends_under=lambda *a, **k: lambda method, url: ""))
            check = tools_recon._page_check(agent, "browse", {}, SimpleNamespace(agent=""))
            return [check(app.base + "/login?username=" + who) for who in ("admin", "root")]
        refused: list[str] = []
        pages, _ = self.run_with(act)
        for listed, other in (refused, pages):
            self.assertIn("password check alone", listed)
            self.assertEqual(other, "")

    def test_the_agents_rules_say_so(self):
        self.assertIn("Do not guess passwords", SYSTEM_PROMPT)


class RuleTests(unittest.TestCase):
    def refused(self, url, body, capability="x", listed=True):
        terms = EngagementTerms.from_mapping({"password_accounts": [{"login": "https://t.test/login", "account": "admin"}]} if listed else {})
        run = SimpleNamespace(target_policy=SimpleNamespace(terms=terms), sessions=SimpleNamespace(identities=lambda: []))
        return bool(listed_accounts.refusal(run, capability, url, body))

    def test_what_names_the_account_and_what_does_not(self):
        login = "https://t.test/login"
        for url, body in ((login, "user=admin&password=x"), (login, b"user=admin"), (login + "?u=ADMIN", None),
                          (login, '[{"a": {"b": ["admin"]}}]'), (login, '{"user": "admin", "user": "bob"}'),
                          (login, "<login><user>admin</user></login>"), ("https://T.test:443/Login/", "user=admin"),
                          ("https://t.test/x/../login", "user=admin"), ("https://t.test//./login;v=1", "user=admin")):
            self.assertTrue(self.refused(url, body), (url, body))
        for url, body in ((login, "user=administrator&password=x"), (login, "user=bob&password=admin"), (login, None),
                          ("https://t.test/profile", "user=admin"), ("https://other.test/login", "user=admin")):
            self.assertFalse(self.refused(url, body), (url, body))
        self.assertFalse(self.refused(login, "user=admin", capability="password_checks"))
        self.assertFalse(self.refused(login, "user=admin", listed=False))

    def test_a_declared_body_goes_out_as_its_content_type_says(self):
        def sent(login):
            session = SimpleNamespace(login={"path": "/login", **login}, login_base="https://t.test", ephemeral=False)
            found, = owned_logins(SimpleNamespace(sessions=SimpleNamespace(identities=lambda: [session])))
            return found.request().body
        fields = {"username": "a", "password": "b c"}
        self.assertEqual(sent({"body": fields, "content_type": FORM + "; charset=utf-8"}), "username=a&password=b+c")
        for kind in ({}, {"content_type": "application/json"}):
            self.assertEqual(json.loads(sent({"body": fields, **kind})), fields)
            self.assertEqual(listed_accounts.login_body(fields, kind.get("content_type", "")), json.dumps(fields))
        self.assertEqual(listed_accounts.login_body(fields, FORM), "username=a&password=b+c")


if __name__ == "__main__":
    unittest.main()
