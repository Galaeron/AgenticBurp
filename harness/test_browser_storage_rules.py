"""browser_storage without a browser: a site that answers by chance or by turns is not confirmed, the
switches and gates hold, and what is read from a page and a policy."""
import asyncio
import os
import random
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import yaml

import harness
from harness.browser_driver_storage import _LOGOUT, StorageObservation, Stored, _name, ends_every_session, insert_at
from harness.models import HttpExchange
from harness.test_browser_storage import CLASSES, LOGIN, Target, finding
from harness.testing_fixtures import storage_pages as sp
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import browser_policy_parts as parts
from harness.validators import browser_storage_validator as bs
from harness.validators import factory, random_order
from harness.validators import storage_reading as reading
from harness.validators.owned_login import OwnedLogin
from harness.validators.page_loads import NotLoaded, RunPages

setUpModule, tearDownModule = module_temp_store()
SEED, CASES = 20261229, 300
URL = "http://shop.example/account?q=lamp"
TOKEN = "tk" + "0a1b2c3d" * 4


class _Visits(bs.Visits):
    """Every request and every load answers for itself: `says()` decides whether it shows the flaw."""
    says = staticmethod(lambda: True)

    async def ask(self, url, headers):
        return SimpleNamespace(status=200, body="Alice Archer" if self.says() else "Please sign in", artifact_id="")

    async def take(self, load):
        return await load if asyncio.iscoroutine(load) else load


class _Probe:
    """A browser whose every load shows the flaw or does not, as `says()` decides."""
    mark = "agbmark"

    def __init__(self, says, value) -> None:
        self.says, self.value = says, value

    def seen(self, url=URL, **kw) -> StorageObservation:
        return StorageObservation(url, requests_sent=1, navigation_status=200, **kw)

    async def kept(self, url, headers):
        return self.seen(stored=[Stored("localStorage", "token", TOKEN)])

    async def with_marker(self, url, headers, insert):
        page = "<body><script nonce=same></script>"
        return self.seen(policy="script-src 'nonce-same'", navigation_bodies=[page], placed=self.mark in insert("x") or "%3C" in url,
                         ran={self.value()} if self.says() else set())

    async def worker_of(self, url, headers, script="", *, carries=False):
        return self.seen(workers=[{"script": "http://shop.example/sw.js", "scope": ""}],
                         answers=[{"scope": "/", "said": self.value() if self.says() else ""}])

    async def context(self, headers, *, set_cookies=None):
        return self

    async def look_again(self, url):
        text = {"the account's text"} if self.says() else {"please sign in"}
        return self.seen(lines=text, account=text)

    async def after_logout(self, url, capability, case_ref, *, look_again):
        text = {"the account's text"} if self.says() else {"please sign in"}
        return self.seen(lines=text, account={"the account's text"}, signed_out="POST /logout answered 303", way="back button",
                         stored=[Stored("localStorage", "token", TOKEN)])

    def script(self, text, path=""):
        return "http://ours.example/a.js"

    script_anywhere = script


def _login() -> OwnedLogin:
    session = SimpleNamespace(name="alice", principal_id="alice", session_id="alice")
    return OwnedLogin(session, "POST", "http://shop.example/login", {"username": "a", "password": "b"}, "json",
                      "application/json", "username", "password", cookie="sid")


class ChanceTests(unittest.TestCase):
    def confirmed(self, part: str, make) -> tuple[int, int]:
        """(confirmations, cases that got as far as the closing proof) of CASES sites."""
        rng = random.Random(SEED)
        proofs = 0
        real = random_order.follows

        async def counted(*a, **kw):
            nonlocal proofs
            proofs += 1
            return await real(*a, **kw)

        async def one() -> str:
            says = make(rng)
            value = ["0"]
            exchange = HttpExchange(url=URL, method="GET", request_headers={"Cookie": f"sid={TOKEN}"}, response_status=200)
            run = SimpleNamespace(experiment_context=None, scope=SimpleNamespace(in_scope=lambda u: True))
            sender = SimpleNamespace(leg="browser_storage")

            async def signed_in(request, *a, **k):
                return SimpleNamespace(status=200, body="", headers={"set-cookie": "sid=x1; Path=/"})
            sender.request = signed_in
            s = _Visits(_Probe(says, lambda: value[0]), exchange, RunPages(1000), run, "http://shop.example", left=1000, sender_=sender)
            s.says = says
            v = bs.BrowserStorageValidator(parts=frozenset(CLASSES.values()))
            page = bs.AccountPage(URL, frozenset({"Alice", "Archer"}), None)

            async def account(*a):
                return page

            def numbers():
                value[0] = "77"
                return "7*11", "77"
            with patch.object(v, "_account_page", account), patch.object(parts, "_numbers", numbers), \
                    patch.object(v, "_proven_by_pages", lambda s, result, **kw: result), \
                    patch.object(v, "_by_requests", lambda s, page, result: result):
                try:
                    result = await {"stored": lambda: v._stored(s), "logout": lambda: v._logout(s, _login()),
                                    "cached": lambda: v._cached(s, _login()), "policy": lambda: parts.script_policy(v, s),
                                    "worker": lambda: parts.service_worker(v, s)}[part]()
                except NotLoaded:
                    return "open"
            return result.status

        async def every() -> int:
            return [await one() for _ in range(CASES)].count("confirmed")
        with patch.object(random_order.secrets, "SystemRandom", lambda: rng), patch.object(bs, "follows", counted), \
                patch.object(parts, "follows", counted):
            return asyncio.run(every()), proofs

    def test_a_site_that_answers_by_chance(self):
        for part in CLASSES:
            with self.subTest(part=part):
                hits, proofs = self.confirmed(part, lambda rng: lambda: rng.random() < 0.5)
                self.assertEqual(hits, 0)
                self.assertGreater(proofs, 10, "next to nothing reached the proof")

    def test_a_site_that_takes_turns(self):
        def turns(rng):
            state = [rng.random() < 0.5]

            def says():
                state[0] = not state[0]
                return state[0]
            return says
        for part in CLASSES:
            with self.subTest(part=part):
                self.assertEqual(self.confirmed(part, turns)[0], 0)

    def test_a_site_that_shows_it_always_after_a_while(self):
        """Only the control tells such a site from a flaw: it shows the sign whatever is asked."""
        def later(rng):
            quiet = [rng.randrange(0, 7)]

            def says():
                quiet[0] -= 1
                return quiet[0] < 0
            return says
        for part in CLASSES:
            with self.subTest(part=part):
                self.assertEqual(self.confirmed(part, later)[0], 0)

    def test_the_odds_of_the_closing_proof(self):
        """An order of 8 and 8 that is guessed whole: 1 in 12,870, well under the 1 in 1,000 allowed."""
        import math
        self.assertLess(1 / math.comb(2 * bs.READ_REPEATS, bs.READ_REPEATS), 1 / 1000)


class LogoutGateTests(unittest.TestCase):
    def logout(self, *, replay=True, ceiling=1, before=0, address="http://shop.example/logout", body=b"") -> tuple[list, StorageObservation]:
        from harness.browser_driver_storage import TunnelSeat
        from harness.browser_driver_tunnel import TunnelRequest
        from harness.safety_gate import SafetyGate, SafetyGateConfig
        sent, answers = [], []
        gate = SafetyGate(SafetyGateConfig.from_dict({
            "active_enabled": True, "allow_mutating_replay": replay, "allowed_hosts": ["shop.example"],
            "mutating_ceiling_by_check": {"browser_storage": ceiling}}))
        for _ in range(before):
            gate.authorize(validator_name="browser_storage", method="POST", url=URL, finding_id="f1")

        async def decide(*a):
            return SimpleNamespace(allow=True, reason="")

        async def send(url, method, *a):
            sent.append((method, url))
            return SimpleNamespace(status_code=303, content=b"")

        class Route:
            async def fulfill(self, **kw):
                answers.append(kw["status"])

            async def abort(self):
                answers.append("aborted")
        router = SimpleNamespace(gate=gate, run_origin=("http", "shop.example", 80), _decide_send=decide, _send=send,
                                 _response_headers=lambda *a: {})
        from harness.run_context_scope import ScopePolicy
        router.run_origin = ScopePolicy.origin_of(URL)
        obs = StorageObservation(URL)
        seat = TunnelSeat(obs, router, SimpleNamespace(answer=lambda u: None, owns=lambda u: False))
        seat.logout = ("browser_storage", "f1")
        asyncio.run(seat.intercept(Route(), TunnelRequest("POST", address, {}, body)))
        return sent, obs

    def test_a_logout_passes_the_gate_as_a_write_of_the_check(self):
        sent, obs = self.logout()
        self.assertEqual((sent, obs.signed_out), ([("POST", "http://shop.example/logout")], "POST /logout answered 303"))
        for refused in ({"replay": False}, {"ceiling": 1, "before": 1}):
            with self.subTest(**refused):
                sent, obs = self.logout(**refused)
                self.assertEqual((sent, obs.signed_out), ([], ""))
                self.assertIn("the logout was not sent", obs.blocked_requests[0])

    def test_a_wide_logout_or_another_revocation_is_held_while_a_logout_is_armed(self):
        for wide, more in ((True, {"address": "http://shop.example/logout-all"}), (True, {"body": b"all=true"}),
                           (False, {"address": "http://shop.example/api/keys/revoke"})):
            with self.subTest(**more):
                sent, obs = self.logout(**more)
                self.assertEqual((sent, obs.signed_out, obs.only_wide), ([], "", wide))
                self.assertEqual(len(obs.held), 1)


class WhichLogoutTests(unittest.TestCase):
    def test_what_ends_more_than_one_session(self):
        for address, said, body in (
                ("/logout-all", "", None), ("/logoutAll", "", None), ("/logoutall", "", None), ("/sessions/revoke-all", "", None),
                ("/sessions/end", "", None), ("/logout?everywhere=1", "", None), ("/logout", "Log out of all devices", None),
                ("/logout", "Sign out everywhere", None), ("/logout", "Sign out other sessions", None),
                ("/logout", "Von allen Geräten abmelden", None), ("/logout", "Überall abmelden", None),
                ("/logout", "", b"all=true"), ("/logout", "", b'{"scope": "global"}'), ("/logout", "", b'{"everywhere": true}'),
                ("/logout", "", b"csrf=x1&mode=everywhere")):
            with self.subTest(address=address, said=said, body=body):
                self.assertTrue(ends_every_session(URL.split("/account")[0] + address, said, body))
        for address, said, body in (
                ("/logout", "Log out", None), ("/auth/sign-out", "Sign out", b"csrf=a1b2c3"), ("/logout", "Abmelden", b""),
                ("/session/end", "", None), ("/logout", "", b"all=false"), ("/logout", "", b'{"everywhere": false}'),
                ("/logout", "", b"csrf=" + b"q8Zr/all/" * 9), ("/wallet/logout", "Small shop: log out", None)):
            with self.subTest(address=address, said=said, body=body):
                self.assertFalse(ends_every_session(URL.split("/account")[0] + address, said, body))

    def test_revoke_is_a_logout_only_of_a_session_or_a_token(self):
        for path, is_logout in (("/oauth/revoke", True), ("/token/revoke", True), ("/revoke/session", True),
                                ("/api/keys/revoke", False), ("/invites/7/revoke", False)):
            self.assertEqual(bool(_LOGOUT.search(path)), is_logout, path)


class SwitchTests(unittest.TestCase):
    def run_part(self, part: str, *, on=True, gate=None, login=True, method="GET", kind="text/html"):
        from harness.run_context import RunContext

        class NoBrowser:
            def storage_probe(self, *a, **k):
                raise AssertionError("a browser was started")

        async def go():
            with Target(sp.Shop()) as target:
                v = bs.BrowserStorageValidator(parts=frozenset({CLASSES[part]} if on else ()), driver=NoBrowser())
                exchange = HttpExchange(url=target.base + "/stored/local", method=method, request_headers={"Cookie": "sid=x"},
                                        response_status=200, response_headers={"Content-Type": kind})
                settings = {"active_enabled": True, "allow_mutating_replay": True,
                            "mutating_ceiling_by_check": {"browser_storage": 20}} | (gate or {})
                async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=settings) as run:
                    if login:
                        run.sessions.register("alice", "alice", {"Cookie": "sid=x"}, allowed_origins=[target.base])
                        run.sessions.set_login("alice", LOGIN, target.base)
                    v.run_context = run
                    result = await v.validate(finding(CLASSES[part]), exchange)
                self.assertEqual(target.sent, [])
                return result
        return asyncio.run(go())

    def test_each_part_has_its_own_switch(self):
        for part in CLASSES:
            with self.subTest(part=part):
                result = self.run_part(part, on=False)
                self.assertEqual(result.status, "skipped")
                self.assertIn("is off", result.summary)
                self.assertEqual(self.run_part(part).status, "error")       # on: it goes as far as the browser

    def test_nothing_runs_without_active_testing(self):
        for part in CLASSES:
            self.assertEqual(self.run_part(part, gate={"active_enabled": False}).status, "skipped")

    def test_a_login_needs_the_write_gates_and_the_whole_ceiling(self):
        for part, least in (("logout", bs.LOGOUT_WRITES), ("cached", bs.CACHE_WRITES)):
            for gate in ({"allow_mutating_replay": False}, {"mutating_ceiling_by_check": {}},
                         {"mutating_ceiling_by_check": {"browser_storage": least - 1}}):
                with self.subTest(part=part, gate=gate):
                    self.assertEqual(self.run_part(part, gate=gate).status, "skipped")
            self.assertEqual(self.run_part(part, gate={"mutating_ceiling_by_check": {"browser_storage": least}}).status, "error")

    def test_a_logout_needs_a_declared_login(self):
        for part in ("logout", "cached"):
            result = self.run_part(part, login=False)
            self.assertEqual(result.status, "skipped")
            self.assertIn("never signed out", result.summary)

    def test_only_a_page_read_with_get_is_opened(self):
        self.assertEqual(self.run_part("stored", method="POST").status, "skipped")
        self.assertEqual(self.run_part("stored", kind="application/json").status, "skipped")

    def test_everything_is_off_as_shipped(self):
        with open(os.path.join(os.path.dirname(harness.__file__), "config.yaml"), encoding="utf-8") as fh:
            shipped = yaml.safe_load(fh)["validators"]["browser_storage"]
        self.assertEqual({k for k, v in shipped.items() if v is True}, set())
        self.assertIn("browser_storage", factory.SPECS)


class ReadingTests(unittest.TestCase):
    def test_which_texts_may_be_a_credential(self):
        rows = [Stored("localStorage", "theme", "dark"), Stored("localStorage", "note", "a sentence with spaces 123456"),
                Stored("localStorage", "home", "https://shop.example/a1b2c3d4e5"), Stored("localStorage", "id", TOKEN),
                Stored("localStorage", "jwt", "eyJhbGciOiJ9.eyJzdWIiOiIx.c2lnbmF0dXJl"), Stored("sessionStorage", "again", TOKEN)]
        self.assertEqual([s.key for s in reading.candidates(rows)], ["jwt", "id"])

    def test_an_altered_credential_keeps_its_shape(self):
        for token in (TOKEN, "eyJhbGciOiJ9.eyJzdWIiOiIx.c2lnbmF0dXJl", "0123456789abcdef"):
            other = reading.altered(token)
            self.assertNotEqual(other, token)
            self.assertEqual((len(other), other.count("."), other[:8] if "." in token else ""),
                             (len(token), token.count("."), token[:8] if "." in token else ""))

    def test_a_credential_is_sent_with_nothing_else_of_the_login(self):
        headers = {"Cookie": f"a=1; sid={TOKEN}", "Authorization": "Bearer other", "Accept": "*/*"}
        how, send = reading.alone(TOKEN, headers)
        self.assertEqual((how, send("x")), ("as the cookie sid", {"Accept": "*/*", "Cookie": "sid=x"}))
        self.assertEqual(reading.alone("not-in-the-capture", headers)[1]("x"), {"Accept": "*/*", "Authorization": "Bearer x"})

    def test_a_value_shows_nowhere(self):
        one = Stored("localStorage", "k", TOKEN)
        obs = StorageObservation("http://shop.example/", stored=[one])
        for text in (repr(one), repr(obs), str(obs.evidence_fields())):
            self.assertNotIn(TOKEN, text)
        self.assertEqual(_name("user_4f9a8b7c6d5e4f3a2b1c"), "(name not shown)")

    def test_the_rule_for_scripts_in_a_policy(self):
        read = reading.directives("default-src 'self'; img-src *, script-src 'nonce-a' https:")
        self.assertEqual(reading.script_rule(read), ["'self'"])
        self.assertIsNone(reading.script_rule(reading.directives("frame-ancestors 'none'")))

    def test_where_the_marker_goes(self):
        self.assertEqual(insert_at("<body class=a><p>x", "M"), "<body class=a>M<p>x")
        self.assertEqual(insert_at("<body><p><x1>", "M", "<x1>"), "<body><p>M")

    def test_only_an_address_that_calls_our_name_is_jsonp(self):
        def read(url, body):
            return HttpExchange(url=url, method="GET", response_body=body)
        found = reading.jsonp_addresses([read("http://a.example/x?callback=go", "go({})"), read("http://a.example/y?callback=go", "{}"),
                                         read("http://a.example/z?name=go", "go({})")])
        self.assertEqual(found, [("http://a.example/x?callback=go", "callback")])


if __name__ == "__main__":
    unittest.main()
