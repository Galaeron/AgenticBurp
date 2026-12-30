"""browser_isolation without a browser: what it refuses to open, the cookie rules, the names it reads
from a script, its limits, and several hundred pages that answer by chance or by turns."""
import asyncio
import contextlib
import itertools
import random
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from harness import browser_driver
from harness.browser_driver_isolation import (
    CookieRule, IsolationObservation, OtherSite, Seat, cookie_rules, literal_digests, visitor_cookies)
from harness.browser_driver_probe import _digest
from harness.models import Finding, HttpExchange
from harness.principals import OwnershipLedger, Principal, declared_reference
from harness.run_context import RunContext, ScopePolicy
from harness.run_context_cookies import note_attributes
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import browser_isolation_validator as bi
from harness.validators import isolation_reading as reading
from harness.validators import page_loads, random_order
from harness.validators.factory import ValidatorFactory
from harness.validators.foreign_records import Records
from harness.validators.registry import ValidatorRegistry

setUpModule, tearDownModule = module_temp_store()
URL = "http://shop.example/account"
FREE = "sid=x; Path=/; Secure; HttpOnly; SameSite=None"


def _finding(cls: str = bi.FRAMING) -> Finding:
    return Finding(vulnerability_class=cls, confidence=0.9, severity="high", summary="s", evidence="e",
                   suggested_test="t", basis="inferred")


def _capture(url: str = URL, *, method="GET", kind="text/html", body="", headers=None, status=200,
             set_cookie: str = FREE) -> HttpExchange:
    return HttpExchange(url=url, method=method, response_status=status, response_body=body,
                        request_headers={"Cookie": "sid=1"} if headers is None else headers,
                        response_headers={"content-type": kind, **({"set-cookie": set_cookie} if set_cookie else {})})


class SuitableTests(unittest.TestCase):
    def test_what_is_not_opened(self):
        for part, capture, why in (
                (bi.FRAMING, _capture(method="POST"), "GET"),
                (bi.LEAK, _capture("http://shop.example/orders/5/delete"), "changes something"),
                (bi.LEAK, _capture(status=403), "error"),
                (bi.FRAMING, _capture(kind="application/json"), "not a page"),
                (bi.INCLUSION, _capture(body="<!doctype html>"), "a page"),
                (bi.INCLUSION, _capture(kind="image/png"), "a file")):
            with self.subTest(why=why):
                self.assertIn(why, bi.BrowserIsolationValidator.unsuitable(capture, part))
        self.assertEqual(bi.BrowserIsolationValidator.unsuitable(_capture(), bi.FRAMING), "")
        self.assertEqual(reading.not_a_script(_capture(kind="text/html", body="show({})")), "")

    def test_a_login_another_site_cannot_send(self):
        no_login = bi.BrowserIsolationValidator.no_login
        self.assertEqual(no_login(_capture()), "")
        self.assertIn("Authorization", no_login(_capture(headers={"Authorization": "Bearer x"})))
        self.assertIn("no login", no_login(_capture(headers={})))

    def test_labels(self):
        for label, part in (("clickjacked action", bi.FRAMING), ("XSSI", bi.INCLUSION), ("JSON hijacking", bi.INCLUSION),
                            ("cross-site script inclusion", bi.INCLUSION), ("XS-Leaks", bi.LEAK), ("cross_site_leak", bi.LEAK)):
            self.assertEqual(bi.BrowserIsolationValidator.part_for(label), part, label)


class CookieTests(unittest.TestCase):
    def test_rules_of_set_cookie_lines(self):
        rules = cookie_rules(["a=1; SameSite=none; Secure; HttpOnly", "b=1; Path=/shop; samesite=LAX", "c=1", "d=1; SameSite=None",
                              "e=1; SameSite=None; Secure; Partitioned", "a=; Max-Age=0", "f=1; SameSite=Strict"])
        self.assertEqual(rules["a"], CookieRule("None", True, True))
        self.assertEqual((rules["b"].same_site, rules["b"].path), ("Lax", "/shop"))
        self.assertEqual((rules["c"].same_site, rules["c"].kept), ("", True))
        self.assertFalse(rules["d"].kept, "a browser refuses SameSite=None without Secure")
        self.assertEqual((rules["e"].same_site, rules["f"].same_site), ("Lax", "Strict"))

    def test_only_cookies_with_a_known_rule_go_into_the_jar(self):
        jar = visitor_cookies(URL, {"cookie": "a=1; b=2; c=3=4; d=5"}, cookie_rules(
            ["a=x; SameSite=None; Secure", "c=x", "d=x; SameSite=None"]))
        self.assertEqual([(c["name"], c["value"], c.get("sameSite")) for c in jar], [("a", "1", "None"), ("c", "3=4", None)])
        self.assertEqual(visitor_cookies(URL, {"cookie": "a=1"}, {}), [])


    def test_the_run_keeps_how_a_cookie_is_set_and_never_its_value(self):
        run = SimpleNamespace(cookie_attributes={}, experiment_context=None)
        for line in ("sid=s3cret; SameSite=None; Secure", "sid=s3cret2; SameSite=Lax", "sid=; Max-Age=0; SameSite=Strict"):
            note_attributes(run, URL, httpx.Response(200, headers=[("set-cookie", line)]))
        note_attributes(run, "http://other.example/", httpx.Response(200, headers=[("set-cookie", "sid=1; SameSite=Strict")]))
        self.assertNotIn("s3cret", str(run.cookie_attributes))
        leg = bi.BrowserIsolationValidator()
        leg.run_context = run
        self.assertEqual(leg._known_rules(_capture(set_cookie=""))["sid"].same_site, "Lax", "the narrower of two rules")


class ReadingTests(unittest.TestCase):
    def test_the_names_a_script_uses(self):
        def plan(body, url="http://shop.example/me"):
            return reading.script_plan(_capture(url, kind="text/javascript", body=body))
        self.assertEqual(plan("x({})", "http://shop.example/me?callback=lib.jq12_3")["callbacks"], ["lib.jq12_3", "x"])
        self.assertEqual(plan("/**/typeof show === 'function' && show({});")["callbacks"], ["show"])
        self.assertEqual(plan("window.App.user = {};")["objects"], ["App"])
        self.assertEqual(plan("const user = {}; let n = 1;\nvar t = 2")["names"], ["user", "n", "t"])
        self.assertEqual(plan("if (x) {} console.log('a')")["callbacks"], [])
        self.assertEqual(plan("", "http://shop.example/me?callback=a);alert(1")["callbacks"], [])

    def test_literals_are_kept_as_digests(self):
        found = literal_digests('show({"a": "b\\u0041", c: \'it\\\'s\', n: 41, f: -1.5, id42: 0})')
        for value in ("a", "bA", "it's", "41", "-1.5"):
            self.assertIn(_digest(value), found, value)
        self.assertNotIn(_digest("42"), found)

    def test_an_id_no_object_has(self):
        for value, form in (("41", r"9\d{9}"), ("3f2b0c4e-1111-4222-8333-123456789abc", r"[0-9a-f-]{36}"),
                            ("0123456789abcdef", r"[0-9a-f]{16}"), ("ord_17", r"ord_9\d{9}")):
            self.assertRegex(reading.missing_id(value), rf"^{form}$")
        self.assertEqual([p.value for p in reading.id_parts("http://h/v2/orders/41?id=7&page=3")], ["41", "7"])

    def test_whose_object_it_is(self):
        def owned(may=(), **fact):
            ledger = OwnershipLedger()
            ledger.declare("http://shop.example/orders/41", **fact)
            alice = SimpleNamespace(principal_id="alice", name="alice", session_id="s1", ephemeral=False, role="user",
                                    principal=Principal(id="alice", expected_permissions=frozenset(may)))
            run = SimpleNamespace(run_id="r", ownership=None, sessions=SimpleNamespace(
                bind_headers=lambda h: ("s1", h), get=lambda sid: alice))
            capture = _capture("http://shop.example/orders/41")
            return Records(run, ledger, capture, "orders", "41").owned_by_caller("41")
        self.assertTrue(owned(owner="alice"))
        for other in ({"owner": "bob"}, {"owner": "alice", "public": True}, {"owner": "alice", "shared_with": ["bob"]},
                      {"owner": "bob", "shared_with": ["alice"]}):
            self.assertFalse(owned(**other), other)
        reference = declared_reference("http://shop.example/orders/41")
        self.assertFalse(owned(may=[reference], owner="bob"), "a permission to read it is not ownership")


class SeatTests(unittest.TestCase):
    """What a load may not do, whatever the page tries."""

    def ask(self, url, method="GET", kind="document", *, navigation=False, click=False, top=False, expected=False):
        done: list = []

        async def act(what):
            done.append(what)
        route = SimpleNamespace(fulfill=lambda **k: act(k["status"]), abort=lambda: act("abort"))
        site, frame = OtherSite(URL), object()
        seat = Seat(IsolationObservation(URL), site, "http://shop.example:80")
        seat.page, seat.click_held = SimpleNamespace(main_frame=frame), click
        if expected:
            site.expected = site.url
        request = SimpleNamespace(url=url or site.url, method=method, resource_type=kind, headers={},
                                  frame=frame if top else object(), is_navigation_request=lambda: navigation)
        return asyncio.run(seat.intercept(route, request)), done, seat.obs

    def test_our_page_is_given_out_only_for_the_load_we_make(self):
        self.assertEqual(self.ask("", navigation=True, expected=True)[:2], (True, [200]))
        self.assertEqual(self.ask("", navigation=True)[:2], (True, ["abort"]))
        self.assertEqual(self.ask("", kind="fetch", expected=True)[:2], (True, ["abort"]))

    def test_nothing_that_acts_leaves(self):
        self.assertEqual(self.ask("http://shop.example/a")[:2], (False, []))
        for case in (dict(method="POST", kind="fetch"), dict(method="DELETE", kind="fetch"), dict(method="POST", navigation=True)):
            held, done, obs = self.ask("http://shop.example/a", **case)
            self.assertTrue(held and done and obs.writes == {f"{case['method']} /a"}, case)
        self.assertTrue(self.ask("http://shop.example/logout", navigation=True)[0])

    def test_after_a_click_not_even_a_read_leaves(self):
        for case in (dict(kind="fetch"), dict(kind="image"), dict(navigation=True)):
            held, _done, obs = self.ask("http://shop.example/next", click=True, **case)
            self.assertTrue(held, case)
            self.assertEqual(obs.writes, set())

    def test_a_frame_that_takes_the_window_is_noted_and_stopped(self):
        held, done, obs = self.ask(URL, navigation=True, top=True)
        self.assertEqual((held, done, obs.took_the_window), (True, [204], True))


class _Page:
    """Stands in for the driver. `answer(kind, signed_in, url)` gives the fields of one load."""

    def __init__(self, answer):
        self.answer, self.loads, self.now, self.most = answer, 0, 0, 0

    @contextlib.asynccontextmanager
    async def page_probe(self, url, **kw):
        yield self

    async def own_context(self, headers):
        return _Context(self, "own", True)

    async def visitor(self, headers, rules):
        return _Context(self, "", rules is not None)


class _Context:
    def __init__(self, page, kind, signed_in):
        self.page, self.kind, self.signed_in = page, kind, signed_in

    async def _load(self, kind, url, **fields):
        self.page.loads += 1
        self.page.now += 1
        self.page.most = max(self.page.most, self.page.now)
        await asyncio.sleep(0)
        self.page.now -= 1
        base = {"requests_sent": 1, "navigation_status": 200} | fields | self.page.answer(kind, self.signed_in, url)
        return IsolationObservation(url, **base)

    async def own(self, url):
        return await self._load("own", url)

    async def framed(self, url, **kw):
        return await self._load("quiet" if kw.get("quiet") else "framed", url, framed=True)

    async def script(self, url, plan):
        return await self._load("script", url, signs={"script": "ran"})

    async def embedded(self, url):
        return await self._load("embedded", url)

    async def window(self, url):
        return await self._load("window", url)


class _RunCase(unittest.TestCase):
    def judge(self, make, cls, times=1, *, capture=None, max_pages=60, seed=18, stated=None):
        """[(status, loads, summary)] of `times` runs, each on a page of its own; the order comes from one
        fixed seed, so that a pass by design (one try in 12,870) cannot fail the test now and then."""
        order = random.Random(seed)

        async def go():
            out = []
            with patch.object(random_order.secrets, "SystemRandom", lambda: order), \
                    patch.object(page_loads.global_throttle, "acquire", new=lambda run: asyncio.sleep(0)):
                async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                    for _ in range(times):
                        run._browser_isolation_pages = None
                        page = _Page(make())
                        leg = bi.BrowserIsolationValidator(driver=page, max_pages=max_pages, stated_cookies=stated)
                        leg.run_context = run
                        self.result = await leg.validate(_finding(cls), capture or _capture())
                        self.assertLessEqual(page.most, 1)
                        out.append((self.result.status, page.loads, self.result.summary))
            return out
        return asyncio.run(go())


def framed(signed_in: bool, *, state: bool, act: bool) -> dict:
    return {"lines": {"title"} | ({"name"} if state else set()), "controls": {"close"} if act else set(),
            **({"act": "POST /close", "clicked": "close"} if act and signed_in else {})}


class ChanceTests(_RunCase):
    """Pages that do not read the login: they answer by chance, or by turns."""
    TIMES = 300

    def coins(self, seed):
        rng = random.Random(seed)
        return lambda: rng.random() < 0.5

    def makers(self, answer):
        """Pages whose state is a coin's, and pages that take turns, starting with either side."""
        coin, starts = self.coins(5), itertools.count()

        def by_chance():
            return lambda kind, signed_in, url: answer(kind, signed_in, True if kind == "own" else coin())

        def by_turns():
            turn = itertools.count(next(starts))
            return lambda kind, signed_in, url: answer(kind, signed_in, True if kind == "own" else next(turn) % 2 == 0)
        return {"chance": by_chance, "turns": by_turns}

    def never(self, answer, cls, capture=None):
        for name, make in self.makers(answer).items():
            with self.subTest(page=name):
                got = self.judge(make, cls, self.TIMES, capture=capture)
                self.assertEqual([g for g in got if g[0] == "confirmed"], [])
                self.assertTrue(any(loads > page_loads.LOADS_PER_PART - 3 for _, loads, _ in got))
                self.assertLess(sum(loads for _, loads, _ in got) / len(got), 12, "a misfit did not end the loads")

    def test_framing(self):
        self.never(lambda kind, signed_in, on: framed(signed_in, state=on, act=on), bi.FRAMING)

    def test_script_inclusion(self):
        self.never(lambda kind, signed_in, on: {"answers": {"profile.name": {"d1"} if on else {"d2"}},
                                                "literals": {"d1", "d2"}}, bi.INCLUSION,
                   _capture(kind="text/javascript", body="var profile = {};"))

    def test_leaks(self):
        self.never(lambda kind, signed_in, on: {"signs": {"frames": 3 if on else 0, "closed": on}}, bi.LEAK)


class ProofTests(_RunCase):
    SCRIPT = _capture(kind="text/javascript", body="var profile = {};")

    @staticmethod
    def account(kind, signed_in, url):
        return {"framed": framed(signed_in, state=signed_in, act=signed_in),
                "own": {"lines": {"title", "name"}, "literals": {"d1"}}, "quiet": framed(True, state=True, act=False),
                "script": {"answers": {"profile.name": {"d1"}} if signed_in else {}},
                "embedded": {"signs": {"frames": 0}}, "window": {"signs": {"frames": 3 if signed_in else 0}}}[kind]

    def test_what_follows_the_login_is_confirmed_every_time(self):
        for cls, loads, capture in ((bi.FRAMING, 21, None), (bi.INCLUSION, 19, self.SCRIPT), (bi.LEAK, 21, None)):
            with self.subTest(part=cls):
                got = self.judge(lambda: self.account, cls, 20, capture=capture)
                self.assertEqual({g[:2] for g in got}, {("confirmed", loads)}, got[0])

    def without(self, **changed):
        def answer(kind, signed_in, url):
            return self.account(kind, signed_in, url) | changed.get(kind, {})
        return lambda: answer

    def test_each_condition_is_needed(self):
        cases = {
            "the own site does not show the state": (bi.FRAMING, self.without(own={"lines": {"title"}}), "not_confirmed"),
            "the page writes without a click": (bi.FRAMING, self.without(quiet={"writes": {"POST /close"}}), "supported"),
            "no button acts": (bi.FRAMING, self.without(framed={"act": "", "clicked": ""}), "not_confirmed"),
            "the browser shows no frame": (bi.FRAMING, self.without(framed={"framed": False, "lines": set()}), "not_confirmed"),
            "the own site does not hold the value": (bi.INCLUSION, self.without(own={"literals": set()}), "not_confirmed"),
            "the address fails on its own site": (bi.LEAK, self.without(own={"navigation_status": 503}), "inconclusive"),
            "nothing differs": (bi.LEAK, self.without(window={"signs": {}}), "not_confirmed")}
        for name, (cls, make, status) in cases.items():
            with self.subTest(name):
                got = self.judge(make, cls, capture=self.SCRIPT if cls == bi.INCLUSION else None)
                self.assertEqual(got[0][0], status, got)

    def later(self, kind, signed_in, **fields):
        """The account page, but from the second load of this kind on it answers with `fields`."""
        def make():
            seen = itertools.count()

            def answer(asked, login, url):
                late = asked == kind and login == signed_in and next(seen) >= 1
                return self.account(asked, login, url) | (fields if late else {})
            return answer
        return make

    def test_what_showed_once_must_show_again(self):
        for name, cls, make in (
                ("the click acts once", bi.FRAMING, self.later("framed", True, act="", clicked="")),
                ("another act", bi.FRAMING, self.later("framed", True, act="POST /other")),
                ("the button comes without the login too", bi.FRAMING, self.later("framed", False, controls={"close"})),
                ("the state comes without the login too", bi.FRAMING, self.later("framed", False, lines={"title", "name"})),
                ("the value comes without the login too", bi.INCLUSION, self.later(
                    "script", False, answers={"other.field": {"d1"}})),
                ("the sign comes without the login too", bi.LEAK, self.later("window", False, signs={"frames": 3}))):
            with self.subTest(name):
                got = self.judge(make, cls, capture=self.SCRIPT if cls == bi.INCLUSION else None)
                self.assertEqual(got[0][0], "supported", got)

    def test_a_public_value_ends_with_the_first_two_loads(self):
        got = self.judge(self.without(script={"answers": {"profile.name": {"d1"}}}), bi.INCLUSION, capture=self.SCRIPT)
        self.assertEqual(got[0][:2], ("not_confirmed", 3))

    def test_a_cookie_that_may_be_the_login_and_is_not_sent_leaves_it_open(self):
        capture = _capture(headers={"Cookie": "sid=1; auth_token=2"})
        got = self.judge(self.without(window={"signs": {}}), bi.LEAK, capture=capture)[0]
        self.assertEqual(got[0], "inconclusive")
        self.assertIn("auth_token", got[2])
        got = self.judge(self.without(window={"signs": {}}), bi.LEAK, capture=_capture(headers={"Cookie": "sid=1; theme=2"}))[0]
        self.assertEqual(got[0], "not_confirmed")

    def test_too_few_loads_left_is_a_lead_and_says_why(self):
        for cls, needed, capture in ((bi.FRAMING, 21, None), (bi.INCLUSION, 19, self.SCRIPT), (bi.LEAK, 21, None)):
            with self.subTest(part=cls):
                self.assertEqual(self.judge(lambda: self.account, cls, capture=capture, max_pages=needed)[0][0], "confirmed")
                status, loads, summary = self.judge(lambda: self.account, cls, capture=capture, max_pages=needed - 1)[0]
                self.assertEqual(status, "supported")
                self.assertLess(loads, 6)
                self.assertIn("this run has", summary)

    def test_a_login_in_a_header_or_an_unknown_cookie_opens_little(self):
        got = self.judge(lambda: self.account, bi.FRAMING, capture=_capture(headers={"Authorization": "Bearer x"}))[0]
        self.assertEqual(got[:2], ("skipped", 0))
        got = self.judge(lambda: self.account, bi.FRAMING, capture=_capture(set_cookie=""))[0]
        self.assertEqual(got[:2], ("skipped", 1))


class LimitTests(unittest.TestCase):
    def run_leg(self, captures, max_pages):
        page = _Page(lambda kind, signed_in, url: {"signs": {}})

        async def go():
            with patch.object(page_loads.global_throttle, "acquire", new=lambda run: asyncio.sleep(0)):
                async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                    leg = bi.BrowserIsolationValidator(driver=page, max_pages=max_pages)
                    leg.run_context = run
                    return await asyncio.gather(*(leg.validate(_finding(bi.LEAK), c) for c in captures))
        return page, asyncio.run(go())

    def test_the_loads_of_a_run_one_at_a_time_and_the_rest_is_said(self):
        page, results = self.run_leg([_capture(f"http://shop.example/{w}") for w in "abcdef"], 12)
        self.assertEqual((page.loads, page.most), (12, 1))
        self.assertEqual([r.status for r in results], ["not_confirmed"] * 2 + ["inconclusive"] + ["skipped"] * 3)
        self.assertIn("12 page loads of this run are used up", results[-1].summary)

    def test_one_form_of_address_is_tested_once(self):
        page, results = self.run_leg([_capture("http://shop.example/items/5"), _capture("http://shop.example/items/6")], 40)
        self.assertEqual((page.loads, results[1].status), (5, "skipped"))


class SwitchTests(unittest.TestCase):
    def test_off_by_default_and_capped_when_on(self):
        self.assertNotIn("browser_isolation", ValidatorRegistry({"validators": {"active_enabled": True}}).validators)
        built = ValidatorFactory({"validators": {"browser_isolation": {
            "enabled": True, "max_pages": 500, "page_timeout": 600.0}}}).build("browser_isolation")
        self.assertEqual((built.max_pages, built.page_seconds), (100, 15.0))

    def test_on_it_still_needs_active_checks(self):
        for active in (True, False):
            registry = ValidatorRegistry({"validators": {"active_enabled": active, "browser_isolation": {"enabled": True}}})
            offered = {v.name for v in registry.for_finding(_finding(), _capture())}
            self.assertEqual("browser_isolation" in offered, active)

    def test_no_browser_and_no_run_are_not_tested(self):
        async def go():
            async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                leg = bi.BrowserIsolationValidator()
                leg.run_context = run
                return await leg.validate(_finding(), _capture())
        with patch.object(browser_driver, "playwright_available", return_value=False):
            result = asyncio.run(go())
        self.assertEqual((result.status, result.control_outcome), ("skipped", "not_run"))
        self.assertIn("no headless browser", result.summary)
        page = _Page(lambda *a: {})
        alone = asyncio.run(bi.BrowserIsolationValidator(driver=page).validate(_finding(), _capture()))
        self.assertEqual((alone.status, page.loads), ("skipped", 0))

    def test_the_evidence_holds_no_cookie_and_no_digest(self):
        kept = str(IsolationObservation(URL, set_cookies=["sid=secret"], lines={"d1"}, answers={"user.mail": {"d2"}},
                                        literals={"d3"}).evidence_fields())
        self.assertIn("user.mail", kept)
        for text in ("secret", "d1", "d2", "d3"):
            self.assertNotIn(f"{text}", kept)

    def test_our_site_is_another_site_every_time(self):
        first, second = OtherSite("https://shop.example/a"), OtherSite("https://shop.example/a")
        self.assertNotEqual(ScopePolicy.host_of(first.url), ScopePolicy.host_of(second.url))
        self.assertRegex(first.url, r"^https://agb[0-9a-f]{16}\.example/[0-9a-f]{32}$")


if __name__ == "__main__":
    unittest.main()
