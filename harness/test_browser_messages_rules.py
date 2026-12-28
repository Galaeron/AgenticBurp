"""The rules of browser_messages that need no browser: how a handler is read, how an address is
rewritten, the limits, and what happens with the switch off or no browser at all.
"""
import asyncio
import contextlib
import json
import secrets
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

from harness import browser_driver
from harness.browser_driver_probe import (Interceptor, PageObservation, PageRequest, SenderPage, answer_fields)
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, ScopePolicy
from harness.testing_fixtures import browser_pages as bp
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import address_parts as ap
from harness.validators import browser_messages_validator as bm
from harness.validators import message_shapes as ms
from harness.validators.factory import ValidatorFactory
from harness.validators.registry import ValidatorRegistry

setUpModule, tearDownModule = module_temp_store()
URL = "http://shop.example/page?id=5"


def _finding(cls="web_messaging"):
    return Finding(vulnerability_class=cls, confidence=0.9, severity="high", summary="s", evidence="e",
                   suggested_test="t", basis="inferred")


def _capture(url=URL, method="GET", kind="text/html"):
    return HttpExchange(url=url, method=method, request_headers={"Cookie": "s=1"}, response_status=200,
                        response_headers={"content-type": kind}, response_body="")


def _handler_of(page: str) -> tuple[list[str], list[str]]:
    """(the handler's source, the page) as the driver would report them."""
    script = page.split("<script>\n")[-1].split("\n</script>")[0]
    start = script.index("addEventListener('message', ") + len("addEventListener('message', ")
    return [script[start:script.rindex(");")]], [page]


class HandlerReadingTests(unittest.TestCase):
    def shapes(self, page):
        reading = ms.read(*_handler_of(page))
        return reading, ms.build(reading)[0]

    def test_a_json_handler_that_hands_the_message_on(self):
        reading, shapes = self.shapes(bp.MESSAGE_FLAWS["json_typed"])
        self.assertTrue(reading.parses_json)
        self.assertEqual(reading.compared, {("type",): ["hello", "render"]})
        self.assertIn(("payload", "html"), reading.fields)
        sent = [json.loads(s.render("X")) for s in shapes]
        self.assertIn({"type": "render", "payload": {"html": "X"}, "name": "X"}, sent)
        self.assertEqual(shapes[0].kind, ms.HTML)

    def test_a_switch_on_a_destructured_field(self):
        reading, shapes = self.shapes(bp.MESSAGE_FLAWS["switch_eval"])
        self.assertEqual(reading.compared, {("kind",): ["ping", "run"]})
        self.assertIn({"kind": "run", "code": "X"}, [s.render("X") for s in shapes])
        self.assertEqual(shapes[0].kind, ms.CODE)

    def test_a_text_prefix_and_a_plain_text_handler(self):
        for source, first in (("e => { if (e.data.startsWith('show:')) out.innerHTML = e.data.slice(5); }", "show:X"),
                              ("function (event) { out.innerHTML = event.data }", "X"),
                              ("() => { out.innerHTML = event.data }", "X"),
                              ("function () { [native code] }", "X")):
            with self.subTest(source=source):
                self.assertEqual(ms.build(ms.read([source], []))[0][0].render("X"), first)

    def test_a_typeof_test_is_no_value_to_send(self):
        reading = ms.read(["e => { if (typeof e.data === 'string') out.innerHTML = e.data; }"], [])
        self.assertEqual(reading.compared, {})

    def test_an_act_is_never_sent(self):
        source = "e => { if (e.data.type === '%s') run(e.data.id); }"
        self.assertEqual(ms.build(ms.read([source % "deleteAccount"], []))[0], [])
        both = "e => { if (e.data.type === 'logout') a(); if (e.data.type === 'show') b(e.data.id); }"
        self.assertEqual({s.render("X")["type"] for s in ms.build(ms.read([both], []))[0]}, {"show"})

    def test_at_most_twelve_messages_and_the_rest_is_counted(self):
        cases = " ".join(f"case 'k{i}': out.innerHTML = e.data.v; break;" for i in range(9))
        shapes, left = ms.build(ms.read([f"e => {{ switch (e.data.t) {{ {cases} }} }}"], []))
        self.assertEqual((len(shapes), left), (12, 15))
        self.assertEqual(len(ms.build(ms.read([f"e => {{ switch (e.data.t) {{ {cases} }} }}"], []), 50)[0]), 12)

    def test_which_lookalike_an_origin_check_gets(self):
        for source, wanted in (("e => { if (!e.origin.endsWith('shop.example')) return; }", "ends"),
                               ("e => { if (!e.origin.startsWith('https://shop.example')) return; }", "starts"),
                               (r"e => { if (!/^https?:\/\/shop\.example/.test(e.origin)) return; }", "starts"),
                               (r"e => { if (!/https:\/\/shop\.example/.test(e.origin)) return; }", "starts"),
                               ("e => { if (/^shop/.test(e.origin)) return; }", "starts"),
                               ("e => { if (e.origin.indexOf('shop.example') === 0) go(); }", "starts"),
                               ("e => { if (e.origin.indexOf(host()) === 0) go(); }", "starts"),
                               ("e => { if (e.origin.indexOf('shop.example') > -1) go(); }", "ends"),
                               (r"e => { if (!/shop\.example$/.test(e.origin)) return; }", "ends"),
                               ("e => { out.innerHTML = e.data; }", "")):
            self.assertEqual(ms.read([source], []).origin_check, wanted)


    def test_a_handler_that_says_nothing_is_marked_unread(self):
        for source, unread in (("function () { [native code] }", True), ("", True), ("e => table.go(e)", True),
                               ("e => table.go(e.data)", True), ("e => { console.log(e); }", False),
                               ("e => { if (e.data) out.innerHTML = e.data; }", False),
                               ("e => { note(e); out.textContent = e.data.v; }", False)):
            with self.subTest(source=source):
                self.assertEqual(bool(ms.read([source], []).unread), unread)


class AddressTests(unittest.TestCase):
    def test_every_part_and_only_the_named_one_changes(self):
        url = "http://h.example/shop/items/5?next=%2Fhome&q=a+b#/view?tab=1"
        parts = {(p.kind, p.name): p for p in ap.parts_of(url)}
        self.assertEqual(set(parts), {("query", "next"), ("query", "q"), ("route", "tab"), ("segment", "1"),
                                      ("segment", "2"), ("segment", "3")})
        self.assertEqual(ap.with_values(url, {parts["query", "next"]: "//x.example/"}),
                         "http://h.example/shop/items/5?next=//x.example/&q=a+b#/view?tab=1")
        self.assertEqual(ap.with_values(url, {parts["route", "tab"]: "../w", parts["segment", "3"]: "../w"}),
                         "http://h.example/shop/items/..%2Fw?next=%2Fhome&q=a+b#/view?tab=../w")
        self.assertEqual([p.value for p in ap.route_words(list(parts.values()))], ["shop", "items"])

    def test_fragments_with_and_without_names(self):
        self.assertEqual([(p.kind, p.name) for p in ap.parts_of("http://h/#id=5&x=")], [("route", "id"), ("route", "x")])
        whole = ap.parts_of("http://h/")[0]
        self.assertEqual(ap.with_values("http://h/", {whole: "https://a.example/"}), "http://h/#https://a.example/")

    def test_which_parts_look_like_an_address(self):
        named = {n: ap.looks_like_address(ap.Part("query", n, "x"))
                 for n in ("next", "return_to", "redirectUrl", "q", "tab", "content")}
        self.assertEqual(named, {"next": True, "return_to": True, "redirectUrl": True, "q": False, "tab": False,
                                 "content": False})
        self.assertTrue(ap.looks_like_address(ap.Part("query", "q", "//cdn.example")))


class AnswerTests(unittest.TestCase):
    def test_names_only_and_nothing_we_sent_or_the_page_wrote(self):
        answers = [["http://t.example", [[["user", "mail"], "a@b.c"], [["a@b.c"], "x1"], [["echo"], "say agbword"],
                                         [["type"], "profile"], [["on"], "true"], [["list", "[]"], "v"]]],
                   ["http://other.example", [[["secret"], "s"]]]]
        got = answer_fields(answers, ScopePolicy.origin_of("http://t.example/"), ["agbword"], ["p.postMessage({type: 'profile', user}, '*')"])
        self.assertEqual(set(got), {"user.mail", "(key)", "list.[]"})
        self.assertNotIn("a@b.c", json.dumps({k: sorted(v) for k, v in got.items()}))


class SenderTests(unittest.TestCase):
    def test_our_addresses(self):
        sender = SenderPage("https://shop.example:8443/x")
        self.addCleanup(sender.close)
        ends, starts = (urlsplit(sender.lookalikes[k]) for k in ("ends", "starts"))
        self.assertTrue(ends.netloc.endswith("shop.example:8443") and ends.hostname != "shop.example")
        self.assertTrue(starts.hostname.startswith("shop.example.") and starts.hostname.endswith(".example"))
        for url in sender.urls:
            self.assertTrue(sender.owns(url))
        self.assertFalse(sender.owns("https://shop.example:8443/x"))
        self.assertGreater(urlsplit(sender.url).port, 10_080)
        plain = SenderPage("http://127.0.0.1:81/")
        self.addCleanup(plain.close)
        self.assertEqual(plain.lookalikes, {})

    def test_what_the_interceptor_answers_drops_and_lets_through(self):
        sender = SenderPage("http://shop.example/")
        self.addCleanup(sender.close)
        done: list = []

        async def act(what):
            done.append(what)
        route = SimpleNamespace(fulfill=lambda **k: act(k["status"]), abort=lambda: act("abort"))

        async def ask(url, method="GET", kind="document", navigation=True, expected=""):
            done.clear()
            sender.expected = expected
            seat = Interceptor(PageObservation("http://shop.example/page"), sender, "http://shop.example:80")
            request = SimpleNamespace(url=url, method=method, resource_type=kind, headers={"x-csrf-token": "1"},
                                      is_navigation_request=lambda: navigation)
            return await seat.intercept(route, request), list(done), seat.obs.requests
        go = asyncio.run
        self.assertEqual(go(ask(sender.url, expected=sender.url))[:2], (True, [200]))
        for wrong in ({}, {"expected": sender.url, "navigation": False, "kind": "fetch"},
                      {"expected": sender.url, "method": "POST"}):
            self.assertEqual(go(ask(sender.url, **wrong))[:2], (True, ["abort"]), wrong)
        self.assertEqual(go(ask(sender.url + "x", expected=sender.url))[:2], (True, ["abort"]))
        held = go(ask("http://shop.example/api", "POST", "fetch", False))
        self.assertEqual(held, (True, ["abort"], [PageRequest("POST", "http://shop.example/api", ("x-csrf-token",), True)]))
        self.assertEqual(go(ask("http://shop.example/account/logout", "GET", "fetch", False))[:2], (True, ["abort"]))
        self.assertEqual(go(ask("http://shop.example/api", "GET", "fetch", False))[:2], (False, []))


class EvidenceTests(unittest.TestCase):
    def test_the_record_keeps_markers_and_no_page_text(self):
        marker = "123456789012,http://t.example:81"
        kept = json.dumps(PageObservation(
            "http://t.example/", console=["mail a@b.c", marker], dialogs=["alert:Hello Alice", f"alert:{marker}"],
            handlers=["e => key-9911"], scripts=["key-9911"], answers={"user.mail": {"d1"}}).evidence_fields())
        self.assertEqual(kept.count(marker), 2)
        self.assertIn("user.mail", kept)
        for text in ("a@b.c", "Alice", "key-9911", "d1"):
            self.assertNotIn(text, kept)


class _Browser:
    """Stands in for the driver: every load answers with `obs`."""

    def __init__(self, **obs):
        self.obs, self.loads, self.now, self.most = obs, 0, 0, 0
        self.sender = SimpleNamespace(lookalikes={})

    @contextlib.asynccontextmanager
    async def page_probe(self, url, **kw):
        yield self

    async def context(self, headers):
        return self

    async def load(self, url, watched=()):
        self.loads += 1
        self.now += 1
        self.most = max(self.most, self.now)
        await asyncio.sleep(0.01)
        self.now -= 1
        return PageObservation(url, requests_sent=1, **self.obs)

    async def message(self, url, messages, sender=""):
        return await self.load(url)


class LimitTests(unittest.TestCase):
    def run_leg(self, captures, cls="web_messaging", *, max_pages=20, **obs):
        browser = _Browser(**obs)

        async def go():
            async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                leg = bm.BrowserMessagesValidator(driver=browser, max_pages=max_pages)
                leg.run_context = run
                return await asyncio.gather(*(leg.validate(_finding(cls), c) for c in captures))
        return browser, asyncio.run(go())

    def test_twenty_pages_in_a_run_one_at_a_time_and_the_rest_is_said(self):
        captures = [_capture(f"http://shop.example/p{i}?next=/") for i in range(14)]
        browser, results = self.run_leg(captures, "open_redirect")        # two loads each
        self.assertEqual((browser.loads, browser.most), (20, 1))
        self.assertEqual([r.status for r in results], ["not_confirmed"] * 10 + ["skipped"] * 4)
        self.assertIn("20 page loads of this run are used up", results[-1].summary)

    def test_a_limit_reached_halfway_is_no_verdict(self):
        browser, results = self.run_leg([_capture()], "open_redirect", max_pages=1)
        self.assertEqual((browser.loads, results[0].status), (1, "inconclusive"))

    def test_six_loads_per_part(self):
        attempt = bm._Attempt(_Browser(), _capture(), bm._RunPages(99), None, "http://shop.example")

        async def go():
            with patch.object(bm.global_throttle, "acquire", new=lambda run: asyncio.sleep(0)):
                for _ in range(20):
                    await attempt.load(attempt.probe, URL)
        with self.assertRaises(bm._OutOfPages):
            asyncio.run(go())
        self.assertEqual(attempt.probe.loads, 6)

    def test_one_page_is_tested_once_per_part(self):
        browser, results = self.run_leg([_capture(), _capture("http://shop.example/page?id=6")])
        self.assertEqual((browser.loads, results[1].status), (1, "skipped"))
        self.assertIn("already tested", results[1].summary)

    def test_a_page_that_does_not_load_is_no_verdict(self):
        _, results = self.run_leg([_capture()], load_error="TimeoutError")
        self.assertEqual(results[0].status, "inconclusive")

    def test_what_is_not_opened(self):
        for capture in (_capture(method="POST"), _capture(kind="application/json"),
                        _capture("http://shop.example/logout")):
            browser, results = self.run_leg([capture])
            self.assertEqual((browser.loads, results[0].status), (0, "skipped"), capture.url)


class _Answers(_Browser):
    """A page that answers: `answer(signed_in)` gives {field: value} for one load. A context
    keeps what the page chose in it, as a choice in localStorage or a cookie is kept."""

    def __init__(self, answer, asked=True):
        super().__init__()
        self.answer, self.asked, self.contexts = answer, asked, 0

    async def context(self, headers):
        self.contexts += 1
        kept = {name: {str(value)} for name, value in self.answer(bool(headers)).items()}
        page = self

        class Context:
            async def message(self, url, messages, sender=""):
                page.loads += 1
                handlers = ["e => { e.source.postMessage({type: 'cfg', v}, '*') }"] if page.asked else []
                return PageObservation(url, requests_sent=1, handlers=handlers, messages_arrived=len(messages),
                                       messages_sent=len(messages), answers=dict(kept))
        return Context()


class WhoseDataTests(unittest.TestCase):
    def verdicts(self, answer, times, *, asked=True, max_pages=20):
        async def go():
            out = []
            with patch.object(bm.global_throttle, "acquire", new=lambda run: asyncio.sleep(0)):
                for _ in range(times):
                    page = _Answers(answer, asked)
                    leg = bm.BrowserMessagesValidator(driver=page)
                    attempt = bm._Attempt(page, _capture(), bm._RunPages(max_pages), None, "http://shop.example")
                    result = await leg._messages(attempt)
                    out.append((result.status, page.loads, result.summary))
            return out
        return asyncio.run(go())

    def test_a_random_choice_is_never_the_users_data(self):
        # By chance a choice between two passes once in 4,096 tries, so 40 runs show it is not 1 in 5.
        for values in (2, 3, 6):
            for asked in (True, False):
                with self.subTest(values=values, asked=asked):
                    got = self.verdicts(lambda signed_in, n=values: {"variant": secrets.randbelow(n)}, 40, asked=asked)
                    self.assertLessEqual(sum(status == "confirmed" for status, _, _ in got), 1)
                    self.assertLess(sum(loads for _, loads, _ in got) / 40, 9, "a misfit did not end the loads")

    def test_data_that_follows_the_login_is_confirmed_every_time(self):
        def account(signed_in):
            return {"variant": secrets.randbelow(2), **({"user.email": "a@b.c"} if signed_in else {})}
        for asked in (True, False):
            for status, loads, summary in self.verdicts(account, 20, asked=asked):
                self.assertEqual((status, loads), ("confirmed", 14 if asked else 13), summary)

    def test_values_that_change_or_come_to_everyone_are_a_lead(self):
        for answer in (lambda signed_in: {"at": secrets.token_hex(4)}, lambda signed_in: {"height": 420}):
            self.assertEqual({s for s, _, _ in self.verdicts(answer, 5)}, {"supported"})

    def test_too_few_loads_left_is_the_lead_and_says_why(self):
        def account(signed_in):
            return {"user.email": "a@b.c"} if signed_in else {}
        for max_pages, status, loads in ((13, "supported", 2), (14, "confirmed", 14)):
            got = self.verdicts(account, 1, max_pages=max_pages)[0]
            self.assertEqual(got[:2], (status, loads))
        self.assertIn("takes 12 page loads and this run has 11 left", self.verdicts(account, 1, max_pages=13)[0][2])


class SwitchTests(unittest.TestCase):
    def test_off_by_default_and_capped_when_on(self):
        self.assertNotIn("browser_messages", ValidatorRegistry({"validators": {"active_enabled": True}}).validators)
        built = ValidatorFactory({"validators": {"browser_messages": {
            "enabled": True, "max_pages": 500, "page_timeout": 600.0}}}).build("browser_messages")
        self.assertEqual((built.max_pages, built.page_seconds), (20, 15.0))

    def test_on_it_still_needs_active_checks(self):
        for active in (True, False):
            registry = ValidatorRegistry({"validators": {"active_enabled": active,
                                                         "browser_messages": {"enabled": True}}})
            offered = {v.name for v in registry.for_finding(_finding(), _capture())}
            self.assertEqual("browser_messages" in offered, active)

    def test_no_browser_is_not_tested_with_the_reason(self):
        async def go():
            async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                leg = bm.BrowserMessagesValidator()
                leg.run_context = run
                return await leg.validate(_finding(), _capture())
        with patch.object(browser_driver, "playwright_available", return_value=False):
            result = asyncio.run(go())
        self.assertEqual((result.status, result.control_outcome), ("skipped", "not_run"))
        self.assertIn("no headless browser", result.summary)

    def test_without_a_run_nothing_is_opened(self):
        browser = _Browser()
        result = asyncio.run(bm.BrowserMessagesValidator(driver=browser).validate(_finding(), _capture()))
        self.assertEqual((result.status, browser.loads), ("skipped", 0))


if __name__ == "__main__":
    unittest.main()
