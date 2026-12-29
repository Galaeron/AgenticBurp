"""The rules of client_injection that need no browser: what is put into an address, how a script's names
are read, pages that answer by chance or by turns, the limits, and the switch.
"""
import asyncio
import contextlib
import itertools
import json
import random
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import browser_driver
from harness.browser_driver_probe import Interceptor, PageObservation, SenderPage
from harness.cwe_ids import CWE_BY_CLASS
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import client_injection_table as t
from harness.validators import client_injection_validator as ci
from harness.validators import stored_xss_validator
from harness.validators.factory import ValidatorFactory
from harness.validators.registry import ValidatorRegistry

setUpModule, tearDownModule = module_temp_store()
URL = "http://shop.example/page?q=red"
CLASSES = (ci.TEMPLATE, ci.POLLUTION, ci.CLOBBERING, ci.MARKUP)


def _finding(cls=ci.MARKUP):
    return Finding(vulnerability_class=cls, confidence=0.9, severity="high", summary="s", evidence="e",
                   suggested_test="t", basis="inferred")


def _capture(url=URL, method="GET", kind="text/html"):
    return HttpExchange(url=url, method=method, request_headers={"Cookie": "s=1"}, response_status=200,
                        response_headers={"content-type": kind}, response_body="")


class ValueTests(unittest.TestCase):
    def test_no_value_holds_its_product_or_calls_anything(self):
        for kind in (t.BRACES, t.ALPINE, t.HTMX, t.KNOCKOUT):
            x = t.Sum()
            for text in (x.value(t.Dialect("lib", kind)), *x.controls(t.Dialect("lib", kind))):
                self.assertNotIn(x.product, text)
                self.assertNotRegex(text, r"constructor|alert|eval|\[")
            self.assertNotIn("(", x.value(t.Dialect("lib", kind)))
            self.assertIn(f"{x.a}*{x.b}", x.value(t.Dialect("lib", kind)))
            self.assertIn(f"{x.a}:{x.b}", x.controls(t.Dialect("lib", kind))[0])

    def test_markup_runs_and_submits_nothing_and_its_control_has_no_tag(self):
        x = t.Markup()
        self.assertNotRegex(x.value().lower(), r"script|onerror|onload|autofocus|src=|http-equiv|onclick=(?!0>)")
        self.assertNotRegex(x.control(), "[<>]")
        self.assertNotIn("onclick", x.value(handler=False))

    def test_the_words_are_new_each_time(self):
        self.assertEqual(len({t.random_word() for _ in range(200)}), 200)
        self.assertEqual(len({(t.Sum().a, t.Sum().b) for _ in range(50)}), 50)

    def test_names_go_to_the_end_of_the_query_or_the_fragment(self):
        pair = [("__proto__[w]", "v")]
        for url, where, wanted in (
                ("http://h/p", "query", "http://h/p?__proto__[w]=v"),
                ("http://h/p?a=1#x", "query", "http://h/p?a=1&__proto__[w]=v#x"),
                ("http://h/p?a=1", "fragment", "http://h/p?a=1#__proto__[w]=v"),
                ("http://h/p#top", "fragment", "http://h/p#__proto__[w]=v"),
                ("http://h/#a=1", "fragment", "http://h/#a=1&__proto__[w]=v"),
                ("http://h/#/view", "fragment", "http://h/#/view?__proto__[w]=v"),
                ("http://h/#/view?a=1", "fragment", "http://h/#/view?a=1&__proto__[w]=v")):
            self.assertEqual(t.with_pairs(url, where, pair), wanted)

    def test_one_way_of_writing_is_tried_once(self):
        seen = [{"name": "AngularJS", "kind": "braces", "delimiters": None},
                {"name": "Vue", "kind": "braces", "delimiters": ["{{", "}}"]},
                {"name": "Vue", "kind": "braces", "delimiters": ["[[", "]]"]},
                {"name": "odd", "kind": "braces", "delimiters": ["x" * 40, "}}"]},
                {"name": "Alpine", "kind": "alpine", "delimiters": None}]
        self.assertEqual([(d.library, d.start) for d in t.dialects(seen)],
                         [("AngularJS", "{{"), ("Vue", "[["), ("Alpine", "")])


class NameTests(unittest.TestCase):
    def read(self, script):
        return {g.name: set(g.fields) for g in t.globals_read([script])}

    def test_what_a_script_reads_from_the_window(self):
        for script, wanted in (
                ("const c = window.cfg || {}; load(c.url);", {"cfg": {"url"}}),
                ("load(window.cfg.url); go(window['base']);", {"cfg": {"url"}, "base": set()}),
                ("if (typeof cfg !== 'undefined') load(cfg.path);", {"cfg": {"path"}}),
                ("const {url, title: t2} = window.cfg || {};", {"cfg": {"url", "title"}}),
                ("load(window.cfg?.url)", {"cfg": {"url"}})):
            with self.subTest(script=script):
                self.assertEqual(self.read(script), wanted)

    def test_a_write_or_a_call_is_no_read(self):
        self.assertEqual(self.read("window.cfg = {}; window.start(); self.x=1;"), {})

    def test_a_name_with_a_value_counts_only_when_it_is_its_own_default(self):
        for script, wanted in (("window.a = window.a || {}", True), ("a = a ?? 1", True), ("window.a = {}", False)):
            self.assertEqual(t.undefined_at_read("a", True, [script]), wanted)
        self.assertTrue(t.undefined_at_read("a", False, []))

    def test_the_element_answers_with_our_address(self):
        self.assertEqual(t.Global("base").markup("base", "U"), "<a id=base href=U>U</a>")
        self.assertEqual(t.Global("cfg", ("url",)).markup("cfg", "U"),
                         "<a id=cfg href=U>U</a><a id=cfg name=url href=U>U</a>")
        self.assertNotIn("name=", t.Global("cfg", ("href", "url")).markup("cfg", "U"))


class InterceptorTests(unittest.TestCase):
    def test_what_only_our_markup_asks_for_is_dropped_and_noted(self):
        sender = SenderPage("http://shop.example/")
        self.addCleanup(sender.close)
        done: list = []

        async def act(what):
            done.append(what)
        route = SimpleNamespace(fulfill=lambda **k: act(k["status"]), abort=lambda: act("abort"))
        obs = PageObservation("http://shop.example/page?q=w1")
        seat = Interceptor(obs, sender, "http://shop.example:80", bait=["w1"], marks=["4711", "4712"])

        def ask(url, kind="fetch", navigation=False):
            done.clear()
            request = SimpleNamespace(url=url, method="GET", resource_type=kind, headers={},
                                      is_navigation_request=lambda: navigation)
            return asyncio.run(seat.intercept(route, request)), list(done)
        self.assertEqual(ask("https://w1.example/0", "script"), (True, ["abort"]))
        self.assertEqual(ask("http://shop.example/w1?w2=5"), (True, ["abort"]))
        self.assertEqual(obs.baited, ["https://w1.example/0", "http://shop.example/w1?w2=5"])
        # The page itself, and its own request that carries the value along, go on.
        self.assertEqual(ask("http://shop.example/page?q=w1", "document", True), (False, []))
        self.assertEqual(ask("http://shop.example/api?q=w1"), (False, []))
        seat.note_answer(b'{"sum": 4711}')
        self.assertEqual(obs.answered, {"4711"})

    def test_an_answer_may_spell_the_mark_with_references_or_escapes(self):
        for body in (b"<p>&#52;&#55;11</p>", b"<p>&#x34;711</p>", rb'{"sum": "\u00347\x311"}'):
            with self.subTest(body=body):
                sender = SenderPage("http://shop.example/")
                self.addCleanup(sender.close)
                obs = PageObservation("http://shop.example/page")
                seat = Interceptor(obs, sender, "http://shop.example:80", marks=["4711", "4712"])
                seat.note_answer(body)
                self.assertEqual(obs.answered, {"4711"})


class _Page:
    """Stands in for the driver: `answers(asked, url)` gives what INSPECT_JS would return for one load."""

    def __init__(self, answers, first=None, **obs):
        self.answers, self.first, self.obs, self.loads, self.now, self.most = answers, first or {}, obs, 0, 0, 0

    @contextlib.asynccontextmanager
    async def page_probe(self, url, **kw):
        yield self

    async def context(self, headers):
        return self

    async def load(self, url, *, inspect, bait=(), marks=()):
        self.loads += 1
        self.now += 1
        self.most = max(self.most, self.now)
        await asyncio.sleep(0)
        self.now -= 1
        obs = PageObservation(url, **{"requests_sent": 1, "navigation_status": 200,
                                      "scripts": ["const c = window.cfg || {}; load(c.url);"], **self.obs})
        asked = inspect[1](obs)
        obs.seen = dict(self.first) if "libraries" in asked else self.answers(asked, url)
        return obs


FIRST = {"libraries": [{"name": "Vue", "kind": "braces", "delimiters": None}], "loaded": ["Vue"],
         "undefined": ["cfg"], "defined": []}


def _hit(asked) -> dict:
    """The answer of a page that has every flaw, whatever it was sent."""
    return {"texts": list(asked.get("texts", ())), "props": [name for name, _ in asked.get("props", ())],
            "markup": {w: [t.BOLD, t.FORM] for w, _ in asked.get("markup", ())},
            "clobber": {c["url"]: {"present": True, "used": True} for c in asked.get("clobber", ())}}


def _is_attack(url: str) -> bool:
    """Whether a load carries the meaning: a star in the delimiters, __proto__, the read name, a tag."""
    return any(sign in url for sign in ("*", "%2A")) and "%7B%7B" in url or "__proto__" in url \
        or "constructor[prototype]" in url or "id%3Dcfg" in url or ("%3Cform" in url and "id%3D" not in url)


class RandomPageTests(unittest.TestCase):
    """Several hundred cases a class. The order of the loads comes from a fixed seed: by design one
    try in 12,870 passes, and no test may fail now and then for it."""

    def statuses(self, cls, answers, times=300, seed=17, max_pages=20):
        dice, out = random.Random(seed), []

        async def go():
            with patch.object(ci.Attempt.load.__globals__["global_throttle"], "acquire", new=lambda run: asyncio.sleep(0)), \
                    patch("harness.validators.random_order.secrets.SystemRandom", lambda: dice):
                for _ in range(times):
                    page = _Page(answers(dice), FIRST)
                    leg = ci.ClientInjectionValidator(driver=page, max_pages=max_pages)
                    leg.run_context = SimpleNamespace(scope=None, cancel=None, gate=None, budget=None)
                    with patch.object(ci, "name_page_proof", lambda result, **kw: result):
                        result = await leg.validate(_finding(cls), _capture())
                    out.append((result.status, page.loads, result.summary))
        asyncio.run(go())
        return out

    def test_a_page_that_answers_by_chance_is_never_confirmed(self):
        def by_chance(dice):
            return lambda asked, url: _hit(asked) if dice.random() < 0.5 else {}
        for cls in CLASSES:
            with self.subTest(cls=cls):
                got = self.statuses(cls, by_chance)
                self.assertEqual([s for s, _, _ in got if s == "confirmed"], [])
                self.assertGreater(sum(s == "inconclusive" for s, _, _ in got), 100, "the proof was hardly asked")
                self.assertLess(sum(n for _, n, _ in got) / len(got), 7, "a misfit did not end the loads")

    def test_a_page_that_answers_by_turns_is_never_confirmed(self):
        def by_turns(dice):
            turn = itertools.count()
            return lambda asked, url: _hit(asked) if next(turn) % 2 == 0 else {}
        for cls in CLASSES:
            with self.subTest(cls=cls):
                self.assertEqual({s for s, _, _ in self.statuses(cls, by_turns)}, {"inconclusive"})

    def test_a_page_that_always_shows_it_is_never_confirmed(self):
        for cls in CLASSES:
            with self.subTest(cls=cls):
                self.assertEqual({s for s, _, _ in self.statuses(cls, lambda dice: lambda asked, url: _hit(asked))},
                                 {"inconclusive"})

    def test_a_page_that_follows_what_it_is_sent_is_confirmed_every_time(self):
        def follows(dice):
            return lambda asked, url: _hit(asked) if _is_attack(url) else {}
        for cls in CLASSES:
            with self.subTest(cls=cls):
                self.assertEqual({(s, n) for s, n, _ in self.statuses(cls, follows, 40)},
                                 {("confirmed", 2 + ci.PROOF_LOADS)})

    def test_too_few_loads_left_is_the_lead_and_says_why(self):
        def follows(dice):
            return lambda asked, url: _hit(asked) if _is_attack(url) else {}
        for cls in CLASSES:
            got = self.statuses(cls, follows, 1, max_pages=17)[0]
            self.assertEqual(got[:2], ("supported", 2))
            self.assertIn("takes 16 page loads and this run has 15 left", got[2])


class LimitTests(unittest.TestCase):
    def run_leg(self, captures, cls=ci.MARKUP, *, max_pages=20, answers=lambda asked, url: {}, first=None, **obs):
        page = _Page(answers, first, **obs)

        async def go():
            async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                leg = ci.ClientInjectionValidator(driver=page, max_pages=max_pages)
                leg.run_context = run
                return await asyncio.gather(*(leg.validate(_finding(c), x) for x in captures
                                              for c in ([cls] if isinstance(cls, str) else cls)))
        return page, asyncio.run(go())

    def test_twenty_loads_in_a_run_one_at_a_time_and_the_rest_is_said(self):
        # The page's own load, then the elements with and without a handler.
        page, results = self.run_leg([_capture(f"http://shop.example/p{i}?q=1") for i in range(9)])
        self.assertEqual((page.loads, page.most), (20, 1))
        self.assertEqual([r.status for r in results], ["not_confirmed"] * 6 + ["inconclusive"] + ["skipped"] * 2)
        self.assertIn("20 page loads of this run are used up", results[-1].summary)
        for result in results[6:]:
            self.assertIn("Left out: the query parameter 'q', the fragment", result.evidence)

    def test_the_first_load_of_a_page_serves_every_part(self):
        page, results = self.run_leg([_capture()], CLASSES, first=FIRST)
        self.assertEqual({r.status for r in results}, {"not_confirmed"})
        self.assertEqual(page.loads, 1 + 1 + 2 + 1 + 2)

    def test_at_most_six_loads_to_examine_a_page(self):
        many = _capture("http://shop.example/page?" + "&".join(f"p{i}=1" for i in range(9)))
        states = itertools.chain([200], itertools.repeat(404))
        with patch.object(_Page, "load", _with_status(_Page.load, states)):
            page, results = self.run_leg([many])
        self.assertEqual((page.loads, results[0].status), (6, "inconclusive"))
        self.assertIn("the query parameter 'p4', ", results[0].evidence)
        self.assertNotIn("'p3'", results[0].evidence)

    def test_one_page_is_tested_once_per_part(self):
        page, results = self.run_leg([_capture(), _capture("http://shop.example/page?q=blue")])
        self.assertEqual((page.loads, results[1].status), (3, "skipped"))

    def test_a_page_that_does_not_load_or_is_a_sandbox_is_no_verdict(self):
        self.assertEqual(self.run_leg([_capture()], load_error="TimeoutError")[1][0].status, "inconclusive")
        self.assertEqual(self.run_leg([_capture()], first={"sandboxed": True})[1][0].status, "inconclusive")

    def test_what_is_not_opened(self):
        for capture in (_capture(method="POST"), _capture(kind="application/json"),
                        _capture("http://shop.example/logout")):
            page, results = self.run_leg([capture])
            self.assertEqual((page.loads, results[0].status), (0, "skipped"), capture.url)

    def test_the_loads_are_not_shared_with_browser_messages(self):
        from harness.validators.page_loads import run_pages
        run = SimpleNamespace()
        self.assertIsNot(run_pages(run, "client_injection", 20), run_pages(run, "browser_messages", 20))
        self.assertIs(run_pages(run, "client_injection", 20), run_pages(run, "client_injection", 20))


def _with_status(load, states):
    async def go(self, url, **kw):
        self.obs = {"navigation_status": next(states)}
        return await load(self, url, **kw)
    return go


class StoredTests(unittest.TestCase):
    def test_stored_xss_says_which_payloads_it_left(self):
        for outcome, left in (("left", ["p1"]), ("failed", ["p1"]), ("restored", None)):
            run = SimpleNamespace()
            log = stored_xss_validator._PlantLog(run, "", "PUT", URL, "", payloads=["p1"])
            with patch.object(stored_xss_validator, "run_changes"):
                log.settle(outcome, "why")
            self.assertEqual(getattr(run, stored_xss_validator.LEFT_IN_RUN, None), left)


class EvidenceTests(unittest.TestCase):
    def test_the_record_says_what_was_seen_and_keeps_no_page_text(self):
        obs = PageObservation("http://t.example/", console=["mail a@b.c"], scripts=["key-9911"],
                              navigation_bodies=["Hello Alice"], baited=["https://w1.example/0"], answered={"4711"},
                              seen={"props": ["w1"]})
        kept = json.dumps(obs.evidence_fields())
        for text in ("w1.example", "4711", '"props"'):
            self.assertIn(text, kept)
        for text in ("a@b.c", "Alice", "key-9911"):
            self.assertNotIn(text, kept)

    def test_the_weakness_of_each_class(self):
        self.assertEqual({c: CWE_BY_CLASS[c].number for c in CLASSES},
                         {ci.TEMPLATE: 1336, ci.POLLUTION: 1321, ci.CLOBBERING: 79, ci.MARKUP: 80})


class SwitchTests(unittest.TestCase):
    def test_off_by_default_and_capped_when_on(self):
        self.assertNotIn("client_injection", ValidatorRegistry({"validators": {"active_enabled": True}}).validators)
        built = ValidatorFactory({"validators": {"client_injection": {
            "enabled": True, "max_pages": 500, "page_timeout": 600.0}}}).build("client_injection")
        self.assertEqual((built.max_pages, built.page_seconds), (100, 15.0))

    def test_on_it_still_needs_active_checks_and_takes_its_own_classes(self):
        for active in (True, False):
            registry = ValidatorRegistry({"validators": {"active_enabled": active, "client_injection": {"enabled": True}}})
            for cls in (*CLASSES, "Client-Side Template Injection", "HTML Injection", "CSS injection", "DOM clobbering"):
                offered = {v.name for v in registry.for_finding(_finding(cls), _capture())}
                self.assertEqual("client_injection" in offered, active, cls)
            for cls in ("ssti", "prototype_pollution", "dom_xss", "xss"):
                self.assertNotIn("client_injection", {v.name for v in registry.for_finding(_finding(cls), _capture())})

    def test_the_passive_only_profile_forces_it_off(self):
        from harness.config_schema import resolve_operating_profile
        config = resolve_operating_profile({"operating_profile": "passive-only", "validators": {
            "active_enabled": True, "client_injection": {"enabled": True}}}, "passive-only")
        offered = ValidatorRegistry(config).for_finding(_finding(), _capture())
        self.assertNotIn("client_injection", {v.name for v in offered})

    def test_no_browser_is_not_tested_with_the_reason(self):
        async def go():
            async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                leg = ci.ClientInjectionValidator()
                leg.run_context = run
                return await leg.validate(_finding(), _capture())
        with patch.object(browser_driver, "playwright_available", return_value=False):
            result = asyncio.run(go())
        self.assertEqual((result.status, result.control_outcome), ("skipped", "not_run"))
        self.assertIn("no headless browser", result.summary)

    def test_an_address_out_of_scope_is_not_opened(self):
        page = _Page(lambda asked, url: {})

        async def go():
            async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                leg = ci.ClientInjectionValidator(driver=page, allowed_hosts=["other.example"])
                leg.run_context = run
                return await leg.validate(_finding(), _capture())
        result = asyncio.run(go())
        self.assertEqual((result.status, page.loads), ("skipped", 0))
        self.assertIn("out of scope", result.summary)


if __name__ == "__main__":
    unittest.main()
