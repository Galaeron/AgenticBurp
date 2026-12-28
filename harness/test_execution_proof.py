"""The execution proof end to end: ssti and deserialization_oob over the real transport against
loopback pages (testing_fixtures/execution_engines.py: no engine runs, no object is built)."""
import asyncio
import base64
import copy
import html
import itertools
import random
import re
import threading
import unittest
from http.cookies import SimpleCookie
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import yaml

from harness import collaborator, global_throttle
from harness.config_model import ConfigError, parse_config
from harness.config_schema import resolve_operating_profile
from harness.models import Finding, HttpExchange
from harness.orchestrator_chain_legs import _EngagementLegs
from harness.orchestrator_helpers import java_object_finding
from harness.run_context import RunContext
from harness.safety_gate import HARD_MAX_MUTATING_REQUESTS_PER_FINDING
from harness.testing_fixtures.execution_engines import decoded, fetch, look_up, object_host, read_object, render
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators import execution_proof as stage, execution_proof_table as stage_table, java_object_proof
from harness.validators.execution_proof import CAPABILITY, ExecutionProof, ProofSettings
from harness.validators.factory import ValidatorFactory

setUpModule, tearDownModule = module_temp_store()

ZONE = "oob.test"
# Any serialized Java object: java.lang.Integer(7)'s first bytes are enough for the passive check.
CAPTURED = base64.b64encode(b"\xac\xed\x00\x05sr\x00\x11java.lang.Integer" + b"\x12" * 31).decode()
CARRIES = re.compile(r"oob[0-9a-f]{32}")


def value_of(raw, body="", name="q"):
    return dict(parse_qsl(urlsplit(raw).query + "&" + body, keep_blank_values=True)).get(name, "")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = [None]
        cls.app = LoopbackApp(lambda *request: cls.page[0](*request)).__enter__()
        cls.addClassCleanup(cls.app.__exit__)

    def setUp(self):
        global_throttle.configure(0)
        self.app.sent.clear()
        self.addCleanup(global_throttle.throttle.reset_origin_politeness)
        self.listener = collaborator.Collaborator(settings=collaborator.Settings(dns_zone=ZONE))
        self.addCleanup(self.listener.stop)

    def lookup(self, name):
        look_up(name, self.listener.dns_endpoint()[1])

    def reachable(self):
        """The operator's preflight: a call from the target's side was seen."""
        token = self.listener.token()
        fetch(self.listener.url(token))
        self.assertTrue(self.listener.record_preflight(token, self.app.base))

    def context(self, *, mutating=True, ceilings=None, max_requests=None, active=True, config=None):
        return RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=max_requests, config=config, gate_config={
            "active_enabled": active, "allow_mutating_replay": mutating,
            "mutating_ceiling_by_check": {"ssti": 20, CAPABILITY: 20} if ceilings is None else ceilings})

    def leg(self, name, *, on=True, callbacks=True, collab="own", wait=0.3, **limits):
        config = {"validators": {
            "active_enabled": True, "oob_callbacks_enabled": callbacks, "ssti": {"execution_proof": on},
            "deserialization": {"execution_proof": on}, "execution_proof": {"wait_seconds": 1.0, **limits}}}
        factory = ValidatorFactory(config, allowed_hosts=["127.0.0.1"],
                                   collaborator=self.listener if collab == "own" else collab)
        leg = factory.build(name)
        if leg.execution_proof is not None:     # a loopback call needs no more; the config's least is a second
            leg.execution_proof.settings = ProofSettings(
                **{**vars(leg.execution_proof.settings), "wait_seconds": wait})
        return leg

    def run_leg(self, leg, exchange, label, ctx=None):
        self.ctx = ctx or self.context()
        leg.run_context = self.ctx
        finding = Finding(vulnerability_class=label, confidence=0.4, severity="high", summary="s", evidence="e",
                          suggested_test="t", basis="derived", finding_id="f-1")
        return asyncio.run(leg.validate(finding, exchange))

    # -- templates
    def template_page(self, engine, *, loads=True, seen=None):
        def page(method, raw, headers, body):
            shown = render(engine, value_of(raw, body), loads=loads)
            if seen is not None:
                seen(raw + unquote(body))
            return 200, {}, f"<p>Hello {html.escape(shown, quote=False)}</p>"
        self.page[0] = page

    def ssti(self, *, ctx=None, method="GET", body="", path="/hi?q=ann", readbacks=None, **options):
        leg = self.leg("ssti", **options)
        leg.readback_urls = [self.app.base + p for p in readbacks or ()]
        exchange = HttpExchange(url=self.app.base + path, method=method, request_body=body, response_status=200,
                                request_headers={"Content-Type": "application/x-www-form-urlencoded"} if body else {},
                                response_body="<p>Hello ann</p>")
        return self.run_leg(leg, exchange, "ssti", ctx)

    # -- objects
    def object_page(self, read):
        """`read(value of the cookie)` -> status."""
        def page(method, raw, headers, body):
            cookie = SimpleCookie(headers.get("cookie", "")).get("state")
            status = read(unquote(cookie.value) if cookie else "") or 200
            return status, {}, "<p>Your page</p>"
        self.page[0] = page

    def java(self, *, ctx=None, headers=None, method="GET", body="", path="/home", **options):
        exchange = HttpExchange(url=self.app.base + path, method=method, request_body=body, response_status=200,
                                request_headers=headers if headers is not None else {"Cookie": f"a=1; state={CAPTURED}"},
                                response_body="<p>Your page</p>")
        return self.run_leg(self.leg("deserialization_oob", **options), exchange, "deserialization", ctx)

    def carrying(self):
        """The requests that carried an address of the listener."""
        out = []
        for (method, path, body), headers in zip(self.app.sent, self.app.headers_sent[-len(self.app.sent):], strict=True):
            text = unquote(path + body + headers.get("cookie", ""))
            found = object_host(decoded(text.partition("state=")[2].partition(";")[0]))
            if CARRIES.search(text) or found:
                out.append((method, found[0] if found else text))
        return out


class TemplateTests(Base):
    def test_each_engine_is_proven_with_its_own_function(self):
        for engine, name, code in (("smarty", "Smarty", False), ("blade", "Laravel Blade", True),
                                   ("erb", "ERB", True), ("haml", "Haml or Slim", True)):
            with self.subTest(engine=engine):
                self.app.sent.clear()
                self.template_page(engine)
                result = self.ssti()
                self.assertTrue(result.confirmed)
                self.assertTrue(result.summary.startswith("SSTI confirmed"))
                self.assertIn(f"one call to our own listener, {name}", result.summary)
                self.assertEqual("code execution" in result.summary + result.evidence, code)
                carrying = self.carrying()
                tokens = [CARRIES.search(text)[0] for _, text in carrying]
                # one pair and 3 a side; Blade is asked after Smarty, whose form computes alike
                self.assertEqual(len(tokens), 9 if engine == "blade" else 8)
                self.assertEqual(len(set(tokens)), len(tokens), "each request has an address of its own")

    def test_an_engine_without_a_loading_function_stays_at_the_computed_product(self):
        self.reachable()
        for engine, sent in (("smarty", 1), ("blade", 2), ("erb", 1), ("haml", 1)):
            with self.subTest(engine=engine):
                self.app.sent.clear()
                self.template_page(engine, loads=False)
                result = self.ssti()
                self.assertTrue(result.confirmed)
                self.assertNotIn("runs functions", result.summary)
                self.assertIn("Execution proof not shown", result.evidence)
                self.assertEqual(len(self.carrying()), sent)

    def test_a_calculator_and_an_engine_with_no_entry(self):
        def page(method, raw, headers, body):
            text = re.sub(r"\$\{(\d+)\*(\d+)\}", lambda m: str(int(m[1]) * int(m[2])), value_of(raw, body))
            return 200, {}, f"<p>{text}</p>"
        self.page[0] = page
        result = self.ssti()
        self.assertTrue(result.confirmed)
        self.assertIn("Execution proof not tested: no payload exists", result.evidence)
        self.assertEqual(self.carrying(), [])

    def test_a_page_that_prints_the_text_gets_no_payload(self):
        self.page[0] = lambda m, raw, h, body: (200, {}, f"<p>{value_of(raw)}</p>")
        self.assertFalse(self.ssti().confirmed)
        self.assertEqual(self.carrying(), [])

    def test_something_that_opens_every_address_proves_nothing(self):
        def opens(text):
            for url in re.findall(r"http://127\.0\.0\.1:\d+/oob[0-9a-f]{32}", unquote(text)):
                fetch(url)
        self.template_page("smarty", loads=False, seen=opens)
        result = self.ssti()
        self.assertNotIn("runs functions", result.summary)
        self.assertIn("Execution proof undecided", result.evidence)
        # and beside an engine that does load: the calls still prove nothing
        self.template_page("smarty", seen=opens)
        self.assertNotIn("runs functions", self.ssti().summary)

    def test_a_scanner_that_opens_addresses_late(self):
        def opens(text):
            for url in re.findall(r"http://127\.0\.0\.1:\d+/oob[0-9a-f]{32}", unquote(text)):
                timer = threading.Timer(0.6, fetch, (url,))
                timer.start()
                self.addCleanup(timer.join)
        self.template_page("smarty", loads=False, seen=opens)
        self.assertNotIn("runs functions", self.ssti(wait=1.5).summary)

    def test_an_opener_that_works_by_turns_or_by_chance(self):
        """It prints the text, so the answer itself says that no function ran."""
        dice = random.Random(5)
        for name, opens in (("turns", itertools.cycle((True, False)).__next__),
                            ("chance", lambda: dice.random() < 0.5)):
            for _ in range(6):
                def seen(text, opens=opens):
                    for url in re.findall(r"http://127\.0\.0\.1:\d+/oob[0-9a-f]{32}", unquote(text)):
                        if opens():
                            fetch(url)
                self.template_page("smarty", loads=False, seen=seen)
                with self.subTest(name=name):
                    self.assertNotIn("runs functions", self.ssti().summary)

    def test_a_call_of_somebody_else_during_the_case_is_nothing(self):
        self.reachable()

        def seen(text):
            fetch(self.listener.url("oob" + "0" * 32))
            fetch(self.listener.url(self.listener.token()))
        self.template_page("smarty", loads=False, seen=seen)
        self.assertNotIn("runs functions", self.ssti().summary)

    def test_an_unverified_way_to_the_listener_is_never_a_negative(self):
        self.template_page("smarty", loads=False)
        result = self.ssti()
        self.assertIn("Execution proof undecided", result.evidence)
        self.assertIn("reachability", result.evidence)
        self.assertIn("CALLBACK_CONFIGURATION", result.limitation)

    def test_callbacks_off_or_listener_stopped_is_not_tested(self):
        self.template_page("smarty")
        self.assertIn("Execution proof not tested", self.ssti(callbacks=False).evidence)
        self.listener.stop()
        self.assertIn("the callback listener is stopped", self.ssti().evidence)
        self.assertEqual(self.carrying(), [])

    def test_a_get_needs_allow_mutating_replay_too(self):
        self.template_page("smarty")
        result = self.ssti(ctx=self.context(mutating=False))
        self.assertTrue(result.confirmed)
        self.assertIn("validators.allow_mutating_replay", result.evidence)
        self.assertEqual(self.carrying(), [])

    def test_a_post_ends_with_the_captured_request(self):
        self.template_page("smarty")
        result = self.ssti(method="POST", path="/hi", body="q=ann")
        self.assertIn("runs functions", result.summary)
        self.assertEqual(self.app.sent[-1], ("POST", "/hi", "q=ann"))
        self.assertEqual(len(self.app.sent), 6 + 2 + 8 + 1)     # ssti's own forms and proof, ours, the last

    def test_a_post_without_room_for_the_whole_proof_sends_no_payload(self):
        self.template_page("smarty")
        for ceilings in ({"ssti": 20}, {"ssti": 20, CAPABILITY: 16}):
            with self.subTest(ceilings=ceilings):
                self.app.sent.clear()
                result = self.ssti(method="POST", path="/hi", body="q=ann", ctx=self.context(ceilings=ceilings))
                self.assertTrue(result.confirmed)
                self.assertIn("mutating_ceiling_by_check.execution_proof", result.evidence)
                self.assertEqual(self.carrying(), [])

    def test_a_captured_request_that_cannot_be_sent_again_is_said(self):
        def page(method, raw, headers, body):
            if self.carrying() and "ann" in body:
                return 500, {}, "no"
            return 200, {}, render("smarty", value_of(raw, body))
        self.page[0] = page
        self.assertIn("RESIDUAL STATE", self.ssti(method="POST", path="/hi", body="q=ann").evidence)

    def test_the_request_budget_must_cover_the_proof(self):
        self.template_page("smarty")
        self.assertIn("one payload (Smarty) needs", self.ssti(ctx=self.context(max_requests=15)).evidence)
        self.assertEqual(self.carrying(), [])

    def test_a_lost_or_throttled_answer_is_not_sent_again(self):
        for status in (429, 503):
            def page(method, raw, headers, body, status=status):
                if CARRIES.search(unquote(raw)):
                    return status, {}, ""
                return 200, {}, render("smarty", value_of(raw))
            self.page[0] = page
            self.app.sent.clear()
            result = self.ssti()
            self.assertIn("Execution proof undecided", result.evidence)
            self.assertEqual(len(self.carrying()), 1)

    def test_the_back_off_never_repeats_a_payload(self):
        """transport.backoff resends other reads after a 429; a payload goes out once."""
        def page(method, raw, headers, body):
            if CARRIES.search(unquote(raw)):
                return 429, {"Retry-After": "0"}, ""
            return 200, {}, render("smarty", value_of(raw))
        self.page[0] = page
        ctx = self.context(config={"transport": {"backoff": {**yaml.safe_load(
            (Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))["transport"]["backoff"], "enabled": True}}})
        self.assertTrue(self.ssti(ctx=ctx).confirmed)
        self.assertEqual(len(self.carrying()), 1)

    def test_an_input_is_asked_once_and_a_run_has_a_limit(self):
        self.reachable()
        self.template_page("smarty", loads=False)
        ctx = self.context()
        for number in range(8):
            self.ssti(ctx=ctx, path=f"/hi{number}?q=ann")
        self.assertEqual(len(self.carrying()), 6)
        self.ssti(ctx=ctx, path="/hi0?q=ann")
        self.assertEqual(len(self.carrying()), 6)
        self.assertIn("limit of 6 inputs", self.ssti(ctx=ctx, path="/hi9?q=ann").evidence)

    def test_stored_values_are_left_out_and_said(self):
        shown = {"v": "ann"}

        def page(method, raw, headers, body):
            if method == "POST":
                shown["v"] = value_of("", body, "display_format")
                return 200, {}, "saved"
            text = shown["v"]
            return 200, {}, "<p>" + (str(89 * 97) if text == "89*97" else text) + "</p>"
        self.page[0] = page
        result = self.ssti(method="POST", path="/save", body="display_format=ann", readbacks=["/me"])
        self.assertIn("Stored SSTI confirmed", result.summary)
        self.assertIn("Execution proof not tested", result.evidence)
        self.assertEqual(self.carrying(), [])


class ObjectTests(Base):
    def test_a_server_that_reads_the_object_is_proven(self):
        self.object_page(lambda value: None if read_object(value, self.lookup) or value == CAPTURED else 500)
        result = self.java()
        self.assertTrue(result.confirmed, result.summary)
        self.assertIn("the server builds objects from the user's bytes", result.summary)
        for text in (result.summary, result.evidence):
            self.assertNotIn("code execution", text.lower())
            self.assertNotIn("RCE", text)
        self.assertEqual((result.severity, result.severity_cap), ("high", "high"))
        self.assertFalse(result.impact_facts)
        names = [name for _, name in self.carrying()]
        self.assertEqual((len(names), len(set(names))), (18, 18))
        self.assertTrue(all(re.fullmatch(rf"oob[0-9a-f]{{32}}\.{ZONE}", n) for n in names))
        self.assertTrue(result.attack_artifact_id and result.control_artifact_ids)
        # the other cookie stays as captured
        self.assertTrue(all(h["cookie"].startswith("a=1; state=") for h in self.app.headers_sent[-18:]))

    def test_an_error_after_the_lookup_is_still_a_lookup(self):
        def read(value):
            read_object(value, self.lookup)
            return 500
        self.object_page(read)
        self.assertTrue(self.java().confirmed)

    def test_every_place_and_its_spelling(self):
        plain = CAPTURED

        def page(method, raw, headers, body):
            cookie = headers.get("cookie", "").partition("state=")[2]
            for text in (value_of(raw, body), unquote(cookie), body):
                read_object(text, self.lookup)
            return 200, {}, "ok"
        self.page[0] = page
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        url_safe = base64.urlsafe_b64encode(base64.b64decode(plain) + b"\xff\xfe\xfb\xff").decode().rstrip("=")
        self.assertRegex(url_safe, "[-_]")
        cases = {
            "cookie, percent-encoded": dict(headers={"Cookie": f"state={quote(plain, safe='')}"}),
            "query": dict(headers={}, path="/home?q=" + quote(plain, safe="")),
            "query, URL-safe alphabet": dict(headers={}, path="/home?q=" + url_safe),
            "form": dict(headers=form, method="POST", body="x=1&q=" + quote(plain, safe="")),
            "whole body": dict(headers={"Content-Type": "text/plain"}, method="POST", body=plain),
        }
        for name, case in cases.items():
            with self.subTest(place=name):
                result = self.java(**case)
                self.assertTrue(result.confirmed, result.summary)
                if case.get("method") == "POST":
                    self.assertEqual(self.app.sent[-1][2], case["body"])

    def test_look_alikes_stay_unconfirmed(self):
        def signed(value):              # checks a signature before it reads anything
            return None if value == CAPTURED else 403

        def by_header(value):           # reads the class in the header and refuses it
            return 400 if decoded(value)[8:].startswith(b"java.util.HashMap") else None

        def any_change(value):
            return None if value == CAPTURED else 500

        def opens_every_name(value):    # looks up whatever name it finds in the bytes
            found = object_host(decoded(value))
            if found:
                self.lookup(found[0])
        for name, read in {"signed": signed, "by header": by_header, "500 to any change": any_change,
                           "prints it": lambda value: None, "opens every name": opens_every_name}.items():
            with self.subTest(page=name):
                self.app.sent.clear()
                self.object_page(read)
                result = self.java()
                self.assertFalse(result.confirmed)
                self.assertEqual(result.status, "inconclusive")
                self.assertIn("not a negative result", result.summary)
                self.assertEqual(len(self.carrying()), 2 if name == "opens every name" else 1)

    def test_a_lookup_by_chance(self):
        dice, confirmed = random.Random(11), 0
        for _ in range(12):
            def read(value):
                found = object_host(decoded(value))
                if found and dice.random() < 0.5:
                    self.lookup(found[0])
            self.object_page(read)
            confirmed += self.java().confirmed
        self.assertEqual(confirmed, 0)

    def test_without_a_zone_nothing_is_sent_and_it_says_what_to_configure(self):
        plain = collaborator.Collaborator()
        self.addCleanup(plain.stop)
        self.object_page(lambda value: None)
        result = self.java(collab=plain)
        self.assertEqual((result.status, self.app.sent), ("inconclusive", []))
        self.assertIn("not tested", result.summary)
        self.assertIn("collaborator.dns_zone", result.summary)

    def test_the_gates(self):
        self.object_page(lambda value: None if read_object(value, self.lookup) else None)
        result = self.java(ctx=self.context(mutating=False))
        self.assertEqual((result.status, result.guardrail["setting"]), ("skipped", "validators.allow_mutating_replay"))
        result = self.java(ctx=self.context(active=False))
        self.assertEqual((result.status, result.guardrail["setting"]), ("skipped", "validators.active_enabled"))
        self.assertEqual(self.app.sent, [])
        post = dict(headers={"Content-Type": "text/plain"}, method="POST", body=CAPTURED)
        for ceilings in ({}, {CAPABILITY: 18}):
            result = self.java(ctx=self.context(ceilings=ceilings), **post)
            self.assertEqual(result.guardrail["setting"], "validators.mutating_ceiling_by_check.execution_proof")
            self.assertEqual(result.guardrail["required"], 19)
            self.assertIn("of the 19 writes one payload (Java) needs", result.summary)
        self.assertEqual(self.app.sent, [])

    def test_values_that_are_not_replaced(self):
        self.object_page(lambda value: None)
        for name, value in {"signature attached": CAPTURED + "--5f2a", "only the first letters": "rO0AB-not base64!",
                            "php": 'O:4:"Cart":0:{}', "nothing": "abc"}.items():
            with self.subTest(value=name):
                exchange = HttpExchange(url=self.app.base + "/home", method="GET",
                                        request_headers={"Cookie": f"state={value}"}, response_status=200)
                self.assertEqual(java_object_proof.java_places(exchange), [])

    def test_a_cookie_that_belongs_to_a_known_session(self):
        self.object_page(lambda value: None if read_object(value, self.lookup) else None)
        ctx = self.context()
        ctx.sessions.register("identity:ann", "ann", {"Cookie": f"a=1; state={CAPTURED}"},
                              allowed_origins=[self.app.base], role="user", name="ann")
        self.assertTrue(self.java(ctx=ctx).confirmed)

    def test_php_and_dotnet_are_named_and_nothing_is_sent(self):
        for value, name in (('O:4:"Cart":0:{}', "php"), ("__VIEWSTATE=abc", "dotnet_viewstate")):
            finding = Finding(vulnerability_class="deserialization", confidence=0.4, severity="high", summary="s",
                              evidence="e", suggested_test="t", basis="derived", finding_id="f-1")
            exchange = HttpExchange(url=self.app.base + "/x", method="POST", request_body=value, request_headers={},
                                    response_status=200)
            on, off = (asyncio.run(self.leg_passive(flag).validate(finding, exchange)) for flag in (True, False))
            self.assertFalse(on.confirmed or off.confirmed)
            self.assertIn(f"No execution proof exists for {name}", on.summary)
            self.assertTrue(on.summary.startswith(off.summary))
            self.assertFalse(self.leg("deserialization_oob").applies(finding, exchange))
        self.assertEqual(self.app.sent, [])

    @staticmethod
    def leg_passive(on):
        return ValidatorFactory({"validators": {"deserialization": {"execution_proof": on}}}).build("deserialization")


class RoutingTests(Base):
    """Who hands a captured Java object to the check, and that nobody does while it is off."""

    def test_the_analysis_and_the_engagement_route_it_only_when_on(self):
        java, pickled, plain = (HttpExchange(url=self.app.base + "/home", method="GET", response_status=200,
                                             request_headers={"Cookie": f"state={value}"})
                                for value in (CAPTURED, "gASVEwAAAAAAAAB9lIwFdGhlbWWUjARkYXJrlHMu", "abc"))
        for on in (True, False):
            leg = self.leg("deserialization_oob", on=on)
            for name, exchange in (("java", java), ("pickle", pickled), ("plain", plain)):
                with self.subTest(on=on, value=name):
                    found = java_object_finding(exchange, leg)
                    self.assertEqual([f.vulnerability_class for f in found],
                                     ["deserialization"] if on and name == "java" else [])
                    legs = _EngagementLegs.__new__(_EngagementLegs)
                    legs.args = SimpleNamespace(roles=[], base_url=self.app.base, run_context=self.context(),
                                                objective_class=None)
                    legs.val = SimpleNamespace(_deser=leg)
                    node = {"method": "GET", "path": "/home"}
                    routed = [cls for cls, _ in legs._shape_legs(node, exchange)]
                    self.assertEqual(routed.count("deserialization"), int(name == "pickle" or (on and name == "java")))
        self.assertEqual(java_object_finding(java, None), [])


class ProofTests(Base):
    """Each part of the proof is needed: without it a harmless page would be confirmed."""

    def opener(self):
        def read(value):
            found = object_host(decoded(value))
            if found:
                self.lookup(found[0])
        self.object_page(read)

    def test_without_the_twin_an_opener_would_be_confirmed(self):
        self.opener()
        self.assertFalse(self.java().confirmed)
        entry = java_object_proof.for_format("java")[0]
        silent = lambda self, address: "AAAA"  # noqa: E731  a twin without an address
        with mock.patch.object(type(entry), "twin", silent):
            self.assertTrue(self.java().confirmed)

    def test_without_the_repeats_one_lucky_pair_would_be_enough(self):
        turns = itertools.cycle((True, False, False, True, False, True))

        def read(value):
            found = object_host(decoded(value))
            if found and next(turns):
                self.lookup(found[0])
        self.object_page(read)

        async def always(attack, control, repeats):
            return True
        with mock.patch.object(stage, "follows", always):
            self.assertTrue(self.java().confirmed)

    def test_a_twin_that_is_called_late_counts(self):
        def read(value):
            found = object_host(decoded(value))
            if found and found[1] == -1:
                self.lookup(found[0])
            elif found:                 # after the wait for its call is over
                timer = threading.Timer(0.8, self.lookup, found[:1])
                timer.start()
                self.addCleanup(timer.join)
        self.object_page(read)
        result = self.java()
        self.assertFalse(result.confirmed)
        self.assertIn("late", result.summary)

    def test_an_object_gets_eight_a_side_in_the_shared_random_order(self):
        self.object_page(lambda value: None if read_object(value, self.lookup) else None)
        with mock.patch.object(stage, "follows", wraps=stage.follows) as used:
            self.assertTrue(self.java().confirmed)
        self.assertEqual(used.call_args.args[2], 8)
        stored = [object_host(decoded(h["cookie"].partition("state=")[2]))[1] for h in self.app.headers_sent[-18:]]
        self.assertEqual((stored[:2], sorted(stored[2:])), ([-1, 1], [-1] * 8 + [1] * 8))


class _Heard:
    """A listener that knows at once what was called."""

    def __init__(self):
        self.called, self.number = set(), 0

    def token(self):
        self.number += 1
        return f"oob{self.number:032x}"

    def lookup_name(self, token):
        return f"{token}.{ZONE}"

    def was_hit(self, token):
        return token in self.called

    async def wait_for_hit(self, token, timeout):
        return token in self.called


class OddsTests(unittest.TestCase):
    """Hundreds of cases of the real judge without a wait: `looks_up(stored hash)` is the server."""
    CASES = 600

    def confirmed(self, server, cases=CASES, entry=None):
        entry = entry or java_object_proof.for_format("java")[0]
        proven = 0

        async def go():
            nonlocal proven
            for number in range(cases):
                listener, looks_up = _Heard(), server(number)

                async def send(request, listener=listener, looks_up=looks_up, **_):
                    host, stored = object_host(decoded(request))
                    if looks_up(stored):
                        listener.called.add(host.partition(".")[0])
                    return SimpleNamespace(body="")
                case = stage._Case(ExecutionProof(ProofSettings()), None, None, lambda text: text, "", 0,
                                   lambda answer, address: False)
                case._send = send
                proven += (await case._entry(listener, entry)).verdict == stage.PROVEN
        with mock.patch("harness.validators.random_order.secrets.SystemRandom", lambda dice=random.Random(16): dice):  # noqa: B008
            asyncio.run(go())
        return proven

    @staticmethod
    def by_turns(number):
        turns = itertools.cycle((True, False) if number % 2 else (False, True))
        return lambda stored: next(turns)

    @staticmethod
    def by_chance(number):
        dice = random.Random(number)
        return lambda stored: dice.random() < 0.5

    def test_lookups_by_turns_or_by_chance_never_confirm(self):
        self.assertEqual(self.confirmed(self.by_turns), 0)
        self.assertEqual(self.confirmed(self.by_chance), 0)

    def test_a_server_that_reads_the_object_always_does(self):
        self.assertEqual(self.confirmed(lambda number: lambda stored: stored == -1), self.CASES)

    def test_three_a_side_would_not_be_enough(self):
        with mock.patch.object(ProofSettings, "repeats_for", lambda self, entry: 3):
            self.assertGreater(self.confirmed(self.by_turns), 5)

    def test_how_often_and_how_many_writes(self):
        entries = {e.name: e for e in stage_table.ENTRIES}
        for repeats in (3, 5):
            settings = ProofSettings(repeats=repeats)
            self.assertEqual((settings.repeats_for(entries["Java"]), settings.writes_for(entries["Java"])), (8, 19))
            self.assertEqual((settings.repeats_for(entries["ERB"]), settings.writes_for(entries["ERB"])),
                             (repeats, 3 + 2 * repeats))
        self.assertLessEqual(ProofSettings().writes_for(entries["Java"]), HARD_MAX_MUTATING_REQUESTS_PER_FINDING)


class OffTests(Base):
    def test_off_sends_what_was_sent_before(self):
        """Neither switch on: the same requests as with the stage taken out of the code."""
        def requests():
            self.app.sent.clear()
            with mock.patch("secrets.token_hex", lambda n=16: "ab" * n):
                self.template_page("smarty")
                first = self.ssti(on=False)
                self.object_page(lambda value: None)
                exchange = HttpExchange(url=self.app.base + "/home", method="GET", response_status=200,
                                        request_headers={"Cookie": f"state={CAPTURED}"})
                leg = self.leg("deserialization_oob", on=False)
                finding = Finding(vulnerability_class="deserialization", confidence=0.4, severity="high", summary="s",
                                  evidence="e", suggested_test="t", basis="derived", finding_id="f-1")
                self.assertFalse(leg.applies(finding, exchange))
                self.java(on=False)
            return list(self.app.sent), first.summary, first.evidence, first.limitation
        now = requests()
        with mock.patch.object(ExecutionProof, "examine", side_effect=AssertionError("asked while off")):
            self.assertEqual(requests(), now)
        # ssti's six forms, its control and its baseline; nothing for the Java cookie
        self.assertEqual(len(now[0]), 8)
        self.assertEqual(self.carrying(), [])

    def test_shipped_off_and_forced_off_by_passive_only(self):
        shipped = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        settings = parse_config(shipped).validators
        self.assertIs(settings.ssti.execution_proof, False)
        self.assertIs(settings.deserialization.execution_proof, False)
        self.assertEqual(settings.execution_proof.model_dump(exclude_none=True), {
            "max_payloads_per_input": 4, "max_inputs": 6, "repeats": 3, "wait_seconds": 5.0})
        for name in ("ssti", "deserialization"):
            shipped["validators"][name]["execution_proof"] = True
        passive = resolve_operating_profile(shipped, "passive-only")["validators"]
        self.assertIs(passive["ssti"]["execution_proof"], False)
        self.assertIs(passive["deserialization"]["execution_proof"], False)

    def test_the_limits_cannot_be_raised(self):
        shipped = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        for key, value in (("max_payloads_per_input", 5), ("max_inputs", 7), ("repeats", 2), ("wait_seconds", 0)):
            changed = copy.deepcopy(shipped)
            changed["validators"]["execution_proof"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ConfigError, key):
                parse_config(changed)


class ListenerTests(unittest.TestCase):
    def test_the_zone_is_checked(self):
        for zone in ("OOB.test", "test", "a..b", "-a.test", "x.test/", "a b.test", "." + ZONE):
            with self.subTest(zone=zone), self.assertRaises(ValueError):
                collaborator.Settings(dns_zone=zone).validate()
        loaded = collaborator.Settings.load({"collaborator": {"dns_zone": ZONE, "dns_port": 5353}}, environ={})
        self.assertEqual((loaded.dns_zone, loaded.dns_port), (ZONE, 5353))
        with self.assertRaises(ValueError):
            collaborator.Settings(dns_port=70000).validate()

    def test_a_name_under_the_zone_is_recorded(self):
        listener = collaborator.Collaborator(settings=collaborator.Settings(dns_zone=ZONE))
        self.addCleanup(listener.stop)
        token, other = listener.token(), listener.token()
        look_up(listener.lookup_name(token).upper(), listener.dns_endpoint()[1])
        self.assertTrue(listener.was_hit(token))
        self.assertFalse(listener.was_hit(other))


if __name__ == "__main__":
    unittest.main()
