"""A call to our listener confirms only what made it: command_injection and xxe against pages that fetch
any address in a text, always, now and then or late, and against a target that runs the payload."""
import asyncio
import base64
import itertools
import json
import pickle
import random
import re
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import unquote_plus
from xml.etree import ElementTree

import httpx

from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_run import bind_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.value_engines import called_by_a_parser, called_by_a_preview, called_by_a_shell, called_by_unpickling
from harness.validators import call_proof
from harness.validators import command_injection_validator as cmdi
from harness.validators import deserialization_oob_validator as deserialization
from harness.validators import jndi_injection_validator as jndi
from harness.validators import random_order
from harness.validators import xxe_validator as xxe

setUpModule, tearDownModule = module_temp_store()


class Listener:
    """Calls arrive after `delay(address)` seconds; None for a call that never comes."""
    advertise_host = "127.0.0.1"

    def __init__(self, delay=lambda url: 0):
        self.hits, self.delay, self.made = set(), delay, itertools.count()

    def token(self):
        return f"oob{next(self.made)}x"

    def url(self, token):
        return f"http://127.0.0.1:9/{token}"

    def call(self, url):
        token, delay = url.rsplit("/", 1)[-1], self.delay(url)
        if delay:
            asyncio.get_running_loop().call_later(delay, self.hits.add, token)
        elif delay is not None:
            self.hits.add(token)

    async def wait_for_any(self, tokens, timeout=0):
        end = asyncio.get_running_loop().time() + timeout
        while True:
            if hit := next((t for t in tokens if t in self.hits), None):
                return hit
            if asyncio.get_running_loop().time() >= end:
                return None
            await asyncio.sleep(0.005)

    async def wait_for_hit(self, token, timeout=0):
        return await self.wait_for_any([token], timeout) is not None


def finding(label):
    return Finding(vulnerability_class=label, confidence=0.5, severity="high", summary="s", evidence="e",
                   suggested_test="t", basis="derived", finding_id="f")


WRITES = {"active_enabled": True, "allow_mutating_replay": True,
          "mutating_ceiling_by_check": {"command_injection": 20, "xxe": 20}}


class LegCase(unittest.TestCase):
    def check(self, called, *, listener=None, xml=False, method="GET", timeout=0.0, gate=None, templates=None):
        """The result against a target that calls the addresses `called(text)` finds in what it is sent."""
        listener, self.sent = listener or Listener(), []

        def handler(request):
            text = unquote_plus(f"{request.url.query.decode()} ") + request.content.decode()
            self.sent.append(text)
            for url in called(text):
                listener.call(url)
            return httpx.Response(200, text="queued")
        leg = (xxe.XxeValidator if xml else cmdi.CommandInjectionValidator)(
            allowed_hosts=["127.0.0.1"], timeout=timeout, collaborator=listener)
        bind_run(self, leg, handler=handler, gate_config=gate or WRITES)
        body = "<order><id>1</id></order>" if xml else json.dumps({"host": "shop"}) if method == "POST" else ""
        exchange = HttpExchange(url="http://127.0.0.1/ping" + ("" if body else "?host=shop"),
                                method="POST" if xml else method, request_body=body, request_headers={
                                    "Content-Type": "application/xml" if xml else "application/json"} if body else {})
        with patch.object(cmdi, "_TEMPLATES", templates or cmdi._TEMPLATES):
            return asyncio.run(leg.validate(finding("xxe" if xml else "command_injection"), exchange))


class CommandTests(LegCase):
    def test_every_payload_form_confirms_a_real_shell(self):
        for template in cmdi._TEMPLATES:
            for method, repeats in (("GET", 8), ("POST", 3)):
                with self.subTest(template=template, method=method):
                    result = self.check(called_by_a_shell, method=method, templates=(template,))
                    self.assertEqual(result.status, "confirmed", result.summary)
                    # 3 for text in the answer, the payload, both sides, the captured request.
                    self.assertEqual(len(self.sent), 3 + 1 + 2 * repeats + 1)
                    self.assertEqual(result.impact_facts, {"code_execution": True})

    def test_the_control_holds_the_address_and_nothing_a_shell_runs(self):
        for template, control in cmdi._OOB_CONTROL.items():
            sent, bare = template.format(u="http://127.0.0.1:9/oob1x"), control.format(u="http://127.0.0.1:9/oob1x")
            self.assertEqual(len(sent), len(bare))
            self.assertEqual((called_by_a_shell(sent), called_by_a_shell(bare)), (["http://127.0.0.1:9/oob1x"], []))
            self.assertEqual(called_by_a_preview(bare), called_by_a_preview(sent))
            self.assertFalse(set(";|&`$()\n<>") & set(bare))

    def test_the_other_control_has_the_very_signs_and_no_program(self):
        for template, signs in cmdi._OOB_SIGNS.items():
            self.assertEqual(signs, template.replace("curl -s ", "").replace("wget -qO- ", ""))
            self.assertEqual(called_by_a_shell(signs.format(u="http://127.0.0.1:9/oob1x")), [])

    def test_a_page_that_takes_only_some_addresses_is_a_lead(self):
        """Pages whose choice falls on the payload's address and on one kind of control only."""
        pages = {"at the end of a line": lambda text: re.findall(r"(http://[\w.:/]+)(?=\r?\n)", text),
                 "not after a comma": lambda text: [] if re.search(r",\w", text) else called_by_a_preview(text),
                 "not after a sign": lambda text: re.findall(r"(?<= )http://[\w.:/-]+", text),
                 "after a sign": lambda text: called_by_a_preview(text) if re.search(r"[;|&`$\n]", text) else []}
        for name, page in pages.items():
            for method in ("GET", "POST"):
                for template in cmdi._TEMPLATES:
                    with self.subTest(name, method=method, template=template):
                        def called(text, page=page):
                            value = json.loads(text)["host"] if text.lstrip().startswith("{") else text.partition("host=")[2][:-1]
                            return page(value)
                        result = self.check(called, method=method, templates=(template,))
                        self.assertNotEqual(result.status, "confirmed", result.summary)

    def test_both_kinds_of_control_are_sent(self):
        for method, repeats in (("GET", 8), ("POST", 3)):
            for _ in range(5):
                self.check(called_by_a_shell, method=method, templates=(";curl -s {u}",))
                words = sum(",curl -s" in text for text in self.sent)
                signs = sum(";http" in text for text in self.sent)
                self.assertEqual(words + signs, repeats)
                self.assertLessEqual(abs(words - signs), 1)

    def test_a_link_preview_is_a_lead_for_ssrf(self):
        for method in ("GET", "POST"):
            result = self.check(called_by_a_preview, method=method)
            self.assertEqual(result.status, "not_confirmed", result.summary)
            self.assertIn("LEAD, not command injection", result.summary)
            self.assertIn("(ssrf)", result.summary)
            self.assertEqual(result.control_outcome, "control_failed")

    def test_a_late_call_counts_for_its_own_request(self):
        slow = Listener(lambda url: 0.1)
        self.assertEqual(self.check(called_by_a_shell, listener=slow, timeout=0.5).status, "confirmed")
        turns = itertools.count()
        for delay in (lambda url: 0.1, lambda url: 0.3 * (next(turns) % 2)):
            result = self.check(called_by_a_preview, listener=Listener(delay), timeout=0.5)
            self.assertEqual(result.status, "not_confirmed", result.summary)
            self.assertIn("(ssrf)", result.summary)

    def test_a_preview_whose_plain_addresses_are_called_later_than_the_rest(self):
        """The payload's calls are there at once; a control's comes at the end of the wait."""
        listener = Listener()

        def called(text):
            urls = called_by_a_preview(text)
            listener.delay = (lambda url: 0) if called_by_a_shell(text) else (lambda url: 0.3)
            return urls
        self.assertEqual(self.check(called, listener=listener, timeout=0.5).status, "not_confirmed")

    def test_a_preview_that_fetches_now_and_then_is_not_confirmed(self):
        rng = random.Random(21)
        for share in (0.5, 0.8):
            confirmed = 0
            for _ in range(200):
                confirmed += self.check(lambda text, s=share: called_by_a_preview(text) if rng.random() < s else [],
                                        templates=cmdi._TEMPLATES[:2]).status == "confirmed"
            self.assertEqual(confirmed, 0, share)

    def test_another_input_of_the_request_can_still_be_confirmed(self):
        listener = Listener()
        leg = cmdi.CommandInjectionValidator(allowed_hosts=["127.0.0.1"], timeout=0, collaborator=listener)

        def handler(request):
            for name, value in request.url.params.multi_items():
                for url in (called_by_a_preview if name == "link" else called_by_a_shell)(value):
                    listener.call(url)
            return httpx.Response(200, text="queued")
        bind_run(self, leg, handler=handler)
        result = asyncio.run(leg.validate(finding("command_injection"),
                                          HttpExchange(url="http://127.0.0.1/p?link=a&host=b", method="GET")))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("'host'", result.summary)

    def test_repeats_the_ceiling_refuses_leave_it_open(self):
        gate = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {"command_injection": 6}}
        result = self.check(called_by_a_shell, method="POST", templates=cmdi._TEMPLATES[:1], gate=gate)
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertEqual(len(self.sent), 6)
        self.assertEqual(result.guardrail["code"], "ceiling_reached")


class XxeTests(LegCase):
    def test_a_parser_is_confirmed_also_when_it_is_slow(self):
        for listener, timeout in ((Listener(), 0), (Listener(lambda url: 0.1), 0.5)):
            result = self.check(called_by_a_parser, xml=True, listener=listener, timeout=timeout)
            self.assertEqual(result.status, "confirmed", result.summary)
            self.assertEqual(len(self.sent), 2 + 2 * 3)

    def test_the_control_differs_in_the_entity_only(self):
        sent, bare = xxe._payload("http://127.0.0.1:9/a"), xxe._control("http://127.0.0.1:9/a")
        self.assertEqual(len(sent), len(bare))
        self.assertEqual((called_by_a_parser(sent), called_by_a_parser(bare)), (["http://127.0.0.1:9/a"], []))
        self.assertEqual(sent.split("SYSTEM ")[1], bare.split("ENTITY xxe        ")[1])

    def test_the_other_control_has_the_same_words_in_a_comment(self):
        sent, comment = xxe._payload("http://127.0.0.1:9/a"), xxe._comment("http://127.0.0.1:9/a")
        self.assertIn(' xxe SYSTEM "http://127.0.0.1:9/a"', sent)
        self.assertIn(' xxe SYSTEM "http://127.0.0.1:9/a"', comment)
        self.assertEqual(called_by_a_parser(comment), [])
        self.assertEqual(ElementTree.fromstring(comment).text, "xxe")       # a parser takes it as well

    def test_a_page_that_takes_the_address_after_the_keyword_only(self):
        result = self.check(lambda text: re.findall(r'SYSTEM\s+"(http://[^"]+)"', text), xml=True)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("(ssrf)", result.summary)

    def test_a_page_that_fetches_any_address_is_a_lead_for_ssrf(self):
        for delay in (lambda url: 0, lambda url: 0.1):
            result = self.check(called_by_a_preview, xml=True, listener=Listener(delay), timeout=0.3)
            self.assertEqual(result.status, "not_confirmed", result.summary)
            self.assertIn("LEAD, not XXE", result.summary)
            self.assertIn("(ssrf)", result.summary)

    def test_a_ceiling_below_the_need_sends_no_callback_document(self):
        """All its writes count: the in-band document goes out alone, and the result names the need of the rest."""
        gate = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {"xxe": 7}}
        result = self.check(called_by_a_parser, xml=True, gate=gate)
        self.assertEqual((result.status, len(self.sent)), ("inconclusive", 1), result.summary)
        self.assertEqual((result.guardrail["code"], result.guardrail["required"]), ("ceiling_too_low", 8))


class PickleTests(unittest.TestCase):
    """The beacon in a pickle against pickles that only hold an address."""

    def check(self, called):
        listener, self.sent = Listener(), []

        def handler(request):
            raw = base64.b64decode(request.headers["cookie"].partition("=")[2] + "===")
            self.sent.append(raw)
            for url in called(raw):
                listener.call(url)
            return httpx.Response(200, text="ok")
        leg = deserialization.DeserializationOobValidator(allowed_hosts=["127.0.0.1"], timeout=0, collaborator=listener)
        bind_run(self, leg, handler=handler, gate_config=WRITES)
        cookie = base64.b64encode(pickle.dumps({"cart": [1, 2, 3]})).decode()
        return asyncio.run(leg.validate(finding("deserialization"), HttpExchange(
            url="http://127.0.0.1/cart", method="GET", request_headers={"Cookie": f"cart={cookie}"})))

    def test_a_target_that_unpickles_is_confirmed(self):
        result = self.check(called_by_unpickling)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(len(self.sent), 1 + 2 * 8)
        # A target where only the shell form works gets that one repeated.
        result = self.check(lambda raw: called_by_unpickling(raw) if b"system" in raw else [])
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(len(self.sent), 2 + 2 * 8)

    def test_a_target_that_fetches_addresses_out_of_decoded_values_is_a_lead(self):
        result = self.check(lambda raw: called_by_a_preview(raw.decode("latin-1")))
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("LEAD, not deserialization", result.summary)
        self.assertIn("(ssrf)", result.summary)

    def test_the_control_only_holds_the_address(self):
        for shell in (False, True):
            raw = base64.b64decode(deserialization._harmless_pickle("http://127.0.0.1:9/a", shell))
            self.assertIn("http://127.0.0.1:9/a", pickle.loads(raw)[0])     # its own, harmless pickle
            self.assertEqual(called_by_unpickling(raw), [])


class LookupTests(unittest.TestCase):
    """The JNDI lookup, whose address is a listener's host and port, for reads and for writes."""

    def setUp(self):
        self.rng = random.Random(20261229)
        for module in (random_order, call_proof):
            order = patch.object(module, "secrets", SimpleNamespace(SystemRandom=lambda: self.rng))
            order.start()
            self.addCleanup(order.stop)

    @staticmethod
    def evaluated(text):
        return re.findall(r"\$\{jndi:dns://[\w.]+:\d+/(\w+)\}", text)

    @staticmethod
    def resolved(text):
        return re.findall(r"dns://[\w.]+:\d+/(\w+)", text)

    def check(self, called, method="GET", ceiling=20, headers=1, params=1, body='{"note": "x"}'):
        listener, self.sent = Listener(), []
        listener.dns_endpoint = lambda: ("127.0.0.1", 5353)

        def handler(request):
            text = unquote_plus(f"{request.url.query.decode()} {request.headers.get('user-agent')} ") + request.content.decode()
            self.sent.append(text)
            listener.hits.update(called(text))
            return httpx.Response(200, text="ok")
        leg = jndi.JndiInjectionValidator(allowed_hosts=["127.0.0.1"], timeout=0, collaborator=listener,
                                          max_headers=headers, max_params=params)
        bind_run(self, leg, handler=handler, gate_config={**WRITES, "mutating_ceiling_by_check": {"jndi_injection": ceiling}})
        write = method == "POST"
        return asyncio.run(leg.validate(finding("jndi_injection"), HttpExchange(
            url="http://127.0.0.1/log" + ("" if write else "?q=a"), method=method, request_body=body if write else "",
            request_headers={"Content-Type": "application/json"} if write else {})))

    def test_an_evaluated_lookup_is_confirmed(self):
        for method, sent in (("GET", 4 + 16 + 1), ("POST", 2 + 6 + 1)):
            result = self.check(self.evaluated, method)
            self.assertEqual((result.status, len(self.sent)), ("confirmed", sent), result.summary)

    def test_a_target_that_resolves_any_address_is_not_confirmed(self):
        for method in ("GET", "POST"):
            result = self.check(self.resolved, method)
            self.assertEqual((result.status, result.control_outcome), ("inconclusive", "control_failed"), result.summary)

    def test_a_target_that_reads_only_one_kind_of_control_is_not_confirmed(self):
        for near in (r"jndi:dns://[\w.]+:\d+/(\w+)", r"\$\{[\w:]*dns://[\w.]+:\d+/(\w+)\}"):
            for method in ("GET", "POST"):
                result = self.check(lambda text, p=near: re.findall(p, text), method)
                self.assertNotEqual(result.status, "confirmed", result.summary)

    def test_a_target_that_looks_names_up_by_turns_or_by_chance_is_not_confirmed(self):
        async def at_once(listener, tokens, timeout=0):     # no call is on its way: nothing to wait for
            return next((t for t in tokens if t in listener.hits), None)
        quick = patch.object(Listener, "wait_for_any", at_once)
        quick.start()
        self.addCleanup(quick.stop)
        for method in ("GET", "POST"):
            for period in (2, 3):
                for start in range(period):
                    turns = itertools.count(start)
                    result = self.check(lambda text, t=turns, p=period: self.resolved(text) if next(t) % p == 0 else [], method)
                    self.assertNotEqual(result.status, "confirmed", (method, period, start))
        # 1 of 65,536 for a read and 1 of 64 for a write at worst, after the first call.
        for method, share, most in (("GET", 0.5, 0), ("POST", 0.5, 8), ("POST", 0.8, 4)):
            confirmed = sum(self.check(lambda text, s=share: self.resolved(text) if self.rng.random() < s else [],
                                       method).confirmed for _ in range(300))
            self.assertLessEqual(confirmed, most, (method, share))

    def test_a_write_whose_ceiling_is_short_sends_nothing_and_names_the_need(self):
        result = self.check(self.evaluated, "POST", ceiling=7)
        self.assertEqual((result.status, self.sent), ("inconclusive", []), result.summary)
        self.assertEqual((result.guardrail["code"], result.guardrail["required"]), ("ceiling_too_low", 8))
        self.assertIn("mutating_ceiling_by_check.jndi_injection >= 8", result.summary)

    def test_the_points_of_a_write_are_cut_to_what_the_ceiling_pays_for(self):
        body = json.dumps({name: "x" for name in "abcd"})
        result = self.check(lambda text: [], "POST", ceiling=10, params=4, body=body)
        self.assertEqual((result.status, len(self.sent)), ("not_confirmed", 3), result.summary)
        self.assertEqual(result.control_outcome, "partial_coverage")
        self.assertIn("body 'c', body 'd'", result.evidence)
        result = self.check(self.evaluated, "POST", ceiling=10, params=4, body=body)
        self.assertEqual((result.status, len(self.sent)), ("confirmed", 10), result.summary)


class ChanceTests(unittest.TestCase):
    """The shared proof alone, several thousand times, in an order drawn from a fixed seed."""

    def setUp(self):
        rng = random.Random(20261228)
        for module in (random_order, call_proof):
            order = patch.object(module, "secrets", SimpleNamespace(SystemRandom=lambda: rng))
            order.start()
            self.addCleanup(order.stop)

    def share(self, rng, called, method, runs=4000):
        async def one():
            listener = Listener()

            async def send(value):
                if rng.random() < called:
                    listener.call(value)
                return "ok"
            with patch.object(call_proof, "_all_called", self.at_once):
                proof = await call_proof.closing_calls(listener, send, str, str, timeout=0,
                                                       repeats=call_proof.repeats_for(method))
            return proof.verdict == call_proof.PROVEN

        async def every():
            return sum([await one() for _ in range(runs)])
        with patch.object(Listener, "wait_for_any", self.no_wait):
            return asyncio.run(every())

    @staticmethod
    async def at_once(listener, tokens, timeout):
        return all(t in listener.hits for t in tokens)

    @staticmethod
    async def no_wait(listener, tokens, timeout=0):
        return next((t for t in tokens if t in listener.hits), None)

    def test_a_called_control_names_a_plain_fetch_also_when_a_repeat_of_the_payload_was_missed(self):
        async def verdict(called):
            listener = Listener()

            async def send(value):
                if value.startswith(called):
                    listener.call(value)
                return "ok"
            return (await call_proof.closing_calls(listener, send, "run ".__add__, "say ".__add__, timeout=0.05,
                                                   repeats=3)).verdict
        for called, expected in (("run", call_proof.PROVEN), ("say", call_proof.ANY_ADDRESS),
                                 (("run", "say"), call_proof.ANY_ADDRESS), ("none", call_proof.NOT_EVERY_TIME)):
            self.assertEqual(asyncio.run(verdict(called)), expected, called)

    def test_a_page_that_calls_now_and_then(self):
        rng = random.Random(22)
        for share in (0.3, 0.5, 0.8):
            self.assertLessEqual(self.share(rng, share, "GET"), 2)
        # A write is held to three a side: 1 in 64 at worst, 62 of 4,000 on average.
        self.assertLess(self.share(rng, 0.5, "POST"), 110)
        self.assertEqual(self.share(rng, 1.0, "POST"), 0)


if __name__ == "__main__":
    unittest.main()
