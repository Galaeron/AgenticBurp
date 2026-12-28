"""A call to our listener confirms only what made it: command_injection and xxe against pages that fetch
any address in a text, always, now and then or late, and against a target that runs the payload."""
import asyncio
import itertools
import json
import random
import unittest
from unittest.mock import patch
from urllib.parse import unquote_plus

import httpx

from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_run import bind_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.value_engines import called_by_a_parser, called_by_a_preview, called_by_a_shell
from harness.validators import call_proof
from harness.validators import command_injection_validator as cmdi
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

    def test_a_page_that_fetches_any_address_is_a_lead_for_ssrf(self):
        for delay in (lambda url: 0, lambda url: 0.1):
            result = self.check(called_by_a_preview, xml=True, listener=Listener(delay), timeout=0.3)
            self.assertEqual(result.status, "not_confirmed", result.summary)
            self.assertIn("LEAD, not XXE", result.summary)
            self.assertIn("(ssrf)", result.summary)

    def test_repeats_the_ceiling_refuses_leave_it_open(self):
        gate = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {"xxe": 4}}
        result = self.check(called_by_a_parser, xml=True, gate=gate)
        self.assertEqual((result.status, len(self.sent)), ("inconclusive", 2 + 4), result.summary)
        self.assertEqual(result.guardrail["code"], "ceiling_reached")


class ChanceTests(unittest.TestCase):
    """The shared proof alone, several thousand times."""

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
