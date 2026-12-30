"""soap_action, xml_value and stream_event (validators.message_checks): what confirms, what stays unconfirmed, what is sent."""
import asyncio
import json
import random
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import guardrails, message_settings
from harness.message_settings import MessageSettings
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures import message_server as ms
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators import soap_action_validator as sa
from harness import soap_body
from harness.validators import stream_event_validator as se, xml_value_validator as xv
from harness.validators.factory import MESSAGE_CHECKS, SPECS, ValidatorFactory, validator_class

setUpModule, tearDownModule = module_temp_store()
ON = MessageSettings(soap=True, event_streams=True, connection_seconds=2.0)
GATE = {"active_enabled": True, "allow_mutating_replay": True, "max_mutating_requests_per_finding": 20,
        "mutating_ceiling_by_check": dict.fromkeys(MESSAGE_CHECKS, 20)}


def soap(base, name, fields, *, who="user", answer=None, status=200, action=None):
    action = f'"urn:shop/{name}"' if action is None else action
    return HttpExchange(url=base + "/soap", method="POST", request_headers={"Content-Type": "text/xml", "SOAPAction": action, "Cookie": f"sid={who}"},
                        request_body=ms.ask(name, **fields), response_status=status,
                        response_body=ms.envelope(ms.ANSWERS[name]) if answer is None else answer)


def record(base, method="PUT", fields=None):
    return HttpExchange(url=base + "/record", method=method, request_headers={"Content-Type": "application/json"},
                        request_body=json.dumps(fields or ms.RECORD), response_status=200, response_body='{"saved": true}')


def say(base):
    return HttpExchange(url=base + "/say", method="POST", request_headers={"Content-Type": "application/json"},
                        request_body='{"text": "good morning"}', response_status=200, response_body='{"ok": true}')


def stream(base, path="/events"):
    return HttpExchange(url=base + path, method="GET", request_headers={}, response_status=200, response_headers={"content-type": "text/event-stream"},
                        response_body="event: hello\ndata: 1\n\n")


async def judge(leg, base, exchange, *others, gate=None, settings=ON, param=""):
    with message_settings.bound(settings):
        async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=300, gate_config=gate or GATE) as run:
            for who in ("user", "admin"):
                run.sessions.register(who, who, {"Cookie": f"sid={who}"}, allowed_origins=[base], role=who)
            run.experiment_context = {"captured": [exchange, *others]}
            return await validator_class(leg)(allowed_hosts=["127.0.0.1"], run_context=run).validate(Finding(
                vulnerability_class=validator_class(leg).finding_classes and next(c for c in validator_class(leg).finding_classes if "_" in c),
                confidence=0.5, severity="medium", summary="s", evidence="", suggested_test="", basis="derived", finding_id="f-1",
                **({"parameter_name": param, "parameter_location": "body" if exchange.method != "GET" else "query"} if param else {})), exchange)


def drive(leg, world, make, **kw):
    """(the result, the requests)"""
    with LoopbackApp(world) as app:
        exchange, *others = make(app.base)
        result = asyncio.run(judge(leg, app.base, exchange, *others, **kw))
    return result, app.sent


class SoapActionTests(unittest.TestCase):
    @staticmethod
    def two(base, who="user", **refused):
        return (soap(base, "getAccounts", {"all": "yes"}, who=who, **(refused or {"answer": ms.FAULT, "status": 500})),
                soap(base, "listProducts", {"q": "tea"}))

    def test_an_operation_that_is_refused_and_given_under_another_name(self):
        for words, said in (("by-header", "the action of listProducts over the body of getAccounts"),
                            ("by-body", "the action of getAccounts over the body of listProducts"),
                            ("by-body renames", "the action of getAccounts over the body of listProducts")):
            with self.subTest(words):
                # Called after the body, the answer is known by the fields of a captured one alone.
                make = (lambda base: self.two(base, "admin", status=200)) if "renames" in words else self.two
                result, sent = drive("soap_action", ms.World(words), make)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn(said, result.summary)
                self.assertLessEqual(len(sent), 20)
                self.assertEqual(result.mechanism_classes, ("soap_action_mismatch",))

    def test_the_admins_capture_is_asked_as_the_other_account(self):
        result, sent = drive("soap_action", ms.World("by-header"), lambda base: self.two(base, "admin", status=200))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertLessEqual(len(sent), 20)

    def test_another_account_shows_the_answer_that_the_capture_lacks(self):
        """The service calls the answer after the body, and the capture of the refused operation is a refusal."""
        for words, said in (("by-body renames", "the action of getAccounts over the body of listProducts"),
                            ("by-header renames", "the action of listProducts over the body of getAccounts")):
            with self.subTest(words):
                result, sent = drive("soap_action", ms.World(words), self.two)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn(said, result.summary)
                self.assertLessEqual(len(sent), 20)
        # A third operation leaves room for the account that shows the answer.
        three = lambda base: (*self.two(base), soap(base, "getCustomer", {"id": 1}))  # noqa: E731
        result, sent = drive("soap_action", ms.World("by-body renames"), three)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertLessEqual(len(sent), 20)
        # Without such an account, or where the crossed request gives the allowed operation, there is nothing to compare.
        for words in ("by-action renames", "strict renames", "renames", "by-body renames nobody"):
            with self.subTest(words):
                result, sent = drive("soap_action", ms.World(words), self.two)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertLessEqual(len(sent), 10)

    def test_look_alikes(self):
        order = lambda base: (soap(base, "getOrder", {"id": 7}, answer=ms.FAULT, status=500), soap(base, "getCustomer", {"id": 1}))  # noqa: E731
        for words, make in (("", self.two), ("strict", self.two), ("by-action", self.two), ("by-action renames", self.two),
                            ("by-action", order)):      # the action chooses, and the order of the other body's id is the account's own
            with self.subTest(words, make=make):
                result, sent = drive("soap_action", ms.World(words), make)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertTrue(sent)

    def test_what_is_not_asked(self):
        writes = lambda base: (soap(base, "getAccounts", {}, answer=ms.FAULT), soap(base, "listProducts", {}).model_copy(  # noqa: E731
            update={"request_body": ms.ask("deleteProducts", q="x")}))
        cases = [(writes, GATE), (lambda base: self.two(base)[:1], GATE), (lambda base: (soap(base, "getAccounts", {}, action='""'), self.two(base)[1]), GATE),
                 (self.two, {**GATE, "allow_mutating_replay": False}), (self.two, {**GATE, "mutating_ceiling_by_check": {}}),
                 (self.two, {**GATE, "mutating_ceiling_by_check": {"soap_action": 19}})]
        for number, (make, gate) in enumerate(cases):
            with self.subTest(number):
                result, sent = drive("soap_action", ms.World("by-header"), make, gate=gate)
                self.assertEqual((result.status, sent), ("skipped", []))
        result, sent = drive("soap_action", ms.World("by-header"), self.two, settings=MessageSettings())
        self.assertEqual((result.status, sent), ("skipped", []))

    def test_names_that_only_read(self):
        for name, reads in (("getOrder", True), ("ListAll", True), ("getAndDelete", False), ("resetGet", False), ("order", False), ("", False)):
            self.assertIs(sa.only_reads(name), reads, name)
        with message_settings.bound(MessageSettings(read_messages=frozenset({"order"}))):
            self.assertTrue(sa.only_reads("order"))

    def test_the_action_of_soap_12(self):
        exchange = soap("http://127.0.0.1", "getOrder", {}).model_copy(update={"request_headers": {"Content-Type": 'application/soap+xml; action="urn:a"; x=1'}})
        self.assertEqual(sa.action_of(exchange), '"urn:a"')
        self.assertEqual(sa.with_action(exchange.request_headers, "urn:b"), {"Content-Type": 'application/soap+xml; action="urn:b"; x=1'})

    def test_an_operation_with_another_name(self):
        self.assertEqual(soap_body.renamed(ms.ask("getOrder", id=7), "listAll"), ms.ask("listAll", id=7))
        self.assertEqual(soap_body.renamed(ms.envelope('<d:a x="1"/>'), "b"), ms.envelope('<d:b x="1"/>'))
        self.assertEqual(soap_body.renamed(ms.envelope("<a><a>1</a></a>"), "b"), ms.envelope("<b><a>1</a></b>"))
        self.assertIsNone(soap_body.renamed("<a/>", "b"))
        self.assertIsNone(soap_body.operation(ms.envelope("")))


class XmlValueTests(unittest.TestCase):
    def ask(self, words, **kw):
        world = ms.World(words)
        result, sent = drive("xml_value", world, lambda base: (record(base),), **kw)
        return result, [s for s in sent if s[0] != "GET"], world

    def test_a_joined_document_is_confirmed_and_put_back(self):
        for words in ("joined", "joined-last"):
            for param in ("title", "city"):
                with self.subTest(words, param=param):
                    result, writes, world = self.ask(words, param=param)
                    self.assertEqual(result.status, "confirmed", result.summary)
                    self.assertLessEqual(len(writes), 16)
                    self.assertEqual(world.record, ms.RECORD)
                    self.assertIn("sent again", result.summary)

    def test_look_alikes(self):
        for words in ("", "strips", "refuses", "repeats", "twice", "joined repeats"):
            with self.subTest(words):
                result, writes, world = self.ask(words, param="note")
                self.assertNotEqual(result.status, "confirmed", result.summary)
                self.assertTrue(writes)
                self.assertEqual(world.record, ms.RECORD)

    def test_which_fields(self):
        def names(**fields):
            return [n for _, n in xv.XmlValueValidator.candidates(record("http://a", fields=fields))]
        self.assertEqual(names(title="a", size=3, city="Rome", note="12", role="admin"), ["title", "city"])
        self.assertEqual(names(name="Ann", email="a@b.test", comment="x", password="p"), ["comment"])
        self.assertEqual(xv.XmlValueValidator.candidates(record("http://a", "GET")), [])

    def test_which_answers_have_a_field(self):
        planted = xv.Planted("", "first", {"city": "bbb", "zzz": "ccc"})
        for body, name in (('{"a": [{"city": "bbb"}]}', "city"), ("<a><b:zzz xmlns:b='u'> ccc </b:zzz></a>", "zzz"), ('{"title": "bbb"}', ""),
                           ('{"city": "a bbb"}', ""), ("<html><city>bbb</city></html>", ""), ("<a><city>bbb</city>", ""),
                           ("<!DOCTYPE a><a><city>bbb</city></a>", ""), ("bbb", "")):
            self.assertEqual(planted.taken(body), name, body)

    def test_nothing_is_sent_without_the_writes(self):
        for gate in ({**GATE, "allow_mutating_replay": False}, {**GATE, "mutating_ceiling_by_check": {}},
                     {**GATE, "mutating_ceiling_by_check": {"xml_value": 15}}):
            result, writes, _ = self.ask("joined", gate=gate)
            self.assertEqual((result.status, writes), ("skipped", []))


class StreamEventTests(unittest.TestCase):
    @staticmethod
    def feed(base):
        return (stream(base, "/feed?room=tea"),)

    @staticmethod
    def said(base):
        return say(base), stream(base)

    def test_a_break_that_makes_an_event(self):
        for words in ("raw", "raw-cr", "raw repeats-events"):
            for make, most in ((self.feed, 12 + 17), (self.said, 16)):
                with self.subTest(words, make=make.__name__):
                    result, sent = drive("stream_event", ms.World(words), make)
                    self.assertEqual(result.status, "confirmed", result.summary)
                    self.assertLessEqual(len([s for s in sent if s[0] == "POST" or make == self.feed]), most)

    def test_look_alikes(self):
        for words in ("", "lines", "blanks"):
            for make in (self.feed, self.said):
                with self.subTest(words, make=make.__name__):
                    result, sent = drive("stream_event", ms.World(words), make)
                    self.assertFalse(result.confirmed, result.summary)
                    self.assertIn("negative", result.summary)
                    self.assertTrue(sent)

    def test_a_server_that_needs_no_break_is_not_confirmed(self):
        result, _ = drive("stream_event", ms.World("fields"), self.feed)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("the same text without the breaks", result.summary)

    def test_what_is_not_asked(self):
        for make, more in ((self.said, {"settings": MessageSettings()}), (self.feed, {"settings": MessageSettings()}), (lambda b: self.said(b)[:1], {}),
                           (self.said, {"gate": {**GATE, "allow_mutating_replay": False}}), (lambda b: (stream(b, "/events"),), {})):
            result, sent = drive("stream_event", ms.World("raw"), make, **more)
            self.assertFalse(result.confirmed)
            self.assertEqual(sent, [])

    def test_a_stream_as_a_browser_reads_it(self):
        self.assertEqual(se.events("\ufeffevent: a\rdata: 1\rdata:2\r\r: x\n\nid: 3\n\ndata\r\ndata: 4\r\n\r\ndata: cut"), [("a", "1\n2"), ("message", "\n4")])


class ChanceTests(unittest.TestCase):
    """Servers whose answers do not follow the request: none may be confirmed."""
    SEEDS = 60          # of each way and check

    def worlds(self, leg, dice):
        if leg == "soap_action":
            return [(500, ms.XML, ms.FAULT), *((200, ms.XML, ms.envelope(ms.ANSWERS[n])) for n in ("getAccounts", "listProducts"))]
        if leg == "xml_value":
            old = xv.Planted.make("note", ("title",))
            return [(200, ms.JSON, json.dumps(r)) for r in (ms.RECORD, {**ms.RECORD, **old.own}, {**ms.RECORD, "note": old.text})]
        old = se.Planted.make("\n")
        return [(200, ms.STREAM, f"data: {t}\n\n") for t in ("good morning", old.text, f"{old.first} event: {old.kind} data: {old.data}")]

    def test_nothing_is_confirmed(self):
        asked = dict.fromkeys(MESSAGE_CHECKS, 0)

        servers = {}

        async def one(origin, leg, way, seed, room):
            dice, count, turn = random.Random(f"{leg}{way}{seed}"), 0, 0
            turn = dice.choice((2, 3))
            shares = [dice.random() + 0.1 for _ in range(3)]

            def choose():
                nonlocal count
                count += 1
                return count % turn if way == "turns" else dice.choices(range(3), shares)[0]
            answers = self.worlds(leg, dice)
            if way == "noise":
                answers = [(status, headers, text.replace("</s:Body>", f"</s:Body><!-- {dice.random()} -->")) for status, headers, text in answers]
            name = f"{leg}-{way}-{seed}"
            servers[name] = ms.Unsteady(answers, choose)
            make = {"soap_action": SoapActionTests.two, "xml_value": lambda b: (record(b),), "stream_event": StreamEventTests.feed}[leg]
            exchange, *others = make(f"{origin}/{name}")
            async with room:
                result = await judge(leg, origin, exchange, *others)
            asked[leg] += count
            return result.confirmed

        async def everything(origin):
            room = asyncio.Semaphore(12)
            cases = [(leg, way, seed) for leg in MESSAGE_CHECKS for way in ("chance", "turns", "noise") for seed in range(self.SEEDS)]
            return [case for case, wrong in zip(cases, await asyncio.gather(*(one(origin, *case, room) for case in cases))) if wrong]
        rng = random.Random(20261230)       # the order of the proofs, so that this test says the same every time
        with patch("harness.validators.random_order.secrets", SimpleNamespace(SystemRandom=lambda: rng)), LoopbackApp(
                lambda method, path, *rest: servers[path.split("/")[1]](method, path, *rest)) as app:
            self.assertEqual(asyncio.run(everything(app.base)), [])
        self.assertTrue(all(n >= 3 * self.SEEDS for n in asked.values()), asked)

    def test_a_flaw_that_shows_half_of_the_time_is_rarely_confirmed(self):
        dice = random.Random(5)
        flawed, sound = ms.World("raw"), ms.World()

        def world(*request):
            return (flawed if dice.random() < 0.5 else sound)(*request)

        async def many():
            with LoopbackApp(world) as app:
                return [(await judge("stream_event", app.base, *StreamEventTests.feed(app.base))).confirmed for _ in range(40)]
        self.assertLessEqual(sum(asyncio.run(many())), 1)


class SwitchTests(unittest.TestCase):
    def test_all_are_off_and_each_has_its_switch(self):
        shipped = ValidatorFactory(None)
        self.assertEqual([leg for leg in MESSAGE_CHECKS if shipped.enabled(leg)], [])
        for leg, switch in MESSAGE_CHECKS.items():
            one = ValidatorFactory({"validators": {"message_checks": {switch: True, "max_inputs": 3}}})
            self.assertEqual([x for x in SPECS if x in MESSAGE_CHECKS and one.enabled(x)], [leg])

    def test_the_writes_they_need(self):
        self.assertEqual((guardrails.CEILING_LEGS["soap_action"], guardrails.CEILING_LEGS["xml_value"], se.LEAST), ((sa.LEAST, True), (xv.LEAST, True), 16))
        self.assertTrue(all(n <= 20 for n in (sa.LEAST, xv.LEAST, se.LEAST)))


if __name__ == "__main__":
    unittest.main()
