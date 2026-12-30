"""gRPC-web in its text form: texts as inputs, answers as text (validators.messages.grpc_web, P25)."""
import asyncio
import base64
import sqlite3
import time
import unittest
from urllib.parse import quote

import httpx

from harness import grpc_web, message_settings
from harness.message_settings import MessageSettings
from harness.models import Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext, TypedRequest
from harness.run_context_requests import bind_case
from harness.test_default_history_caller import _config
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness import grpc_web_body
from harness.validators import request_inputs
from harness.validators.inband_injection_validator import InbandInjectionValidator

setUpModule, tearDownModule = module_temp_store()
ON = MessageSettings(grpc_web=True)
TYPE = "application/grpc-web-text"


def part(number, content):
    """A field of variable length, written here once more and not with the code under test."""
    data = content.encode() if isinstance(content, str) else content
    size = len(data)
    return bytes([number << 3 | 2]) + (bytes([size]) if size < 128 else bytes([size & 127 | 128, size >> 7])) + data


def body(message, flag=0):
    return base64.b64encode(bytes([flag]) + len(message).to_bytes(4, "big") + message).decode()


def trailers(status, message=""):
    return body(f"grpc-status: {status}\r\ngrpc-message: {quote(message)}\r\n".encode(), 0x80)


UUID = "550e8400-e29b-41d4-a716-446655440000"
# 1: anna, 2: 7 written with a byte too many, 3: {1: a uuid, 2: {5: street}}, 4: bytes, 1 again, 6: "00" (a text or a message), 7: a fixed number
MESSAGE = (part(1, "anna") + b"\x10\x87\x00" + part(3, part(1, UUID) + part(2, part(5, "Elm Road 5"))) + part(4, b"\xff\xfe\x01") + part(1, "bert")
           + part(6, "00") + b"\x3d\x01\x02\x03\x04")


def capture(text=None, url="http://127.0.0.1/", answer="", kind=TYPE):
    return HttpExchange(url=url, method="POST", request_headers={"Content-Type": kind, "X-Grpc-Web": "1"}, request_body=text or body(MESSAGE),
                        response_status=200, response_headers={"content-type": TYPE}, response_body=answer)


class BodyTests(unittest.TestCase):
    def setUp(self):
        on = message_settings.bound(ON)
        on.__enter__()
        self.addCleanup(on.__exit__, None, None, None)

    def test_texts_are_inputs_and_nothing_uncertain_is(self):
        names = request_inputs.body_inputs(capture())
        self.assertEqual(names, ["field_1", "/field_3/field_1", "/field_3/field_2/field_5"])
        self.assertEqual([request_inputs.body_value(capture(), n) for n in names], ["anna", UUID, "Elm Road 5"])
        self.assertEqual(request_inputs.untested_inputs(capture()), [
            "fields of the gRPC message that may be a text or a message", "the bytes and empty fields of the gRPC message",
            "the numbers of the gRPC message"])

    def test_only_the_text_and_the_lengths_around_it_change(self):
        long = "x'\n\u20ac" * 60
        for name, old, new in (("field_1", part(1, "anna"), part(1, long)), ("field_1", part(1, "anna"), part(1, "")),
                               ("/field_3/field_2/field_5", part(3, part(1, UUID) + part(2, part(5, "Elm Road 5"))),
                                part(3, part(1, UUID) + part(2, part(5, long))))):
            text = long if long.encode() in new else ""
            self.assertEqual(request_inputs.mutate_body(capture(), name, text), body(MESSAGE.replace(old, new, 1)))
        self.assertEqual(request_inputs.mutate_body(capture(), "field_1", "anna"), body(MESSAGE))
        for name, value in (("field_2", "x"), ("field_4", "x"), ("field_6", "x"), ("field_1", {"$ne": 1}), ("field_1", None), ("field_1", "\ud800")):
            self.assertIsNone(request_inputs.mutate_body(capture(), name, value), name)

    def test_what_a_field_is(self):
        for raw, kind in (("anna", "text"), ("\u4f60\u597d", "text"), ("a\nb\tc", "text"), (UUID, "text"), ("", "bytes"), (b"\xff", "bytes"),
                          ("a\x00b", "bytes"), ("00", "either"), ("123456789", "either"), (part(1, UUID), "message"), (part(1, "x" * 9), "message"),
                          (b"\x08\x01", "message"), (b"\x12\x00", "message")):
            self.assertEqual(grpc_web.kind_of(raw.encode() if isinstance(raw, str) else raw), kind, raw)

    def test_what_is_no_readable_message(self):
        for text in ("%%%", body(MESSAGE)[:-8], body(MESSAGE, 1), body(MESSAGE) + body(MESSAGE), body(b"\x0b\x0c"), body(b"\x0a\x7f"), trailers(0)):
            self.assertEqual(request_inputs.body_inputs(capture(text)), [])
            self.assertEqual(request_inputs.untested_inputs(capture(text)), ["the gRPC-web body (unreadable)"])
            self.assertIsNone(request_inputs.mutate_body(capture(text), "field_1", "x"))
        for kind in ("application/grpc-web+proto", "application/grpc-web-text+thrift"):
            self.assertEqual(request_inputs.untested_inputs(capture(kind=kind)), [f"the {kind} body"])
        self.assertEqual(request_inputs.body_inputs(capture(kind=TYPE + "+proto; charset=utf-8"))[0], "field_1")

    def test_a_long_or_deep_message_is_read_in_time(self):
        deep = part(1, "anna")
        for _ in range(40):
            deep = part(1, deep)
        started = time.monotonic()
        self.assertEqual(grpc_web_body.inputs(body(deep)), ([], ["messages past the depth limit"]))
        for raw in (b"\x08\x01" * 370_000, b"\x0a\x02\x08\x01" * 180_000):
            self.assertTrue(list(grpc_web.lines(raw)))
        self.assertTrue(grpc_web.frames("AAAAAAA=" * 100_000))
        self.assertRaises(grpc_web.Unreadable, grpc_web.frames, "A" * 1_000_004)
        self.assertLess(time.monotonic() - started, 30)


class AnswerTests(unittest.TestCase):
    def answer(self, text, settings=ON, status=200, kind=TYPE, **headers):
        with message_settings.bound(settings):
            return grpc_web.readable(httpx.Response(status, text=text, headers={"content-type": kind, **headers}, request=httpx.Request("POST", "http://a/")))

    def test_messages_and_trailers_as_text(self):
        got = self.answer(body(part(1, "Rome") + b"\x10\x07" + part(3, part(2, "x\ty"))) + body(part(1, "Oslo") + part(4, b"\xff")) + trailers(0), kind=TYPE + "+proto")
        self.assertEqual(got.text, "field_1: Rome\nfield_2: 7\nfield_3/field_2: x\ty\nfield_1: Oslo\nfield_4: 1 bytes ff\ngrpc-status: 0\ngrpc-message: \n")
        self.assertEqual((got.status_code, got.headers["content-type"]), (200, "text/plain; charset=utf-8"))

    def test_an_error_has_the_status_that_stands_for_it(self):
        for code, status in ((0, 200), (7, 403), (16, 401), (5, 404), (2, 500), (14, 503), (99, 500)):
            self.assertEqual(self.answer(trailers(code, "near \"'\": 5%")).status_code, status)
        self.assertIn("near \"'\": 5%", self.answer(trailers(2, "near \"'\": 5%")).text)
        self.assertEqual(self.answer("", **{"grpc-status": "7", "grpc-message": "not%20yours"}).text, "grpc-status: 7\ngrpc-message: not yours\n")

    def test_what_is_left_as_it_came(self):
        whole = body(part(1, "Rome")) + trailers(0)
        for text, more in ((body(part(1, "Rome")), {}), (whole[:-6], {}), ("<p>no</p>", {}), (body(b"x", 1) + trailers(0), {}), (whole, {"status": 502}),
                           (whole, {"kind": "text/plain"}), (whole, {"settings": MessageSettings()})):
            got = self.answer(text, **more)
            self.assertEqual((got.text, got.status_code), (text, more.get("status", 200)))


class CheckTests(unittest.TestCase):
    """An existing check, unchanged, over the fields of a message."""

    def ask(self, safe, settings=ON, writes=True):
        changed = []

        def handler(_method, _path, _headers, text):
            raw = base64.b64decode(text)
            size = int.from_bytes(raw[1:5], "big")
            name = raw[7:7 + raw[6]].decode()
            if (len(raw), raw[5]) != (size + 5, 10) or name != "anna" and raw[7 + raw[6]:] != MESSAGE[6:]:
                changed.append(raw)         # more than the one text and the lengths
            db = sqlite3.connect(":memory:")
            db.execute("create table p(name text, city text)")
            db.execute("insert into p values('anna', 'Rome')")
            try:
                rows = db.execute("select city from p where name=?", (name,)) if safe else db.execute(f"select city from p where name='{name}'")
                answer = body(b"".join(part(1, str(r[0])) for r in rows)) + trailers(0)
            except sqlite3.Error as error:
                answer = trailers(2, f"sqlite3.OperationalError: {error}")
            finally:
                db.close()
            return 200, {"Content-Type": TYPE}, answer

        async def go(url):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=500, gate_config={
                    "active_enabled": True, "allow_mutating_replay": writes, "max_mutating_requests_per_finding": 20}) as run:
                check = bind_case(InbandInjectionValidator(allowed_hosts=["127.0.0.1"], run_context=run), "f-grpc")
                return await check.validate(Finding(
                    vulnerability_class="SQL Injection", confidence=0.5, severity="medium", summary="s", evidence="", suggested_test="",
                    basis="derived", finding_id="f-grpc", parameter_name="field_1", parameter_location="body"),
                    capture(None, url, body(part(1, "Rome")) + trailers(0)))
        with message_settings.bound(settings), LoopbackApp(handler) as app:
            result = asyncio.run(go(app.base + "/shop.Cities/Find"))
        self.assertEqual(changed, [])
        return result, app.sent

    def test_an_injectable_field_is_confirmed_and_a_bound_one_is_not(self):
        result, sent = self.ask(safe=False)
        self.assertTrue(result.confirmed, result)
        self.assertLessEqual(len(sent), 20)
        result, sent = self.ask(safe=True)
        self.assertFalse(result.confirmed, result)
        self.assertTrue(sent)

    def test_nothing_is_sent_with_the_switch_or_the_writes_off(self):
        for off in ({"settings": MessageSettings()}, {"writes": False}):
            result, sent = self.ask(safe=False, **off)
            self.assertFalse(result.confirmed)
            self.assertEqual(sent, [])

    def test_the_switch_comes_from_the_configuration(self):
        self.addCleanup(message_settings.set_default, MessageSettings())
        for on in (False, True):
            cfg = _config()
            cfg["validators"]["messages"]["grpc_web"] = on
            Orchestrator(cfg)
            self.assertIs(message_settings.current().grpc_web, on)

    def test_a_captured_answer_is_read_for_every_check(self):
        class Check:
            def __init__(self, run):
                self.run_context = run

            async def validate(self, _finding, exchange):
                return exchange

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True}) as run:
                return await bind_case(Check(run), "c").validate(None, capture(answer=body(part(1, "Rome")) + trailers(0)))
        with message_settings.bound(ON):
            self.assertEqual(asyncio.run(go()).response_body, "field_1: Rome\ngrpc-status: 0\ngrpc-message: \n")
        self.assertEqual(asyncio.run(go()), capture(answer=body(part(1, "Rome")) + trailers(0)))

    def test_the_rules_of_the_sender_read_the_message(self):
        asked = []

        async def go(url, texts):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True, "allow_mutating_replay": True,
                                         "max_mutating_requests_per_finding": 20}, config={"engagement_terms": {"password_accounts": [
                                             {"login": url, "account": "chief"}]}}) as run:
                return [(await run.target_transport().execute(TypedRequest("POST", url, {"Content-Type": TYPE}, body(text)), capability="ssti")).outcome
                        for text in texts]
        texts = [part(1, "http://169.254.169.254/latest/meta-data/iam/"), part(3, part(2, "169.254.169.254")), part(1, "a\x00http://169.254.169.254/latest/"),
                 part(1, "[REDACTED-TOKEN]"), part(1, "chief") + part(2, "guess")]
        with message_settings.bound(ON), LoopbackApp(lambda *a: asked.append(a) or (200, {"Content-Type": TYPE}, trailers(0))) as app:
            self.assertEqual(asyncio.run(go(app.base + "/login", texts)), ["blocked"] * 5)
            self.assertEqual(asked, [])
            self.assertEqual(asyncio.run(go(app.base + "/login", [MESSAGE, part(1, "anna") + part(2, "guess")])), ["ok"] * 2)

    def test_the_transport_gives_the_text(self):
        async def go(url):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True, "allow_mutating_replay": True}) as run:
                return await run.target_transport().execute(TypedRequest("POST", url, body=body(MESSAGE)), capability="idor_read")
        with message_settings.bound(ON), LoopbackApp(lambda *_: (200, {"Content-Type": TYPE}, trailers(7, "not yours"))) as app:
            out = asyncio.run(go(app.base + "/x"))
        self.assertEqual((out.outcome, out.status, out.body), ("ok", 403, "grpc-status: 7\ngrpc-message: not yours\n"))


if __name__ == "__main__":
    unittest.main()
