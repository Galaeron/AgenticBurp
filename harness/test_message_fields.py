"""SOAP bodies as inputs and streams of events, both behind switches of validators.messages (P25)."""
import asyncio
import html
import re
import sqlite3
import unittest
from unittest.mock import patch

from harness import message_settings
from harness.event_streams import whole_events
from harness.message_settings import MessageSettings
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext, TypedRequest
from harness.test_cross_identity_unsent_rvf import _CallerBase, _finding
from harness.test_default_history_caller import _config, _RecordingModel
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.stream_server import StreamServer
from harness import soap_body
from harness.validators import request_inputs
from harness.validators.cross_identity_validator import CrossIdentityValidator
from harness.validators.inband_injection_validator import InbandInjectionValidator

setUpModule, tearDownModule = module_temp_store()
SOAP = MessageSettings(soap=True)
STREAMS = MessageSettings(event_streams=True, connection_seconds=1.0)

MESSAGE = """<?xml version="1.0" encoding="utf-8"?>
<!-- kept --><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:d='urn:demo'>
  <s:Header><d:Token>t0ken</d:Token></s:Header>
  <s:Body><d:find lang="en"><d:name>anna</d:name><d:city xsi:nil="false" xmlns:xsi="urn:x"><![CDATA[Rome & more]]></d:city><d:empty/>
    <d:item><d:id>1</d:id></d:item><d:item><d:id>2</d:id></d:item><d:to><d:street>a</d:street></d:to><d:from><d:street>b</d:street></d:from>
  </d:find></s:Body>
</s:Envelope>"""


def capture(body=MESSAGE, url="http://127.0.0.1/", answer=""):
    return HttpExchange(url=url, method="POST", request_headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"find"'},
                        request_body=body, response_status=200, response_body=answer)


class SoapBodyTests(unittest.TestCase):
    def test_fields_are_inputs_and_only_the_one_text_changes(self):
        with message_settings.bound(SOAP):
            names = request_inputs.body_inputs(capture())
            self.assertEqual(names, ["name", "city", "id", "/find/to/street", "/find/from/street"])
            self.assertEqual([request_inputs.body_value(capture(), n) for n in names], ["anna", "Rome & more", "1", "a", "b"])
            self.assertEqual(request_inputs.untested_inputs(capture()), ["attributes of the SOAP body", "the values of the SOAP header"])
            changed = request_inputs.mutate_body(capture(), "name", "</d:name><x>' & \u20ac")
            self.assertEqual(changed, MESSAGE.replace(">anna<", ">&lt;/d:name&gt;&lt;x&gt;' &amp; \u20ac<"))
            self.assertEqual(request_inputs.mutate_body(capture(), "/find/from/street", 7), MESSAGE.replace(">b<", ">7<"))
            self.assertEqual(request_inputs.mutate_body(capture(), "city", "x"), MESSAGE.replace("<![CDATA[Rome & more]]>", "x"))
            for name, value in (("nothing", "x"), ("name", "\0"), ("name", {"$ne": 1})):
                self.assertIsNone(request_inputs.mutate_body(capture(), name, value))

    def test_what_is_no_readable_soap(self):
        with message_settings.bound(SOAP):
            for body in (MESSAGE.replace("<!-- kept -->", "<!DOCTYPE a [<!ENTITY b 'c'>]>"), MESSAGE[:-20], MESSAGE.replace("s:Envelope", "s:Other")
                         + "<!-- Envelope -->"):
                self.assertEqual(request_inputs.body_inputs(capture(body)), [])
                self.assertEqual(request_inputs.untested_inputs(capture(body)), ["the SOAP body (unreadable)"])
                self.assertIsNone(request_inputs.mutate_body(capture(body), "name", "x"))
            self.assertEqual(request_inputs.untested_inputs(capture("<a><b>1</b></a>")), ["the values of the XML body"])

    def test_off_is_as_before(self):
        self.assertEqual(message_settings.MessageSettings(), message_settings.current())
        self.assertEqual(request_inputs.body_inputs(capture()), [])
        self.assertEqual(request_inputs.untested_inputs(capture()), ["the values of the XML body"])
        self.assertIsNone(request_inputs.mutate_body(capture(), "name", "x"))


class SoapCheckTests(unittest.TestCase):
    """An existing check, unchanged, over the fields of a SOAP message."""

    def ask(self, safe, settings=SOAP, writes=True):
        def handler(_method, _path, _headers, body):
            db = sqlite3.connect(":memory:")
            db.execute("create table p(name text, city text)")
            db.execute("insert into p values('anna', 'Rome')")
            name = soap_body.value(body, "name") or ""
            try:
                rows = db.execute("select city from p where name=?", (name,)) if safe else db.execute(f"select city from p where name='{name}'")
                answer = "".join(f"<row>{html.escape(str(r[0]))}</row>" for r in rows)
            except sqlite3.Error as error:
                answer = f"<fault>sqlite3.OperationalError: {html.escape(str(error))}</fault>"
            finally:
                db.close()
            return 200, {"Content-Type": "text/xml"}, f"<e><b>{answer}</b></e>"

        async def go(url):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=500, gate_config={
                    "active_enabled": True, "allow_mutating_replay": writes, "mutating_ceiling_by_check": {"inband_injection": 60}}) as run:
                check = InbandInjectionValidator(allowed_hosts=["127.0.0.1"], run_context=run)
                return await check.validate(Finding(
                    vulnerability_class="SQL Injection", confidence=0.5, severity="medium", summary="s", evidence="", suggested_test="",
                    basis="derived", finding_id="f-soap", parameter_name="name", parameter_location="body"),
                    capture(MESSAGE, url, "<e><b><row>Rome</row></b></e>"))
        with message_settings.bound(settings), LoopbackApp(handler) as app:
            result = asyncio.run(go(app.base + "/service"))
        return result, app.sent

    def test_an_injectable_field_is_confirmed_and_a_bound_one_is_not(self):
        result, sent = self.ask(safe=False)
        self.assertTrue(result.confirmed, result)
        self.assertTrue(all(re.sub(r"(?s)<d:name>.*?</d:name>", "", b) == MESSAGE.replace("<d:name>anna</d:name>", "") for _, _, b in sent))
        result, sent = self.ask(safe=True)
        self.assertFalse(result.confirmed)
        self.assertTrue(sent)

    def test_nothing_is_sent_with_the_switch_or_the_writes_off(self):
        for off in ({"settings": MessageSettings()}, {"writes": False}):
            result, sent = self.ask(safe=False, **off)
            self.assertFalse(result.confirmed)
            self.assertEqual(sent, [])


class StreamTests(_CallerBase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.addCleanup(message_settings.set_default, MessageSettings())

    def get(self, server, path, settings=STREAMS, timeout=10.0, **run_options):
        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True}, timeout=timeout, **run_options) as run:
                return await run.target_transport().execute(TypedRequest("GET", server.base + path), capability="idor_read")
        with message_settings.bound(settings):
            return asyncio.run(go())

    def test_a_stream_is_read_for_a_while_and_closed(self):
        with StreamServer(open_to=("",)) as server:
            out = self.get(server, "/orders/1/events")
            self.assertEqual((out.outcome, out.status), ("ok", 200))
            self.assertIn('data: {"id": 1', out.body)
            self.assertTrue(server.closed.wait(30))
            self.assertEqual(self.get(server, "/short").body, "data: 0\n\ndata: 1\n\ndata: 2\n\n")
            self.assertNotIn("cut", self.get(server, "/halves").body)
            flood = self.get(server, "/flood", MessageSettings(event_streams=True, connection_seconds=30, max_stream_bytes=2000))
            self.assertTrue(1900 < len(flood.body) <= 2000 and flood.body.endswith("\n\n"))
            self.assertEqual(self.get(server, "/page").body, "a page")
            self.assertEqual(self.get(server, "/short", max_requests=0).outcome, "budget_exhausted")
        self.assertEqual(whole_events(b"data: a"), b"")

    def test_off_a_stream_is_no_answer(self):
        with StreamServer(open_to=("",)) as server, patch("harness.event_streams.request", side_effect=AssertionError):
            self.assertEqual(self.get(server, "/short", MessageSettings()).body, "data: 0\n\ndata: 1\n\ndata: 2\n\n")

    def other_account(self, on, open_to):
        """The production caller: another account asks for the owner's stream."""
        cfg = _config()
        cfg["validators"]["messages"].update(event_streams=on, connection_seconds=1.0)
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        orch = Orchestrator(cfg)
        orch.ollama = _RecordingModel()
        self.assertEqual(message_settings.current().event_streams, on)
        orch.validator_registry.active_enabled = True
        orch.validator_registry.validators = {"cross_identity": CrossIdentityValidator(allowed_hosts=["127.0.0.1"])}
        with StreamServer(open_to) as server:
            url = server.base + "/orders/1/events"
            stream = HttpExchange(url=url, method="GET", request_headers={"Authorization": "Bearer owner"}, response_status=200,
                                  response_headers={"Content-Type": "text/event-stream"},
                                  response_body='event: order\ndata: {"id": 1, "total": 10, "owner": "owner"}\n\n')

            async def go():
                async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50, gate_config={"active_enabled": True}) as run:
                    for name in ("anonymous", "other"):
                        run.sessions.register(name, name, {"Authorization": "Bearer other"} if name == "other" else {},
                                              allowed_origins=[server.base], role="user")
                    return await orch._validate_findings(
                        stream, [AgentReport(agent="auth", model="fake", findings=[_finding("broken_access_control")])], run_context=run)
            reports, _ = asyncio.run(go())
            self.assertIn(("/orders/1/events", "Bearer other"), server.sent)
        return [(r.status, r.control_outcome, r.summary) for r in reports]

    def test_a_stream_of_another_account(self):
        for open_to, outcome, words in ((("Bearer owner", "Bearer other"), "inconclusive", "ownership of the object was not declared"),
                                        (("Bearer owner",), "control_held", "Access correctly restricted")):
            [(_status, control, summary)] = self.other_account(True, open_to)
            self.assertEqual(control, outcome)
            self.assertIn(words, summary)


if __name__ == "__main__":
    unittest.main()
