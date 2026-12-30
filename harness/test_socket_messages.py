"""Captured WebSocket messages sent again on connections of our own (validators.messages.websocket, P25)."""
import asyncio
import json
import unittest
from unittest.mock import patch

from harness import admitted_socket, message_settings, session_import, socket_client, socket_messages
from harness.message_settings import MessageSettings
from harness.models import AgentReport, Finding
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext, TypedRequest
from harness.test_cross_identity_unsent_rvf import _CallerBase, _finding
from harness.test_default_history_caller import _config, _RecordingModel
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.socket_server import SocketServer
from harness.validators.cross_identity_validator import CrossIdentityValidator
from harness.validators.inband_injection_validator import InbandInjectionValidator
from harness.validators.security_headers_validator import audit_security_headers

setUpModule, tearDownModule = module_temp_store()
ON = MessageSettings(websocket=True, read_messages=frozenset({"getOrder"}), connection_seconds=5.0)
OWNER = [("Cookie", "sid=owner-session")]


def recording(url, messages, headers=()):
    rows = [{"type": d, "time": 1, "opcode": 1, "data": m if isinstance(m, str) else json.dumps(m)} for d, m in messages]
    return json.dumps({"log": {"entries": [{
        "startedDateTime": "2026-12-01T10:00:00Z", "_webSocketMessages": rows, "response": {"status": 101, "headers": [], "content": {}},
        "request": {"url": url, "method": "GET", "headers": [{"name": k, "value": v} for k, v in headers]}}]}}).encode()


def imported(base, path, messages, headers=(), on=True):
    out = session_import.import_recordings([recording(base.replace("http", "ws", 1) + path, messages, headers)], target=base,
                                           allowed_hosts=["127.0.0.1"], sockets=on)
    exchanges = [capture.exchange for capture in out.captures]
    socket_messages.learn(exchanges)
    return exchanges


class RecordingTests(unittest.TestCase):
    BASE = "http://127.0.0.1:9"

    def test_a_message_is_not_judged_by_the_headers_it_cannot_have(self):
        with message_settings.bound(ON):
            [message] = imported(self.BASE, "/live", [("send", {"type": "getOrder", "id": 7}), ("receive", {"type": "order"})], OWNER)
        self.assertEqual(audit_security_headers(message)["verdict"], "skip")
        self.assertEqual(audit_security_headers(message.model_copy(update={"url": self.BASE + "/page"}))["verdict"], "fail")

    def read(self, *args, **kw):
        with message_settings.bound(ON):
            return imported(self.BASE, *args, **kw)

    def test_a_message_is_a_request_and_off_there_is_none(self):
        said = [("receive", {"type": "welcome"}), ("send", {"type": "getOrder", "id": 7}), ("receive", {"type": "order", "id": 7}),
                ("send", {"type": "put", "at": {"n": 1}}), ("send", "no json")]
        read, write = self.read("/live?room=1", said, OWNER)
        self.assertEqual((read.method, read.url.partition("?")[2], read.response_body), ("GET", "id=7", '{"type": "order", "id": 7}'))
        self.assertTrue(read.url.startswith(self.BASE + "/live/~socket-message~/getOrder-"))
        self.assertEqual((write.method, write.request_body, write.response_status), ("POST", '{"type": "put", "at": {"n": 1}}', None))
        self.assertEqual(self.read("/live", said, OWNER, on=False), [])

    def test_graphql_and_socket_io(self):
        ask = {"id": "1", "type": "subscribe", "payload": {"query": "query City($name: String!) { city(name: $name) }", "variables": {"name": "a"}}}
        change = {"id": "2", "type": "subscribe", "payload": {"query": "mutation Put { put }"}}
        head = [("Sec-WebSocket-Protocol", "graphql-transport-ws")]
        read, write = self.read("/graphql", [("send", {"type": "connection_init", "payload": {"authToken": "tok-1"}}), ("send", ask), ("send", change)], head)
        self.assertEqual((read.method, read.url.partition("?")[2], write.method), ("GET", "name=a", "POST"))
        self.assertNotIn("tok-1", json.dumps([read.model_dump(), write.model_dump()]))
        [event] = self.read("/socket.io/?EIO=4&transport=websocket&sid=old", [("send", "2probe"), ("send", '42/shop,7["find",{"name":"a"}]'),
                                                                              ("receive", "2"), ("receive", '43/shop,7[{"ok":1}]')])
        self.assertEqual((event.method, event.request_body, event.response_body), ("POST", '{"name": "a"}', '[{"ok":1}]'))
        self.assertNotIn("old", json.dumps(event.model_dump()))

    def test_only_what_is_certain_reads(self):
        def reads(query, **more):
            return socket_messages.only_reads("graphql", {"id": "1", "type": "subscribe", "payload": {"query": query, **more}})
        self.assertTrue(reads("{ a }") and reads("subscription { a }"))
        self.assertFalse(reads("mutation { a }") or reads("query A { a } mutation B { b }") or reads("") or reads("{ a }", documentId="x"))
        self.assertFalse(reads("{ a }", extensions={"persistedQuery": {}}) or socket_messages.only_reads("json", {"type": "getOrder"}))

    def test_a_field_keeps_its_type_only_while_it_can(self):
        [read] = self.read("/live", [("send", {"type": "getOrder", "id": 7, "of": {"a": ["x"]}})])
        spoken = socket_messages.conversation(read.url, None)
        for text, value in (("8", 8), ("08", "08"), ("7 or 1", "7 or 1")):
            message = json.loads(socket_messages.text_of(spoken, read.url.replace("id=7", "id=" + text.replace(" ", "+")), None))
            self.assertEqual(message, {"type": "getOrder", "id": value, "of": {"a": ["x"]}})
        self.assertIsNone(socket_messages.text_of(spoken, read.url.partition("?")[0] + "?%2Fno%2Fsuch=1", None))


class SendingTests(_CallerBase, unittest.TestCase):
    def run_with(self, server, work, settings=ON, max_requests=300, writes=True, session="owner-session"):
        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=max_requests, timeout=30.0, gate_config={
                    "active_enabled": True, "allow_mutating_replay": writes, "mutating_ceiling_by_check": {"inband_injection": 60}}) as run:
                ref = run.sessions.register("a", "a", {"Cookie": f"sid={session}"}, allowed_origins=[server.base], role="user")
                return await work(run, getattr(ref, "session_id", ref))
        with message_settings.bound(settings):
            return asyncio.run(go())

    def say(self, server, message, path="/live", **options):
        with message_settings.bound(ON):
            [exchange] = imported(server.base, path, [("send", message)])

        async def work(run, ref):
            return await run.target_transport().execute(TypedRequest(exchange.method, exchange.url, body=exchange.request_body or None),
                                                        capability="inband_injection", session_ref=ref)
        return self.run_with(server, work, **options)

    def test_answers(self):
        with SocketServer() as server:
            out = self.say(server, {"type": "getOrder", "id": 7})
            self.assertEqual((out.outcome, out.status, json.loads(out.body)["total"]), ("ok", 200, 1299))
            self.assertEqual(self.say(server, {"type": "close"}).status, 401)
            brief = MessageSettings(websocket=True, connection_seconds=1.0, max_stream_bytes=5000)
            self.assertEqual(self.say(server, {"type": "x"}, "/silent", settings=brief).status, 204)
            self.assertLess(len(self.say(server, {"type": "flood"}, settings=brief).body), 6000)
            server.logins.pop("owner-session")       # signed out: the server knows the cookie no more
            out = self.say(server, {"type": "getOrder", "id": 7})
            self.assertEqual((out.status, out.body), (401, "sign in first"))

    def test_each_message_passes_the_policy(self):
        with SocketServer() as server:
            order = {"type": "getOrder", "id": 7}
            cases = (({}, {"max_requests": 1}, "budget_exhausted"), ({}, {"settings": MessageSettings(websocket=True, max_messages=0)}, "blocked"),
                     ({}, {"settings": MessageSettings()}, "blocked"), ({"url": "http://169.254.169.254/latest/meta-data/iam/"}, {}, "blocked"),
                     ({"note": "x'; DROP TABLE users; --"}, {}, "blocked"), ({"type": "put"}, {"writes": False}, "blocked"))
            for change, options, outcome in cases:
                with self.subTest(change=change, options=options):
                    self.assertEqual(self.say(server, {**order, **change}, **options).outcome, outcome)
            self.assertEqual((server.opened, server.heard), ([], []))
            self.assertEqual(self.say(server, order, writes=False).status, 200)

    def test_no_other_sender_takes_the_address(self):
        with SocketServer() as server:
            url = server.base + "/live" + socket_messages.MARK + "x-1"

            async def work(run, ref):
                with self.assertRaises(admitted_socket.SocketRefused):
                    admitted_socket.open_socket(run, url, capability="t", timeout=5)
                burst = await run.target_transport().execute_burst([TypedRequest("GET", url)] * 2, capability="t")
                return [o.outcome for o in burst] + [(await run.target_transport().execute(TypedRequest("GET", url), capability="t")).outcome]
            self.assertEqual(self.run_with(server, work), ["blocked"] * 3)
            self.assertEqual(server.opened, [])

    def test_a_token_of_the_recording_is_replaced_or_nothing_is_sent(self):
        with message_settings.bound(ON):
            text = json.dumps({"type": "getOrder", "token": "[REDACTED-SECRET]"})
            self.assertIn('"mine"', socket_messages.with_own_credentials(text, {"Authorization": "Bearer mine"}))
        with SocketServer() as server:
            out = self.say(server, {"type": "getOrder", "id": 7, "token": "the-owner's"})
            self.assertEqual(out.outcome, "blocked")
            self.assertIn("withheld", out.error)
            self.assertEqual(server.heard, [])

    def test_an_injectable_field_is_confirmed_and_its_look_alikes_are_not(self):
        with SocketServer() as server, patch.object(socket_client, "QUIET_SECONDS", 0.05):     # one answer each, no greeting
            for kind, confirmed in (("find", True), ("safe", False), ("echo", False)):
                [exchange] = imported(server.base, "/plain", [("send", {"type": kind, "name": "anna"}), ("receive", {"type": "found", "cities": ["Rome"]})], OWNER)

                async def work(run, _ref, exchange=exchange):
                    return await InbandInjectionValidator(allowed_hosts=["127.0.0.1"], run_context=run).validate(Finding(
                        vulnerability_class="SQL Injection", confidence=0.5, severity="medium", summary="s", evidence="", suggested_test="",
                        basis="derived", finding_id="f-socket", parameter_name="name", parameter_location="body"), exchange)
                self.assertEqual(self.run_with(server, work).confirmed, confirmed, kind)
                self.assertIn(kind, {json.loads(t)["type"] for _, t in server.heard})

    def other_account(self, server):
        """The production caller: another account asks for the owner's order."""
        cfg = _config()
        cfg["validators"]["messages"].update(websocket=True, read_messages=["getOrder"], connection_seconds=5.0)
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        orch = Orchestrator(cfg)
        self.addCleanup(message_settings.set_default, MessageSettings())
        orch.ollama = _RecordingModel()
        orch.validator_registry.active_enabled = True
        orch.validator_registry.validators = {"cross_identity": CrossIdentityValidator(allowed_hosts=["127.0.0.1"])}
        [exchange] = imported(server.base, "/live", [("send", {"type": "getOrder", "id": 1}), ("receive", {
            "type": "order", "id": 1, "owner": "owner", "total": 1299, "street": "Elm Road 5"})], OWNER)

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=80, timeout=30.0, gate_config={"active_enabled": True}) as run:
                for name in ("anonymous", "other"):
                    run.sessions.register(name, name, {"Cookie": "sid=other-session"} if name == "other" else {}, allowed_origins=[server.base], role="user")
                return await orch._validate_findings(exchange, [AgentReport(agent="auth", model="fake", findings=[
                    _finding("broken_access_control")])], run_context=run)
        [report] = asyncio.run(go())[0]
        self.assertIn("other", {account for account, _ in server.heard})
        return report

    def test_the_same_message_as_another_account(self):
        for owner_only, words in ((False, "ownership of the object was not declared"), (True, "")):
            with SocketServer(owner_only) as server:
                report = self.other_account(server)
                self.assertNotEqual(report.status, "confirmed")
                self.assertIn(words, report.summary)
                self.assertEqual("ownership" in report.summary, not owner_only, report.summary)


if __name__ == "__main__":
    unittest.main()
