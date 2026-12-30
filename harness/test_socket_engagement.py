"""validators.messages.websocket through a whole engagement: captured messages as seeds, the coverage drive, the checks. Also
servers that answer by chance, by turns, with noise or always an error: nothing may be confirmed on them."""
import asyncio
import contextvars
import json
import random
import unittest
from unittest.mock import AsyncMock, patch

from harness import message_settings, second_order, socket_client, test_param_dispatch_caller as caller
from harness.message_settings import MessageSettings
from harness.models import Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.test_socket_messages import ON, OWNER, imported
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.socket_server import SocketServer
from harness.validators.command_injection_validator import CommandInjectionValidator
from harness.validators.factory import SPECS
from harness.validators.inband_injection_validator import InbandInjectionValidator
from harness.validators.nosql_validator import NosqlValidator
from harness.validators.path_traversal_validator import PathTraversalValidator
from harness.validators.ssti_validator import SstiValidator

setUpModule, tearDownModule = module_temp_store()


def engagement(test, server, seeds, *, on=True, legs=("inband_injection", "cross_identity"), roles=("owner", "other")):
    """The findings of investigate_engagement over `seeds`."""
    config = caller._config()
    config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
    for name in SPECS:
        config["validators"].setdefault(name, {})["enabled"] = name in legs
    config["validators"]["messages"].update(websocket=on, read_messages=["getOrder"], connection_seconds=0.5)
    test.addCleanup(message_settings.set_default, MessageSettings())

    async def go():
        orch = Orchestrator(config)
        orch.engagement_coverage_drive = True
        orch.run_active_probe = AsyncMock(return_value={"iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
        async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config, max_requests=3000,
                                     gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
            return await orch.investigate_engagement(
                server.base, [RoleSession(r, {"Cookie": f"sid={r}-session"}) for r in roles], max_nodes=0, step_budget=4, max_chain_rounds=0,
                discovery_max_pages=2, discovery_max_probes=5, run_context=run, seed_exchanges=seeds)
    with patch.object(socket_client, "QUIET_SECONDS", 0.05):       # the server answers at once
        return asyncio.run(go())["findings"]


def captured(server, *messages, path="/plain"):
    said = []
    for message in messages:
        said += [("send", message), ("receive", {"type": "found", "cities": ["Rome"]})]
    with message_settings.bound(ON):
        return imported(server.base, path, said, OWNER)


def kinds(server):
    return {str(json.loads(t).get("type")) for _, t in server.heard}


class EngagementTests(unittest.TestCase):
    def test_the_injectable_message_is_found_and_no_look_alike(self):
        for kind in ("find", "safe", "echo"):
            with self.subTest(kind), SocketServer() as server:
                found = engagement(self, server, captured(server, {"type": kind, "name": "anna"}), legs=("inband_injection",), roles=("owner",))
                confirmed = [f for f in found if f["confirmed"]]
                self.assertEqual([f["vulnerability_class"] for f in confirmed], ["sqli"] if kind == "find" else [], confirmed)
                self.assertTrue(all("/~socket-message~/find-" in f["url"] for f in confirmed))
                self.assertIn(kind, kinds(server))

    def test_a_read_is_asked_as_each_account_and_a_write_never_by_the_discovery(self):
        with SocketServer() as server:
            found = engagement(self, server, captured(server, {"type": "getOrder", "id": 7}, {"type": "echo", "name": "anna"}), legs=("cross_identity",))
            self.assertEqual([f for f in found if f["confirmed"]], [])      # the other account is refused
            self.assertEqual({a for a, t in server.heard if "getOrder" in t}, {"owner", "other"})
            self.assertNotIn("echo", kinds(server))

    def test_the_second_order_plant_writes_to_no_message(self):
        sent, real = [], second_order.send_through_run

        async def recording(run, method, url, **kw):
            sent.append((kw["capability"], url))
            return await real(run, method, url, **kw)
        with SocketServer() as server, patch.object(second_order, "send_through_run", recording):
            answer = {"response_status": 200, "response_headers": {"Content-Type": "application/json"}, "response_body": "{}"}
            seeds = captured(server, {"type": "echo", "name": "anna"}, {"type": "getOrder", "id": 7}) + [
                HttpExchange(url=server.base + "/notes", method="POST", request_headers=dict(OWNER), request_body='{"name": "a"}', **answer),
                HttpExchange(url=server.base + "/list", method="GET", request_headers=dict(OWNER), **answer)]
            engagement(self, server, seeds, legs=("inband_injection",), roles=("owner",))
        planted = {url for capability, url in sent if capability == "second_order_plant"}
        self.assertEqual(planted, {server.base + "/notes"})     # the plant ran, and left the message out

    def test_off_no_socket_is_opened(self):
        with SocketServer() as server:
            seeds = captured(server, {"type": "find", "name": "anna"}, {"type": "getOrder", "id": 7})
            self.assertEqual([f for f in engagement(self, server, seeds, on=False) if f["confirmed"]], [])
            self.assertEqual(server.heard, [])


ROWS = ({"type": "found", "cities": ["Rome"]}, {"type": "found", "cities": []}, {"type": "found", "cities": ["Rome", "Oslo", "Lima", "Bonn"]},
        {"type": "error", "error": 'sqlite3.OperationalError: near "x": syntax error'})


class Unsteady:
    """The far end of the socket, without a socket: an answer that never depends on the message."""

    def __init__(self, way, seed):
        self.way, self.dice, self.count = way, random.Random(seed), 0
        self.turn = self.dice.choice((2, 3, 4))
        self.share = self.dice.choice((0.1, 0.3, 0.5, 0.8))

    async def __call__(self, _ctx, _url, _headers, _spoken, _lead, text):
        self.count += 1
        if self.way == "error":
            answer = ROWS[3]
        elif self.way == "turns":
            answer = ROWS[self.count % self.turn]
        elif self.way == "noise":
            answer = {**ROWS[0], "at": self.dice.random(), "ref": f"{self.dice.getrandbits(64):x}", "ads": self.dice.sample(range(99), 5)}
        elif self.way == "echo-chance":
            answer = {**ROWS[0], "you said": text} if self.dice.random() < self.share else ROWS[self.dice.randrange(4)]
        else:
            answer = ROWS[self.dice.randrange(1, 4)] if self.dice.random() < self.share else ROWS[0]
        return 200, json.dumps(answer), "application/json", ""


CHECKS = ((InbandInjectionValidator, "SQL Injection", {}), (NosqlValidator, "nosql_injection", {}), (SstiValidator, "ssti", {}),
          (CommandInjectionValidator, "command_injection", {"oob_callbacks_enabled": False}), (PathTraversalValidator, "path_traversal", {}))
WAYS = ("chance", "turns", "noise", "error", "echo-chance")
SEEDS = 100         # of each way, shared by the checks


class UnsteadyTests(unittest.TestCase):
    def test_nothing_is_confirmed_on_a_server_that_does_not_read(self):
        with message_settings.bound(ON):
            exchanges = [imported("http://127.0.0.1:9", "/live", [("send", m), ("receive", ROWS[0])], OWNER)[0]
                         for m in ({"type": "find", "name": "anna"}, {"type": "getOrder", "name": "anna"})]
        asked = {check: 0 for check, *_ in CHECKS}
        servers = {}
        dice = contextvars.ContextVar("dice")

        async def exchange_with(ctx, *args):
            return await servers[ctx.run_id](ctx, *args)

        async def go(way, seed, room):
            dice.set(random.Random(f"{way}-{seed}"))        # the order of a proof, the same in every run of this test
            check, name, more = CHECKS[seed % len(CHECKS)]
            exchange, far = exchanges[seed // len(CHECKS) % 2], Unsteady(way, seed)
            async with room, RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=300, gate_config={
                    "active_enabled": True, "allow_mutating_replay": True, "max_mutating_requests_per_finding": 20,
                    "mutating_ceiling_by_check": {"nosql": 20}}) as run:
                run.sessions.register("a", "a", {"Cookie": "sid=owner-session"}, allowed_origins=["http://127.0.0.1:9"], role="user")
                servers[run.run_id] = far
                result = await check(allowed_hosts=["127.0.0.1"], run_context=run, **more).validate(Finding(
                    vulnerability_class=name, confidence=0.5, severity="medium", summary="s", evidence="", suggested_test="", basis="derived",
                    finding_id=f"f-{way}-{seed}", parameter_name="name", parameter_location="body" if exchange.method == "POST" else "query"), exchange)
            asked[check] += far.count
            return result.confirmed

        async def everything():
            room = asyncio.Semaphore(20)
            cases = [(way, seed) for way in WAYS for seed in range(SEEDS)]
            return [case for case, wrong in zip(cases, await asyncio.gather(*(go(*case, room) for case in cases))) if wrong]
        with message_settings.bound(ON), patch.object(socket_client, "_exchange", exchange_with), patch(
                "harness.validators.random_order.secrets.SystemRandom", lambda: dice.get()):
            self.assertEqual(asyncio.run(everything()), [])
        self.assertTrue(all(n > 4 * len(WAYS) * SEEDS / len(CHECKS) for n in asked.values()), asked)


if __name__ == "__main__":
    unittest.main()
