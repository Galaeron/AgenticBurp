"""validators.message_checks through a whole engagement: from the captures through the coverage drive to the finding, and off."""
import asyncio
import re
import unittest
from unittest.mock import AsyncMock

from harness import message_settings, test_param_dispatch_caller as caller
from harness.coverage_model import CellStatus
from harness.coverage_model_cells import derive_input_cases_from_template
from harness.coverage_tracker import CoverageMatrix
from harness.engagement_capture import capture_identity_key, template_from_exchange
from harness.grpc_web import packed
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.test_message_checks import SoapActionTests, record, say, stream
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.message_server import World, ask
from harness.validators.factory import MESSAGE_CHECKS, SPECS
from harness.worklist_investigator import _seed_exchange

setUpModule, tearDownModule = module_temp_store()
ROWS = {"soap_action": "AV-SOAP-ACTION-01", "xml_value": "AV-XML-VALUE-01", "stream_event": "AV-STREAM-EVENT-01"}
CLASSES = {"soap_action": "soap_action_mismatch", "xml_value": "xml_value_injection", "stream_event": "stream_event_injection"}


def cookie(exchange):
    return exchange.model_copy(update={"request_headers": {**exchange.request_headers, "Cookie": "sid=user"}})


class DriveTests(unittest.TestCase):
    def drive(self, words, on, make):
        """(the statuses of each row's cells, the classes confirmed, the requests sent)"""
        config = caller._config()
        config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
        for name in SPECS:
            if name not in MESSAGE_CHECKS:
                config["validators"].setdefault(name, {})["enabled"] = False
        if on is None:
            del config["validators"]["message_checks"]      # as before there was such a section
        else:
            config["validators"]["message_checks"].update(dict.fromkeys(on, True))
        config["validators"]["mutating_ceiling_by_check"] = dict.fromkeys(MESSAGE_CHECKS, 20)
        config["validators"]["messages"].update(soap=True, event_streams=True, connection_seconds=2.0)
        self.addCleanup(message_settings.set_default, message_settings.MessageSettings())

        async def go(base):
            orch = Orchestrator(config)
            orch.engagement_coverage_drive = True
            orch.run_active_probe = AsyncMock(return_value={"iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                return await orch.investigate_engagement(
                    base, [RoleSession("user", {"Cookie": "sid=user"})], max_nodes=0, step_budget=4, max_chain_rounds=0, discovery_max_pages=2,
                    discovery_max_probes=5, run_context=run, seed_exchanges=[cookie(e) for e in make(base)])
        with LoopbackApp(World(words)) as app:
            result = asyncio.run(go(app.base))
        cells = {}
        for (_identity, _endpoint, row), cell in CoverageMatrix.from_dict(result["coverage"]["checkpoint"]["matrix"]).cells().items():
            cells.setdefault(row, set()).add(cell.status)
        return cells, {f["vulnerability_class"] for f in result["findings"] if f["confirmed"]}, app.sent

    CASES = (("soap_action", "by-header", SoapActionTests.two), ("xml_value", "joined", lambda b: (record(b),)),
             ("stream_event", "raw", lambda b: (stream(b, "/feed?room=tea"),)), ("stream_event", "raw", lambda b: (say(b), stream(b))))

    def test_on_each_flaw_is_a_finding_of_its_class(self):
        for leg, words, make in self.CASES:
            with self.subTest(leg):
                cells, found, sent = self.drive(words, [leg], make)
                self.assertEqual(found, {CLASSES[leg]})
                self.assertIn(CellStatus.CONFIRMED, cells[ROWS[leg]])
                self.assertLessEqual(len([s for s in sent if s[0] != "GET"]), 20)

    def test_on_a_sound_application_gives_nothing(self):
        for leg, _words, make in self.CASES:
            with self.subTest(leg):
                cells, found, sent = self.drive("", list(MESSAGE_CHECKS), make)
                self.assertEqual(found, set())
                self.assertNotIn(CellStatus.CONFIRMED, cells[ROWS[leg]])

    def test_a_message_keeps_its_headers_and_its_fields_are_cases(self):
        soap = HttpExchange(url="/soap", method="POST", request_headers={"Content-Type": "text/xml", "SOAPAction": '"urn:shop/find"', "Cookie": "sid=user"},
                            request_body=ask("find", name="anna", city="Rome"), response_status=200, response_headers={}, response_body="ok")
        grpc = soap.model_copy(update={"url": "/shop.Cities/Find", "request_body": packed([(0, b"\n\x04anna")]), "request_headers": {
            "Content-Type": "application/grpc-web-text", "X-Grpc-Web": "1", "Accept": "application/grpc-web-text", "Cookie": "sid=user"}})
        for on in (True, False):
            with self.subTest(on=on), message_settings.bound(message_settings.MessageSettings(soap=on, grpc_web=on)):
                templates = [template_from_exchange(e) for e in (soap, grpc)]
                names = [[c.parameter_name for c in derive_input_cases_from_template(t) if c.parameter_location != "path"] for t in templates]
                keys = {capture_identity_key(e.request_headers) == capture_identity_key({"Cookie": "sid=user"}) for e in (soap, grpc)}
                if not on:
                    self.assertEqual((["protocol_headers" in t for t in templates], keys), ([False, False], {False}))
                    continue
                self.assertEqual((names, keys), ([["name", "city"], ["field_1"]], {True}))
                sent = _seed_exchange("http://a", {"method": "POST", "path": "/soap"}, {"Cookie": "sid=other"}, "1", templates[0])
                self.assertEqual(sent.request_headers, {"Cookie": "sid=other", "Content-Type": "text/xml", "SOAPAction": '"urn:shop/find"'})
                sent = _seed_exchange("http://a", {"method": "POST", "path": "/x"}, {}, "1", templates[1])
                self.assertEqual(sent.request_headers["Accept"], "application/grpc-web-text")

    def test_off_no_check_sends_anything(self):
        def everything(base):
            return [e for _, _, make in self.CASES for e in make(base)]
        def requests(on):
            return [(m, *(re.sub(r"[0-9a-f]{8,}", "*", text) for text in (p, b))) for m, p, b in self.drive("by-header joined raw", on, everything)[2]]
        shipped, unknown = requests([]), requests(None)
        self.assertTrue(shipped)
        self.assertEqual(shipped, unknown)
        self.assertGreater(len(requests(["xml_value"])), len(shipped))


if __name__ == "__main__":
    unittest.main()
