"""validators.ssrf's reach checks: the addresses of the engagement terms, the greetings of SSH, SMTP and FTP, a name of our own that
means the loopback, a value that is put back, the lead of an open port, and what is written down of an answer."""
import asyncio
import contextlib
import unittest
from unittest import mock

from harness import collaborator, engagement_terms, reach_addresses, store, store_writer
from harness.models import Finding
from harness.run_context import RunContext, TypedRequest
from harness.testing_fixtures.execution_engines import look_up
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.reach_server import AWS_TOKEN, REGION, ZONE, World
from harness.validators.reach_filter_validator import ReachFilterValidator
from harness.validators.reach_metadata_validator import ReachMetadataValidator
from harness.validators.reach_services_validator import ReachServicesValidator

setUpModule, tearDownModule = module_temp_store()


class WaysTests(unittest.TestCase):
    def setUp(self):
        self.listener = collaborator.Collaborator(settings=collaborator.Settings(dns_zone=ZONE))
        self.addCleanup(self.listener.stop)

    def ask(self, kind, words, *, method="", terms=None, name_server=False):
        world = World(words)

        async def go():
            leg = kind.name
            engagement_terms.set_default(engagement_terms.EngagementTerms.from_mapping(terms or {}))
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=5000, gate_config={
                    "active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {leg: 20}}) as run:
                self.run = run
                capture = world.capture(bool(method), method=method or "GET")
                reach_addresses.note_fetched(run, capture, *kind.candidates(capture)[0])
                check = kind(allowed_hosts=["127.0.0.1"], run_context=run, collaborator=self.listener, timeout=0.4)
                return await check.validate(Finding(
                    vulnerability_class=check.finding_class, confidence=0.5, severity="medium", summary=leg, evidence="", suggested_test="",
                    basis="derived", finding_id=f"f-{leg}"), capture)
        self.addCleanup(engagement_terms.set_default, engagement_terms.current())
        with LoopbackApp(world) as app:
            world.base = app.base
            world.dns = self.listener.dns_endpoint()[1] if name_server else 0
            return asyncio.run(go()), world

    def test_an_address_of_the_terms_is_asked_and_no_other(self):
        result, _ = self.ask(ReachServicesValidator, "inside", terms={"internal_addresses": ["10.0.0.5"]})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("10.0.0.5:9200", result.summary)
        result, world = self.ask(ReachServicesValidator, "inside")
        self.assertEqual(result.status, "not_confirmed")
        self.assertFalse([url for url in world.asked if "10.0.0.5" in url])

    def test_a_service_is_known_by_its_greeting(self):
        for word, name in (("ssh", "SSH"), ("smtp", "SMTP"), ("ftp_server", "FTP")):
            with self.subTest(word):
                result, world = self.ask(ReachServicesValidator, word)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn(f"reaches {name} at gopher:", result.summary)
                # A greeting only: nothing is sent to the service.
                self.assertEqual({url.rpartition("/")[2] for url in world.asked if url.startswith("gopher:")}, {"_"})

    def test_a_port_that_answers_with_an_unknown_text_is_a_lead(self):
        result, _ = self.ask(ReachServicesValidator, "open")
        self.assertNotEqual(result.status, "confirmed")
        self.assertIn("the port seems open", result.summary + result.evidence)
        self.assertIn(":8080", result.summary + result.evidence)

    def test_our_name_server_gives_the_loopback_for_that_name_and_while_it_is_used(self):
        port = self.listener.dns_endpoint()[1]
        with self.listener.loopback_name() as name:
            self.assertTrue(name.endswith("." + ZONE))
            self.assertEqual(look_up(name, port), "127.0.0.1")
            self.assertEqual(look_up("x" + name, port), "")
        self.assertEqual(look_up(name, port), "")

    def test_a_name_goes_round_the_filter(self):
        with mock.patch("harness.validators.reach_filter_validator._WAYS", (("nothing", "127.0.0.1"),)):
            result, world = self.ask(ReachFilterValidator, "filter", name_server=True)
            self.assertEqual(result.status, "confirmed", result.summary)
            self.assertIn("a name that resolves to the loopback", result.summary)
            self.assertTrue([url for url in world.asked if ZONE in url])
            result, _ = self.ask(ReachFilterValidator, "filter")        # a server that does not find the name
            self.assertEqual(result.status, "not_confirmed", result.summary)

    def test_a_put_ends_with_the_captured_value(self):
        for words, status in (("aws", "confirmed"), ("", "not_confirmed")):
            with self.subTest(status):
                result, world = self.ask(ReachMetadataValidator, words, method="PUT")
                self.assertEqual(result.status, status, result.summary)
                self.assertEqual(world.stored, "http://example.org/")
                self.assertLessEqual(len(world.log), 20)
                self.assertIn("captured value was sent again", result.summary + result.evidence)
                self.assertNotIn("LEFT CHANGED", result.summary + result.evidence)

    @staticmethod
    def kept():
        """Everything the store holds."""
        store_writer.drain_deferred_writes()
        with contextlib.closing(store._connect()) as db:
            tables = [r[0] for r in db.execute("select name from sqlite_master where type='table'")]
            rows = "\n".join(repr(tuple(r)) for t in tables for r in db.execute(f'select * from "{t}"'))
        return rows + "\n".join(raw.decode("utf-8", "replace") for _, raw in store.iter_evidence_blobs())

    def test_the_store_keeps_the_field_and_neither_the_page_nor_the_token(self):
        for words, method in (("aws", ""), ("aws_token", "POST")):
            with self.subTest(words), mock.patch.object(World, "front", lambda _: "never kept"):
                result, world = self.ask(ReachMetadataValidator, words + " quotes", method=method)
                self.assertEqual(result.status, "confirmed", result.summary)
                kept = self.kept()
                self.assertIn(f"the field: {REGION}", kept)
                self.assertNotIn("asked for http", kept)        # the words of the answer round it
                self.assertNotIn(AWS_TOKEN, kept)

    def test_control_another_send_does_keep_its_answer(self):
        """The search above finds a body where one is kept."""
        world = World("quotes")

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True}) as run:
                await run.target_transport().execute(TypedRequest("GET", world.base + "/fetch?url=nowhere"), capability="ssrf", case_ref="case-x")
        with LoopbackApp(world) as app:
            world.base = app.base
            asyncio.run(go())
        self.assertIn("asked for nowhere", self.kept())


if __name__ == "__main__":
    unittest.main()
