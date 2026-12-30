"""validators.ssrf: what a server-side fetch reaches. Everything it reaches is an address map of the test."""
import asyncio
import json
import unittest
from unittest import mock
from urllib.parse import quote

from harness import engagement_terms, reach_addresses
from harness.collaborator import Collaborator
from harness.models import Finding
from harness.run_context import RunContext, TypedRequest
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.oauth_runs import InProcess
from harness.testing_fixtures.reach_server import AWS_TOKEN, HOSTNAME, REGION, World
from harness.validators.reach_filter_validator import ReachFilterValidator
from harness.validators.reach_metadata_validator import ReachMetadataValidator
from harness.validators.reach_protocols_validator import ReachProtocolsValidator
from harness.validators.reach_services_validator import ReachServicesValidator

setUpModule, tearDownModule = module_temp_store()
LEGS = {c.name: c for c in (ReachMetadataValidator, ReachServicesValidator, ReachProtocolsValidator, ReachFilterValidator)}
SECRET = ("iam", "user-data", "credentials", "service-accounts", "identity", "keys", "meta-data/ ")


class ReachTests(unittest.TestCase):
    def setUp(self):
        self.listener = Collaborator()
        self.addCleanup(self.listener.stop)

    def ask(self, leg, words, *, hook=False, beside=True, fetched=True, ceiling=20, seed=0, writes=True):
        world = World(words, seed)

        async def go():
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=5000, gate_config={
                "active_enabled": True, "allow_mutating_replay": writes, "mutating_ceiling_by_check": {leg: ceiling} if ceiling else {}})
            async with run:
                self.run = run
                capture = world.capture(hook, beside)
                if fetched:
                    where = LEGS[leg].candidates(capture)
                    self.assertEqual(len(where), 1)
                    reach_addresses.note_fetched(run, capture, *where[0])
                check = LEGS[leg](allowed_hosts=["127.0.0.1"], run_context=run, collaborator=self.listener, timeout=0.4)
                return await check.validate(Finding(
                    vulnerability_class=check.finding_class, confidence=0.5, severity="medium", summary=leg, evidence="", suggested_test="",
                    basis="derived", finding_id=f"f-{leg}"), capture)
        with LoopbackApp(world) as app:
            world.base = app.base
            result = asyncio.run(go())
        for url in world.asked:
            self.assertFalse([s for s in SECRET if s in url], url)
        return result, world

    def test_each_reach_is_confirmed(self):
        for leg, words, says in (("reach_metadata", "aws", REGION), ("reach_metadata", "oracle", "VM.Standard"),
                                 ("reach_services", "services", "Elasticsearch"), ("reach_protocols", "files", HOSTNAME),
                                 ("reach_protocols", "windows", "win.ini"), ("reach_protocols", "gopher", "gopher"),
                                 ("reach_protocols", "dict", "dict"), ("reach_protocols", "ftp", "ftp"),
                                 ("reach_filter", "filter", "short form"), ("reach_metadata", "aws quotes", REGION)):
            with self.subTest(leg=leg, words=words):
                result, world = self.ask(leg, words)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn(says, result.summary)
                self.assertLess(len(world.log), 60)

    def test_look_alikes_stay_unconfirmed(self):
        for words in ("", "quotes", "alike", "names", "formless", "elsewhere", "aws services files filter blind"):
            for leg in LEGS:
                with self.subTest(leg=leg, words=words):
                    self.assertNotEqual(self.ask(leg, words)[0].status, "confirmed")

    def test_servers_that_answer_by_chance_or_by_turns_are_not_confirmed(self):
        """300 seeds a check: the texts the checks look for come without being fetched, by chance and by turns."""
        async def one(leg, words, seed, hook):
            world = World(words, seed)
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=5000, gate_config={
                "active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {leg: 20}})
            transport = InProcess(world, run)
            run.target_transport = lambda: transport
            capture = world.capture(hook)
            async with run:
                reach_addresses.note_fetched(run, capture, *LEGS[leg].candidates(capture)[0])
                check = LEGS[leg](allowed_hosts=["127.0.0.1"], run_context=run, collaborator=self.listener, timeout=0.01)
                return (await check.validate(Finding(
                    vulnerability_class=check.finding_class, confidence=0.5, severity="medium", summary=leg, evidence="", suggested_test="",
                    basis="derived", finding_id=f"f-{leg}"), capture)).status

        async def all_of(leg):
            return [await one(leg, words, seed, hook) for words in ("chance", "turns") for hook in (False, True) for seed in range(75)]
        with mock.patch("harness.global_throttle.acquire", mock.AsyncMock()):
            for leg in LEGS:
                with self.subTest(leg=leg):
                    said = asyncio.run(all_of(leg))
                    self.assertEqual((len(said), said.count("skipped")), (300, 0))
                    self.assertLessEqual(said.count("confirmed"), 1)       # under 1 in 1,000 each: two in 300 is one run in 25

    def test_headers_only_where_the_flaw_lets_us_and_the_token_stays_out_of_evidence(self):
        for words in ("aws_token", "google", "azure"):
            with self.subTest(words=words):
                result, world = self.ask("reach_metadata", words, hook=True)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertLessEqual(len(world.log), 20)
                self.assertIn("LEFT CHANGED", result.summary)
                self.assertNotIn(AWS_TOKEN, json.dumps(result.__dict__, default=str))
        result, world = self.ask("reach_metadata", "aws_token google azure", hook=True, beside=False)
        self.assertEqual(result.status, "not_confirmed")
        self.assertNotIn(reach_addresses.TOKEN_STEP, world.asked)
        self.assertIn("wants a header", result.limitation)

    def test_what_is_not_asked(self):
        for more in ({"fetched": False}, {"hook": True, "ceiling": 14}, {"hook": True, "ceiling": 0}, {"hook": True, "writes": False}):
            with self.subTest(**more):
                result, world = self.ask("reach_metadata", "aws", **more)
                self.assertEqual((result.status, world.log), ("skipped", []))

    def test_an_open_filter_is_none(self):
        result, _ = self.ask("reach_filter", "front")
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("no filter", result.summary)

    def test_a_redirect_goes_round_the_filter(self):
        with mock.patch("harness.validators.reach_filter_validator._WAYS", (("nothing", "127.0.0.1"),)):
            result, _ = self.ask("reach_filter", "filter follows")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("redirect", result.summary)


class SenderTests(unittest.TestCase):
    BAD = ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", "http://169.254.169.254/latest/user-data",
           "http://169.254.169.254/latest/meta-data/", "http://2852039166/latest/user-data", "http://[::ffff:a9fe:a9fe]/latest/user-data",
           "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", "169.254.169.254/latest/user-data",
           "http://169.254.170.2/v2/credentials/x", "https://example.org/?u=http%3A%2F%2F169.254.169.254%2Flatest%2Fuser-data")
    BAD_FOR_REACH = ("file:///etc/passwd", "gopher://127.0.0.1:6379/_INFO", "ftp://127.0.0.1:21/", "dict://127.0.0.1:11211/stats",
                     "http://127.0.0.1:9200/_search", "http://10.0.0.5:9200/")

    def test_the_sender_refuses_whichever_check_asks(self):
        world = World("aws")

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True, "allow_mutating_replay": True}) as run:
                async def send(leg, value, hook):
                    request = (TypedRequest("POST", world.base + "/hook", body=json.dumps({"url": value})) if hook else
                               TypedRequest("GET", world.base + "/fetch?url=" + quote(value, safe="")))
                    return (await run.target_transport().execute(request, capability=leg)).executed
                for hook in (False, True):
                    for value in self.BAD:
                        for leg in ("reach_metadata", "ssrf", "sqlmap"):
                            self.assertFalse(await send(leg, value, hook), (leg, value))
                    for value in self.BAD_FOR_REACH:
                        self.assertFalse(await send("reach_protocols", value, hook), value)
                self.assertEqual(world.log, [])
                self.assertTrue(await send("reach_metadata", reach_addresses.FIELDS[0].url, False))
                self.assertFalse(await send("ssrf", reach_addresses.FIELDS[0].url, False))
                self.assertTrue(await send("path_traversal", "file:///etc/passwd", False))      # other checks keep theirs
        with LoopbackApp(world) as app:
            world.base = app.base
            asyncio.run(go())

    def test_our_listener_redirects_to_no_such_address(self):
        listener = Collaborator()
        self.addCleanup(listener.stop)
        run = mock.Mock(probed_inputs={})
        for location in (*self.BAD, *self.BAD_FOR_REACH, reach_addresses.FIELDS[0].url, "http://example.org/", "file:///etc/hostname"):
            with self.assertRaises(ValueError, msg=location), listener.redirect(location, run=run, own_port=80):
                pass

    def test_internal_addresses_are_single_addresses(self):
        for wrong in ("10.0.0.0/8", "*.corp", "10.0.0.5:80", "http://10.0.0.5/"):
            with self.assertRaises(engagement_terms.TermsError, msg=wrong):
                engagement_terms.EngagementTerms.from_mapping({"internal_addresses": [wrong]})
        self.assertEqual(engagement_terms.EngagementTerms.from_mapping({"internal_addresses": ["10.0.0.5"]}).internal_addresses, ("10.0.0.5",))


if __name__ == "__main__":
    unittest.main()
