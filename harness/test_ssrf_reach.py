"""validators.ssrf: what a server-side fetch reaches. Everything it reaches is an address map of the test."""
import asyncio
import base64
import json
import random
import time
import unittest
from unittest import mock
from urllib.parse import quote, unquote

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

    @staticmethod
    def forms(value):
        """(url, body) of requests that carry `value`."""
        return (("http://127.0.0.1/?u=" + quote(value, safe=""), ""), ("http://127.0.0.1/", json.dumps({"u": value})),
                ("http://127.0.0.1/", "u=" + quote(value, safe="")), ("http://127.0.0.1/", f"<a>\n<u>{value}</u></a>"),
                ("http://127.0.0.1/", value.encode()))

    def refused(self, url, body, leg="ssrf"):
        return reach_addresses.refusal(mock.Mock(probed_inputs={}), leg, url, {}, body)

    SPELLINGS = {
        "no or one slash": ("http:169.254.169.254/x", "http:/169.254.169.254", "http:/metadata.google.internal/", "http:2852039166", "HTTP:METADATA"),
        "no scheme": ("//2852039166/path", "//0xa9fea9fe/path", "//metadata/x", "2852039166/latest", "\\\\2852039166\\x"),
        "other digits and dots": ("http://１６９.254.169.254/", "①⑥⑨.②⑤④.①⑥⑨.②⑤④/x", "169\u3002254\u3002169\u3002254/x", "169\uff61254.169\uff0e254",
                                  "1\u200b69.254.169.254"),
        "in a name": ("a9fea9fe.nip.io", "http://x-a9fea9fe.nip.io/", "169-254-169-254.nip.io", "http://fd00-ec2--254.sslip.io/"),
        "IPv6 without brackets": ("http://fd00:ec2::254/latest", "fd00:ec2::254", "::ffff:169.254.169.254", "http://::ffff:a9fe:a9fe:80/x"),
        "octal, decimal with zeros, run over": ("0251.0376.0251.0376", "0169.0254.0169.0254", "http://425.510.425.510/", "0251.254.43518"),
        "behind a user name": ("http://u:p@2852039166/", "http://a=b@2852039166/"),
        "escaped": ("&#x31;69.254.169.254", "%u0031%u0036%u0039.254.169.254", "http%3A%2F%2F2852039166%2Fx", "http://169.254.169.2\n54/x"),
    }
    PLAIN = ("metadata: foo", "version 1.169.254", "file:///etc/passwd", "http://10.0.0.1/", "metadata/foo", "/api/metadata/x",
             "https://example.org//metadata/x", "protocol: http\nmetadata: x", "http:\nmetadata: x", "id 2852039166", "std::map a::b", "12:34:56",
             "C:\\metadata\\x", "@metadata", "a9fea9fe", "http://example.org/metadata", "168.63.129.160", "http://schemas.xmlsoap.org/soap/envelope/")

    def test_every_spelling_is_refused_and_plain_texts_pass(self):
        for kind, spellings in self.SPELLINGS.items():
            for value in spellings:
                for url, body in self.forms(value):
                    with self.subTest(kind, value=value, body=body):
                        self.assertTrue(self.refused(url, body))
        for value in self.PLAIN:
            for url, body in self.forms(value):
                with self.subTest("plain", value=value, body=body):
                    self.assertEqual(self.refused(url, body), "")

    def test_a_tab_or_a_break_at_any_place_changes_nothing(self):
        for value in ("http://169.254.169.254/x", "http://169%2e254%2E169&#46;254/x", "http://metadata/x", "http://%31%36%39.254.169.254/"):
            for at in range(1, len(value)):
                for gap in ("\t", "\r\n"):
                    for leg in ("ssrf", "reach_metadata", "reach_protocols"):
                        for url, body in self.forms(value[:at] + gap + value[at:]):
                            with self.subTest(value=value, at=at, leg=leg, body=body):
                                self.assertTrue(self.refused(url, body, leg))

    def test_percent_escapes_are_undone_as_urllib_does(self):
        dice = random.Random(3)
        for _ in range(5000):
            text = "".join(dice.choice(("%", "%4", "%41", "%e3", "%80", "%82", "%C3%A9", "%ff", "a", "1", "g", "\u00e9", "\u3002", "\n")) for _ in range(12))
            self.assertEqual(reach_addresses._unquoted(text), unquote(text), text)

    def test_an_address_cannot_hide_in_the_form_of_the_body(self):
        self.assertTrue(self.refused("http://127.0.0.1/", '{"u": "http://2852039166/", "u": "x"}'))        # the first of two members
        self.assertTrue(self.refused("http://127.0.0.1/", "<u>http://169.254.169.254/x</u>".encode("utf-16")))
        self.assertTrue(self.refused("http://127.0.0.1/", "[" * 100_000 + '"http://169.254.169.254/x"'))
        self.assertEqual(self.refused("http://127.0.0.1/", json.dumps({"u": reach_addresses.FIELDS[3].url}), "reach_metadata"), "")

    def test_a_long_request_is_read_in_a_time_that_grows_with_its_length(self):
        size, dice = 1_000_000, random.Random(1)
        for name, body in {"letters": "a" * size, "base64": base64.b64encode(dice.randbytes(size * 3 // 4)).decode(), "binary": dice.randbytes(size),
                           "addresses": "http://" * (size // 7), "escapes": "%2525" * (size // 5), "colons": ":" * size, "brackets": "[" * size,
                           "marks": "\u0300\u0316" * (size // 2), "form": "a=b&" * (size // 4), "schemes": "a:" * (size // 2),
                           "numbers": "::a9fe" * (size // 6), "special": "http:" * (size // 5), "breaks": "%2\n5" * (size // 4)}.items():
            for leg in ("ssrf", "reach_protocols"):
                with self.subTest(name, leg=leg):
                    took = self.best_time(body, leg)
                    if took >= 2:      # a slow machine: four times the length may not take the sixteen times of a square
                        self.assertLess(took, 8 * self.best_time(body[:len(body) // 4], leg))
                        self.assertLess(took, 10)

    def best_time(self, body, leg):
        """Processor time, and the best of three: another program on the machine is not our slowness."""
        took = []
        for _ in range(3):
            start = time.process_time()
            self.refused("http://127.0.0.1/", body, leg)
            took.append(time.process_time() - start)
            if took[-1] < 2:
                break
        return min(took)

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
