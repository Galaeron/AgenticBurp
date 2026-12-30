"""The checks for two servers that cut a request differently (validators/desync_leg.py), against a front server and a
server behind it on 127.0.0.1. Another client asks through the same front server all the while."""
import asyncio
import itertools
import random
import threading
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlsplit

from harness import run_context, traffic_marker, wire_raw
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_run import make_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.two_servers import PAGE, TwoServers
from harness.validators import random_order, request_capture_validator
from harness.validators.desync_http2_validator import DesyncHttp2Validator
from harness.validators.desync_leg import DesyncSettings, Reader
from harness.validators.desync_length_validator import DesyncLengthValidator
from harness.validators.factory import DESYNC, ValidatorFactory
from harness.validators.random_order import READ_REPEATS
from harness.validators.request_capture_validator import RequestCaptureValidator
from harness.wire_raw import KeptConnection, WireRequest, WireResponse

setUpModule, tearDownModule = module_temp_store()


async def _no_wait(*_a, **_kw):
    return None


def run_for(leg, *, practice=True, ceiling=20, marker=None, **gate):
    return make_run(
        gate_config={"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {leg: ceiling}, **gate},
        config={"transport": {"http2": True}, "engagement": {"practice_targets": ["127.0.0.1"] if practice else []},
                "traffic_marker": marker or {}})


def settings(**kw):
    return DesyncSettings(**{"answer_timeout": 5.0, "seconds_between_rounds": 0.0, "ignored_length": True,
                             "early_answer": True, **kw})


class DesyncCase(unittest.TestCase):
    guests = True

    def pair(self, flaws="", **kw):
        pair = TwoServers(flaws, **kw)
        self.addCleanup(pair.close)
        return pair

    def judge(self, check, pair, *, run=None, **kw):
        self.ctx = run or run_for(check.name)
        finding = Finding(vulnerability_class=check.finding_class, severity="high", confidence=0.5, summary="s", evidence="e",
                          suggested_test="t", basis="derived", finding_id="f1")
        exchange = HttpExchange(url=pair.base + "/cart", method="GET", response_status=200, response_body=PAGE)
        own, stop = [], threading.Event()

        def visit():
            while not stop.is_set():
                own.append(pair.guest(len(own)))
                stop.wait(0.01)
        visitor = threading.Thread(target=visit, daemon=True)

        async def go():
            with mock.patch.object(run_context.global_throttle, "acquire_origin", _no_wait):
                try:
                    return await check(allowed_hosts=["127.0.0.1"], run_context=self.ctx, settings=settings(**kw)).validate(finding, exchange)
                finally:
                    await self.ctx.aclose()
        if self.guests:
            visitor.start()
        try:
            return asyncio.run(go())
        finally:
            stop.set()
            if self.guests:
                visitor.join(10)
                self.assertTrue(own and all(own), "another client got an answer that was not its own")


class TwoServerTests(DesyncCase):
    def test_each_form_confirms_and_leaves_others_alone(self):
        for check, flaws, label, writes in ((DesyncHttp2Validator, "h2_length", "H2.CL", 17), (DesyncHttp2Validator, "h2_chunked", "H2.TE", 18),
                                            (DesyncHttp2Validator, "h2_break", "H2 line break", 19),
                                            (DesyncLengthValidator, "ignores_length", "CL.0", 18),
                                            (DesyncLengthValidator, "early blind_length", "0.CL", 20)):
            with self.subTest(label):
                pair = self.pair(flaws)
                result = self.judge(check, pair)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn(label, result.summary)
                self.assertIn("Two servers", result.summary)
                self.assertIn("in none of", result.evidence)
                self.assertLessEqual(self.ctx.budget.used, 140)
                left, used, _ = self.ctx.gate.mutating_headroom("f1", check.name)
                self.assertEqual(used, writes)
                self.assertEqual("double desync" in result.evidence, label == "0.CL")

    def test_http2_with_the_marker_of_the_run(self):
        # The run's own header is written X-Harness-Run; a real front server resets a stream that has a capital in a name.
        pair = self.pair("h2_length")
        run = run_for("desync_http2", marker={"enabled": True})
        self.assertTrue(any(k != k.lower() for k, _ in traffic_marker.of(run).apply_pairs([])))
        result = self.judge(DesyncHttp2Validator, pair, run=run)
        self.assertEqual(result.status, "confirmed", result.summary)

    def test_look_alikes_stay_unconfirmed(self):
        for check in (DesyncHttp2Validator, DesyncLengthValidator):
            flaw = "h2_length" if check is DesyncHttp2Validator else "ignores_length"
            echo = {"last": ""}

            def repeats(method, path, headers, body, echo=echo):    # a page that repeats the request before it
                if path.startswith("/guest/"):
                    return None
                said, echo["last"] = echo["last"], f"{method} {path} {body.decode('latin-1')}"
                return (200, f"{PAGE} {said}") if path == "/cart" else None
            for name, pair in (
                    ("two servers that agree", self.pair()), ("a slow server", self.pair(delay=0.02)),
                    ("a connection for each request", self.pair(flaw, upstream="fresh")),
                    ("the connection ends after a form", self.pair(closes=lambda answer: answer.endswith(b"thanks"))),
                    ("the connection ends after an error", self.pair(closes=lambda answer: b" 200 " not in answer[:14])),
                    ("a page that repeats its request", self.pair(answer=repeats)),
                    ("an early answer that both servers understand", self.pair("early")),
                    ("a length only the front does not see", self.pair("blind_length"))):
                with self.subTest(name, check=check.name):
                    self.assertNotEqual(self.judge(check, pair).status, "confirmed")

    def test_one_server_that_ignores_a_length_is_not_called_two(self):
        # The front ends the client's connection with the one behind: what a single server does.
        seen = {}

        def ends(answer):
            return seen.get("close", False)
        pair = self.pair("ignores_length", closes=ends)

        def answer(method, path, headers, body):
            seen["close"] = ("connection", "close") in headers and path != "/cart"
            return None
        pair.answer = answer
        self.guests = False
        result = self.judge(DesyncLengthValidator, pair)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertNotIn("Two servers", result.summary)
        self.assertIn("Whether a second server stands in front was not shown", result.evidence)

    def test_a_shared_connection_ends_the_check(self):
        self.guests = False
        for flaws, posts in (("ignores_length", 1), ("ignores_length counts", 0)):
            with self.subTest(flaws):
                pair = self.pair(flaws, upstream="shared")
                result = self.judge(DesyncLengthValidator, pair)
                self.assertEqual(result.status, "not_confirmed")
                self.assertIn("unsafe_to_repeat", result.summary)
                self.assertEqual(len([m for m, _ in pair.seen if m == "POST"]), posts)

    def test_an_answer_that_is_not_ours_stops_it_and_is_not_kept(self):
        self.guests = False
        secret = "somebody-elses-basket"
        reads = []

        def answer(method, path, headers, body):
            if path == "/cart" and method == "GET":
                reads.append(path)
                if len(reads) == 6:
                    return 200, secret
            return None
        pair = self.pair(answer=answer)
        kept = []
        real = wire_raw._ok

        def noted(send, response, elapsed):
            kept.append(response.text)
            return real(send, response, elapsed)
        with mock.patch.object(wire_raw, "_ok", noted):
            result = self.judge(DesyncLengthValidator, pair)
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("STOPPED, AN ANSWER THAT IS NOT OURS", result.summary[:70])
        self.assertNotIn(secret, repr(result) + "".join(kept))
        self.assertEqual(len(reads), 6)

    def test_time_alone_is_a_lead(self):
        self.guests = False
        pair = self.pair("h2_length")
        hang = threading.Event()
        self.addCleanup(hang.set)
        pair.answer = lambda method, path, headers, body: hang.wait(20) and None if method == "POST" else None
        result = self.judge(DesyncHttp2Validator, pair, answer_timeout=1.0)
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("time alone proves nothing", result.summary)


class ChanceTests(unittest.TestCase):
    """The decision without sockets: `Desync.round` itself is replaced by a server that answers by chance or by turns."""
    def confirmations(self, hits, tries=400):
        from harness.validators.desync_leg import Desync, Round
        from harness.validators.desync_http2_validator import tricks
        trick = tricks("http://127.0.0.1/cart")[0]
        count = 0
        for seed in range(tries):
            sends = Desync.__new__(Desync)
            answers = hits(random.Random(seed))

            async def fake(_trick, _requests, _name, answers=answers):
                answer = type("Got", (), {"response": 1})()
                return Round(hit=next(answers), counted=answer)
            sends.round = fake

            async def go(sends=sends):
                return (await sends.try_once(trick)).hit and (await sends.holds(trick, READ_REPEATS))[0]
            # Fixed orders: one in 12,870 alternates, so with the system's own this test would fail now and then.
            orders = random.Random(f"order {seed}")
            with mock.patch.object(random_order, "secrets", SimpleNamespace(SystemRandom=lambda orders=orders: orders)):
                count += asyncio.run(go())
        return count

    def test_chance_and_turns(self):
        def by_chance(p):
            def hits(rng):
                while True:
                    yield rng.random() < p
            return hits

        def by_turns(n):
            def hits(rng):
                at = rng.randrange(n)
                while True:
                    yield at % n == 0
                    at += 1
            return hits
        for p in (0.2, 0.5, 0.8):
            self.assertEqual(self.confirmations(by_chance(p)), 0, p)
        for n in (2, 3, 4):
            self.assertEqual(self.confirmations(by_turns(n)), 0, n)


class CaptureTests(DesyncCase):
    guests = False      # another client of a shared connection is what this check is about

    def test_capture_and_queue_confirm_on_a_shared_connection(self):
        for flaws, label, both in (("length_only shows_agent", "CL.TE", True), ("ignores_length", "CL.0", False),
                                   ("h2_length shows_agent", "H2.CL", True)):
            with self.subTest(label):
                pair = self.pair(flaws, upstream="shared")
                result = self.judge(RequestCaptureValidator, pair)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn(label, result.summary)
                self.assertEqual("the request line of another" in result.evidence.lower(), both)
                self.assertIn("our next read got the answer", result.evidence.lower())
                self.assertLessEqual(self.ctx.gate.mutating_headroom("f1", "request_capture")[1], 20)
                self.assertTrue(all(pair.guest(n) for n in range(5)))       # the connection was put back in order

    def test_without_http2_only_that_way_is_left_out(self):
        pair = self.pair("no_http2 shows_agent", upstream="shared")
        result = self.judge(RequestCaptureValidator, pair)
        self.assertEqual(result.status, self.judge(RequestCaptureValidator, self.pair("shows_agent", upstream="shared")).status)
        self.assertIn("H2.CL was left out", result.summary + result.evidence)
        self.assertNotIn("Not tested", result.summary)
        self.assertEqual(self.judge(DesyncHttp2Validator, pair).status, "skipped")

    def test_a_connection_that_stays_behind_is_named_first(self):
        pair = self.pair("ignores_length", upstream="shared")
        late = []

        def answer(method, path, headers, body):      # after the first repair the page is not what it was
            if ("connection", "close") in headers:
                late.append(path)
            return (500, "upstream answered out of turn") if late and path == "/cart" and method == "GET" else None
        pair.answer = answer
        with mock.patch.object(request_capture_validator, "_WAITS", (0.0,) * 3):
            result = self.judge(RequestCaptureValidator, pair)
        self.assertEqual(result.status, "inconclusive")
        self.assertTrue(result.summary.startswith("LEFT CHANGED"), result.summary)

    def test_look_alikes(self):
        for name, pair in (("they agree", self.pair("shows_agent", upstream="shared")),
                           ("a connection for each client", self.pair("length_only shows_agent")),
                           ("a connection for each request", self.pair("length_only shows_agent", upstream="fresh"))):
            with self.subTest(name):
                self.assertNotEqual(self.judge(RequestCaptureValidator, pair).status, "confirmed")
                self.assertTrue(pair.guest(1))

    def test_no_text_of_an_answer_is_kept(self):
        pair = self.pair("length_only shows_agent", upstream="shared")
        kept = []
        real = wire_raw._ok

        def noted(send, response, elapsed):
            kept.append(response.text)
            return real(send, response, elapsed)
        with mock.patch.object(wire_raw, "_ok", noted):
            self.judge(RequestCaptureValidator, pair)
        # The first four are the page and a random address, read in the ordinary way; the reads after a repair are the page.
        self.assertEqual({t for t in kept[4:]} - {"", "our marker"} - {PAGE + " "}, set())

    def test_only_on_practice_targets(self):
        pair = self.pair("length_only shows_agent", upstream="shared")
        result = self.judge(RequestCaptureValidator, pair, run=run_for("request_capture", practice=False))
        self.assertEqual(result.status, "skipped")
        self.assertEqual(pair.seen, [])


    def test_a_connection_the_front_server_ends_is_opened_anew(self):
        for every in (2, 3):
            for flaws, status in (("shows_agent", "not_confirmed"), ("length_only shows_agent", "confirmed")):
                answers = itertools.count()
                pair = self.pair(flaws, upstream="shared", closes=lambda answer, n=answers, every=every: next(n) % every == 0)
                result = self.judge(RequestCaptureValidator, pair)
                self.assertEqual(result.status, status, (every, flaws, result.summary))


class KeptConnectionTests(DesyncCase):
    def send(self, run, *requests, capability="desync_length", acquire=_no_wait, **kw):
        async def go():
            with mock.patch.object(run_context.global_throttle, "acquire_origin", acquire):
                async with KeptConnection(run, capability=capability, case_ref="f1") as at:
                    out = [await at.send(r, **kw) for r in requests]
                await run.aclose()
                return out
        return asyncio.run(go())

    def test_a_practice_only_check_is_refused_at_every_wire_send(self):
        pair = self.pair()
        [got] = self.send(run_for("request_capture", practice=False), WireRequest("GET", pair.base + "/cart"), capability="request_capture")
        self.assertFalse(got.executed)
        self.assertIn("no practice target", got.error)
        self.assertEqual(pair.front.accepted, 0)

    def test_a_hidden_request_passes_the_policy_too(self):
        pair = self.pair()
        for hidden in (WireRequest("GET", "http://other.test/x"), WireRequest("POST", pair.base + "/x")):
            [got] = self.send(run_for("desync_length"), WireRequest("POST", pair.base + "/cart", (("Content-Length", "1"),), b"x"), hidden=(hidden,))
            self.assertFalse(got.executed)
        self.assertEqual(pair.front.accepted, 0)

    def test_a_hidden_request_counts_as_a_request_everywhere(self):
        pair, asked, paced = self.pair("ignores_length"), [], []
        url = pair.base + "/hrsa"
        body = "GET /hrsa HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode()
        carrier = WireRequest("POST", pair.base + "/cart", (("Content-Length", str(len(body))),), body)
        without = WireRequest("POST", pair.base + "/cart", (("Content-Length", "1"),), b"x")     # it is asked about only
        hidden = (WireRequest("GET", url),)

        class Admission:
            back, refuses = 0, ""

            async def admit(self, method, url, headers=None, body=None, **_kw):
                asked.append((method, urlsplit(url).path))
                return SimpleNamespace(outcome="blocked", reason="no") if self.refuses in url and self.refuses else None

            def give_back(self, sends=1):
                self.back += sends

        async def acquire(origin, **_kw):
            paced.append(origin)
        for request, count in ((carrier, 2), (without, 1)):
            run = run_for("desync_length")
            run.admission = Admission()
            asked.clear(), paced.clear()
            self.send(run, request, hidden=hidden, acquire=acquire)
            self.assertEqual((run.budget.used, asked, paced), (count, [("POST", "/cart"), ("GET", "/hrsa")][:count], [pair.base] * count))
        before, run = len(pair.seen), run_for("desync_length")
        run.admission = Admission()
        run.admission.refuses = "/hrsa"         # a no to the hidden one holds the other back too
        [got] = self.send(run, carrier, hidden=hidden)
        self.assertEqual((got.executed, len(pair.seen), run.budget.used, run.admission.back), (False, before, 0, 1))

    def test_the_checks_own_limit_counts_a_hidden_request(self):
        pair = self.pair("ignores_length")
        result = self.judge(DesyncLengthValidator, pair, early_answer=False)
        self.assertEqual(result.status, "confirmed", result.summary)
        short = self.judge(DesyncLengthValidator, pair, early_answer=False, max_requests=60)
        self.assertEqual(short.status, "inconclusive", short.summary)
        self.assertLessEqual(self.ctx.budget.used, 60)
        self.assertGreaterEqual(self.ctx.budget.used, 59)
        self.assertIn("max_requests", short.summary)

    def test_a_refused_request_is_no_write_and_the_ceiling_holds(self):
        pair, run = self.pair(), run_for("desync_length", ceiling=2)
        form = WireRequest("POST", pair.base + "/cart", (("Content-Length", "1"),), b"x")
        got = self.send(run, form, form, form)
        self.assertEqual([g.executed for g in got], [True, True, False])
        self.assertEqual([m for m, _ in pair.seen], ["POST", "POST"])
        self.assertEqual(run.budget.used, 2)

    def test_a_connection_that_failed_gives_the_write_back(self):
        pair, run = self.pair(), run_for("desync_length", ceiling=2)
        pair.close()
        [got] = self.send(run, WireRequest("POST", pair.base + "/cart", (("Content-Length", "1"),), b"x"))
        self.assertFalse(got.executed)
        self.assertEqual(run.gate.mutating_headroom("f1", "desync_length")[1], 0)


class SwitchTests(unittest.TestCase):
    def test_shipped_off_and_each_switch_opens_its_check(self):
        import yaml
        from harness.testing_fixtures.dispatch import _CONFIG
        config = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))
        section = config["validators"]["http_request_smuggling"]
        self.assertEqual([leg for leg in DESYNC if ValidatorFactory(config).enabled(leg)], [])
        for leg, switches in DESYNC.items():
            for switch in switches:
                self.assertIs(section[switch], False)
                one = ValidatorFactory({"validators": {"http_request_smuggling": {**section, switch: True}}})
                self.assertEqual([x for x in DESYNC if one.enabled(x)], [leg])

    def test_nothing_is_sent_without_the_write_gate(self):
        pair = TwoServers("ignores_length")
        self.addCleanup(pair.close)
        for gate in ({"allow_mutating_replay": False}, {"ceiling": 5}):
            result = DesyncCase.judge(self, DesyncLengthValidator, pair, run=run_for("desync_length", **gate))
            self.assertEqual(result.status, "skipped")
        self.assertEqual(pair.seen, [])
    guests = False

    def test_a_reader_tells_the_answers_apart(self):
        reader = Reader(WireResponse(200, [], PAGE.encode()), WireResponse(404, [], b"nothing at /hrsa"), True)
        self.assertTrue(reader.is_for(WireResponse(404, [], b"nothing at /hrsb"), "hrsb"))
        self.assertFalse(reader.is_for(WireResponse(404, [], b"nothing at /hrsc"), "hrsb"))
        self.assertFalse(reader.is_for(WireResponse(200, [], PAGE.encode() + b" hrsb"), "hrsb"))


if __name__ == "__main__":
    unittest.main()
