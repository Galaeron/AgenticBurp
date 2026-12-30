"""Every send has an end in time and in size, whatever the server does (harness/answer_limits.py)."""
import asyncio
import gzip
import json
import tempfile
import time
import tracemalloc
import unittest

import httpx

from harness import answer_limits, message_settings, safety_gate, transport_burst, wire_raw
from harness.answer_limits import AnswerCut, AnswerLimits, AnswerTooLarge, AnswerTooSlow
from harness.message_settings import MessageSettings
from harness.models import Finding, HttpExchange
from harness.run_context import CaseRun, RunContext, TypedRequest, bind_case
from harness.test_socket_messages import imported
from harness.test_transport_burst import _server_context
from harness.testing_fixtures.endless_server import EndlessServer, packed
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.base import ValidationResult, Validator
from harness.validators.inband_injection_validator import InbandInjectionValidator

setUpModule, tearDownModule = module_temp_store()
MOST = 300_000
LONG = 20.0         # far above every limit here: a send that runs into it was not ended by its own


class _Base(unittest.TestCase):
    def serve(self, **kw):
        packed("gzip")          # made before a clock runs: the server answers all copies on one thread
        server = EndlessServer(**kw)
        self.addCleanup(server.__exit__)
        return server

    def run_on(self, server, work, seconds=0.6, most=MOST, **transport):
        """work(run, view of one dispatch); fails when it takes far longer than the limit."""
        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], timeout=LONG, max_requests=200, gate_config={
                    "active_enabled": True, "allow_mutating_replay": True, "max_burst_size": 6,
                    "mutating_ceiling_by_check": {"t": 60}}, config={"transport": {
                        "max_seconds_per_answer": seconds, "max_answer_bytes": most, "burst_sync": "last_byte", **transport}}) as run:
                view = CaseRun(run, "case-1")
                return await asyncio.wait_for(work(view), LONG)
        return asyncio.run(go())

    def get(self, server, path, wait=None, **limits):
        request = TypedRequest("GET", server.base + path, wait_seconds=wait)
        return self.run_on(server, lambda run: run.target_transport().execute(request, capability="t"), **limits)

    def is_cut(self, out, kind=AnswerCut):
        self.assertEqual((out.outcome, out.status, out.body, out.ok), ("error", None, "", False))
        self.assertIn("the answer was cut", out.error)
        self.assertIn(out.artifact.transport_outcome.partition(":")[2], [k.__name__ for k in (AnswerTooSlow, AnswerTooLarge) if issubclass(k, kind)])


class RunTransportTests(_Base):
    def test_a_server_that_drips_is_given_up(self):
        server = self.serve()
        for path in ("/drip", "/drip-head"):
            for wait in (None, 0.3):
                with self.subTest(path=path, wait=wait):
                    started = time.monotonic()
                    self.is_cut(self.get(server, path, wait), AnswerTooSlow)
                    self.assertGreaterEqual(time.monotonic() - started, 0.6 + (wait or 0))

    def test_a_body_without_end_is_read_to_the_limit_only(self):
        server = self.serve()
        self.is_cut(self.get(server, "/endless", seconds=LONG), AnswerTooLarge)
        self.assertLess(server.sent, 60_000_000)

    def test_a_packed_body_is_counted_as_it_unpacks(self):
        server = self.serve()
        for coding in ("gzip", "deflate", "raw-deflate", "br", "zstd", "twice"):
            with self.subTest(coding=coding):
                self.is_cut(self.get(server, "/bomb-" + coding, seconds=LONG), AnswerTooLarge)
                out = self.get(server, "/ok-" + coding, seconds=LONG)
                self.assertEqual((out.status, out.body), (200, "aaaaa"))

    def test_unpacking_never_holds_much_more_than_the_limit(self):
        for coding in ("gzip", "deflate", "br", "zstd", "twice"):
            name, data = packed(coding)
            decoder = answer_limits.decoder_for([("Content-Encoding", name)], AnswerLimits(max_bytes=MOST))
            tracemalloc.start()
            with self.subTest(coding=coding), self.assertRaises(AnswerTooLarge):
                decoder.decode(data)
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            self.assertLess(peak, 6_000_000, coding)

    def test_a_server_that_never_reads(self):
        server = self.serve()
        request = TypedRequest("POST", server.base + "/never", body="a" * 12_000_000)
        self.is_cut(self.run_on(server, lambda run: run.target_transport().execute(request, capability="t")), AnswerTooSlow)

    def test_slow_but_whole_is_an_answer(self):
        server = self.serve()
        for wait in (None, 0.3):
            out = self.get(server, "/slow", wait, seconds=10)
            self.assertEqual((out.outcome, out.status, out.body, out.cut), ("ok", 200, "a" * 20, ""))
        # A proof by delay gets the seconds it asks for on top of the limit, a plain send does not.
        self.assertEqual(self.get(server, "/slow", 3.0, seconds=0.6).status, 200)
        self.is_cut(self.get(server, "/slow", None, seconds=0.6), AnswerTooSlow)

    def test_a_stop_of_the_run_is_a_stop_and_no_cut(self):
        server = self.serve()

        async def work(run):
            task = asyncio.ensure_future(run.target_transport().execute(TypedRequest("GET", server.base + "/drip"), capability="t"))
            await asyncio.sleep(0.3)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.run_on(server, work, seconds=LONG)

    def test_the_gated_client_of_a_check_says_so_too(self):
        server = self.serve()

        async def work(run):
            for of_run in (run, None):
                async with safety_gate.GatedAsyncClient(run.gate, "t", run_context=of_run, timeout=LONG) as client:
                    with answer_limits.bound(AnswerLimits(0.6, MOST)):
                        with self.assertRaises(AnswerTooSlow):
                            await client.get(server.base + "/drip")
                        with self.assertRaises(AnswerTooLarge):
                            await client.get(server.base + "/bomb-gzip")
                        self.assertEqual((await client.get(server.base + "/ok-gzip")).text, "aaaaa")
        self.run_on(server, work)

    def test_the_limits_come_from_the_config_and_there_is_always_one(self):
        self.assertEqual(answer_limits.of(RunContext.create(allowed_hosts=["127.0.0.1"]), 5), AnswerLimits(65.0, 33_554_432))
        for bad in (0, -1):
            run = RunContext.create(allowed_hosts=["127.0.0.1"], config={"transport": {"max_seconds_per_answer": bad, "max_answer_bytes": bad}})
            self.assertEqual(answer_limits.of(run), AnswerLimits())
        self.assertEqual(answer_limits.of(None), answer_limits.current())


class DecoderTests(unittest.TestCase):
    def test_it_reads_what_httpx_reads(self):
        text = bytes(range(256)) * 700
        cases = [(c, d) for c, d in (packed(c, 5000) for c in ("gzip", "deflate", "raw-deflate", "br", "zstd", "twice"))]
        cases += [("gzip", gzip.compress(text)), ("gzip", gzip.compress(text)[:-9]), ("gzip", gzip.compress(b"a") + b"rest"), ("identity", text),
                  ("no-such", text), ("gzip", b""), ("br", b""), ("zstd", packed("zstd", 9)[1] * 3)]
        for coding, data in cases:
            theirs = httpx.Response(200, headers={"Content-Encoding": coding}, content=data).content
            for step in (1, 7, len(data) or 1):
                decoder = answer_limits.decoder_for([("content-encoding", coding)], AnswerLimits())
                ours = b"".join(decoder.decode(data[i:i + step]) for i in range(0, len(data), step)) + decoder.flush()
                self.assertEqual(ours, theirs, (coding, step))
        for coding in ("gzip", "br", "zstd"):
            with self.assertRaises(httpx.DecodingError):
                answer_limits.decoder_for([("content-encoding", coding)], AnswerLimits()).decode(b"no such thing at all")


class BurstTests(_Base):
    def burst(self, server, paths, **options):
        requests = [TypedRequest("GET" if p != "/never" else "POST", server.base + p, body="a" if p == "/never" else None) for p in paths]
        return self.run_on(server, lambda run: run.target_transport().execute_burst(requests, capability="t"), **options)

    def test_each_copy_has_an_end_and_the_others_their_answer(self):
        with tempfile.TemporaryDirectory() as tmp:
            for mode in ("gather", "last_byte", "single_packet"):
                options = {}
                server = self.serve(tls=_server_context(tmp, ["h2"])) if mode == "single_packet" else self.serve()
                if mode == "single_packet":
                    if transport_burst._h2_module() is None:
                        self.skipTest("the optional h2 package is not installed")
                    options["tls"] = {"ca_bundle": None, "fixture_insecure_origins": [server.base], "fixture_insecure_reason": "test"}
                with self.subTest(mode=mode):
                    outs = self.burst(server, ["/drip", "/endless", "/bomb-gzip", "/ok"], seconds=4.0, burst_sync=mode, **options)
                    self.assertEqual(outs.dispatch["mode"], mode)
                    self.is_cut(outs[0], AnswerTooSlow)
                    self.is_cut(outs[1], AnswerTooLarge)
                    self.is_cut(outs[2], AnswerTooLarge)
                    self.assertEqual((outs[3].status, outs[3].body), (200, "aaaaa"))


class WireTests(_Base):
    def raw(self, server, path, body=b"", **limits):
        return self.run_on(server, lambda run: wire_raw.send_raw_h1(run, "POST" if body else "GET", server.base + path, body=body, capability="t",
                                                                   timeout=LONG), **limits)

    def test_a_byte_exact_send(self):
        server = self.serve()
        for path, kind, limits in (("/drip", AnswerTooSlow, {}), ("/drip-head", AnswerTooSlow, {}), ("/endless", AnswerTooLarge, {"seconds": LONG}),
                                   ("/bomb-gzip", AnswerTooLarge, {"seconds": LONG})):
            with self.subTest(path=path):
                result = self.raw(server, path, **limits)
                self.is_cut(result.outcomes[0], kind)
                self.assertEqual(result.responses, [None])
        self.is_cut(self.raw(server, "/never", b"a" * 12_000_000).outcomes[0], AnswerTooSlow)
        self.assertEqual(self.raw(server, "/slow", seconds=10).responses[0].body, b"a" * 20)

    def test_a_kept_connection(self):
        server = self.serve()

        def ask(path, http2, body=b"", timeout=LONG, **limits):
            async def go(run):
                async with wire_raw.KeptConnection(run, capability="t", http2=http2, timeout=timeout) as at:
                    got = await at.send(wire_raw.WireRequest("POST" if body else "GET", server.base + path, body=body))
                    return got.outcomes[0], got.responses[0], got.error, at.usable
            return self.run_on(server, go, **limits)
        for http2 in (False, True):
            for path in ("/endless", "/bomb-gzip"):
                with self.subTest(path=path, http2=http2):
                    outcome, response, _, usable = ask(path, http2, seconds=LONG)
                    self.assertIn("the answer was cut", outcome.error)
                    self.assertEqual((response, usable), (None, False))
            with self.subTest("drip", http2=http2):
                outcome, response, error, usable = ask("/drip", http2)
                self.assertTrue(error.startswith("timeout"), error)
                self.assertEqual((outcome.outcome, response, usable), ("error", None, False))
            self.assertEqual(ask("/ok", http2)[1].body, b"aaaaa")
        self.assertTrue(ask("/never", False, b"a" * 12_000_000)[2].startswith("timeout"))

    def test_what_is_left_on_a_kept_connection_is_read_for_a_while_only(self):
        async def go(run):
            at = wire_raw.KeptConnection(run, capability="t", timeout=0.5)
            at._reader = asyncio.StreamReader()

            async def more():
                while True:
                    at._reader.feed_data(b"x")
                    await asyncio.sleep(0.02)
            feeding = asyncio.ensure_future(more())
            try:
                return await asyncio.wait_for(at.empty(), 5)
            finally:
                feeding.cancel()
        self.assertGreater(self.run_on(self.serve(), go), 5)

    def test_a_single_packet(self):
        server = self.serve()

        def send(paths, **limits):
            requests = [wire_raw.WireRequest("POST", server.base + p, body=b"ab") for p in paths]
            return self.run_on(server, lambda run: wire_raw.send_h2_single_packet(run, requests, capability="t", timeout=LONG), **limits)
        result = send(["/drip", "/endless", "/bomb-gzip", "/ok"], seconds=4.0)
        self.assertEqual(result.mode, wire_raw.MODE_H2_SINGLE_PACKET, result.error)
        self.assertEqual([o.outcome for o in result.outcomes], ["error", "error", "error", "ok"])
        self.assertTrue(all("the answer was cut" in o.error for o in result.outcomes[:3]), [o.error for o in result.outcomes])
        self.assertEqual(result.responses[3].body, b"aaaaa")
        self.assertEqual([o.outcome for o in send(["/never", "/ok"]).outcomes], ["error", "error"])


class StreamAndSocketTests(_Base):
    def test_a_stream_says_that_it_had_not_ended(self):
        server = self.serve()
        with message_settings.bound(MessageSettings(event_streams=True, connection_seconds=0.4)):
            out = self.get(server, "/events", seconds=LONG)
            self.assertEqual((out.outcome, out.status), ("ok", 200))
            self.assertIn("had not ended", out.cut)
            self.is_cut(self.get(server, "/drip"), AnswerTooSlow)
            self.assertEqual(self.get(server, "/ok").cut, "")
        with message_settings.bound(MessageSettings(event_streams=True, connection_seconds=LONG)):     # the limit of the send is the smaller one
            self.assertIn("had not ended", self.get(server, "/events").cut)

    def say(self, server, path, message, seconds=2.0, body=None, **settings):
        with message_settings.bound(MessageSettings(websocket=True, read_messages=frozenset({"ask"}), **settings)):
            [exchange] = imported(server.base, path, [("send", message)])
            return self.run_on(server, lambda run: run.target_transport().execute(
                TypedRequest(exchange.method, exchange.url, body=body or exchange.request_body or None), capability="t"), seconds=seconds)

    def test_a_socket(self):
        server = self.serve()
        put = {"type": "put", "text": "a"}
        for path in ("/ws-never", "/ws-pings"):
            with self.subTest(path=path):
                self.is_cut(self.say(server, path, put, body=json.dumps({**put, "text": "a" * 12_000_000})), AnswerTooSlow)
        self.is_cut(self.say(server, "/ws-big", {"type": "ask"}, seconds=LONG, max_stream_bytes=5000), AnswerTooLarge)
        out = self.say(server, "/ws-chat", {"type": "ask"}, seconds=LONG, connection_seconds=1.0)
        self.assertEqual(out.status, 200)
        self.assertIn("still came", out.cut)
        self.assertIn("still", self.say(server, "/ws-chat", {"type": "ask"}, seconds=LONG, connection_seconds=1.0, max_stream_bytes=10**6).cut)
        self.assertIn("after 20 bytes", self.say(server, "/ws-chat", {"type": "ask"}, seconds=LONG, connection_seconds=9.0, max_stream_bytes=20).cut)


class _Says(Validator):
    """A check that reports what it is told to, after one send."""
    name = "says"

    def __init__(self, url, run, status, control):
        self.run_context, self.url, self.says = run, url, (status, control)

    def can_validate(self, *_a, **_k):
        return True

    async def validate(self, finding, exchange):
        await self.run_context.target_transport().execute(TypedRequest("GET", self.url), capability="t")
        return ValidationResult(self.name, self.says[0], "x", summary="done.", control_outcome=self.says[1])


class VerdictTests(_Base):
    def test_a_negative_with_a_cut_answer_is_not_decided(self):
        server = self.serve()
        for path, status, control, wanted in (
                ("/drip", "not_confirmed", "", "inconclusive"), ("/drip", "not_confirmed", "control_held", "inconclusive"),
                ("/bomb-gzip", "not_confirmed", "control_held", "inconclusive"), ("/ok", "not_confirmed", "control_held", "not_confirmed"),
                ("/ok", "not_confirmed", "", "not_confirmed"), ("/drip", "skipped", "", "skipped"),
                ("/events", "not_confirmed", "", "inconclusive"), ("/events", "not_confirmed", "control_held", "not_confirmed")):
            async def work(run, path=path, status=status, control=control):
                check = bind_case(_Says(server.base + path, run, status, control), "case-2")
                other = bind_case(_Says(server.base + "/ok", run, "not_confirmed", ""), "case-3")
                return await check.validate(None, None), await other.validate(None, None)
            with self.subTest(path=path, status=status, control=control), message_settings.bound(
                    MessageSettings(event_streams=True, connection_seconds=0.2)):
                result, other = self.run_on(server, work)
                self.assertEqual((result.status, result.confirmed), (wanted, False))
                self.assertEqual(other.status, "not_confirmed")         # the cut answer belongs to one dispatch
                if wanted == "inconclusive":
                    self.assertIn("not whole", result.limitation)
                    self.assertEqual(result.control_outcome, "")

    def test_a_real_check_on_a_server_without_end(self):
        server = self.serve()
        finding = Finding(vulnerability_class="SQL Injection", confidence=0.5, severity="medium", summary="s", evidence="", suggested_test="",
                          basis="derived", finding_id="f-1", parameter_name="q", parameter_location="query")

        async def work(run):
            return await bind_case(InbandInjectionValidator(allowed_hosts=["127.0.0.1"], run_context=run), "f-1").validate(
                finding, HttpExchange(url=server.base + "/drip?q=1", method="GET", response_status=200, response_body="a"))
        result = self.run_on(server, work, seconds=0.2)
        self.assertNotIn(result.status, ("confirmed", "not_confirmed"), result.summary)


if __name__ == "__main__":
    unittest.main()
