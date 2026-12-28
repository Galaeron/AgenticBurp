"""The smuggling validator's wire path: byte-exact framing against loopback
fixtures. Confirmed only on a real CL.TE front/back pair; the same pair with
the desync closed and a single server are the negative controls."""
import asyncio
import itertools
import random
import unittest
from unittest import mock

from harness import run_context, wire_raw
from harness.models import Finding, HttpExchange
from harness.run_context import CaseRun, RunContext
from harness.testing_fixtures.dispatch import DispatchCase
from harness.testing_fixtures.fake_run import make_run
from harness.testing_fixtures.wire_servers import DesyncPair, H2Server, RawH1Server
from harness.validators.http_request_smuggling_validator import _CONTROL_ORDERS, _STEADY_READS, HttpRequestSmugglingValidator


def _finding():
    return Finding(vulnerability_class="http_request_smuggling", severity="high", confidence=0.5,
                   summary="smuggling", evidence="candidate", suggested_test="probe",
                   basis="derived")


def _validate(url, *, max_requests=20, mutating=True, hosts=("127.0.0.1",)):
    ctx = RunContext.create(allowed_hosts=list(hosts), max_requests=max_requests,
                            gate_config={"active_enabled": True,
                                         "allow_mutating_replay": mutating})
    v = HttpRequestSmugglingValidator(timeout=2.0, run_context=ctx, allowed_hosts=["127.0.0.1"],
                                     raw_wire=True)
    exchange = HttpExchange(url=url, method="GET", response_status=200, response_body="shop page")

    async def go():
        try:
            return await v.validate(_finding(), exchange)
        finally:
            await ctx.aclose()
    return asyncio.run(go()), ctx


class SmugglingWireTests(unittest.TestCase):
    def test_cl_te_pair_is_confirmed(self):
        pair = DesyncPair()
        self.addCleanup(pair.close)
        result, ctx = _validate(pair.base + "/cart")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("CL_TE", result.summary)
        self.assertIn("byte-exact", result.evidence)
        # baseline, probe, follow-up, re-baseline, and the same three with a well-formed POST
        # (whose GET changes nothing, so there is no third); then it stops
        self.assertEqual(ctx.budget.used, 6)
        self.assertTrue(any(p.startswith("/hrs") for p in pair.back_paths))

    def test_control_the_pair_with_the_desync_closed_is_not_confirmed(self):
        pair = DesyncPair(front_uses_te=True)
        self.addCleanup(pair.close)
        result, _ = _validate(pair.base + "/cart")
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertFalse(result.confirmed)
        self.assertIn("No HTTP Request Smuggling anomalies", result.summary)
        self.assertFalse(any(p.startswith("/hrs") for p in pair.back_paths))

    def test_control_a_single_server_is_not_confirmed(self):
        server = RawH1Server(status_for=lambda path: 200 if path == "/cart" else 404)
        self.addCleanup(server.close)
        result, _ = _validate(server.base + "/cart")
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertFalse(result.confirmed)
        # every probe went out with both framing headers as written
        probes = [r for r in server.received if r.startswith(b"POST ")]
        self.assertTrue(probes)
        self.assertTrue(all(b"Transfer-Encoding: chunked" in p or b"Transfer-Encoding:  chunked" in p
                            for p in probes))
        self.assertTrue(any(b"Content-Length: " in p and b"Transfer-encoding: identity" in p
                            for p in probes))

    def test_refused_probes_are_not_a_negative(self):
        server = RawH1Server()
        self.addCleanup(server.close)
        result, ctx = _validate(server.base + "/cart", mutating=False)
        self.assertNotEqual(result.status, "confirmed")
        self.assertNotIn("No HTTP Request Smuggling anomalies", result.summary)
        self.assertFalse(any(r.startswith(b"POST ") for r in server.received))

    def test_out_of_scope_target_is_never_contacted(self):
        server = RawH1Server()
        self.addCleanup(server.close)
        result, ctx = _validate(server.base + "/cart", hosts=("other.test",))
        self.assertNotEqual(result.status, "confirmed")
        self.assertEqual(server.accepted, 0)
        self.assertEqual(ctx.budget.used, 0)


class _Dispatched(DispatchCase, unittest.TestCase):
    """The leg as a run dispatches it, on the shipped settings but for the switch."""
    def run_leg(self, url, *, raw_wire=True):
        exchange = HttpExchange(url=url, method="GET", response_status=200, response_body="shop page")
        with mock.patch.object(run_context.global_throttle, "acquire_origin", _no_wait):
            (report,) = self.dispatch(exchange, "http_request_smuggling", ["http_request_smuggling"],
                                      settings={"http_request_smuggling": {"raw_wire": raw_wire, "timeout": 2.0}})
        self.report = report
        return report.status


async def _no_wait(*_a, **_kw):
    return None


class DispatchedSmugglingTests(_Dispatched, unittest.TestCase):
    def pair(self, **kw):
        pair = DesyncPair(**kw)
        self.addCleanup(pair.close)
        return pair

    def test_a_desynced_pair_confirms(self):
        for echo in (True, False):      # its 404 page names the address, or does not
            with self.subTest(echo=echo):
                pair = self.pair(echo=echo)
                self.assertEqual(self.run_leg(pair.base + "/cart"), "confirmed", self.report.summary)
                self.assertIn("control:", self.report.evidence)

    def test_the_same_pair_without_the_desync_does_not(self):
        self.assertEqual(self.run_leg(self.pair(front_uses_te=True).base + "/cart"), "not_confirmed")

    def test_switched_off_no_probe_is_framed_by_hand(self):
        # The probes stay on the run's own client, one Content-Length each, as before.
        server = RawH1Server(status_for=lambda path: 200)
        self.addCleanup(server.close)
        self.assertNotEqual(self.run_leg(server.base + "/cart", raw_wire=False), "confirmed")
        pair = self.pair()
        self.assertNotEqual(self.run_leg(pair.base + "/cart", raw_wire=False), "confirmed")
        self.assertNotIn("byte-exact", self.report.summary + self.report.evidence)

    def test_the_shipped_switch_is_off(self):
        import yaml
        from harness.testing_fixtures.dispatch import _CONFIG
        section = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))["validators"]["http_request_smuggling"]
        self.assertIs(section["raw_wire"], False)
        self.assertFalse(HttpRequestSmugglingValidator().raw_wire)


class StrayNotFoundTests(unittest.TestCase):
    """A site that answers 404 now and then, with no desync anywhere."""
    def verdict(self, missing):
        numbers = itertools.count()
        server = RawH1Server(status_for=lambda path: 404 if missing(next(numbers)) else 200)
        self.addCleanup(server.close)
        return _validate(server.base + "/cart", max_requests=80)[0]

    def test_one_back_end_of_several_that_lacks_the_page(self):
        for n in range(2, 8):
            for offset in range(1, n + 1):
                with self.subTest(n=n, offset=offset):
                    self.assertNotEqual(self.verdict(lambda i, n=n, o=offset: i % n == o % n and i > 0).status,
                                        "confirmed")

    def test_random_ones(self):
        rng = random.Random(7)
        for _ in range(40):
            self.assertNotEqual(self.verdict(lambda i: i > 0 and rng.random() < 0.33).status, "confirmed")

    def after_posts(self, gone):
        """The verdict on a page whose answer depends on the last POST: `gone(post, n)` says
        whether the n-th GET after `post` (its bytes) gets a 404."""
        state = {"post": b"", "gets": 0}

        class _Seen(list):
            def __setitem__(self, index, raw):
                if raw.startswith(b"POST ") and raw != state["post"]:
                    state.update(post=raw, gets=0)
                super().__setitem__(index, raw)
        server = RawH1Server(status_for=lambda path: status())
        self.addCleanup(server.close)
        server.received = _Seen()

        def status():
            if server.received[-1].startswith(b"POST "):
                return 200
            state["gets"] += 1
            return 404 if state["post"] and gone(state["post"], state["gets"]) else 200
        return _validate(server.base + "/cart", max_requests=80)[0]

    def test_a_page_that_disappears_after_any_post_is_the_control_s_doing(self):
        result = self.after_posts(lambda post, n: n == 1)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("a well-formed POST was followed by the same change", result.evidence)

    def test_plain_reads_must_all_answer_as_before(self):
        def desynced(post, n):
            return b"transfer-encoding:" in post.lower() and n == 1
        self.assertEqual(self.after_posts(desynced).status, "confirmed")
        for read in (4, 11, _STEADY_READS + 1):     # the last round had one or two reads of its own
            with self.subTest(read=read):
                result = self.after_posts(lambda post, n, r=read: desynced(post, n) or n == r)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertIn("the page alone answered 404 as well", result.evidence)

    def test_no_order_matches_back_ends_asked_in_turn(self):
        def confirms(order, n, lacking, offset):
            asked = itertools.count(offset)

            def missing():
                return next(asked) % n in lacking

            def turn():         # (the follow-up was a hit, it settled)
                missing()
                return (True, not missing()) if missing() else (False, True)
            return turn() == (True, True) and all(
                (turn()[0] is False) if which == "C" else (turn() == (True, True)) for which in order)
        self.assertGreaterEqual(len(_CONTROL_ORDERS), 16)
        for order in _CONTROL_ORDERS:
            self.assertEqual(sorted(order), sorted("PPPCCC"))
            for n in range(2, 13):
                for other in range(n):
                    self.assertFalse(any(confirms(order, n, {0, other}, o) for o in range(n)), (order, n, other))


class SinglePacketDispatchTests(DispatchCase, unittest.TestCase):
    def test_a_dispatched_check_reaches_the_wire(self):
        # A dispatched check holds a view of its run, not the run.
        for ctx in (make_run(), bind_case_view(make_run())):
            self.assertTrue(wire_raw.real_network(ctx))
        with mock.patch("httpx.AsyncClient.request", _no_wait):
            self.assertFalse(wire_raw.real_network(bind_case_view(make_run())))
        self.assertFalse(wire_raw.real_network(object()))

    def test_a_dispatched_burst_goes_out_in_one_packet(self):
        server = H2Server()
        self.addCleanup(server.close)
        exchange = HttpExchange(url=server.base + "/api/items/42/reserve", method="POST", request_body='{"n": 1}',
                                request_headers={"Content-Type": "application/json"}, response_status=200,
                                response_body='{"reserved": true}')
        modes = []
        real = wire_raw.send_h2_single_packet

        async def noted(*args, **kwargs):
            result = await real(*args, **kwargs)
            modes.append(result.mode)
            return result
        with mock.patch.object(wire_raw, "send_h2_single_packet", noted):
            self.dispatch(exchange, "race_condition", ["race_condition"], settings={"max_burst_size": 5},
                          transport={"http2": True})
        self.assertIn(wire_raw.MODE_H2_SINGLE_PACKET, modes)

    def test_the_ceiling_counts_by_the_caller_s_own_case(self):
        run = make_run(gate_config={"active_enabled": True, "allow_mutating_replay": True})
        view = CaseRun(run, "case-1")
        server = RawH1Server()
        self.addCleanup(server.close)

        async def go():
            return [await wire_raw.send_raw_h1(view, "POST", server.base + "/x", headers=[], body=b"",
                                               capability="http_request_smuggling_validator") for _ in range(3)]
        sent = asyncio.run(go())
        # The dispatch's case names the record; it is no per-finding ceiling of 1.
        self.assertEqual([r.executed for r in sent], [True] * 3)
        asyncio.run(run.aclose())


def bind_case_view(run):
    return CaseRun(run, "case-1")


if __name__ == "__main__":
    unittest.main()
