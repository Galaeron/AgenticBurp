"""The smuggling validator's wire path: byte-exact framing against loopback
fixtures. Confirmed only on a real CL.TE front/back pair; the same pair with
the desync closed and a single server are the negative controls."""
import asyncio
import unittest

from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.wire_servers import DesyncPair, RawH1Server
from harness.validators.http_request_smuggling_validator import HttpRequestSmugglingValidator


def _finding():
    return Finding(vulnerability_class="http_request_smuggling", severity="high", confidence=0.5,
                   summary="smuggling", evidence="candidate", suggested_test="probe",
                   basis="derived")


def _validate(url, *, max_requests=20, mutating=True, hosts=("127.0.0.1",)):
    ctx = RunContext.create(allowed_hosts=list(hosts), max_requests=max_requests,
                            gate_config={"active_enabled": True,
                                         "allow_mutating_replay": mutating})
    v = HttpRequestSmugglingValidator(timeout=2.0, run_context=ctx, allowed_hosts=["127.0.0.1"])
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
        # baseline, probe, follow-up, re-baseline; then it stops
        self.assertEqual(ctx.budget.used, 4)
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


if __name__ == "__main__":
    unittest.main()
