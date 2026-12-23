"""The local subdomain takeover leg is passive: it sends nothing and judges
the captured exchange's own host with judge_takeover over its CNAME chain (DNS)
and the captured answer, the same rule as the Burp arm.

Caller-level: every test drives Orchestrator._validate_findings with the
transport faked below the gated client, so a send would be recorded, and DNS
faked at the validator's cname_chain seam."""
from __future__ import annotations

import asyncio
import socket
import unittest
from unittest.mock import patch

import httpx

from harness import plane_arms as pa
from harness.models import AgentReport
from harness.run_context import RunContext
from harness.test_confirmation_soundness_rve import _finding, _verdicts
from harness.test_default_history_caller import _exchange
from harness.test_unsent_not_negative_rvl import _response, _text
from harness.test_unsent_not_negative_rvu import _RvuBase
from harness.validators import subdomain_takeover_validator as stv
from harness.validators.subdomain_takeover_validator import SubdomainTakeoverValidator

UNCLAIMED = "There isn't a GitHub Pages site here."
_HOSTS = ("docs.shop.invalid",)


def _recording(sent):
    async def request(client, method, url, **kwargs):
        sent.append((method, str(url)))
        return _response(method, str(url), 200, "<h1>fetched</h1>")
    return request


class PassiveTakeoverCallerTests(_RvuBase, unittest.TestCase):
    def _run(self, *, chain, status=404, body=UNCLAIMED, url="http://docs.shop.invalid/", active=True):
        """One takeover finding through _validate_findings in an explicit run;
        returns (reports, sends recorded, DNS lookups made)."""
        sent: list = []
        lookups: list = []

        def dns(host):
            lookups.append(host)
            return chain
        ex = _exchange(url)
        ex.response_status = status
        # The body also links a provider host: it is never fetched.
        ex.response_body = _body_of(body)
        orch = self._orch(hosts=_HOSTS)
        orch.validator_registry.active_enabled = active
        orch.validator_registry.validators = {"subdomain_takeover": SubdomainTakeoverValidator()}

        async def go():
            async with RunContext.create(allowed_hosts=list(_HOSTS), max_requests=500,
                                         gate_config={"active_enabled": active,
                                                      "allow_mutating_replay": active}) as run:
                return await orch._validate_findings(
                    ex, [AgentReport(agent="subdomain_takeover", model="fake",
                                     findings=[_finding("subdomain_takeover")])],
                    run_context=run)
        with patch.object(httpx.AsyncClient, "request", _recording(sent)), \
                patch.object(stv, "cname_chain", dns):
            reports, _ = asyncio.run(go())
        self.assertTrue(reports, "the validator was not dispatched")
        return reports, sent, lookups

    def test_fingerprint_bound_by_cname_confirms_with_no_send(self):
        reports, sent, lookups = self._run(chain=["acme-docs.github.io"])
        self.assertEqual(sent, [])
        self.assertEqual(set(lookups), {"docs.shop.invalid"})
        self._assert_confirmed(reports)
        self.assertIn("acme-docs.github.io", _text(reports))
        self.assertIn("nothing was sent", _text(reports))

    def test_runs_in_a_passive_run(self):
        # Before: an active leg, skipped in a passive run. Now passive, it runs.
        reports, sent, _ = self._run(chain=["acme-docs.github.io"], active=False)
        self.assertEqual(sent, [])
        self._assert_confirmed(reports)

    def test_control_same_page_without_dns_binding_is_a_lead(self):
        reports, sent, _ = self._run(chain=[])
        self.assertEqual(sent, [])
        self.assertEqual([(r.status, r.confidence) for r in reports], [("supported", 0.4)], _verdicts(reports))
        self.assertFalse(any(r.confirmed for r in reports))

    def test_referenced_provider_host_is_not_fetched(self):
        # Before: acme-assets.github.io (a link in the body) was fetched. Now
        # only the exchange's own host is judged; an ordinary answer is a negative.
        reports, sent, lookups = self._run(chain=[], status=200, body="<html>docs</html>")
        self.assertEqual(sent, [])
        self.assertEqual(set(lookups), {"docs.shop.invalid"})
        self._assert_negative(reports)

    def test_cname_at_provider_with_a_404_is_a_lead(self):
        reports, _, _ = self._run(chain=["x.herokuapp.com"], body="Not Found")
        self.assertEqual([(r.status, r.confidence) for r in reports], [("supported", 0.5)], _verdicts(reports))

    def test_no_captured_answer_is_inconclusive(self):
        reports, sent, _ = self._run(chain=None, status=None, body="")
        self.assertEqual(sent, [])
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertIn("DNS lookup failed", _text(reports))

    def test_same_verdict_as_the_burp_arm(self):
        for chain, status, body in ((["a.github.io"], 404, UNCLAIMED), ([], 404, UNCLAIMED),
                                    (None, 200, "<p>ok</p>"), (["x.herokuapp.com"], 404, "nf")):
            with self.subTest(chain=chain, status=status):
                reports, _, _ = self._run(chain=chain, status=status, body=body)
                arm = pa.judge_subdomain_takeover(pa.SubdomainTakeoverObservation(
                    host="docs.shop.invalid", dns_resolved=chain is not None, cname_chain=chain or [],
                    response_status=status, response_body=_body_of(body)), {}, True)
                local = {"rejected": "not_confirmed"}.get(arm.status, arm.status)
                self.assertEqual([(r.status, r.confidence) for r in reports], [(local, arm.confidence)])


def _body_of(body):
    return body + ' <a href="https://acme-assets.github.io/">assets</a>'


class CnameChainTests(unittest.TestCase):
    def test_aliases_then_canonical_without_the_host(self):
        with patch.object(socket, "gethostbyname_ex",
                          return_value=("C.Fastly.net.", ["docs.shop.test", "b.github.io"], ["1.2.3.4"])):
            self.assertEqual(stv.cname_chain("Docs.Shop.Test."), ["b.github.io", "c.fastly.net"])

    def test_no_cname_and_failed_lookup(self):
        with patch.object(socket, "gethostbyname_ex", return_value=("docs.shop.test", [], ["1.2.3.4"])):
            self.assertEqual(stv.cname_chain("docs.shop.test"), [])
        with patch.object(socket, "gethostbyname_ex", side_effect=socket.gaierror("nx")):
            self.assertIsNone(stv.cname_chain("docs.shop.test"))


if __name__ == "__main__":
    unittest.main()
