"""The local subdomain takeover leg is passive: it sends nothing and judges
the captured exchange's own host with judge_takeover over its CNAME chain (DNS)
and the captured answer, the same rule as the Burp arm.

Caller-level: every test drives Orchestrator._validate_findings with the
transport faked below the gated client, so a send would be recorded, and DNS
faked at the validator's cname_chain seam."""
from __future__ import annotations

import asyncio
import unittest
from unittest.mock import patch

import dns.exception
import dns.resolver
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
    def _run(self, *, chain, status=404, body=UNCLAIMED, url="http://docs.shop.invalid/", active=True,
             dangling=False):
        """One takeover finding through _validate_findings in an explicit run;
        returns (reports, sends recorded, DNS lookups made)."""
        sent: list = []
        lookups: list = []

        def dns(host):
            lookups.append(host)
            return None if chain is None else stv.CnameChain(list(chain), dangling)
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

    def test_dangling_cname_into_a_watched_provider_is_a_strong_lead_with_no_send(self):
        # The host's CNAME target does not exist (NXDOMAIN) under herokuapp.com:
        # the classic dangling CNAME, judged from DNS alone (no captured answer needed).
        # Supported, not confirmed: DNS shows the name is free, not that it can be claimed.
        reports, sent, _ = self._run(chain=["gone-docs.herokuapp.com"], dangling=True, status=None, body="")
        self.assertEqual(sent, [])
        self.assertEqual([(r.status, r.confidence) for r in reports], [("supported", 0.6)], _verdicts(reports))
        self.assertFalse(any(r.confirmed for r in reports))
        self.assertIn("NXDOMAIN", _text(reports))
        self.assertIn("gone-docs.herokuapp.com", _text(reports))

    def test_control_same_chain_whose_target_exists_is_not_confirmed(self):
        reports, _, _ = self._run(chain=["gone-docs.herokuapp.com"], dangling=False, status=None, body="")
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))

    def test_dangling_cname_outside_the_watched_providers_is_no_takeover(self):
        reports, sent, _ = self._run(chain=["old.partner-cdn.invalid"], dangling=True, status=200,
                                     body="<html>docs</html>")
        self.assertEqual(sent, [])
        self._assert_negative(reports)
        self.assertFalse(any(r.confirmed for r in reports))

    def test_same_verdict_as_the_burp_arm(self):
        for chain, dangling, status, body in (
                (["a.github.io"], False, 404, UNCLAIMED), ([], False, 404, UNCLAIMED),
                (None, False, 200, "<p>ok</p>"), (["x.herokuapp.com"], False, 404, "nf"),
                (["x.herokuapp.com"], True, None, ""), (["old.partner.invalid"], True, 200, "<p>ok</p>")):
            with self.subTest(chain=chain, dangling=dangling, status=status):
                reports, _, _ = self._run(chain=chain, dangling=dangling, status=status, body=body)
                arm = pa.judge_subdomain_takeover(pa.SubdomainTakeoverObservation(
                    host="docs.shop.invalid", dns_resolved=chain is not None, cname_chain=chain or [],
                    cname_dangling=dangling, response_status=status,
                    response_body=_body_of(body) if body else ""), {}, True)
                local = {"rejected": "not_confirmed"}.get(arm.status, arm.status)
                self.assertEqual([(r.status, r.confidence) for r in reports], [(local, arm.confidence)])

    def test_burp_arm_without_dns_ignores_a_dangling_flag(self):
        arm = pa.judge_subdomain_takeover(pa.SubdomainTakeoverObservation(
            host="docs.shop.invalid", dns_resolved=False, cname_chain=["x.herokuapp.com"],
            cname_dangling=True, response_status=None), {}, True)
        self.assertEqual(arm.status, "inconclusive")


def _body_of(body):
    return body + ' <a href="https://acme-assets.github.io/">assets</a>'


def _lookup(records, nxdomain=(), fail=()):
    """A fake CNAME lookup: name -> target, NoSuchName for `nxdomain`, a DNS
    timeout for `fail`, None (no CNAME) otherwise. Records the names queried."""
    asked: list[str] = []

    def lookup(name):
        asked.append(name)
        if name in fail:
            raise dns.exception.Timeout()
        if name in nxdomain:
            raise stv.NoSuchName(name)
        return records.get(name)
    return lookup, asked


class CnameChainTests(unittest.TestCase):
    def test_plain_chain_followed_hop_by_hop_and_normalized(self):
        lookup, asked = _lookup({"docs.shop.test": "Shop.Example.NET.", "shop.example.net": "x.github.io."})
        self.assertEqual(stv.cname_chain("Docs.Shop.Test.", lookup),
                         stv.CnameChain(["shop.example.net", "x.github.io"], False))
        self.assertEqual(asked, ["docs.shop.test", "shop.example.net", "x.github.io"])

    def test_no_cname_is_an_empty_chain(self):
        lookup, _ = _lookup({})
        self.assertEqual(stv.cname_chain("docs.shop.test", lookup), stv.CnameChain([], False))
        self.assertEqual(stv.cname_chain("", lookup), stv.CnameChain([], False))

    def test_ip_literal_is_not_queried(self):
        lookup, asked = _lookup({})
        for host in ("127.0.0.1", "::1", "[::1]"):
            self.assertEqual(stv.cname_chain(host, lookup), stv.CnameChain([], False))
        self.assertEqual(asked, [])

    def test_nxdomain_target_is_a_dangling_chain(self):
        lookup, _ = _lookup({"docs.shop.test": "gone.herokuapp.com."}, nxdomain={"gone.herokuapp.com"})
        self.assertEqual(stv.cname_chain("docs.shop.test", lookup),
                         stv.CnameChain(["gone.herokuapp.com"], True))

    def test_lookup_timeout_is_none_not_an_empty_chain(self):
        lookup, _ = _lookup({"docs.shop.test": "a.github.io"}, fail={"a.github.io"})
        self.assertIsNone(stv.cname_chain("docs.shop.test", lookup))

    def test_stops_at_a_loop_and_at_the_hop_limit(self):
        lookup, _ = _lookup({"a": "b", "b": "a"})
        self.assertEqual(stv.cname_chain("a", lookup).names, ["b", "a"])
        names = stv.cname_chain("h", lambda n: n + "x").names
        self.assertEqual(len(names), stv._MAX_HOPS)
        self.assertEqual(names[-1], "h" + "x" * stv._MAX_HOPS)


class DnsCnameTests(unittest.TestCase):
    """The default lookup over dnspython, its resolver faked: no network."""

    def test_maps_answers_and_errors(self):
        class _Rec:
            target = "x.github.io."
        with patch.object(dns.resolver.Resolver, "resolve", return_value=[_Rec()]) as resolve:
            self.assertEqual(stv.dns_cname("docs.shop.test"), "x.github.io.")
        self.assertEqual(resolve.call_args.args, ("docs.shop.test", "CNAME"))
        with patch.object(dns.resolver.Resolver, "resolve", side_effect=dns.resolver.NoAnswer()):
            self.assertIsNone(stv.dns_cname("docs.shop.test"))
        with patch.object(dns.resolver.Resolver, "resolve", side_effect=dns.resolver.NXDOMAIN()):
            with self.assertRaises(stv.NoSuchName):
                stv.dns_cname("gone.herokuapp.com")
        with patch.object(dns.resolver.Resolver, "resolve", 
                          side_effect=dns.resolver.LifetimeTimeout(timeout=3.0, errors={})):
            self.assertIsNone(stv.cname_chain("docs.shop.test"))
        with patch.object(dns.resolver.Resolver, "resolve", side_effect=dns.resolver.NXDOMAIN()):
            self.assertEqual(stv.cname_chain("docs.shop.test"), stv.CnameChain([], True))

    def test_short_lifetime_and_no_search_domains(self):
        seen = {}

        def resolve(resolver, name, rdtype, search=None):
            seen.update(lifetime=resolver.lifetime, search=search)
            raise dns.resolver.NoAnswer()
        with patch.object(dns.resolver.Resolver, "resolve", resolve):
            stv.dns_cname("docs.shop.test")
        self.assertEqual(seen, {"lifetime": stv._DNS_LIFETIME, "search": False})


if __name__ == "__main__":
    unittest.main()
