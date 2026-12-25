"""A proof of one vulnerability class neither confirms nor refutes a finding of another,
on the routes that pick a leg by the producing agent or by the request's shape."""
from __future__ import annotations

import asyncio
import hashlib
import json
import unittest

from harness import identity_headers, leads, lead_proof, principals
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.test_access_shown_callers import _CallerCase
from harness.test_cross_identity_ownership_gate import HOST, _config
from harness.testing_fixtures.loopback_app import LoopbackApp

_TRACE = ("Traceback (most recent call last):\n  File \"/srv/app/views.py\", line 41, in show\n"
          "    return render(item)\nTypeError: 'NoneType' object is not subscriptable\n")


def _finding(cls: str) -> Finding:
    return Finding(vulnerability_class=cls, confidence=0.6, severity="high", summary="candidate",
                   evidence="fixture", suggested_test="verify", basis="derived")


class AgentRouteTests(_CallerCase, unittest.TestCase):
    def _orch(self, *keep):
        orch = Orchestrator(_config())
        orch.validator_registry.validators = {
            k: v for k, v in orch.validator_registry.validators.items() if k in keep}
        self.assertEqual(set(orch.validator_registry.validators), set(keep))
        return orch

    def _error_page(self):
        return HttpExchange(url="http://127.0.0.1:9/items/1", method="GET", response_status=500,
                            response_headers={"Content-Type": "text/plain"}, response_body=_TRACE)

    def test_an_error_page_proves_no_injection(self):
        for route in ("agent", "iterative"):
            for cls, confirmed in (("sql_injection", False), ("stack_trace", True)):
                with self.subTest(route=route, cls=cls):
                    orch, finding = self._orch("verbose_error"), _finding(cls)
                    report = AgentReport(agent="verbose_error", model="m", findings=[finding])
                    if route == "agent":
                        asyncio.run(orch._validate_findings(self._error_page(), [report]))
                    else:
                        asyncio.run(orch._review_iterative_findings(
                            self._error_page(), "verbose_error", [finding], []))
                    self.assertEqual(finding.confirmed, confirmed, finding.review_note)

    def test_the_proof_is_kept_as_a_finding_of_its_own(self):
        orch = self._orch("verbose_error")
        reports = [AgentReport(agent="verbose_error", model="m", findings=[_finding("sql_injection")])]
        asyncio.run(orch._validate_findings(self._error_page(), reports))
        confirmed = [f for r in reports for f in r.findings if f.confirmed]
        self.assertTrue(confirmed)
        self.assertNotIn("sql_injection", [f.vulnerability_class for f in confirmed])

    def _held(self, cls):
        """bob and the anonymous reader are refused alice's order; the producing agent is `idor`."""
        def handler(method, path, headers, body):
            if headers.get("authorization") == "Bearer alice-token":
                return 200, {}, "Order 7 for alice, 12 Orchard Lane"
            return (403, {}, "forbidden") if headers.get("authorization") else (401, {}, "login required")
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        identity_headers.set_identity(HOST, "bob", {"Authorization": "Bearer bob-token"}, "user")
        orch, finding = self._orch(), _finding(cls)
        ledger = principals.OwnershipLedger()
        ledger.declare(app.base + "/orders/7", owner="alice")
        orch.validator_registry.set_ownership(ledger)
        exchange = HttpExchange(url=app.base + "/orders/7", method="GET", response_status=200,
                                request_headers={"Authorization": "Bearer alice-token"},
                                response_body="Order 7 for alice, 12 Orchard Lane")

        async def go():
            async with RunContext.create(allowed_hosts=[HOST], max_requests=50,
                                         gate_config={"active_enabled": True}) as run:
                from harness.testing_fixtures.fake_run import register_identities
                register_identities(run, exchange.url)
                reports, _ = await orch._validate_findings(
                    exchange, [AgentReport(agent="idor", model="m", findings=[finding])], run_context=run)
                return reports
        return finding, asyncio.run(go())

    def test_a_held_access_control_refutes_only_an_access_control_finding(self):
        finding, reports = self._held("idor")
        self.assertIn("control_held", [r.control_outcome for r in reports])
        self.assertLess(finding.confidence, 0.6)
        finding, reports = self._held("stored_xss")
        self.assertTrue(reports)
        self.assertNotIn("control_held", [r.control_outcome for r in reports])
        self.assertEqual((finding.confidence, finding.severity), (0.6, "high"))


# Registered to be called directly, not routed to findings: they apply to no class at all.
_NOT_ROUTED = {"security_headers", "error_handling", "content_exposure"}


def _declares_no_class(validators) -> set[str]:
    """The validators that say neither by `finding_classes` nor by a test of their own
    (`applies` / `claims_class`) which classes they prove."""
    from harness.validators.base import Validator
    return {name for name, leg in validators.items() if not getattr(leg, "finding_classes", None) and not any(
        getattr(type(leg), test, None) not in (None, getattr(Validator, test)) for test in ("applies", "claims_class"))}


class ShippedValidatorTests(unittest.TestCase):
    def test_every_shipped_validator_says_which_classes_it_proves(self):
        validators = Orchestrator(_config()).validator_registry.validators
        self.assertEqual(_declares_no_class(validators), _NOT_ROUTED)
        for name, leg in validators.items():
            self.assertIsNotNone(getattr(leg, "claims_class", None), name)
        exchange = HttpExchange(url="http://127.0.0.1:9/items/1", method="GET")
        for name in _NOT_ROUTED:
            for cls in ("idor", "sqli", "info_disclosure", "security_headers"):
                self.assertFalse(validators[name].applies(_finding(cls), exchange), (name, cls))

    def test_a_new_validator_that_declares_none_is_noticed(self):
        from harness.validators.base import Validator

        class Undeclared(Validator):
            name = "undeclared"

            async def validate(self, finding, exchange):
                raise NotImplementedError

        class Stub:
            name = "stub"
        self.assertEqual(_declares_no_class({"undeclared": Undeclared(), "stub": Stub()}), {"undeclared", "stub"})


class LeadRouteTests(_CallerCase, unittest.TestCase):
    def _prove(self, cls, *, shape_routed):
        """A lead on a redirect endpoint, proven through the real registry."""
        from urllib.parse import parse_qs, urlsplit

        def handler(method, path, headers, body):
            target = parse_qs(urlsplit(path).query).get("next", ["/"])[0]
            return 302, {"Location": target}, ""
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        url = app.base + "/go?next=/home"
        doc = {"url": url, "method": "GET", "request_headers": {}, "request_body": "",
               "response_status": 302, "response_headers": {"Location": "/home"}, "response_body": ""}
        blob = json.dumps(doc).encode()
        ref = hashlib.sha256(blob).hexdigest()
        lead = leads.Lead(vulnerability_class=cls, url=url, parameter_location="query", parameter_name="next",
                          baseline_ref=ref, proof_ref=ref)
        registry = Orchestrator(_config()).validator_registry
        leg = registry.validators["open_redirect"]
        registry.validators = {"open_redirect": leg}
        if shape_routed:   # a leg picked by the URL's shape, whatever the class
            leg.applies = lambda finding, exchange: True

        async def go():
            async with RunContext.create(allowed_hosts=[HOST], max_requests=50,
                                         gate_config={"active_enabled": True}) as run:
                return await lead_proof.prove(lead, registry=registry, fetch_blob=lambda ref: blob, run_context=run)
        return asyncio.run(go())

    def test_a_redirect_proof_does_not_confirm_another_class(self):
        proven = self._prove("stored_xss", shape_routed=True)
        self.assertNotEqual(proven.state, "confirmed", proven)
        self.assertIn("not the lead's class", " ".join(proven.counterevidence))

    def test_a_redirect_lead_still_confirms(self):
        from harness.confirmation_gate import TIER_CONFIRMED
        self.assertEqual(self._prove("open_redirect", shape_routed=False).state, TIER_CONFIRMED)


if __name__ == "__main__":
    unittest.main()
