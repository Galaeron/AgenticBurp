"""Tests for the DOM-based XSS leg (V29), using a fake browser driver.

The distinguishing property vs browser_xss: the payload rides in the URL FRAGMENT
(never sent to the server), so a confirmed execution can only be a client-side
source->sink taint. The fake drivers model exactly that difference."""
import asyncio
import re
import unittest
from urllib.parse import unquote_plus, urlsplit

from harness import global_throttle
from harness.browser_driver import ExecutionObservation
from harness.models import Finding, HttpExchange
from harness.validators.dom_xss_validator import DomXssValidator
from harness.testing_fixtures.fake_run import enclosed_case
from harness.testing_fixtures.fake_store import module_temp_store

# An active leg sends only through a run; each test runs in one.
_RunCase = enclosed_case(['shop.test', '127.0.0.1'])

# A payload that runs logs the product a*b; that product, never the
# payload text, is what a computing double puts in the console.
_LOGGED = re.compile(r"console\.log\((\d+)\*(\d+)\)")

# Its tests reach the store (a RunContext's ledger and proof writes, the exchange
# cache) without a temp_store of their own: a temporary one for the whole module.
setUpModule, tearDownModule = module_temp_store()


def _executed(text: str) -> list[str]:
    """The console lines a browser shows when the payloads in `text` run."""
    return [str(int(a) * int(b)) for a, b in _LOGGED.findall(unquote_plus(text))]


class _DomSinkDriver:
    """A page whose DOM sink reads location.hash -> executes: logs the computed
    product only for a payload in the FRAGMENT (a real DOM-based XSS)."""
    def __init__(self):
        self.visited = []

    async def visit(self, url, *, wait_ms=1200, headers=None, **_policy):
        self.visited.append(url)
        obs = ExecutionObservation(url=url)
        obs.console.extend(_executed(urlsplit(url).fragment))
        return obs


class _ServerReflectionOnlyDriver:
    """A page that reflects only what the SERVER echoes (query), never the
    fragment. Since dom_xss puts the payload in the fragment, this driver never
    fires -- the negative control proving dom_xss confirms DOM, not reflection."""
    def __init__(self):
        self.visited = []

    async def visit(self, url, *, wait_ms=1200, headers=None, **_policy):
        self.visited.append(url)
        obs = ExecutionObservation(url=url)
        obs.console.extend(_executed(urlsplit(url).query))  # only query, never fragment
        return obs


class _BrokenDriver:
    async def visit(self, url, *, wait_ms=1200, headers=None, **_policy):
        return ExecutionObservation(url=url, load_error="Timeout")


def _finding():
    return Finding(vulnerability_class="dom_xss", confidence=0.6, summary="dom xss",
                   evidence="e", suggested_test="t", basis="derived")


def _exchange(url="https://shop.test/page?ref=1"):
    return HttpExchange(url=url, method="GET", request_headers={}, request_body="",
                        response_status=200, response_headers={}, response_body="")


class DomXssValidatorTests(_RunCase, unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)

    def _validate(self, driver, exchange=None, **kw):
        v = self.leg(DomXssValidator(allowed_hosts=["shop.test"], driver=driver, **kw))
        return asyncio.run(v.validate(_finding(), exchange or _exchange()))

    def test_confirms_dom_sink_execution_from_fragment(self):
        r = self._validate(_DomSinkDriver())
        self.assertEqual(r.status, "confirmed")
        self.assertTrue(r.confirmed)
        self.assertIn("fragment", r.evidence.lower())

    def test_not_confirmed_when_only_server_reflection(self):
        # The key negative control: a server-reflection-only page never fires on a
        # fragment payload, so dom_xss must NOT confirm (that's browser_xss's job).
        r = self._validate(_ServerReflectionOnlyDriver())
        self.assertEqual(r.status, "not_confirmed")
        self.assertFalse(r.confirmed)

    def test_payload_is_in_fragment_never_query(self):
        d = _DomSinkDriver()
        self._validate(d)
        # every candidate URL carries the payload in the fragment, not the query
        self.assertTrue(d.visited)
        for u in d.visited:
            self.assertTrue(urlsplit(u).fragment, f"no fragment in {u}")

    def test_skips_out_of_scope(self):
        r = self._validate(_DomSinkDriver(), exchange=_exchange("https://evil.test/x#y"))
        self.assertEqual(r.status, "skipped")

    def test_degrades_cleanly_without_injected_driver(self):
        # No injected driver: either no browser is installed (-> skipped) or a real
        # browser is present but the fake host doesn't resolve (-> error/not_confirmed).
        # The contract is that it returns a clean result and never confirms/crashes.
        v = self.leg(DomXssValidator(allowed_hosts=["shop.test"], driver=None))
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertIn(r.status, ("skipped", "not_confirmed", "error"))
        self.assertFalse(r.confirmed)

    def test_error_when_all_visits_fail(self):
        r = self._validate(_BrokenDriver())
        self.assertIn(r.status, ("error", "not_confirmed"))
        self.assertFalse(r.confirmed)


class _PolicyAwareDomDriver:
    """Like _DomSinkDriver, but also accepts the gate/budget policy kwargs so a test
    can prove their propagation without a real browser."""
    def __init__(self):
        self.calls = []

    async def visit(self, url, *, wait_ms=1200, headers=None,
                     scope=None, cancel=None, gate=None, budget=None, run_context=None):
        self.calls.append(dict(scope=scope, cancel=cancel, gate=gate, budget=budget))
        obs = ExecutionObservation(url=url)
        obs.console.extend(_executed(urlsplit(url).fragment))
        return obs


class DomXssRunContextWiringTests(_RunCase, unittest.TestCase):
    """See the identical test in test_browser_xss_validator.py -- a bound
    RunContext's scope/gate/budget/cancel must reach the driver's own request
    interception, not just the top-level navigation."""

    def setUp(self):
        global_throttle.configure(0)

    def test_forwards_run_context_policy_to_driver(self):
        from harness.run_context import RunContext
        rc = RunContext.create(allowed_hosts=["shop.test"])
        driver = _PolicyAwareDomDriver()
        v = DomXssValidator(allowed_hosts=["shop.test"], driver=driver, run_context=rc)
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertEqual(r.status, "confirmed")
        self.assertTrue(driver.calls)
        call = driver.calls[0]
        self.assertIs(call["scope"], rc.scope)
        self.assertIs(call["gate"], rc.gate)
        self.assertIs(call["budget"], rc.budget)
        self.assertIs(call["cancel"], rc.cancel)

    def test_no_run_never_drives_the_browser(self):
        """With no run bound the leg skips and never drives the browser, though
        the test owns a run. Negative control: the same leg bound to the test's
        run drives it and forwards that run's policy."""
        from harness.validators.base import NO_RUN_SKIP
        driver = _PolicyAwareDomDriver()
        v = DomXssValidator(allowed_hosts=["shop.test"], driver=driver)
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertEqual(r.status, "skipped")
        self.assertTrue(r.summary.startswith(NO_RUN_SKIP))
        self.assertEqual(driver.calls, [])
        driver = _PolicyAwareDomDriver()
        v = self.leg(DomXssValidator(allowed_hosts=["shop.test"], driver=driver))
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertEqual(r.status, "confirmed")
        self.assertIs(driver.calls[0]["scope"], self.enclosed_run.scope)

    def test_budget_exhaustion_denies_visit_and_is_not_confirmed(self):
        """Denial/exhaustion actually honored, not merely passed through:
        see the identical browser test -- an enforcing driver denies on an
        exhausted forwarded budget, so the DOM payload never executes and the
        validator must NOT confirm. Non-vacuous: were `budget` not
        forwarded (budget=None -> no check -> fires -> wrongly confirmed)."""
        from harness.run_context import RunContext
        rc = RunContext.create(allowed_hosts=["shop.test"], max_requests=0)  # exhausted
        driver = _BudgetEnforcingDomDriver()
        v = DomXssValidator(allowed_hosts=["shop.test"], driver=driver, run_context=rc)
        r = asyncio.run(v.validate(_finding(), _exchange()))
        self.assertNotEqual(r.status, "confirmed")
        self.assertFalse(r.confirmed)
        self.assertGreater(driver.denied, 0, "the forwarded budget never actually denied a visit")


class _BudgetEnforcingDomDriver:
    """DOM analogue of browser's _BudgetEnforcingDriver: enforces the forwarded
    budget, denying (no sink) when exhausted. The DOM leg's payload lives in the
    URL fragment."""
    def __init__(self):
        self.denied = 0

    async def visit(self, url, *, wait_ms=1200, headers=None,
                     scope=None, cancel=None, gate=None, budget=None, run_context=None):
        if budget is not None and not budget.reserve(1):
            self.denied += 1
            return ExecutionObservation(url=url)  # denied: no execution sink
        obs = ExecutionObservation(url=url)
        obs.console.extend(_executed(urlsplit(url).fragment))
        return obs


class RegistryTests(_RunCase, unittest.TestCase):
    def test_dom_xss_registered_and_active(self):
        from harness.validators.registry import ValidatorRegistry
        reg = ValidatorRegistry({"validators": {"active_enabled": True}})
        self.assertIn("dom_xss", reg.validators)
        self.assertTrue(reg.validators["dom_xss"].active)


if __name__ == "__main__":
    unittest.main()
