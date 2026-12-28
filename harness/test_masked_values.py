"""A placeholder a model repeats never reaches the target (harness/masked_values.py).

Every way out is driven against a loopback site that records what arrived, each with a control:
the same request with an ordinary payload goes out.
"""
from __future__ import annotations

import base64
import json
import unittest
from unittest import mock
from urllib.parse import quote

from harness import browser_driver, issue_retest, masked_values, store, wire_raw
from harness.browser_driver_policy import evaluate_browser_request
from harness.iterative_agent import IterativeAgent
from harness.models import HttpExchange
from harness.run_context import RunContext, TypedRequest
from harness.safety_gate import SafetyGateBlocked
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.unsafe_agent import precondition, shell
from harness.unsafe_agent.executor import TOOLS, Executor
from harness.unsafe_agent.gates import Budgets, Limits, PhaseGate, ToolGate
from harness.unsafe_agent.traffic import TrafficLog, stored_doc

setUpModule, tearDownModule = module_temp_store()

MASKED = "[REDACTED-JWT-1]"
WITHHELD = "[REDACTED-SECRET]"      # what every model sees, a local one too
GATE = {"active_enabled": True, "allow_mutating_replay": True}
# The page builds the placeholder itself, as a payload rendered on it would.
PAGE = """<script>const v = '[REDACT' + 'ED-RANDOM-2]';
fetch('/api/plain'); fetch('/api/url?x=' + v); fetch('/api/header', {headers: {'X-A': v}});</script>"""


def _site(method, path, headers, body):
    if path.startswith("/moved"):
        return 302, {"Location": "/landed?x=" + quote(MASKED)}, ""
    return 200, {}, PAGE if path == "/page" else "ok"


class CarriedTests(unittest.TestCase):
    def test_every_form_a_model_or_a_tool_may_give_it(self):
        forms = [MASKED, "x" + MASKED.lower(), "REDACTED-COOKIE-12", quote(MASKED), quote(quote(MASKED)),
                 "%52EDACTED-JWT-1", MASKED.encode(), {"X-A": MASKED}, [("X-A", MASKED)], MASKED.encode().hex()]
        forms += [f((" " * pad + MASKED).encode()).decode() for pad in range(4)
                  for f in (base64.b64encode, base64.urlsafe_b64encode)]
        for form in forms:
            with self.subTest(form=form):
                self.assertTrue(masked_values.carried(form))
        for kind in masked_values.KINDS:
            self.assertTrue(masked_values.carried(f"[REDACTED-{kind}-1]"))

    def test_ordinary_values_are_not(self):
        for value in ("", None, "' OR 1=1 --", "[REDACTED]", "redacted", {"X-A": "b"}, b"\xff\0", "REDACTED-NOTE-1",
                      "%", "100%", base64.b64encode(b"an ordinary value").decode()):
            with self.subTest(value=value):
                self.assertFalse(masked_values.carried(value))


class ProposedTests(unittest.TestCase):
    def test_what_every_model_is_shown_for_a_secret(self):
        from harness import security
        for value in (security.SECRET_VALUE_PLACEHOLDER, security.REDACTED_PLACEHOLDER, WITHHELD, quote(WITHHELD),
                      security.redact_headers({"Authorization": "Bearer eyJhbGciOiJub25lIn0.eyJhIjoxfQ.x"})[
                          "Authorization"], MASKED):
            self.assertTrue(masked_values.proposed(json.dumps({"value": value})), value)
        for value in ("x", "", None, "[REDACTED]", "redacted -- see note", "REDACTED-SECRETS"):
            self.assertFalse(masked_values.proposed(value), value)


class _Sends(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.site = LoopbackApp(_site).__enter__()
        self.addCleanup(self.site.__exit__)
        self.run_context = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=GATE,
                                             config={"validators": GATE}, max_requests=100)
        self.addAsyncCleanup(self.run_context.aclose)
        self.url = self.site.base + "/item"

    @property
    def paths(self) -> list[str]:
        return [path for _, path, _ in self.site.sent]


class TransportTests(_Sends):
    CASES = (("GET", "?q={}", {}, None), ("GET", "/{}", {}, None), ("GET", "", {"X-A": "{}"}, None),
             ("POST", "", {}, '{{"q": "{}"}}'), ("GET", "?s=b64", {}, None))

    async def test_the_run_refuses_it_before_a_budget_unit_and_sends_an_ordinary_payload(self):
        transport = self.run_context.target_transport()
        for method, suffix, headers, body in self.CASES:
            for value, sent in ((MASKED, 0), ("'-alert(1)-'", 1)):
                before, used = len(self.site.sent), self.run_context.budget.used
                url = self.url + suffix.format(quote(value)).replace("b64", base64.b64encode(value.encode()).decode())
                out = await transport.send(method, url, capability="t", case_ref=f"{method}{suffix}{sent}",
                                           headers={k: v.format(value) for k, v in headers.items()},
                                           body=body.format(value) if body else None)
                with self.subTest(method=method, suffix=suffix, headers=headers, value=value):
                    self.assertEqual(len(self.site.sent) - before, sent)
                    self.assertEqual(self.run_context.budget.used - used, sent)
                    self.assertEqual(out.outcome, "ok" if sent else "blocked")
                    if not sent:
                        self.assertIn("masked value", out.error)
                        self.assertEqual(out.guardrail["code"], "policy_other")

    async def test_a_redirect_to_one_is_not_followed(self):
        out = await self.run_context.target_transport().send("GET", self.site.base + "/moved", capability="t")
        self.assertEqual((out.outcome, self.paths), ("blocked", ["/moved"]))

    async def test_a_burst(self):
        transport = self.run_context.target_transport()
        for value, sent in ((MASKED, 0), ("x", 2)):
            out = await transport.execute_burst([TypedRequest("GET", self.url, {"X-A": value})] * 2, capability="t")
            self.assertEqual((len(self.site.sent), {o.outcome for o in out}),
                             (sent, {"ok" if sent else "blocked"}))

    async def test_a_wire_send(self):
        for headers, body in (([("X-A", MASKED)], b""), ([], b"q=" + MASKED.encode())):
            out = await wire_raw.send_raw_h1(self.run_context, "GET", self.url, headers=headers, body=body,
                                             capability="t")
            self.assertEqual((out.mode, out.outcomes[0].outcome), (wire_raw.MODE_NOT_SENT, "blocked"))
        self.assertEqual(self.site.sent, [])
        await wire_raw.send_raw_h1(self.run_context, "GET", self.url, headers=[("X-A", "b")], capability="t")
        self.assertEqual(self.paths, ["/item"])

    def test_the_gate_alone(self):
        gate = self.run_context.gate
        for url, body in ((self.url + "?q=" + quote(MASKED), None), (self.url, "q=" + MASKED)):
            decision = gate.authorize(validator_name="t", method="GET", url=url, body=body)
            self.assertFalse(decision.allowed)
            self.assertIn("masked value", str(SafetyGateBlocked(decision)))
        self.assertTrue(gate.authorize(validator_name="t", method="GET", url=self.url, body="q=a").allowed)


    def test_the_browser_policy_alone(self):
        for value, allowed in ((MASKED, False), ("x", True)):
            decision = evaluate_browser_request(
                url=f"{self.url}?q={quote(value)}", method="GET", resource_type="fetch", is_navigation=False,
                run_origin=self.site.base, scope=self.run_context.scope)
            self.assertEqual(decision.allow, allowed)


class RetestTests(_Sends):
    async def test_a_sanitised_capture_goes_out_with_the_live_value_or_not_at_all(self):
        """issue_retest replays a stored capture, kept with `[REDACTED-SECRET]` in it. That is the
        harness's own request, not a model's: the session's live value stands in (withheld_values)."""
        captured = HttpExchange(url=self.url + "?q=a&csrf=page-token-1", method="GET", response_status=200)
        stored = store.record_observation(captured)
        exchange, why = issue_retest.recorded_exchange({"url": captured.url, "exchange_id": stored["exchange_id"]})
        self.assertEqual(why, "")
        self.assertIn(WITHHELD, exchange.url)
        out = await self.run_context.target_transport().send(exchange.method, exchange.url, capability="t")
        self.assertEqual((out.outcome, self.paths), ("blocked", []))
        self.assertIn("URL parameter csrf", out.error)
        self.run_context.sessions.register("alice", "alice", {"Cookie": "csrf=live-1"}, allowed_origins=[self.site.base])
        out = await self.run_context.target_transport().send(exchange.method, exchange.url, capability="t",
                                                             session_ref="alice")
        self.assertEqual((out.outcome, self.paths), ("ok", ["/item?q=a&csrf=live-1"]))


class UnsafeAgentTests(_Sends):
    def executor(self, launcher=None) -> Executor:
        target = precondition.PinnedTarget.from_url(self.site.base + "/")
        tools = shell.AgentShell(target=target, run_id="r", audit=lambda entry: None, launcher=launcher,
                                 check=lambda: "", policy=self.run_context.target_policy) if launcher else None
        ex = Executor(target=target, transport=self.run_context.target_transport(), traffic=TrafficLog(),
                      budgets=Budgets(limits=Limits(max_sends=50)), phase_gate=PhaseGate(active_enabled=True),
                      tool_gate=ToolGate(known=TOOLS), run_context=self.run_context, run_id="r", shell=tools)
        ex.phase.advance()
        return ex

    async def test_the_sending_tools_refuse_it_and_say_what_to_do(self):
        ex = self.executor()
        ref = ex.traffic.add(stored_doc(method="GET", url=self.url + "?q=a", response_status=200))
        for tool, args in (("http_send", {"base_ref": ref, "query": {"q": "{}"}}),
                           ("http_send", {"base_ref": ref, "headers": {"X-A": "{}"}}),
                           ("http_send", {"path": "/x", "body": "a={}", "method": "GET"}),
                           ("fuzz", {"base_ref": ref, "location": "query", "name": "q", "values": ["{}"]}),
                           ("crawl", {"path": "/item", "query": {"q": "{}"}})):
            for value in (MASKED, WITHHELD, "plain"):
                before = len(self.site.sent)
                filled = json.loads(json.dumps(args).replace("{}", value))
                result = (await ex.execute(tool, filled)).result
                with self.subTest(tool=tool, args=filled):
                    if value != "plain":
                        self.assertIn("base_ref", result["refused"])
                        self.assertEqual(len(self.site.sent), before)
                    else:
                        self.assertGreater(len(self.site.sent), before)
        self.assertEqual((await ex.execute("note", {"text": f"seen {MASKED}"})).refused, False)

    async def test_the_stored_value_goes_out_in_a_replay(self):
        ex = self.executor()
        ref = ex.traffic.add(stored_doc(method="GET", url=self.url + "?sig=stored-value&q=a", response_status=200))
        await ex.execute("http_send", {"base_ref": ref, "query": {"q": "b"}})
        self.assertEqual(self.paths, ["/item?sig=stored-value&q=b"])

    async def test_a_shell_command_and_a_browser_path(self):
        launcher = mock.Mock(return_value=shell.Launch(0, "", "", []))
        ex = self.executor(launcher)
        for tool, args in (("bash", {"command": f"curl -H 'X-A: {MASKED}' $T"}),
                           ("browser", {"path": "/x?q=" + quote(MASKED)})):
            self.assertIn("masked value", (await ex.execute(tool, args)).result["refused"])
        launcher.assert_not_called()
        await ex.execute("bash", {"command": "curl -H 'X-A: b' $T"})
        launcher.assert_called_once()


@unittest.skipUnless(browser_driver.playwright_available(), "Playwright is not installed")
class BrowserTests(_Sends):
    async def test_a_page_cannot_send_one_for_the_model(self):
        ex = UnsafeAgentTests.executor(self)    # type: ignore[arg-type]
        await ex.execute("browse", {"path": "/page"})
        self.assertIn("/api/plain", self.paths)
        self.assertEqual([p for p in self.paths if p.startswith(("/api/url", "/api/header"))], [])


class _Scripted:
    """A model that answers one proposed payload, then stops."""

    def __init__(self, value: str):
        self.actions = [{"action": "mutate", "location": "query", "param": "q", "value": value}]

    async def chat_json(self, *args, **kwargs):
        return self.actions.pop() if self.actions else {"action": "stop", "verdict": "not_found", "thought": "done"}


class IterativeAgentTests(_Sends):
    async def test_a_payload_the_model_proposes(self):
        exchange = HttpExchange(url=self.url + "?q=widget", method="GET", request_headers={}, request_body="",
                                response_status=200, response_body="ok")
        for value, sent in ((MASKED, 0), (WITHHELD, 0), ("' OR 1=1 --", 1)):
            agent = IterativeAgent(_Scripted(value), "m", ["127.0.0.1"], run_context=self.run_context)
            result = await agent.run(exchange, "SQLi", "sqli", step_budget=2)
            with self.subTest(value=value):
                self.assertEqual(len(self.site.sent), sent)
                self.assertEqual(any("blocked" in str(s.blocked or "") or "masked" in str(s.blocked or "")
                                     for s in result.transcript), not sent)


if __name__ == "__main__":
    unittest.main()
