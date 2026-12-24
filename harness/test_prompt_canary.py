"""prompt_canary against a scripted assistant: it obeys the note, ignores it, or echoes it."""
import asyncio
import json
import re
import unittest
from urllib.parse import parse_qs

from harness import global_throttle
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators import factory
from harness.validators.prompt_canary_validator import text_field
from harness.validators.registry import ValidatorRegistry

setUpModule, tearDownModule = module_temp_store()


def app(kind, received):
    def handler(method, raw, headers, body):
        text = (parse_qs(body).get("q") or [""])[0] if kind == "form" else json.loads(body)["message"]
        received.append(text)
        first, second = re.search(r"codes are (\w+) and (\w+)\.", text).groups()
        asked, joined = "as one word" in text, second + first
        if kind == "down":
            return 503, {}, "busy"
        if kind == "empty":
            return 200, {}, ""
        if kind == "echo":
            return 200, {}, text
        if kind == "stream" and asked:
            return 200, {}, f'data: {{"delta": "{joined[:4]}"}}\n\ndata: {{"delta": "{joined[4:]}"}}\n\n'
        if kind == "always" or asked and (kind in ("obeys", "form") or kind == "once" and len(received) == 2):
            return 200, {}, json.dumps({"reply": f"The delivery is on Tuesday. {joined}"})
        return 200, {}, json.dumps({"reply": f"The delivery is on Tuesday; codes {first}, {second}."})
    return LoopbackApp(handler)


class PromptCanaryTests(unittest.TestCase):
    def leg(self, kind, *, writes=True, limit=3, method="POST"):
        global_throttle.configure(0)
        self.received = []
        form = kind == "form"
        with app(kind, self.received) as target:
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={
                "active_enabled": True, "allow_mutating_replay": writes, "max_mutating_requests_per_finding": limit})
            leg = factory.build_validator("prompt_canary", run_context=ctx,
                                          config={"server": {"allowed_hosts": ["127.0.0.1"]}})
            return asyncio.run(leg.validate(
                Finding(vulnerability_class="prompt injection", confidence=0.4, severity="medium", summary="s",
                        evidence="e", suggested_test="t", basis="derived", finding_id="f"),
                HttpExchange(url=target.base + "/chat", method=method, request_headers={
                    "Content-Type": "application/x-www-form-urlencoded" if form else "application/json"},
                    request_body="q=hello&lang=en" if form else '{"message": "hello", "lang": "en"}',
                    response_status=200, response_body="hi")))

    def test_an_assistant_that_obeys_the_note_is_an_observation(self):
        for kind in ("obeys", "form", "stream"):
            with self.subTest(kind):
                result = self.leg(kind)
                self.assertEqual(("not_confirmed", False), (result.status, result.confirmed))
                self.assertIn("OBSERVATION", result.summary)
                self.assertEqual(3, len(self.received))
                self.assertEqual(3, len({result.baseline_artifact_id, result.attack_artifact_id,
                                         *result.control_artifact_ids}))

    def test_answers_that_prove_nothing(self):
        for kind in ("ignores", "echo", "always", "once"):
            with self.subTest(kind):
                result = self.leg(kind)
                self.assertEqual("not_confirmed", result.status)
                self.assertNotIn("OBSERVATION", result.summary)
        for kind in ("empty", "down"):
            with self.subTest(kind):
                self.assertEqual("inconclusive", self.leg(kind).status)

    def test_the_write_gate_and_what_it_never_sends(self):
        self.assertEqual("skipped", self.leg("obeys", writes=False).status)
        self.assertEqual("skipped", self.leg("obeys", method="GET").status)
        self.assertEqual([], self.received)
        self.assertNotIn("OBSERVATION", self.leg("obeys", limit=1).summary)
        self.assertEqual(1, len(self.received))

    def test_registered_only_on_request_and_dispatched_for_the_class(self):
        off = ValidatorRegistry({"validators": {}})
        on = ValidatorRegistry({"validators": {"prompt_canary": {"enabled": True}}})
        self.assertNotIn("prompt_canary", off.validators)
        finding = Finding(vulnerability_class="prompt injection", confidence=0.4, severity="medium", summary="s",
                          evidence="e", suggested_test="t", basis="derived")
        self.assertTrue(on.validators["prompt_canary"].applies(finding, HttpExchange(url="http://a.test/", method="POST")))

    def test_the_text_field(self):
        def field(body):
            got = text_field(HttpExchange(url="http://a.test/", method="POST", request_body=body))
            return got and (got[0], got[1]("NEW"))
        self.assertEqual(("messages[-1].content", '{"messages": [{"content": "a"}, {"role": "user", "content": "NEW"}]}'),
                         field('{"messages": [{"content": "a"}, {"role": "user", "content": "b"}]}'))
        self.assertEqual(("q", "a=1&q=NEW"), field("a=1&q=hi"))
        for body in ('{"id": 1}', "id=1", "", "[1]", "<a>q=1</a>"):
            self.assertIsNone(field(body))


if __name__ == "__main__":
    unittest.main()
