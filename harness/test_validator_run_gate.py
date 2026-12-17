"""Item 4 (G part 10): a validator's sends are decided by ITS run's gate, one gate
per run as in production -- not by the process-wide fallback gate.

Caller level: a bound SequenceValidator under a run whose gate refuses mutating
replay sends nothing mutating although the process fallback gate would allow it;
control: the run's gate allows it (the fallback refusing) -> the write is sent."""
import asyncio
import json
import unittest

import httpx

from harness import global_throttle
from harness.models import Finding, HttpExchange
from harness.safety_gate import SafetyGate, SafetyGateConfig, gate_scope
from harness.testing_fixtures.fake_run import bind_run
from harness.validators.sequence_validator import SequenceValidator

_FINDING = Finding(vulnerability_class="mass_assignment", confidence=0.5, severity="high",
                   summary="mass-assignment hypothesis", evidence="", suggested_test="",
                   basis="derived")
_EXCHANGE = HttpExchange(
    url="http://target.test/api/account/profile", method="PATCH",
    request_headers={"Content-Type": "application/json"},
    request_body='{"name": "alice", "bio": "hi"}',
    response_status=200, response_headers={}, response_body='{"name":"alice"}')
_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def _fallback(*, mutating: bool) -> SafetyGate:
    return SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=mutating,
                                       allowed_hosts=frozenset({"target.test"})))


class ValidatorSendsUnderItsRunsGateTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)
        self.sent: list[str] = []
        self.state = {"written": False}

    def _handler(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(request.method)
        if request.method in _MUTATING:
            self.state["written"] = True
            return httpx.Response(200, json={"ok": True})
        role = "admin" if self.state["written"] else "user"
        return httpx.Response(200, text=json.dumps({"id": 1, "name": "alice", "role": role}),
                              headers={"content-type": "application/json"})

    def _validate(self, *, run_mutating: bool, fallback_mutating: bool):
        validator = SequenceValidator(allowed_hosts=["target.test"])
        bind_run(self, validator, ["target.test"], handler=self._handler,
                 gate_config={"active_enabled": True, "allow_mutating_replay": run_mutating})
        with gate_scope(_fallback(mutating=fallback_mutating)):
            return asyncio.run(validator.validate(_FINDING, _EXCHANGE))

    def test_run_gate_refusing_mutating_sends_nothing_mutating(self):
        result = self._validate(run_mutating=False, fallback_mutating=True)
        self.assertEqual(result.status, "skipped", result.summary)
        self.assertFalse(_MUTATING & set(self.sent), self.sent)

    def test_control_run_gate_allowing_mutating_sends_the_write(self):
        result = self._validate(run_mutating=True, fallback_mutating=False)
        self.assertTrue(_MUTATING & set(self.sent), (self.sent, result.summary))
        self.assertEqual(result.status, "confirmed", result.summary)


if __name__ == "__main__":
    unittest.main()
