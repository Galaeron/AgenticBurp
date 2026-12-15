"""Batch G (item 4): the CORS validator's per-validation probe record is held by
that validation's own probe copy, not a ContextVar. Caller level: two validations
run concurrently through ONE validator instance; each verdict reads only its own
probes."""
import asyncio
import types
import unittest

import httpx

from harness.models import Finding, HttpExchange
from harness.validators.cors_validator import CorsValidator


class _Executor:
    """Answers every probe to `blocked.invalid` as blocked, every other with a
    plain no-CORS 200; yields between probes so the validations interleave."""

    async def execute(self, request, capability="", max_redirects=0):
        await asyncio.sleep(0)
        if "blocked.invalid" in request.url:
            return types.SimpleNamespace(ok=False, outcome="blocked", headers={})
        return types.SimpleNamespace(
            ok=True, outcome="ok", headers={"Content-Type": "text/html"}, artifact_id="",
            to_httpx_response=lambda method, url: httpx.Response(
                200, headers={"Content-Type": "text/html"}, request=httpx.Request(method, url)))


class _Run:
    def executor(self):
        return _Executor()


def _finding():
    return Finding(vulnerability_class="cors", confidence=0.5, summary="s", evidence="e",
                   suggested_test="t", basis="assumed")


class CorsProbeNotesTests(unittest.IsolatedAsyncioTestCase):
    async def _validate(self, validator, host):
        return await validator.validate(_finding(), HttpExchange(url=f"http://{host}/x", method="GET"))

    async def test_concurrent_validations_through_one_instance_keep_their_own_probes(self):
        validator = CorsValidator(run_context=_Run())
        answered, blocked = await asyncio.gather(self._validate(validator, "shop.invalid"),
                                                 self._validate(validator, "blocked.invalid"))
        self.assertEqual(answered.status, "safe", answered.summary)
        self.assertNotIn("incomplete", answered.summary)
        self.assertIn("incomplete", blocked.summary)
        self.assertIsNone(validator._notes)          # the shared instance records nothing

    async def test_control_a_blocked_validation_alone_is_incomplete(self):
        result = await self._validate(CorsValidator(run_context=_Run()), "blocked.invalid")
        self.assertIn("incomplete", result.summary)
        self.assertNotEqual(result.status, "safe")


if __name__ == "__main__":
    unittest.main()
