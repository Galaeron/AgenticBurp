"""Item 4 (G part 7, slice 0): the shared Ollama breaker is right whoever creates it.

`get_ollama_circuit_breaker(name)` keeps the config of its first caller. A bare
call (run_queue, orchestrator_chain_finish, `ollama_breaker_for(None)`) before any
OllamaClient used to create the process-wide breaker without
BREAKER_EXCLUDED_ERRORS, so a context-size refusal, invalid JSON or a missing
model then counted as an outage and could trip every later run's model calls OPEN.
The Ollama breaker's own default now excludes them.
"""
from __future__ import annotations

import unittest

from harness import circuit_breaker
from harness.ollama_client import (BREAKER_EXCLUDED_ERRORS, OllamaContextTruncatedError,
                                   OllamaInvalidJSONError)
from harness.testing_fixtures.ollama_breaker import fresh_ollama_breaker


class BareFirstCallerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fresh_ollama_breaker(self)

    async def _fail_through(self, breaker, exc: Exception) -> None:
        with self.assertRaises(type(exc)):
            async with breaker:
                raise exc

    async def test_bare_first_call_does_not_count_excluded_errors(self):
        breaker = circuit_breaker.ollama_breaker_for(None)      # the bare caller, first
        self.assertIs(breaker, circuit_breaker.get_ollama_circuit_breaker("ollama"))
        cut = OllamaContextTruncatedError("cut", kind="prompt", window=4096, window_source="api_ps")
        for _ in range(5):
            await self._fail_through(breaker, cut)
            await self._fail_through(breaker, OllamaInvalidJSONError("not json"))
        self.assertEqual(breaker._stats.total_failures, 0)
        self.assertTrue(breaker.is_closed)

    async def test_control_a_real_outage_still_counts(self):
        breaker = circuit_breaker.get_ollama_circuit_breaker("ollama")
        for _ in range(3):
            await self._fail_through(breaker, ConnectionError("refused"))
        self.assertTrue(breaker.is_open)

    def test_default_config_names_every_excluded_error(self):
        breaker = circuit_breaker.OllamaCircuitBreaker("x")
        self.assertEqual(set(breaker.config.excluded_exceptions), set(BREAKER_EXCLUDED_ERRORS))


if __name__ == "__main__":
    unittest.main()
