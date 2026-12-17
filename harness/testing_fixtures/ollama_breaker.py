"""A fresh shared "ollama" circuit breaker for one test.

circuit_breaker.get_ollama_circuit_breaker("ollama") is a process-wide
singleton, and its config is fixed by whoever creates it first:
OllamaClient.__init__ passes BREAKER_EXCLUDED_ERRORS (a context-size refusal,
invalid JSON, a missing model do not count as outages), while a test that calls
get_ollama_circuit_breaker("ollama") bare creates it without them. A test runner
runs many modules in one process, so a later module's excluded errors were
counted as failures and tripped the breaker OPEN (test_openai_compatible_backend
failed 2F+10E after test_run_scoped_backend_state). Resetting the state is not
enough: the wrong config stays.

fresh_ollama_breaker(testcase) takes the "ollama" entry out of the registry for
the test, so the test's first OllamaClient creates it with the product config
and a CLOSED state, and puts the previous entry back when the test ends.
Since G part 7 the Ollama breaker's default config itself excludes
BREAKER_EXCLUDED_ERRORS, so a bare first caller no longer gets the wrong config;
this still isolates the breaker's state between tests."""
import unittest

from harness import circuit_breaker


def fresh_ollama_breaker(testcase: unittest.TestCase, name: str = "ollama") -> None:
    """Give `testcase` its own shared breaker `name`, restored at cleanup."""
    breakers = circuit_breaker.get_registry()._breakers
    previous = breakers.pop(name, None)

    def _restore() -> None:
        breakers.pop(name, None)
        if previous is not None:
            breakers[name] = previous

    testcase.addCleanup(_restore)
