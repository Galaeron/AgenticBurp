"""R13-3: the iterative step prompt stays under a bound once a probe has run K steps.

Caller-level: IterativeAgent.run is driven by a scripted model over a fake wire
(`httpx.AsyncClient.request`), on a long URL with long payload values (the shape
of the prompts that filled their output cap in r13). The prompt the model
receives at each step is measured with prompt_budget.estimate_tokens.

- After K steps the PRIOR ATTEMPTS block fits its character budget, keeps the
  newest attempts and drops the oldest, and the whole prompt is under a bound.
- Negative control (defect injection): with the character budget lifted (the
  count-only block it replaced) the same run breaks the bound.
- Negative control: a short history is sent unchanged, every attempt listed.
"""
import re
import unittest
from unittest.mock import patch

from harness import iterative_budget, iterative_prompt, safety_gate
from harness.iterative_agent import IterativeAgent
from harness.models import HttpExchange
from harness.prompt_budget import estimate_tokens

_K = 30
_MARK = "PRIOR ATTEMPTS (do not repeat)"


class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": "application/json"}


class _Wire:
    def __init__(self):
        self.sent = 0

    async def request(self, method, url, headers=None, content=None, **kw):
        self.sent += 1
        return _Resp(200, '{"status":"success","data":[]} ' + "x" * (40 + self.sent))


class _Model:
    def __init__(self, actions):
        self._actions = list(actions)
        self.prompts, self.tokens = [], []

    async def chat_json(self, model, system_prompt, user_prompt, temperature=0.2):
        self.prompts.append(user_prompt)
        self.tokens.append(estimate_tokens(system_prompt) + estimate_tokens(user_prompt))
        if self._actions:
            return self._actions.pop(0)
        return {"action": "stop", "verdict": "not_found", "thought": "done"}


def _value(i):
    return f"probe-{i:03d}-" + "' UNION SELECT name, description, price FROM catalogue --"


def _exchange():
    return HttpExchange(
        url=("http://localhost:5002/api/v2/catalogue/products/search/advanced/results"
             "?q=widget&category=beverages&sort=price&order=ascending&page=1"),
        method="GET", request_headers={"User-Agent": "x"}, request_body="",
        response_status=200, response_body='{"status":"success","data":[]}')


async def _drive(steps):
    actions = [{"action": "mutate", "location": "query", "param": "q", "value": _value(i),
                "thought": "try payload"} for i in range(1, steps + 1)]
    model, wire = _Model(actions), _Wire()
    agent = IterativeAgent(model, "m", ["localhost"], max_steps=steps + 5)
    with patch("httpx.AsyncClient.request", wire.request):
        await agent.run(_exchange(), "SQLi in q", "sqli", step_budget=steps + 1)
    return model, wire


def _block(prompt):
    return prompt.split(_MARK, 1)[1].split("\n\nChoose your next action", 1)[0]


def _attempt_lines(prompt):
    return [ln for ln in _block(prompt).splitlines() if ln.startswith("- step ")]


# The pinned bound: tokens of the prompt that follows step K (system + user).
# Measured 3,589 with the budget on; the count-only block gave 6,000 (r13's prompt
# p90 was 5,761; its capped replies came from prompts of 4,500-8,000 tokens).
# With the untrusted-data fence and its rule added (iterative_fence) it measures 4,430;
# the bound is r13's own threshold, below which under 1% of the calls lost their reply.
_BOUND_TOKENS = 4500


class StepPromptBoundTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        safety_gate.reset_default_gate()

    async def test_prompt_after_k_steps_is_bounded_and_keeps_the_newest_steps(self):
        model, wire = await _drive(_K)
        self.assertEqual(wire.sent, _K)
        last = model.prompts[_K]                      # the prompt after K sent steps
        lines = _attempt_lines(last)
        self.assertLessEqual(sum(len(ln) + 1 for ln in lines), iterative_prompt.PRIOR_ATTEMPTS_CHARS)
        self.assertTrue(lines[-1].startswith(f"- step {_K}: "), lines[-1])  # newest kept
        steps = [int(ln.split(":", 1)[0].split()[-1]) for ln in lines]
        self.assertEqual(steps, list(range(_K - len(steps) + 1, _K + 1)))  # a contiguous newest run
        self.assertLess(len(lines), iterative_prompt.PRIOR_ATTEMPTS_WINDOW)  # the budget, not the count, cut it
        self.assertIn(f"distinct requests tried: {_K}", last)
        self.assertIn(f"showing the last {len(lines)}", last)
        self.assertLessEqual(model.tokens[_K], _BOUND_TOKENS, model.tokens[_K])

    async def test_negative_control_count_only_block_breaks_the_bound(self):
        with patch.object(iterative_prompt, "PRIOR_ATTEMPTS_CHARS", 10**9):
            model, _ = await _drive(_K)
        lines = _attempt_lines(model.prompts[_K])
        self.assertEqual(len(lines), iterative_prompt.PRIOR_ATTEMPTS_WINDOW)
        self.assertGreater(model.tokens[_K], _BOUND_TOKENS, model.tokens[_K])

    async def test_negative_control_short_history_is_sent_unchanged(self):
        model, wire = await _drive(3)
        self.assertEqual(wire.sent, 3)
        last = model.prompts[3]
        lines = _attempt_lines(last)
        self.assertEqual([ln.split(":", 1)[0] for ln in lines], ["- step 1", "- step 2", "- step 3"])
        self.assertNotIn("showing the last", last)
        with patch.object(iterative_prompt, "PRIOR_ATTEMPTS_CHARS", 10**9):
            uncapped, _ = await _drive(3)
        # Byte-identical to the uncapped block, apart from each probe's random fence marker.
        marker = re.compile(r"[0-9a-f]{16}")
        self.assertEqual([marker.sub("M", p) for p in uncapped.prompts],
                         [marker.sub("M", p) for p in model.prompts])


_SHAPE = iterative_budget.Shape(detailed=2, window=8, summary_rows=12,
                                prior=iterative_prompt.PRIOR_ATTEMPTS_WINDOW)


class BlockTests(unittest.TestCase):
    class _A:
        def __init__(self, i, n):
            self.text = f"- step {i}: " + "v" * n

        def line(self):
            return self.text

        def request_text(self):
            return ""

    def test_the_newest_line_is_shown_even_when_it_alone_exceeds_the_budget(self):
        text = iterative_budget.prior_attempts_block([self._A(1, 10), self._A(2, 5000)], 0, _SHAPE)
        self.assertIn("- step 2: ", text)
        self.assertNotIn("- step 1: ", text)
        self.assertIn("showing the last 1", text)

    def test_no_attempts(self):
        self.assertTrue(iterative_budget.prior_attempts_block([], 2, _SHAPE).endswith("(none yet)"))


if __name__ == "__main__":
    unittest.main()
