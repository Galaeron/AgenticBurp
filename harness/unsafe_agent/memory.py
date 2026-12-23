"""What one agent remembers of its own steps.

Each turn is one model call without a chat session, so the harness writes the
agent's earlier steps back into the prompt. The newest steps are shown in full
(clipped), older ones as one line each, and when even those do not fit, the
oldest are left out and counted. The size follows the model's context window
(`chars`), so a long run never overflows it.

Results are target data: the caller fences the rendered text.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

DEFAULT_CHARS = 24_000
_FULL_STEP = 3_000        # characters of one step shown in full
_LINE = 240               # characters of one step shown as a line
_FULL_SHARE = 0.7         # of the budget goes to steps shown in full
# Result keys worth keeping in a one-line summary, in this order.
_LINE_KEYS = ("refused", "error", "ref", "status", "fingerprint", "lead_id", "state", "check",
              "outcome", "exit_code", "phase", "agent", "accepted", "endpoints_found", "pages",
              "note_id", "advice")


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else f"{text[:limit]}... [{len(text) - limit} more]"


def _json(value: Any) -> str:
    return json.dumps(value, default=str, ensure_ascii=False)


@dataclass
class Memory:
    """One agent's steps, oldest first."""
    chars: int = DEFAULT_CHARS
    steps: list[dict] = field(default_factory=list)
    earlier: list[str] = field(default_factory=list)   # lines restored from a paused run

    def record(self, tool: str, args: Any, result: dict, text: Any = "") -> None:
        self.steps.append({"tool": tool, "args": args if isinstance(args, dict) else {},
                           "result": result,
                           "text": text.strip()[:500] if isinstance(text, str) else ""})

    @staticmethod
    def _full(number: int, step: dict) -> str:
        said = f" ({step['text']})" if step["text"] else ""
        return _clip(f"#{number} {step['tool']} {_json(step['args'])}{said}\n"
                     f"  -> {_json(step['result'])}", _FULL_STEP)

    @staticmethod
    def _line(number: int, step: dict) -> str:
        kept = {k: step["result"][k] for k in _LINE_KEYS if k in step["result"]}
        args = _clip(_json(step["args"]), 110)
        return _clip(f"#{number} {step['tool']} {args} -> {_json(kept)}", _LINE)

    def lines(self) -> list[str]:
        """Every step as one line (what a paused run saves)."""
        first = len(self.earlier) + 1
        return list(self.earlier) + [self._line(first + i, s) for i, s in enumerate(self.steps)]

    def render(self, *, skip_last: bool = False) -> str:
        """The steps that fit in `chars`; `skip_last` leaves out the newest one
        (its result is shown on its own)."""
        steps = self.steps[:-1] if skip_last else self.steps
        first = len(self.earlier) + 1
        full: list[str] = []
        used, cut = 0, len(steps)
        for i in range(len(steps) - 1, -1, -1):
            text = self._full(first + i, steps[i])
            if used + len(text) > self.chars * _FULL_SHARE:
                break
            full.append(text)
            used, cut = used + len(text) + 1, i
        old = self.earlier + [self._line(first + i, s) for i, s in enumerate(steps[:cut])]
        kept: list[str] = []
        for line in reversed(old):
            if used + len(line) > self.chars:
                break
            kept.append(line)
            used += len(line) + 1
        left_out = len(old) - len(kept)
        head = [f"({left_out} earlier steps left out; your notes and the coverage list keep "
                "what mattered)"] if left_out else []
        return "\n".join(head + kept[::-1] + full[::-1])
