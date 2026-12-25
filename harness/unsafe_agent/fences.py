"""The fences around text the harness did not write.

Whatever the target, a tool or another agent wrote stands between two copies of a
marker with a fresh random number, so it cannot close its own fence; text that looks
like a marker of any kind is taken apart. Notes of the operator have their own marker,
and so has the advice of the supervisor (supervisor.py).
"""
from __future__ import annotations

import re
import secrets

# Linear on any text: a run of "<" is tried once, from its start, and never given back.
_SHAPE = re.compile(r"(?<!<)<{2,}+[^<>\n]{0,20}?(?:UNTRUSTED|OPERATOR)[^<>\n]{0,80}+>{2,}", re.I)


def _wrap(kind: str, text: str) -> str:
    fence = f"<<<{kind}-{secrets.token_hex(8)}>>>"
    body = _SHAPE.sub(lambda m: "[fence-marker]" + m.group(0).strip("<>"), text or "")
    return f"{fence}\n{body}\n{fence}"


# The opening of a supervisor marker. One pass: a run of `<` is taken whole, from its start.
_ADVICE = re.compile(r"(?<!<)<{2,}+(?=[^<>\n]{0,20}SUPERVISOR)", re.I)


def fenced(text: str) -> str:
    """Text of the target, a tool or a model."""
    return _wrap("UNTRUSTED-DATA", text)


def fenced_note(text: str) -> str:
    """A note of the operator."""
    return _wrap("OPERATOR-NOTE", text)


def apart_advice(text: str) -> str:
    """`text` with everything that looks like a supervisor marker taken apart."""
    return _ADVICE.sub("[fence-marker]", text)


def fenced_advice(text: str) -> str:
    """Advice of the supervisor."""
    return _wrap("SUPERVISOR-ADVICE", re.sub(r"<{2,}", "<", text))
