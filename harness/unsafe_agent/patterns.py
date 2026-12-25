"""Matching a regular expression that a model wrote, without lending it the server.

Python's regex engine cannot be interrupted, and a pattern can take it forever. A
pattern with special characters is therefore compiled and matched in a separate
process that is killed after TIMEOUT_SECONDS; plain text is searched here. Callers
on the event loop run `first_matches` in a worker thread, so the server answers
other requests (a cancel among them) while a pattern runs.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys

TIMEOUT_SECONDS = 2.0
MAX_PATTERN_CHARS = 500
MAX_TEXT_CHARS = 20_000_000
_PLAIN = re.compile(r"[^\\.^$*+?{}\[\]|()]*\Z")

_CHILD = """
import json, re, sys
try:
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
except Exception:
    pass
work = json.loads(sys.stdin.buffer.read())
try:
    rx = re.compile(work["pattern"], re.I)
except (re.error, OverflowError, RecursionError):
    rx = re.compile(re.escape(work["pattern"]), re.I)
out = []
for text in work["texts"]:
    m = rx.search(text)
    out.append([m.start(), m.end()] if m else None)
sys.stdout.write(json.dumps(out))
"""


class PatternRefused(ValueError):
    """The pattern was not matched to its end; nothing is known about its hits."""


def first_matches(pattern: str, texts: list[str]) -> list[tuple[int, int] | None]:
    """The first match of `pattern` (a case-insensitive regex, or text when it does not
    compile) in each text, as (start, end). Raises PatternRefused when the pattern is too
    long or does not finish in time."""
    if len(pattern) > MAX_PATTERN_CHARS:
        raise PatternRefused(f"the pattern is longer than {MAX_PATTERN_CHARS} characters")
    if _PLAIN.match(pattern):
        rx = re.compile(re.escape(pattern), re.I)
        return [m.span() if (m := rx.search(text)) else None for text in texts]
    if sum(map(len, texts)) > MAX_TEXT_CHARS:
        raise PatternRefused("there is too much text for a pattern: search for plain text")
    work = json.dumps({"pattern": pattern, "texts": texts}).encode("ascii")
    try:
        done = subprocess.run([sys.executable, "-I", "-S", "-c", _CHILD], input=work,
                              capture_output=True, timeout=TIMEOUT_SECONDS)
        found = json.loads(done.stdout) if done.returncode == 0 else None
    except subprocess.TimeoutExpired:
        raise PatternRefused(f"the pattern did not finish in {TIMEOUT_SECONDS:g} seconds: "
                             "write a simpler one, or plain text") from None
    except (OSError, ValueError):
        found = None
    if not isinstance(found, list) or len(found) != len(texts):
        raise PatternRefused("the pattern could not be matched")
    return [(int(m[0]), int(m[1])) if m else None for m in found]
