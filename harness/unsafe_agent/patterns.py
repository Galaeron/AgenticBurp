"""Matching a regular expression that a model wrote, without lending it the server.

Python's regex engine cannot be interrupted, and a pattern can take it forever. A
pattern with special characters is therefore compiled and matched in a separate
process that is killed when matching takes longer than TIMEOUT_SECONDS; plain text is searched here. Callers
on the event loop run `first_matches` in a worker thread, so the server answers
other requests (a cancel among them) while a pattern runs.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import threading

from harness.model_key_env import without_model_keys

START_SECONDS = 15.0       # to start the process and hand it the text, on a busy machine
TIMEOUT_SECONDS = 2.0      # to match, from the moment it says it is ready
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
print("ready", flush=True)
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


class _Clock:
    """Ends a process when a block takes longer than `seconds`; `ended` says it did."""

    def __init__(self, proc: subprocess.Popen, seconds: float):
        self.proc, self.ended = proc, False
        self.timer = threading.Timer(seconds, self._end)

    def _end(self) -> None:
        self.ended = True
        self.proc.kill()

    def __enter__(self) -> "_Clock":
        self.timer.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.timer.cancel()


def _in_child(work: bytes) -> object:
    """What the matching process answers for `work` (None when it failed). Its start, with
    reading the work, and the matching itself have a limit each."""
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-S", "-c", _CHILD], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=without_model_keys())
    except OSError:
        return None
    assert proc.stdin is not None and proc.stdout is not None
    try:
        with _Clock(proc, START_SECONDS) as start:
            try:
                proc.stdin.write(work)
                proc.stdin.close()
            except OSError:
                pass        # it ended: there is no ready line either
            ready = proc.stdout.readline()
        if start.ended or ready.strip() != b"ready":
            raise PatternRefused("the pattern could not be matched: its process did not start")
        with _Clock(proc, TIMEOUT_SECONDS) as match:
            answer = proc.stdout.read()
        if match.ended:
            raise PatternRefused(f"the pattern did not finish in {TIMEOUT_SECONDS:g} seconds: "
                                 "write a simpler one, or plain text")
        return json.loads(answer)
    except ValueError as e:
        if isinstance(e, PatternRefused):
            raise
        return None
    finally:
        proc.kill()
        proc.wait()
        proc.stdout.close()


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
    found = _in_child(work)
    if not isinstance(found, list) or len(found) != len(texts):
        raise PatternRefused("the pattern could not be matched")
    return [(int(m[0]), int(m[1])) if m else None for m in found]
