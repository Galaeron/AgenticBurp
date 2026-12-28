"""Stand-ins for the engines a proof by delay asks to wait, and a clock that waits for none.

`waited()` is what a page of a loopback app adds to its answer time: it moves the installed
`VirtualClock`, the one TargetTransport measures a timed send with, instead of sleeping. A
case sends one request at a time, so the times are exact on a machine of any speed.
"""
from __future__ import annotations

import re
import sqlite3
import threading
import unittest
from unittest import mock


class VirtualClock:
    """Seconds that pass only when a page says so."""

    def __init__(self) -> None:
        self._now = 1000.0
        self._lock = threading.Lock()

    def __call__(self) -> float:
        return self._now

    def wait(self, seconds: float) -> None:
        with self._lock:
            self._now += seconds


_installed: list[VirtualClock] = []


def install(test: unittest.TestCase) -> VirtualClock:
    """The clock every timed send of `test` is measured with."""
    from harness import run_context_send
    clock = VirtualClock()
    patcher = mock.patch.object(run_context_send, "_send_clock", clock)
    patcher.start()
    _installed.append(clock)
    test.addCleanup(_installed.remove, clock)
    test.addCleanup(patcher.stop)
    return clock


def waited(seconds: float) -> None:
    if _installed:
        _installed[-1].wait(seconds)


# The waits of each server as SQLite can evaluate them; its own syntax check does the rest.
_SQL = {
    "mysql": ((r"\(SELECT\(SLEEP\((\d+ - \d+)\)\)\)(\w+)", r"(SELECT 1) \2 WHERE waits(\1) = 0"),),
    "postgres": ((r"FROM pg_sleep\((\d+ - \d+)\) (\w+)", r"FROM (SELECT 1) \2 WHERE waits(\1) = 0"),),
    "oracle": ((r"DBMS_PIPE\.RECEIVE_MESSAGE\('\w+',(\d+ - \d+)\) FROM dual", r"1 + waits(\1)"),),
}


def sql_wait(query: str, engine: str = "mysql") -> float:
    """Seconds `query` waits on `engine`, over a table items(id, name) with one row (5, 'lamp').
    sqlite3.Error for a query the engine refuses."""
    total = [0.0]

    def waits(seconds: float) -> int:
        total[0] += float(seconds)
        return 0
    for pattern, stand_in in _SQL[engine]:
        query = re.sub(pattern, stand_in, query)
    db = sqlite3.connect(":memory:")
    try:
        db.create_function("waits", 1, waits)
        db.execute("create table items (id integer, name text)")
        db.execute("insert into items values (5, 'lamp')")
        db.execute(query).fetchall()
    finally:
        db.close()
    return total[0]


_FIELD = r"""this\.\w+ == (?:\d+|'[^']*'|"[^"]*")"""
_CALL = (r"\(function\(\)\{if\(typeof (?P<n>\w+)=='undefined'\)\{(?P=n)=1;"
         r"sleep\(\((?P<a>\d+) - (?P<b>\d+)\)\*1000\)\}return true\}\)\(\)")
_REST = r"""(?: && (?P<q>['"])(?P<w>\w+)(?P=q)==(?P=q)(?P=w)(?P=q))?"""


def script_wait(expression: str) -> float:
    """Seconds a document filter written in JavaScript waits: a field comparison, then the
    call and a balanced comparison of one word. ValueError for anything else."""
    if re.fullmatch(_FIELD, expression):
        return 0.0
    found = re.fullmatch(_FIELD + " && " + _CALL + _REST, expression)
    if not found:
        raise ValueError("SyntaxError")
    return float(int(found["a"]) - int(found["b"]))


def shell_wait(command: str) -> float:
    """Seconds a POSIX shell waits in `command`: `sleep N` after a separator or in $( ),
    outside single quotes. ValueError for text no shell would run."""
    if command.count("'") % 2:
        raise ValueError("unterminated quoted string")
    bare = re.sub(r"'[^']*'", "''", command)
    bare = re.sub(r"\$\(\((\d+) - (\d+)\)\)", lambda m: str(int(m[1]) - int(m[2])), bare)
    if re.search(r"(?<!\$)\(", bare):
        raise ValueError("syntax error near unexpected token `('")
    return sum(float(n) for n in re.findall(r"(?:[;|]|\$\()\s*sleep (\d+)\s*(?=[;)|]|$)", bare))
