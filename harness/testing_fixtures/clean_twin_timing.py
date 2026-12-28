"""Clean-twin pages that take their time, on the virtual clock of waiting_engines.py.

Every page answers the same text whatever it is sent, so only the time can show anything.
"""
from __future__ import annotations

import itertools
import sqlite3
import re
from collections.abc import Callable

from .clean_twin_core import Capture, Reply, Request, Twin, page
from .waiting_engines import script_wait, shell_wait, sql_wait, waited

_G = "timing"
_LEGS = "inband_injection nosql command_injection"
_SAVED = "<html><body><p>Saved.</p></body></html>"


def _engine(proves: str, wait: Callable[[str], float]) -> Callable[[Twin, Request, bool], Reply]:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        waited(0.05)
        if vulnerable:
            try:
                waited(wait(req.query.get("q", "")))
            except (ValueError, sqlite3.Error):
                pass
        return Reply(_SAVED)
    return handler


for _name, _leg, _proves, _wait in (
        ("wait-sql", "inband_injection", "sqli", lambda v: sql_wait(f"select * from items where name = '{v}'")),
        ("wait-script", "nosql", "nosql", lambda v: script_wait(f"this.name == '{v}'")),
        ("wait-shell", "command_injection", "command_injection", lambda v: shell_wait(f"stock {v} home"))):
    page(_name, legs=_leg, proves=_proves, group=_G, captures=Capture(f"/{_name}?q=lamp"),
         looks="the same answer for every input; the safe form binds the value")(_engine(_proves, _wait))


def _safe(name: str, seconds: Callable[[int, str], float], looks: str,
          answer: Callable[[int, str], Reply] = lambda n, v: Reply(_SAVED), value: str = "5") -> None:
    """A page without the flaw that takes `seconds(number of the request, value)`."""
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        number, value = next(twin.of(name, itertools.count)), req.query.get("q", "")
        waited(seconds(number, value))
        return answer(number, value)
    page(name, legs=_LEGS, proves="", group=_G, captures=Capture(f"/{name}?q={value}"), looks=looks)(handler)


# A fixed uneven pattern: a random one would make a failure hard to repeat.
_UNEVEN = (0.1, 0.1, 0.2, 0.1, 4.1, 0.1, 2.1, 4.1, 2.1, 0.1, 0.1, 4.1, 2.1)

_safe("time-slow", lambda n, v: 2.6, "every answer takes longer than a delay")
_safe("time-uneven", lambda n, v: _UNEVEN[n % len(_UNEVEN)], "takes the very times a delay would add, at the wrong moments")
_safe("time-growing", lambda n, v: 0.05 * n, "each request is slower than the last")
_safe("time-length", lambda n, v: 0.05 + 0.05 * len(v), "longer input takes longer")
_safe("time-quote", lambda n, v: 4.05 if "'" in v or "(" in v else 0.05, "a fixed delay for any quote sign or bracket")
_safe("time-filter", lambda n, v: 4.05 if "sleep" in v.lower() else 0.05, "a filter that refuses the word, slowly",
      lambda n, v: Reply("<p>Blocked.</p>", 403) if "sleep" in v.lower() else Reply(_SAVED))
_safe("time-cache", lambda n, v: 0.05 if n % 2 else 4.05, "every second answer comes from a cache")
# The operator's own setting: `q` is how long to wait for news. No statement is run.
_safe("time-setting", lambda n, v: 0.05 + min(30, int((re.findall(r"\d+", v) or ["0"])[-1])),
      "waits as long as the last number in its input says", value="news")
# Only requests that ask for a wait: a page that refused everything would make every other
# check of the run wait out the harness's own back-off, in real seconds.
_safe("time-limit", lambda n, v: 0.05, "answers such requests with 429 once it has served ten",
      lambda n, v: Reply("", 429) if n >= 10 and "sleep" in v.lower() else Reply(_SAVED))
