"""Which values of an address or a token request are one-time credentials (a code, a state, a ticket).

A name that is never ordinary (`token`, `otp`, `signature`) is enough, with a value that is neither a
word nor a payload. `code`, `state`, `ticket`, `key` and `hash` also name products, orders, files and
probes, which a reader and a retest need: there the value itself has to look random, except in the
answer of an authorization server. A value the harness sent as its own probe is never one. Pure but for
the bounded list of those probes.
"""
from __future__ import annotations

import re
import threading
from collections import OrderedDict
from collections.abc import Iterable
from urllib.parse import unquote

_NEVER_ORDINARY = re.compile(r"^(?:otp|nonce|sig|signature|assertion|samlresponse|samlart)$|token|secret|passw|verifier")
_OFTEN_ORDINARY = re.compile(r"(?:^|_)(?:code|state)$|^(?:ticket|key|hash)$")
_ANSWER_NAMES = frozenset({"state", "iss", "session_state"})
_WORD = re.compile(r"[a-z]+(?:[-_ ][a-z]+)*|[A-Z][a-z]+")            # state=in_progress
_PAYLOAD = re.compile(r"[\s'\"<>(){}\[\]|\\;]")                       # code=1' OR '1'='1
_PATH = re.compile(r"\.\./|(?:^|/)[a-z][a-z_-]{2,}(?:/|$)|\.[a-z][a-z0-9]{1,4}$")
_NUMBERED = re.compile(r"[A-Za-z]+(?:[-_]\d+)+")                      # INV-2026-12-20412
_ASKS_TICKET = re.compile(r"reset|verif|confirm|activat|invit|magic|unsubscribe", re.I)
SHORTEST, RANDOM_LENGTH = 6, 16
_MOST_PROBES = 5000
_probes: OrderedDict[str, None] = OrderedDict()
_lock = threading.Lock()


def sent_as_probe(value: str, captured: Iterable[str] = ()) -> None:
    """Remember a value the harness puts into a request itself. One that carries a captured value
    on is not remembered: that may be a credential."""
    if len(value) < SHORTEST or any(len(c) >= SHORTEST and c in value for c in captured):
        return
    with _lock:
        _probes[value] = None
        _probes.move_to_end(value)
        while len(_probes) > _MOST_PROBES:
            _probes.popitem(last=False)


def looks_random(value: str) -> bool:
    """Letters and digits mixed, long, and no path, no row of ids, no numbered word and no payload."""
    return (len(value) >= RANDOM_LENGTH and any(c.isalpha() for c in value) and any(c.isdigit() for c in value)
            and ":" not in value and _PATH.search(value) is None and _PAYLOAD.search(value) is None
            and _NUMBERED.fullmatch(value) is None)


def plain_name(name: str) -> str:
    return re.sub(r"[\s-]|(?<=[a-z])(?=[A-Z])", "_", name.strip()).lower()      # resetCode


def is_answer(names: Iterable[str]) -> bool:
    """Whether these parameters are an authorization server's answer: a code beside its state."""
    found = {plain_name(n) for n in names}
    return "code" in found and bool(found & _ANSWER_NAMES)


def is_one_time(name: str, value: str, *, answer: bool = False) -> bool:
    """`answer`: the parameter stands in an authorization answer or a token request."""
    name = plain_name(name)
    if len(value) < SHORTEST or value in _probes:
        return False
    if _NEVER_ORDINARY.search(name) or answer and name in ("code", "state", "session_state", "device_code"):
        return (_PAYLOAD.search(value) is None and _WORD.fullmatch(value) is None
                and not (answer and _PATH.search(value) and not _NEVER_ORDINARY.search(name)))
    return _OFTEN_ORDINARY.search(name) is not None and looks_random(value)


def without_path_ticket(path: str, shown: str) -> str:
    """A path with each random segment that is the first or second after `reset`, `verify`, `confirm` ...
    replaced by `shown` (`/reset/<user>/<token>/` is a common form)."""
    parts = path.split("/")
    out = list(parts)
    for i, part in enumerate(parts):
        value = unquote(part)
        if any(_ASKS_TICKET.search(before) for before in parts[max(i - 2, 0):i]) and looks_random(value) and value not in _probes:
            out[i] = shown
    return "/".join(out)


__all__ = ["is_answer", "is_one_time", "looks_random", "plain_name", "sent_as_probe", "without_path_ticket"]
