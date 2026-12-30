"""Steering a run while it goes on (`engagement.steering`, off): the operator's four words.

- `hint`: a text the iterative agents read, for every endpoint or for one;
- `first`: an endpoint the worklist takes next;
- `leave_out`: an address the run sends nothing more to (leave_out.py);
- `stop_agent`: one agent ends before its next step; its endpoint counts as probed.

A hint is advice to a model and nothing else: no code reads it, so whatever it says about
scope, switches or limits changes none of them. The other three can only reorder or take
away. The box belongs to one run; the server's routes reach it by the job (server_routes_steering).
"""
from __future__ import annotations

import contextlib
import itertools
import threading
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import leave_out
from harness.engagement import normalize_path

SKIP_LEFT_OUT = "left_out_by_operator"
STOP_REASON = "stopped_by_operator"
_HINT_CHARS, _MAX_WORDS = 1000, 200


class SteeringRefused(ValueError):
    """A word the run cannot take; the message says why."""


@dataclass
class AgentHandle:
    """One agent at work: its number, what it works on, and the operator's stop."""
    number: int
    endpoint: str
    specialty: str
    box: "SteerBox"
    stopped: bool = False
    read: int = 0       # words of the box this agent has read

    def new_hints(self) -> list[str]:
        words, start = self.box.words, self.read
        self.read = len(words)
        return [w["text"] for w in words[start:] if w["word"] == "hint" and w["endpoint"] in ("", self.endpoint)]


def endpoint_of(method: str, url_or_path: str) -> str:
    return f"{(method or 'GET').upper()} {normalize_path(urlsplit(url_or_path).path or '/')}"


def _endpoint(text: str) -> str:
    method, _, path = " ".join(text.split()).partition(" ")
    if not (method.isalpha() and path.startswith("/")):
        raise SteeringRefused('an endpoint is written "METHOD /path"')
    return endpoint_of(method, path)


@dataclass
class SteerBox:
    left_out: leave_out.LeftOut
    words: list[dict[str, Any]] = field(default_factory=list)
    agents: dict[int, AgentHandle] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._numbers = itertools.count(1)
        self._first: list[str] = []

    def take(self, word: str, *, text: str = "", endpoint: str = "", agent: int = 0) -> dict[str, Any]:
        """Take one word of the operator's; SteeringRefused when it cannot be."""
        with self._lock:
            if len(self.words) >= _MAX_WORDS:
                raise SteeringRefused(f"a run takes {_MAX_WORDS} words at most")
            where = _endpoint(endpoint) if endpoint else ""
            if word == "hint":
                text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
                if not text or len(text) > _HINT_CHARS:
                    raise SteeringRefused(f"a hint has 1 to {_HINT_CHARS} characters")
            elif word in ("first", "leave_out"):
                if not where:
                    raise SteeringRefused(f"{word} needs an endpoint")
                if word == "first":
                    self._first = [where, *(e for e in self._first if e != where)]
                else:
                    self.left_out.add(where.partition(" ")[2])
            elif word == "stop_agent":
                if agent not in self.agents:
                    raise SteeringRefused(f"no agent {agent} is at work")
                self.agents[agent].stopped = True
            else:
                raise SteeringRefused(f"unknown word {word!r}")
            entry = {"word": word, "endpoint": where, "text": text if word == "hint" else "",
                     "agent": agent if word == "stop_agent" else 0, "at": time.time()}
            self.words.append(entry)
            return dict(entry)

    def view(self) -> dict[str, Any]:
        with self._lock:
            return {"words": [dict(w) for w in self.words], "left_out": self.left_out.forms, "first": list(self._first),
                    "agents": [{"agent": a.number, "endpoint": a.endpoint, "specialty": a.specialty,
                                "stopped": a.stopped} for a in self.agents.values()]}

    # -- what the run asks ---------------------------------------------------------

    @contextlib.contextmanager
    def agent(self, method: str, url: str, specialty: str) -> Iterator[AgentHandle]:
        with self._lock:
            handle = AgentHandle(next(self._numbers), endpoint_of(method, url), specialty, self)
            self.agents[handle.number] = handle
        try:
            yield handle
        finally:
            with self._lock:
                self.agents.pop(handle.number, None)

    def leaves_out(self, node: dict[str, Any]) -> bool:
        return self.left_out.names(str(node.get("path") or "/"))

    def order(self, nodes: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        """The worklist, each time asked: the next node the operator put first, else the next."""
        rest = list(nodes)
        while rest:
            keys = [endpoint_of(str(n.get("method") or "GET"), str(n.get("path") or "/")) for n in rest]
            at = next((keys.index(e) for e in list(self._first) if e in keys), 0)
            yield rest.pop(at)


def box_of(run: Any) -> SteerBox | None:
    """The run's box, made when it is first asked for; None while steering is off."""
    left_out = getattr(getattr(run, "target_policy", None), "left_out", None)
    if left_out is None:
        return None
    if getattr(run, "steering", None) is None:
        run.steering = SteerBox(left_out)
    box: SteerBox = run.steering
    return box


@contextlib.contextmanager
def agent_at_work(run: Any, exchange: Any, specialty: str) -> Iterator[AgentHandle | None]:
    box = box_of(run)
    if box is None:
        yield None
        return
    with box.agent(exchange.method, exchange.url, specialty) as handle:
        yield handle


def result_of(run: Any) -> dict[str, Any]:
    """The result's `steering`, when the operator said a word."""
    box = getattr(run, "steering", None)
    return {"steering": box.view()} if box is not None and box.words else {}
