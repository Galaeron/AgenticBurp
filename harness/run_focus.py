"""A run for a few routes: the ones a change of the source touches (harness.change_check).

The run is the saved one with its own target, logins and limits. The focus reorders and takes
away, like the operator's steering words, and adds nothing but the named GET routes to the
addresses discovery looks at, where its own rules decide whether they are requested:

- the worklist takes the named routes only, the others are listed as left out;
- the result says for each route what was really tested on it, so that a route nothing was
  tested on is never read as a clean one.

The route names come from a stranger's pull request. `clean` takes plain route text only; a
name is compared with addresses and shown, and it is never part of a prompt or a command.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from harness import source_stage

MOST = 100
_ROUTE = re.compile(r"(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) (/[A-Za-z0-9_.~{}/-]{0,200})")


class FocusRefused(ValueError):
    """Text that names no plain route; the message never repeats it."""


def clean(routes: Iterable[str]) -> list[str]:
    """The routes as "METHOD /path", each once; FocusRefused for any other text."""
    out = list(dict.fromkeys(routes))
    if len(out) > MOST:
        raise FocusRefused(f"{MOST} routes at most")
    for route in out:
        found = _ROUTE.fullmatch(route) if isinstance(route, str) else None
        if not found or "//" in route or any(part in (".", "..") for part in found[2].split("/")):
            raise FocusRefused('a route is written "METHOD /path" with plain letters, digits and {name}')
    return out


@dataclass
class Focus:
    routes: list[str]
    base_url: str

    def __post_init__(self) -> None:
        split = [route.split(" ", 1) for route in self.routes]
        self._shapes = [(method, source_stage.shape(source_stage.under(self.base_url, path))) for method, path in split]

    def route_of(self, method: str, path: str) -> str | None:
        """The named route an address belongs to. An open part of it takes `{id}` too."""
        path = urlsplit(path).path or "/"
        return next((route for route, (verb, shape) in zip(self.routes, self._shapes)
                     if verb == method.upper() and shape.match(path)), None)

    def seeds(self) -> list[str]:
        """The named GET routes as discovery takes them."""
        return [re.sub(r"\{[^}/]*\}", "{id}", route[4:]) for route in self.routes if route.startswith("GET ")]

    def report(self, coverage: dict) -> list[dict]:
        """Each route with the checks that reached a conclusion on it by requests of this run."""
        rows: dict[str, dict[str, Any]] = {route: {"route": route, "known": False, "checks_sent": 0, "checks_concluded": 0}
                                           for route in self.routes}
        for cell in (coverage.get("phase_ledger") or {}).get("cells") or []:
            method, _, path = str(cell.get("endpoint") or "").partition(" ")
            route = self.route_of(method, path)
            if route is None:
                continue
            row = rows[route]
            row["known"] = True
            row["checks_sent"] += bool(cell.get("fresh_sent"))
            row["checks_concluded"] += bool(cell.get("fresh_sent") and cell.get("conclusive"))
        return list(rows.values())


class FocusedSteer:
    """The worklist's steering (run_steering.SteerBox or None) with everything outside the focus left out."""

    def __init__(self, focus: Focus, box: Any = None):
        self.focus, self.box = focus, box

    def order(self, nodes: Iterable[dict]) -> Iterator[dict]:
        return self.box.order(nodes) if self.box is not None else iter(nodes)

    def leaves_out(self, node: dict) -> bool:
        if self.focus.route_of(str(node.get("method") or "GET"), str(node.get("path") or "/")) is None:
            return True
        return self.box is not None and self.box.leaves_out(node)


def of(run: Any) -> Focus | None:
    return getattr(run, "focus", None)


def steer(run: Any, box: Any) -> Any:
    """What steers the worklist of this run: the operator's box, inside the focus when there is one."""
    focus = of(run)
    return box if focus is None else FocusedSteer(focus, box)


def seeds(run: Any) -> list[str]:
    focus = of(run)
    return focus.seeds() if focus is not None else []


def result_of(run: Any, coverage: dict) -> dict:
    focus = of(run)
    return {"focus": focus.report(coverage)} if focus is not None else {}
