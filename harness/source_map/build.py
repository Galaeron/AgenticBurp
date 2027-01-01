"""The map of a folder: files read, routes found, calls listed, paths followed; and what was not understood, by name."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from . import python_reader, rules, sign_reader
from .flow import DOUBTED, FOLLOWED, Call, Flow, Project, Trace
from .folder import Clock, Limits, Reading, Spent, read_folder
from .routes import Route
from .routes_js import Script
from .routes_other import Java, Net, Php, Ruby
from .routes_python import Python
from .tree import FileTree, Function

SURE = {FOLLOWED: "followed step by step", 2: "read by names and patterns", DOUBTED: "a check stands in it that was not understood"}
_BROKEN = (SyntaxError, ValueError, RecursionError, MemoryError, LookupError, TypeError, AttributeError)
_READERS = (Python, Script, Java, Net, Php, Ruby)


@dataclass
class SourceMap:
    root: str = ""
    files: dict[str, int] = field(default_factory=dict)                 # language -> how many were read
    routes: list[Route] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    traces: list[Trace] = field(default_factory=list)
    not_understood: dict[str, int] = field(default_factory=dict)        # what -> how many
    examples: dict[str, list[str]] = field(default_factory=dict)        # what -> the first places of it
    left_out: dict[str, int] = field(default_factory=dict)
    ended: str = ""
    functions: list[Function] = field(default_factory=list)             # all of them, outside tests
    visited: dict[int, list[Function]] = field(default_factory=dict)    # a route's place -> what it runs through

    def miss(self, what: str, where: str = "", count: int = 1) -> None:
        self.not_understood[what] = self.not_understood.get(what, 0) + count
        if where and len(self.examples.setdefault(what, [])) < 5:
            self.examples[what].append(where)

    @property
    def open_traces(self) -> list[Trace]:
        """The paths that are leads: no clean-up ends them and they are not a test's."""
        return [t for t in self.traces if not t.clean and not t.test]

    def rows(self) -> dict[str, Any]:
        """The whole map as data, for JSON."""
        def route_of(t: Trace) -> str:
            return f"{self.routes[t.route].method} {self.routes[t.route].path}" if t.route >= 0 else ""
        return {
            "folder": self.root, "files": self.files,
            "routes": [{"method": r.method, "path": r.path, "file": r.file, "line": r.line, "framework": r.framework, "handler": r.handler,
                        "login": r.login, "role": r.role, "guards": r.guards, "parameters": [{"in": w, "name": n} for w, n in r.params],
                        **({"in_tests": True} if r.test else {})} for r in self.routes],
            "dangerous_calls": [{"class": c.kind, "file": c.file, "line": c.line, "call": c.callee, "function": c.function,
                                 **({"in_tests": True} if c.test else {})} for c in self.calls if not c.fixed],
            "fixed_calls": sum(c.fixed for c in self.calls),
            "paths": [{"class": t.kind, "input": {"in": t.where, "name": t.name}, "route": route_of(t), "file": t.file, "line": t.line, "call": t.callee,
                       "sure": SURE[t.sure], "steps": [f"{s.file}:{s.line} {s.what}" for s in t.steps], **({"cleaned": True} if t.clean else {}),
                       **({"in_tests": True} if t.test else {})} for t in self.traces],
            "not_understood": [{"what": what, "count": n, "examples": self.examples.get(what, [])} for what, n in sorted(self.not_understood.items())],
            "left_out": self.left_out, **({"ended_early": self.ended} if self.ended else {})}


def _tree(one: Any, clock: Clock) -> FileTree:
    if one.language == "python":
        return python_reader.read(one.path, one.text, one.test)
    return sign_reader.read(one.path, one.language, one.text, one.test, clock.tick)


def _raw_names(reading: Reading) -> dict[str, dict[str, int]]:
    """template file -> the names it puts into the page unescaped, with their lines."""
    out: dict[str, dict[str, int]] = {}
    for one in reading.files:
        if one.language != "template" or one.test:
            continue
        for number, line in enumerate(one.text.splitlines(), 1):
            for m in rules.RAW_OUTPUT.finditer(line[:2000]):
                name = next(g for g in m.groups() if g)
                out.setdefault(one.path, {}).setdefault(name, number)
    return out


def build(folder: str, limits: Limits, clock: Clock | None = None) -> SourceMap:
    """The map of `folder`; ValueError when it is none. A limit that ends the work leaves what was found until then."""
    clock = clock or Clock(limits.max_seconds)
    reading = read_folder(folder, limits, clock)
    return of_reading(reading, clock)


def of_reading(reading: Reading, clock: Clock) -> SourceMap:
    out = SourceMap(root=reading.root, left_out=reading.left_out, ended=reading.ended)
    trees: list[FileTree] = []
    try:
        for one in reading.files:
            if one.language == "template":
                continue
            clock.tick()
            try:
                tree = _tree(one, clock)
            except _BROKEN as exc:
                out.miss(f"a {one.language} file that could not be parsed ({type(exc).__name__})", one.path)
                continue
            trees.append(tree)
            out.files[one.language] = out.files.get(one.language, 0) + 1
            if tree.skipped:
                out.miss(f"a statement of {one.language}", one.path, tree.skipped)
    except Spent as limit:
        out.ended = str(limit)
    project = Project(trees)
    for reader in _READERS:
        made = reader(project)
        try:
            out.routes.extend(made.read())
        except _BROKEN as exc:
            out.miss(f"the routes of {reader.__name__} code ({type(exc).__name__})")
        if made.not_read:
            out.miss("a route whose path or view is made by the program", count=made.not_read)
    out.routes = _once(out.routes)
    if trees and not any(not r.test for r in out.routes):
        out.miss("the framework: no route was found")
    flow = Flow(project, _raw_names(reading), clock.tick)
    try:
        _follow(flow, trees, out)
    except Spent as limit:
        out.ended = str(limit)
    out.calls = sorted(flow.calls.values(), key=lambda c: (c.test, c.kind, c.file, c.line))
    out.traces = _settled(list(flow.traces.values()))
    for number, route in enumerate(out.routes):
        route.params = list(dict.fromkeys([*route.params, *flow.inputs.get(number, {})]))
    out.functions = [made for tree in trees if not tree.test for made in tree.functions]
    out.visited = {number: list(found.values()) for number, found in flow.visited.items()}
    if flow.lost:
        out.miss("a call of a library or a value that is not followed further, with an input in it", count=flow.lost)
    return out


def _once(routes: list[Route]) -> list[Route]:
    found: dict[tuple, Route] = {}
    for route in routes:
        known = found.get((*route.key, route.file, route.line))
        if known is None or known.function is None and route.function is not None:
            found[(*route.key, route.file, route.line)] = route
    return list(found.values())


def _follow(flow: Flow, trees: list[FileTree], out: SourceMap) -> None:
    for tree in trees:              # every call, and the paths no route is known for
        try:
            flow.file(tree)
            for made in tree.functions:
                flow.run(made, [])
        except _BROKEN as exc:
            out.miss(f"the paths of a {tree.language} file ({type(exc).__name__})", tree.path)
    for number, route in enumerate(out.routes):
        if route.function is None:
            continue
        flow.route = number
        try:
            tree = flow.project.by_path[route.function.file]
            if route.function is tree.main:
                flow.globals.pop(tree.path, None)
                flow.file(tree)
                continue
            result = flow.run(route.function, route.given)
        except _BROKEN as exc:
            out.miss(f"the paths of a route ({type(exc).__name__})", f"{route.file}:{route.line}")
            continue
        open_values = [t for t in result.taints if result.kind not in ("map", "list")]
        if route.returns_html and open_values:
            flow.tree = tree
            line = open_values[0].steps[-1].line if open_values[0].steps[-1].file == route.function.file else route.function.line
            flow.note(rules.HTML, line, f"the answer of {route.function.name}", False, open_values)
        elif route.framework == "Spring" and open_values and re.match(r"(?i)\s*redirect:", result.lits):
            flow.tree = tree
            flow.note(rules.REDIRECT, route.function.line, f"the answer of {route.function.name}", False, open_values)
    flow.route = -1


def _settled(traces: list[Trace]) -> list[Trace]:
    """A path that a route reaches is not named again without its route; the best read first."""
    routed = {t.spot[:-1] for t in traces if t.route >= 0}
    kept = [t for t in traces if t.route >= 0 or t.spot[:-1] not in routed]
    return sorted(kept, key=lambda t: (t.test, t.clean, t.route < 0, -t.sure, t.kind, t.file, t.line, t.name))


__all__ = ["SURE", "SourceMap", "build", "of_reading"]
