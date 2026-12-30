"""What a change of the source touches: its lines since a commit, and the routes, paths and logins that go through them.

git is asked for the old content only (`ls-tree`, `cat-file`). It compares nothing itself, for a comparison would run the filters
and helper programs that a hostile repository can name in its settings; none of its hooks, pagers or fetches run either.
"""
from __future__ import annotations

import difflib
import hashlib
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from harness.source_map.build import SourceMap
from harness.source_map.folder import Clock, Limits, read_folder, shown
from harness.source_map.tree import Function, S, expressions

_REVISION = re.compile(r"[A-Za-z0-9_][\w./@^~{}-]{0,200}\Z")
_MOST_LINES = 20_000


class NoHistory(ValueError):
    """git cannot say what the source was; the message is safe to show."""


def git(folder: str, *args: str, most_seconds: float = 60) -> bytes:
    """The output of one git command that only reads."""
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_OPTIONAL_LOCKS": "0",
           "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_PAGER": "cat", "LC_ALL": "C"}
    command = ["git", "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}", "-c", "protocol.allow=never", "-C", folder, *args]
    try:
        done = subprocess.run(command, capture_output=True, timeout=most_seconds, env=env, stdin=subprocess.DEVNULL, check=False)
    except FileNotFoundError:
        raise NoHistory("git is not installed") from None
    except subprocess.TimeoutExpired:
        raise NoHistory("git gave no answer in time") from None
    if done.returncode:
        said = done.stderr.decode("utf-8", "replace")
        raise NoHistory("git does not read this folder: it belongs to another user (safe.directory)" if "dubious ownership" in said else
                        "the folder is no git repository, or the commit is not known there")
    return done.stdout


@dataclass
class Change:
    """The lines of each file that are new or other than at `since`; a file that is gone has none."""
    since: str
    lines: dict[str, set[int]] = field(default_factory=dict)
    gone: list[str] = field(default_factory=list)

    def touches(self, file: str, first: int, last: int) -> bool:
        return any(first <= n <= last for n in self.lines.get(file, ()))


def _blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def changed_lines(old: list[str], new: list[str]) -> set[int]:
    if len(old) > _MOST_LINES or len(new) > _MOST_LINES:
        return set(range(1, len(new) + 1))
    out: set[int] = set()
    for kind, _, _, start, end in difflib.SequenceMatcher(None, old, new, autojunk=len(new) > 2000).get_opcodes():
        if kind != "equal":
            # Lines taken out leave no line of their own: the two around the gap stand for them.
            out.update(range(start + 1, end + 1) if end > start else (n for n in (start, start + 1) if 0 < n <= len(new)))
    return out


def since(folder: str, revision: str, limits: Limits) -> Change:
    if not _REVISION.match(revision):
        raise NoHistory("--since takes a commit, a tag or a branch")
    root = str(Path(folder).expanduser().resolve())
    commit = git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{revision}^{{commit}}").decode().strip()
    known: dict[str, str] = {}
    for row in git(root, "ls-tree", "-r", "-z", commit).split(b"\0"):
        head, _, name = row.partition(b"\t")
        if head.startswith(b"100") and len(head.split()) == 3:
            known[shown(name.decode("utf-8", "replace"))] = head.split()[2].decode()
    out = Change(commit)
    clock = Clock(limits.max_seconds)
    here = read_folder(root, limits, clock)
    for one in here.files:
        clock.tick()
        sha = known.pop(one.path, None)
        new = one.text.splitlines()
        if sha is None:
            out.lines[one.path] = set(range(1, len(new) + 1)) or {1}
        elif sha not in (_blob(one.text.encode()), _blob(one.text.replace("\n", "\r\n").encode())):
            lines = changed_lines(git(root, "cat-file", "blob", sha).decode("utf-8-sig", "replace").splitlines(), new)
            if lines:
                out.lines[one.path] = lines
    if not here.ended:
        source = re.compile(r"\.(?:py|[mc]?[jt]s|java|php|rb|cs)$")
        out.gone = sorted(name for name in known if source.search(name))
    return out


@dataclass
class Touched:
    routes: list[int] = field(default_factory=list)         # places in the map's routes
    traces: list[int] = field(default_factory=list)
    checks: list[dict] = field(default_factory=list)        # what to run again, and why

    def rows(self, found: SourceMap, change: Change) -> dict:
        return {"since": change.since, "files": sorted(change.lines), "files_gone": change.gone,
                "routes": [f"{found.routes[n].method} {found.routes[n].path}" for n in self.routes], "checks_to_run_again": self.checks}


def extent(made: Function) -> tuple[int, int]:
    """First and last line of a function, its annotations included."""
    lines = [made.line, *(n.line for n in made.notes if n.line)]
    waiting: list[S] = list(made.body)
    while waiting:
        s = waiting.pop()
        lines.append(s.line)
        waiting.extend([*s.body, *s.orelse])
    lines.extend(e.line for e in expressions(made.body) if e.line)
    lines = [n for n in lines if n]
    return (min(lines), max(lines)) if lines else (0, 0)


def touched(found: SourceMap, change: Change) -> Touched:
    """The routes and paths that go through a changed line."""
    out = Touched()
    names = {made.name for made in found.functions if change.touches(made.file, *extent(made))}
    checks: dict[tuple, dict] = {}

    def again(kind: str, method: str, path: str, name: str, why: str) -> None:
        checks.setdefault((kind, method, path, name), {"class": kind, "route": f"{method} {path}", "input": name, "why": why})
    for number, trace in enumerate(found.traces):
        if trace.test or not any(change.touches(s.file, s.line, s.line) for s in trace.steps):
            continue
        out.traces.append(number)
        if trace.route >= 0:
            route = found.routes[trace.route]
            again(trace.kind, *route.key, trace.name, "a clean-up on its path changed" if trace.clean else "a line of its path changed")
    for number, route in enumerate(found.routes):
        if route.test:
            continue
        through = [made for made in found.visited.get(number, []) if change.touches(made.file, *extent(made))]
        locks = [g for g in route.guards if g.split("(")[0].split(" ")[0].rpartition(".")[2] in names]
        if not through and not locks and not (route.function is None and change.touches(route.file, route.line, route.line)):
            continue
        out.routes.append(number)
        for kind in sorted({t.kind for t in found.traces if t.route == number}):
            again(kind, *route.key, "", "a function it runs through changed")
        if locks or route.login == "yes" or route.params:
            again("bfla" if route.role else "auth" if locks or route.login == "yes" else "idor", *route.key, "", f"the login check {locks[0]} changed" if locks else
                  "the route changed: who may ask it has to be looked at again")
    out.checks = list(checks.values())
    return out


__all__ = ["Change", "NoHistory", "Touched", "changed_lines", "extent", "git", "since", "touched"]
