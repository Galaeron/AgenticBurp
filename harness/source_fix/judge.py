"""Is a patch a fix? The application is tried before and after it, each in a sandbox of its own.

It is one only when all of this holds: the attack worked before; after the patch no form of it works; the plain request is answered
as before; no answer to a form is an error of the server; the application's own tests pass before and after; the patch touches no
test and takes no route away. Everything else is a refusal that says why.
"""
from __future__ import annotations

import difflib
import re
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import Any, Protocol

from harness.source_map import build
from harness.source_map.folder import Clock, Limits, Reading, SourceFile, is_test, LANGUAGES, shown

from .forms import KINDS, Answer, Held, Marks, Request, attack

_SAME = 0.9             # how alike two answers to the plain request must be


@dataclass(frozen=True)
class Edit:
    """One replacement in one file: `old` stands there exactly once."""
    file: str
    old: str
    new: str


class Tried(Protocol):
    """An application that runs in a sandbox (sandbox.py)."""
    base: str
    marks: Marks

    async def tests(self) -> bool | None:
        """Whether its own tests pass; None when no command for them is given."""

    async def send(self, asked: Request) -> Answer: ...


# (files of the copy) -> the application made from them, running until the context ends
Starter = Callable[[dict[str, bytes]], AbstractAsyncContextManager[Tried]]


class NotStarted(Exception):
    """The application did not build or start; the message is safe to show."""


@dataclass
class Verdict:
    fixes: bool = False
    reasons: list[str] = field(default_factory=list)            # why it is no fix, or not known to be one
    before: list[Held] = field(default_factory=list)
    after: list[Held] = field(default_factory=list)
    tests: str = ""

    def to_dict(self) -> dict:
        return {"fixes": self.fixes, "reasons": self.reasons, "tests": self.tests, "forms_that_worked_before": [h.form for h in self.before if h.holds],
                "forms_that_work_after": [h.form for h in self.after if h.holds], "forms_tried": len(self.after)}


class BadPatch(ValueError):
    """The patch cannot be applied, or changes what a patch may not change."""


def apply(files: dict[str, bytes], edits: list[Edit]) -> dict[str, bytes]:
    """The copy with the edits in it. The operator's files are not touched."""
    if not edits:
        raise BadPatch("the patch is empty")
    out = dict(files)
    for edit in edits:
        if edit.file not in out:
            raise BadPatch(f"it changes a file that is not in the source: {shown(edit.file)}")
        if is_test(edit.file):
            raise BadPatch(f"it changes a test: {shown(edit.file)}")
        text = out[edit.file].decode("utf-8", "surrogateescape")
        if not edit.old or text.count(edit.old) != 1:
            raise BadPatch(f"the text it replaces does not stand exactly once in {shown(edit.file)}")
        out[edit.file] = text.replace(edit.old, edit.new).encode("utf-8", "surrogateescape")
    if out == files:
        raise BadPatch("the patch changes nothing")
    return out


def diff(files: dict[str, bytes], patched: dict[str, bytes]) -> str:
    """The patch as `git apply` reads it."""
    out: list[str] = []
    for name in sorted(files):
        if files[name] == patched[name]:
            continue
        old, new = (side[name].decode("utf-8", "surrogateescape").splitlines(keepends=True) for side in (files, patched))
        for line in difflib.unified_diff(old, new, f"a/{name}", f"b/{name}"):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def _routes(files: dict[str, bytes], limits: Limits) -> set[tuple[str, str]]:
    read = Reading("copy", [SourceFile(name, language, data.decode("utf-8", "replace"), is_test(name)) for name, data in files.items()
                            if (language := LANGUAGES.get("." + name.rpartition(".")[2]))])
    return {r.key for r in build.of_reading(read, Clock(limits.max_seconds)).routes if not r.test}


def still(patched: dict[str, bytes], files: dict[str, bytes], limits: Limits) -> list[str]:
    """The routes the patch takes away."""
    return sorted(f"{method} {path}" for method, path in _routes(files, limits) - _routes(patched, limits))


def _alike(a: Answer, b: Answer) -> bool:
    if a.status != b.status:
        return False
    plain = [re.sub(r"\d{6,}|[0-9a-fA-F]{12,}", "#", x.body)[:20_000] for x in (a, b)]
    return plain[0] == plain[1] or difflib.SequenceMatcher(None, plain[0], plain[1], autojunk=False).quick_ratio() >= _SAME


async def _one(kind: str, asked: Request, app: Tried) -> tuple[Answer, list[Held], bool | None]:
    plain = await app.send(asked.with_value(asked.value))
    return plain, await attack(kind, asked, app.send, app.marks, app.base), await app.tests()


async def judge(kind: str, asked: Request, files: dict[str, bytes], edits: list[Edit], start: Starter, limits: Limits | None = None) -> tuple[Verdict, str]:
    """(the verdict, the patch as a diff)."""
    out = Verdict()
    limits = limits or Limits()
    try:
        patched = apply(files, edits)
    except BadPatch as exc:
        out.reasons.append(str(exc))
        return out, ""
    text = diff(files, patched)
    if gone := still(patched, files, limits):
        out.reasons.append(f"it takes a route away: {', '.join(gone[:5])}")
        return out, text
    if kind not in KINDS:
        out.reasons.append(f"not known: there is no second form of an attack for {kind} here, so nothing shows that the patch is more than a filter")
        return out, text
    try:
        async with start(files) as app:
            plain, out.before, passed = await _one(kind, asked, app)
        if not any(h.holds for h in out.before):
            out.reasons.append("not known: the attack did not work in the sandbox before the patch either")
            return out, text
        if passed is not True:
            out.tests = "none given" if passed is None else "failed before the patch"
            out.reasons.append("not known: source.test names no command" if passed is None else "not known: the application's own tests fail without the patch")
            return out, text
        async with start(patched) as app:
            after, out.after, passed = await _one(kind, asked, app)
    except NotStarted as exc:
        out.reasons.append(f"{'the patched application' if out.before else 'not known: the application'} did not start: {exc}")
        return out, text
    out.tests = "pass" if passed else "fail after the patch"
    out.reasons.extend(_against(kind, plain, after, out, bool(passed)))
    out.fixes = not out.reasons
    return out, text


def _against(kind: str, plain: Answer, after: Answer, out: Verdict, passed: bool) -> list[str]:
    why = []
    held, worked = [h.form for h in out.after if h.holds], {h.form for h in out.before if h.holds}
    if held:
        why.append(f"the attack still works in another form: {', '.join(held)}" if not worked & set(held) else f"the attack still works: {', '.join(held)}")
    # An error it had before is not the patch's: a server may refuse a new line in a header. An error of a query still says that signs reach it.
    could = {h.form for h in out.before if 0 < h.status < 500 or kind == "sqli"}
    if broken := [h.form for h in out.after if (h.status >= 500 or not h.status) and h.form in could]:
        why.append(f"it answers an attack with an error of the server: {', '.join(broken)}")
    if not _alike(plain, after):
        why.append(f"the plain request is answered otherwise than before (status {plain.status}, now {after.status})")
    if not passed:
        why.append("the application's own tests fail after it")
    return why


def patched_only(edits: Any, shown_files: set[str]) -> list[Edit]:
    """The edits of a stored fix. ValueError when they are something else, or name a file the model was not shown."""
    if not isinstance(edits, list) or not all(isinstance(e, dict) and all(isinstance(e.get(k), str) for k in ("file", "old", "new")) for e in edits):
        raise ValueError("the fix holds no edits")
    if any(e["file"] not in shown_files for e in edits):
        raise ValueError("the fix changes a file that was not in the question")
    return [Edit(e["file"], e["old"], e["new"]) for e in edits]


__all__ = ["BadPatch", "Edit", "NotStarted", "Starter", "Tried", "Verdict", "apply", "diff", "judge", "patched_only", "still"]
