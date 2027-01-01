"""A pull request with a proved patch (owner's decision D8). Only this command opens one, only in `source.pull_request_repository`,
and only after the operator saw title, text and diff and typed yes at a terminal.

The harness holds no token: the operator's own `gh` and `git` do it, in a fresh clone that is thrown away. The text names the class
of the weakness and what was tried, no payload, no address, nothing of the client, and no second finding.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from harness import cloud_redaction
from harness.source_map import rules
from harness.source_map.folder import is_test
from harness.tool_runner_tags import RUN_TAG_ENV, TOOL_TAG_ENV

from .forms import NOWHERE

REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}\Z")
_ADDRESS = re.compile(r"(?i)https?://[^\s\"'<>)]+|\b\d{1,3}(?:\.\d{1,3}){3}\b")
_NEAR = 5


class Refused(ValueError):
    """No pull request; the message is safe to show."""


@dataclass(frozen=True)
class Proposal:
    repository: str
    title: str
    text: str
    diff: str
    branch: str


@dataclass
class Fix:
    """A stored fix, as `try` left it."""
    kind: str
    diff: str
    verdict: dict
    host: str = ""
    others: list[tuple[str, int]] = field(default_factory=list)     # the places of all other findings and leads
    files: list[str] = field(default_factory=list)


def _hunks(diff: str) -> list[tuple[str, int, int]]:
    out, file = [], ""
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            file = line[6:]
        elif m := re.match(r"@@ -(\d+)(?:,(\d+))? ", line):
            out.append((file, int(m[1]), int(m[1]) + int(m[2] or 1)))
    return out


def problems(fix: Fix) -> list[str]:
    """Why this fix may not be shown to others."""
    out = []
    if fix.verdict.get("fixes") is not True:
        out.append("the patch was not proved to be a fix (python -m harness.source_fix try)")
    if not fix.diff.strip():
        out.append("there is no patch")
    if any(is_test(f) for f, _, _ in _hunks(fix.diff)):
        out.append("the patch changes a test")
    added = "\n".join(line[1:] for line in fix.diff.splitlines() if line.startswith("+") and not line.startswith("+++"))
    if fix.host and fix.host.lower() in fix.diff.lower() or NOWHERE in fix.diff:
        out.append("the patch names the tested host")
    if _ADDRESS.search(added):
        out.append("the patch adds an address")
    redactor = cloud_redaction.Redactor(known=cloud_redaction.known_secrets(), unlabelled=True)
    redactor.text(fix.diff)
    if redactor.total:
        out.append("the lines the patch shows hold something that reads like a secret")
    seen = {f"{file}:{line}" for file, line in fix.others for name, first, last in _hunks(fix.diff) if name == file and first - _NEAR <= line <= last + _NEAR}
    if seen:
        out.append(f"the patch shows the place of another finding ({', '.join(sorted(seen))}): repair that one first or in the same patch")
    return out


def propose(fix: Fix, repository: str, public: bool | None) -> Proposal:
    if not REPOSITORY.match(repository or ""):
        raise Refused("source.pull_request_repository names no repository (owner/name)")
    if why := problems(fix):
        raise Refused("; ".join(why))
    word = rules.WORDS.get(fix.kind, "an input")
    files = sorted({name for name, _, _ in _hunks(fix.diff)})
    title = f"Handle an input safely where it becomes {word}"
    text = "\n".join((
        f"An input reached {word} without the care it needs (class: {fix.kind}). This change repairs it in {', '.join(f'`{f}`' for f in files)}.", "",
        "What was tried, in a copy without a network:", "",
        "- before the change the weakness could be shown; after it no form of it could, "
        f"out of {int(fix.verdict.get('forms_tried') or 0)} tried;",
        "- the plain request is answered as before;", "- the project's own tests pass.", "",
        *(["This repository is public: until a repaired version is out, this text tells everybody that the weakness is there.", ""] if public else []),
        "The patch was written by a model and read by the person who opens this request. Please review it like any other change."))
    return Proposal(repository, title, text, fix.diff, f"repair-{hashlib.sha256(fix.diff.encode()).hexdigest()[:10]}")


def _run(*command: str, folder: str | None = None, seconds: float = 300) -> str:
    try:
        done = subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=seconds, check=False, stdin=subprocess.DEVNULL,
                              env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GH_PROMPT_DISABLED": "1"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused(f"{command[0]} did not run ({type(exc).__name__})") from None
    if done.returncode:
        raise Refused(f"{' '.join(command[:3])} ended with code {done.returncode}: {cloud_redaction.redact_pair(done.stderr[-300:], '')[0].strip()}")
    return done.stdout


def is_public(repository: str) -> bool | None:
    """None when `gh` cannot say."""
    try:
        said = _run("gh", "api", f"repos/{repository}", "--jq", ".visibility", seconds=60).strip()
    except Refused:
        return None
    return said == "public" if said in ("public", "private", "internal") else None


def confirmed(proposal: Proposal, public: bool | None, answers: TextIO, screen: TextIO) -> bool:
    """Show everything, then read one line. Only a person at a terminal can say yes: a pipe, a run or an agent cannot."""
    if not answers.isatty() or not screen.isatty() or os.environ.get(TOOL_TAG_ENV) or os.environ.get(RUN_TAG_ENV):
        raise Refused("a pull request needs a person who types yes at a terminal")
    known = {True: "PUBLIC: everybody can read this at once", False: "not public", None: "gh cannot say whether it is public: treat it as public"}[public]
    shown = "".join(c if c.isprintable() or c in "\n\t" else "?" for c in f"Title: {proposal.title}\n\n{proposal.text}\n\n{proposal.diff}")
    screen.write(f"{shown}\n\nRepository: {proposal.repository} ({known})\nBranch: {proposal.branch}\nOpen this pull request? Type yes: ")
    screen.flush()
    return answers.readline().strip() == "yes"


def open_it(proposal: Proposal) -> str:
    """Clone, apply, commit, push a new branch, open the request; its address. No setting of this machine
    changes the ends of lines, so the commit holds the patch and nothing else."""
    with tempfile.TemporaryDirectory(prefix="harness-fix-") as outer:
        folder, patch = str(Path(outer) / "clone"), Path(outer) / "fix.diff"
        patch.write_bytes(proposal.diff.encode("utf-8", "surrogateescape"))
        _run("gh", "repo", "clone", proposal.repository, folder, "--", "--depth", "1", "--quiet", "-c", "core.autocrlf=false")
        quiet = ("git", "-c", f"core.hooksPath={os.devnull}", "-C", folder)
        _run(*quiet, "checkout", "--quiet", "-b", proposal.branch)
        _run(*quiet, "apply", "--index", str(patch))
        _run(*quiet, "commit", "--quiet", "-m", proposal.title)
        _run(*quiet, "push", "--quiet", "origin", f"HEAD:refs/heads/{proposal.branch}")
        return _run("gh", "pr", "create", "--repo", proposal.repository, "--head", proposal.branch, "--title", proposal.title, "--body", proposal.text, folder=folder).strip()


def fix_of(row: Any) -> Fix:
    """The stored fix.json."""
    if not isinstance(row, dict) or not isinstance(row.get("diff"), str) or not isinstance(row.get("verdict"), dict):
        raise Refused("this is no fix that `try` wrote")
    others = [(p[0], p[1]) for p in row.get("others") or [] if isinstance(p, list) and len(p) == 2 and isinstance(p[0], str) and isinstance(p[1], int)]
    return Fix(str(row.get("kind") or ""), row["diff"], row["verdict"], str(row.get("host") or ""), others)


__all__ = ["Fix", "Proposal", "Refused", "confirmed", "fix_of", "is_public", "open_it", "problems", "propose"]
