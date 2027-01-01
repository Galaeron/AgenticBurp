"""The files of a source folder, read as text within limits. No link is followed, nothing is written."""
from __future__ import annotations

import os
import re
import stat
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

MB = 1024 * 1024
LANGUAGES = {".py": "python", ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".mts": "js", ".cts": "js",
             ".java": "java", ".php": "php", ".rb": "ruby", ".cs": "csharp"}
TEMPLATES = frozenset({".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".handlebars", ".mustache", ".erb", ".cshtml",
                       ".twig"})
UNREAD = {".go": "Go", ".kt": "Kotlin", ".scala": "Scala", ".rs": "Rust", ".pl": "Perl", ".ex": "Elixir", ".jsx": "JSX", ".tsx": "TSX",
          ".vue": "Vue", ".jsp": "JSP", ".vb": "Visual Basic", ".groovy": "Groovy", ".c": "C", ".cpp": "C++"}
# Somebody else's code, and what a build made: counted, not read.
_OTHERS = frozenset({"node_modules", "bower_components", "vendor", "third_party", "third-party", "site-packages", ".git", ".hg", ".svn",
                     ".venv", "venv", "virtualenv", "__pycache__", ".tox", ".mypy_cache", ".gradle", ".idea", ".vs", "jspm_packages"})
_BUILT = frozenset({"dist", "build", "target", "out", "bin", "obj", "coverage", ".next", ".nuxt"})
_TEST = re.compile(r"(?i)(?:^|/)(?:tests?|specs?|__tests__|__mocks__|testing|fixtures|mocks?|examples?|e2e|cypress)/"
                   r"|(?:^|/)(?:test|tests|test_[^/]*|conftest|[^/]*[._-](?:test|tests|spec|mock))\.[a-z]+$|(?:Tests?|Spec|IT)\.(?:java|cs|php)$")
_GENERATED = re.compile(r"(?i)\b(?:auto-?generated|generated (?:by|from|code)|do not edit|@generated)\b")
_ODD = re.compile(r"[^\w./@+,()\[\]{}$ =~-]")


class Spent(Exception):
    """A limit of the reading was reached; what was read until then stands."""


@dataclass(frozen=True)
class Limits:
    max_files: int = 20_000
    max_file_mb: int = 2
    max_total_mb: int = 200
    max_depth: int = 25
    max_seconds: int = 120


class Clock:
    def __init__(self, seconds: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.seconds, self.clock, self.ends = seconds, clock, clock() + seconds

    def tick(self) -> None:
        if self.clock() > self.ends:
            raise Spent(f"the time of {self.seconds} seconds is over (source.max_seconds)")


@dataclass
class SourceFile:
    path: str               # from the folder, with "/"
    language: str           # of LANGUAGES, or "template"
    text: str
    test: bool = False


@dataclass
class Reading:
    root: str
    files: list[SourceFile] = field(default_factory=list)
    left_out: dict[str, int] = field(default_factory=dict)      # why -> how many
    ended: str = ""                                             # the limit that ended the reading
    seen: int = 0

    def leave(self, why: str) -> None:
        self.left_out[why] = self.left_out.get(why, 0) + 1


def shown(path: str) -> str:
    """A file's name as it may stand in a report: no sign that means something to a terminal, a page or a model."""
    return _ODD.sub("_", path)[:300]


def is_test(path: str) -> bool:
    return bool(_TEST.search(path))


def _plain_directory(entry: os.DirEntry) -> bool:
    return entry.is_dir(follow_symlinks=False) and not entry.is_junction()


def walk(root: Path, reading: Reading, limits: Limits, clock: Clock) -> Iterator[tuple[str, str]]:
    """(path from the root, path on the disk) of each regular file, in a fixed order."""
    waiting: list[tuple[str, str, int]] = [("", str(root), 0)]
    while waiting:
        at, folder, depth = waiting.pop()
        clock.tick()
        try:
            with os.scandir(folder) as found:
                entries = sorted(found, key=lambda e: e.name)
        except OSError:
            reading.leave("a folder that could not be opened")
            continue
        below = []
        for entry in entries:
            name = f"{at}{entry.name}"
            if entry.is_symlink() or entry.is_junction():
                reading.leave("a link (not followed)")
            elif _plain_directory(entry):
                if entry.name in _OTHERS:
                    reading.leave(f"a folder of others' code ({entry.name})")
                elif entry.name in _BUILT and at.count("/") < 3 and not _holds_source(entry.path):
                    reading.leave(f"a folder of build results ({entry.name})")
                elif depth >= limits.max_depth:
                    reading.leave("a folder deeper than source.max_depth")
                else:
                    below.append((name + "/", entry.path, depth + 1))
            elif entry.is_file(follow_symlinks=False):
                reading.seen += 1
                if reading.seen > limits.max_files:
                    raise Spent(f"more than {limits.max_files} files (source.max_files)")
                yield name, entry.path
        waiting.extend(reversed(below))


def _holds_source(folder: str) -> bool:
    """A folder named like a build's that is the project's own: it has a package file or a server language in it."""
    try:
        return any(name.endswith((".py", ".rb", ".php", ".java", ".cs")) or name == "package.json" for name in os.listdir(folder)[:500])
    except OSError:
        return False


def read_bytes(path: str, most: int) -> bytes | None:
    """The content of a regular file, at most `most` + 1 bytes; None when it is no regular file any more."""
    handle = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(handle, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            return None
        return file.read(most + 1)


def _minified(text: str) -> bool:
    lines = text.count("\n") + 1
    return len(text) > 5_000 and len(text) / lines > 400


def read_folder(folder: str, limits: Limits, clock: Clock) -> Reading:
    """Every source and template file of the folder. ValueError when it is no folder."""
    root = Path(folder).expanduser()
    if not root.is_dir():
        raise ValueError("engagement.source names no folder on this machine")
    root = root.resolve()
    reading = Reading(root=root.name)
    room = limits.max_total_mb * MB
    most = limits.max_file_mb * MB
    try:
        for name, path in walk(root, reading, limits, clock):
            ending = Path(name).suffix.lower()
            if ending in UNREAD:
                reading.leave(f"{UNREAD[ending]}, a language that is not read here")
                continue
            template = ending in TEMPLATES or name.endswith((".blade.php", ".tpl.php"))
            if not template and ending not in LANGUAGES:
                continue
            clock.tick()
            try:
                raw = read_bytes(path, most)
            except OSError:
                raw = None
            if raw is None:
                reading.leave("a file that could not be opened")
                continue
            if len(raw) > most:
                reading.leave("a file larger than source.max_file_mb")
                continue
            room -= len(raw)
            if room < 0:
                raise Spent(f"more than {limits.max_total_mb} MB of source (source.max_total_mb)")
            text = raw.decode("utf-8-sig", "replace")
            if not template and (_minified(text) or _GENERATED.search(text[:1000])):
                reading.leave("generated or minified code")
                continue
            reading.files.append(SourceFile(shown(name), "template" if template else LANGUAGES[ending], text, is_test(name)))
    except Spent as limit:
        reading.ended = str(limit)
    return reading


__all__ = ["Clock", "LANGUAGES", "Limits", "MB", "Reading", "SourceFile", "Spent", "is_test", "read_bytes", "read_folder", "shown", "walk"]
