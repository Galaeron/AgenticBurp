"""An application that puts uploads in one shared folder, for the checks of validators.upload_depth on practice targets.

  POST /files   stores a file, answers {"id", "url"}     GET /site/up/<name>   the file     DELETE /files/<id or name>

`FolderWorld(words)` is sound; each word gives it one flaw, or one habit that only looks like one.

Settings files
  obeys        a settings file in the folder counts    any_name   a file with settings in it counts under every name
  sticky       settings stay after the file is gone    denied     settings are read and refused: the folder answers 500
  guarded      settings files answer 403, there or not hidden     the same with 404
  has_one      the folder has a settings file          no_dots    a settings file is refused
  iis          the server says IIS, reads web.config
  half         settings count in half of the reads
Archives
  unzips, untars   an archive's entries land in the folder       own   in a folder of the archive's name
  climbs       `../` in an entry's name is followed    zip_safe    `climbs` for a TAR only
  strict       an archive with `../` in it is refused
  silent       such an entry is left out               links      a TAR's links are made
  everywhere   each entry also lands one level up      tidy       a removed archive takes its entries along
Races (a script or a page is a forbidden file)
  scans        a forbidden file is stored, looked at, removed, refused     late   the same, but answered with a yes
  checks       it is refused before it is stored       once       `scans`, for the first forbidden file only
  moves        it is kept under another name, which the answer gives
  stays        it is refused and stays                 as_file    files are served as downloads
All
  flaky        a share of the reads (`busy`) answers 503
  unserved     no file is served anywhere           shows_id   /files/<id> tells about a file that is there
  one_id       every upload is given the id 100
  own_folder   each upload has a folder of its own     at_root    the folder is the site's root
  keeps, no_delete, lying_delete, renames, refuses, mixed     as in upload_server
"""
from __future__ import annotations

import asyncio
import io
import json
import re
import tarfile
import threading
import time
import zipfile
from typing import Any
from unittest import mock

from harness.run_context import RunContext
from harness.validators.base import ValidationResult

from .loopback_app import LoopbackApp
from .upload_runs import RESETTABLE, _Bytes, context
from .upload_server import TOKEN, World

SCAN_SECONDS = 0.15
_SETTINGS = (".htaccess", "web.config")
_RULES = (re.compile(rb'AddType "([^"]+)" (\.\w+)'), re.compile(rb'mimeMap fileExtension="(\.\w+)" mimeType="([^"]+)"'))


class FolderWorld(World):
    scan_seconds = SCAN_SECONDS
    busy = 0.3

    def __init__(self, words: str = "", **more: Any) -> None:
        super().__init__(words, **more)
        self.folder = "" if "at_root" in self.words else "/site/up"
        self.disk: dict[str, tuple[int, bytes]] = {}           # address -> (upload, bytes)
        self.made: dict[int, list[str]] = {}
        self.last_rule: tuple[bytes, bytes] | None = None
        self.forbidden = self.top = 0
        if "has_one" in self.words:
            self.disk[f"{self.folder}/.htaccess"] = (0, b"Options -Indexes\n")

    def __call__(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], Any]:
        if method == "GET" and not path.startswith("/files"):
            self.log.append((method, path))
            if "flaky" in self.words and self.chance.random() < self.busy:
                return 503, {}, "try again later"
            status, sent, data = (404, {}, "not here") if "unserved" in self.words else self._get(path.split("?")[0])
            return status, {"Server": "Microsoft-IIS/10.0" if "iis" in self.words else "Apache", **sent}, data
        if method == "GET" and "shows_id" in self.words and path.removeprefix("/files/") in map(str, self.files):
            self.log.append((method, path))
            return 200, {}, "one file"
        if method == "DELETE" and (known := [n for n, (name, _) in self.files.items() if path == f"/files/{name}"]):
            path = f"/files/{known[-1]}"        # by name, as a capture of the test may show it
        return super().__call__(method, path, headers, body)

    # -- storing ------------------------------------------------------------------------------------------------------
    def _store(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], str]:
        status, sent, text = super()._store(headers, body)
        if status != 201:
            return status, sent, text
        number = json.loads(text)["id"]
        name, data = self.files.pop(number)
        self.top += 1
        if "keeps" not in self.words and data[2:4] == b"\xff\xe1":      # a picture loses its EXIF block
            data = data[:2] + data[4 + int.from_bytes(data[4:6], "big"):]
        number = 100 if "one_id" in self.words else 100 + self.top
        self.files[number] = (name, data)
        at = f"{self.folder}/{number}/{name}" if "own_folder" in self.words else f"{self.folder}/{name}"
        answer = (201, {"Content-Type": "application/json"}, json.dumps({"id": number, "url": at}))
        if name in _SETTINGS and "no_dots" in self.words:
            return self._drop(number)
        if name.endswith((".php", ".html")):
            return self._forbidden(number, at, data, answer)
        if name.endswith((".zip", ".tar")) and "strict" in self.words and b"../" in data:
            return self._drop(number)
        self.disk[at] = (number, data)
        self._unpack(number, at, data)
        return answer

    def _drop(self, number: int) -> tuple[int, dict[str, str], str]:
        self.files.pop(number, None)
        return 400, {}, "no such file is taken"

    def _forbidden(self, number: int, at: str, data: bytes, answer: tuple[int, dict[str, str], str]) -> tuple[int, dict[str, str], str]:
        self.forbidden += 1
        if "checks" in self.words:
            return self._drop(number)
        if self.words & {"scans", "late", "stays"} or "once" in self.words and self.forbidden == 1:
            self.disk[at] = (number, data)
            time.sleep(self.scan_seconds)
            waited = time.monotonic() + 3 if "stays" not in self.words else 0.0
            while ("GET", at) not in self.log and time.monotonic() < waited:     # a loaded machine reads late
                time.sleep(0.01)
            if "stays" not in self.words:
                self.disk.pop(at, None)
            return answer if "late" in self.words else self._drop(number)
        if "once" in self.words:
            return self._drop(number)
        if "moves" in self.words:
            at += ".txt"
            answer = (answer[0], answer[1], json.dumps({"id": number, "url": at}))
        self.disk[at] = (number, data)
        return answer

    def _entries(self, name: str, data: bytes) -> dict[str, bytes]:
        if name.endswith(".zip") and "unzips" in self.words:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                return {i.filename: z.read(i) for i in z.infolist()}
        if name.endswith(".tar") and "untars" in self.words:
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                held = {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}      # type: ignore[union-attr]
                links = {m.name: held[m.linkname] for m in t.getmembers() if m.issym()} if "links" in self.words else {}
                return held | links
        return {}

    def _unpack(self, number: int, at: str, data: bytes) -> None:
        above, _, name = at.rpartition("/")
        folder = at.rpartition(".")[0] if "own" in self.words else above
        climbs = "climbs" in self.words and not ("zip_safe" in self.words and name.endswith(".zip"))
        for entry, content in self._entries(name, data).items():
            bare = entry.removeprefix("../")
            if bare != entry and "silent" in self.words:
                continue
            up = folder.rpartition("/")[0]
            places = [up if bare != entry and climbs else folder, *([up] if "everywhere" in self.words else [])]
            for place in places:
                self.disk[f"{place}/{bare}"] = (number, content)
                self.made.setdefault(number, []).append(f"{place}/{bare}")

    def _delete(self, number: int) -> tuple[int, dict[str, str], str]:
        status, sent, text = super()._delete(number)
        if status == 204 and "lying_delete" not in self.words:
            entries = self.made.get(number, [])
            for at in [a for a, (n, _) in self.disk.items() if n == number and ("tidy" in self.words or a not in entries)]:
                del self.disk[at]
        return status, sent, text

    # -- serving ------------------------------------------------------------------------------------------------------
    def _rule(self) -> tuple[bytes, bytes] | None:
        """(extension, type) of the settings the folder follows."""
        mine = "web.config" if "iis" in self.words else ".htaccess"
        for at, (_, data) in reversed(list(self.disk.items())):
            if not self.words & {"obeys", "any_name", "denied"} or "any_name" not in self.words and at != f"{self.folder}/{mine}":
                continue
            if m := _RULES[0].search(data):
                self.last_rule = (m[2], m[1])
                return self.last_rule
            if m := _RULES[1].search(data):
                self.last_rule = (m[1], m[2])
                return self.last_rule
        return self.last_rule if "sticky" in self.words else None

    def _get(self, path: str) -> tuple[int, dict[str, str], Any]:
        name = path.rpartition("/")[2]
        if name in _SETTINGS and self.words & {"guarded", "hidden"}:
            return (403 if "guarded" in self.words else 404), {}, "no"
        rule = None if "half" in self.words and self.chance.random() < 0.5 else self._rule()
        if rule and "denied" in self.words:
            return 500, {}, "Internal Server Error"
        if "mixed" in self.words and path.startswith(f"{self.folder}/probe-") and self.disk:
            path = self.chance.choice(list(self.disk))
        if path not in self.disk:
            return 404, {}, "not here"
        kind = rule[1].decode() if rule and name.endswith(rule[0].decode()) else "application/octet-stream"
        return 200, {"Content-Type": kind, **({"Content-Disposition": "attachment"} if "as_file" in self.words else {})}, self.disk[path][1]

    def own_files(self) -> list[str]:
        """What is left of the run's files."""
        return sorted(at for at, (number, _) in self.disk.items() if number)


def _run(check: Any, world: FolderWorld, **more: Any) -> RunContext:
    gate = {"mutating_ceiling_by_check": {check.name: 20}, **(more.pop("gate", None) or {})}
    return context(world, gate=gate, **more)


def _finding(check: Any) -> Any:
    from harness.models import Finding
    return Finding(vulnerability_class=check.finding_class, confidence=0.5, severity="medium", summary=check.name, evidence="",
                   suggested_test="", basis="derived", finding_id=f"f-{check.name}")


def ask(check: Any, words: str = "", *, options: dict[str, Any] | None = None, **more: Any
        ) -> tuple[ValidationResult, FolderWorld, RunContext]:
    """One dispatch of the validator class `check`, over a socket."""
    world = FolderWorld(words)

    async def go() -> tuple[ValidationResult, RunContext]:
        run = _run(check, world, **more)
        async with run:
            result: ValidationResult = await check(allowed_hosts=["127.0.0.1"], run_context=run, **(options or {})).validate(
                _finding(check), world.upload())
            return result, run
    app = LoopbackApp(world)
    app.thread = threading.Thread(target=app.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)     # ends sooner
    with app:
        world.base = app.base
        result, run = asyncio.run(go())
        return result, world, run


async def in_process(check: Any, words: str, seed: int, **more: Any) -> tuple[ValidationResult, FolderWorld]:
    """One dispatch without sockets."""
    world = FolderWorld(words, seed=seed)
    world.scan_seconds = 0.0
    run = _run(check, world, **more)
    transport = _Bytes(world, run)
    run.target_transport = lambda: transport  # type: ignore[method-assign, assignment, return-value]
    async with run:
        return await check(allowed_hosts=["127.0.0.1"], run_context=run).validate(_finding(check), world.upload()), world


async def unnamed(check: Any, words: str, seeds: int, busy: float) -> tuple[int, list[str]]:
    """Runs in which a share of the reads answers 503: (how many left files, the files that their results do not name)."""
    left, missing = 0, []
    with mock.patch.object(FolderWorld, "busy", busy):
        for seed in range(seeds):
            result, world = await in_process(check, f"{words} flaky", seed, practice=RESETTABLE)
            own = world.own_files()
            left += bool(own)
            missing += [f"seed {seed}: {at}" for at in own if world.base + at not in result.summary]
    return left, missing


__all__ = ["SCAN_SECONDS", "TOKEN", "FolderWorld", "ask", "in_process", "unnamed"]
