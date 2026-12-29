"""A forbidden upload that is served for a moment (validators.upload_depth.upload_race; CWE-367). Practice targets only.

An application that stores a file where it is served, looks at it there, and only then removes it, serves the forbidden file in
between; whoever asks in that moment gets it, and a script would run. The check uploads files whose names end like a script or
a page and that hold two random words, no code, and reads their address while the upload is on its way.

First a text file is kept, to learn the folder and how long an upload takes; it must be served 8 of 8 times. Then up to ROUNDS
forbidden files, each read once before, LOOKS times during its upload (spread over the time the upload before it took), and
8 times after. Confirmed when two of them were served during their upload and never after it; served once is a lead. One that is
refused and still served is a lead of its own.
"""
from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .random_order import READ_REPEATS
from .upload_leg import Stored, UploadLeg, Uploads, bytes_of, header
from .value_probe import word

ROUNDS = 3
LOOKS = 10
ENDINGS = {".php": "application/x-php", ".html": "text/html"}
# Seconds: the shortest and longest time the looks of one upload are spread over, and the waits for a removal that comes later.
_LEAST, _MOST = 0.1, 10.0
_WAITS = (0.0, 0.5, 1.0)


@dataclass
class _Round:
    """What came of one forbidden file."""
    before: Any
    took: float = 0.0           # seconds the upload took: a look at a forbidden file can take longer than at a text
    caught: Any = None          # the first read that was served the file during its upload
    refused: bool = False
    gone: bool = False          # none of the reads after the upload was served it

    @property
    def forbidden(self) -> bool:
        return self.refused or self.gone


def _serves(got: Any, data: bytes) -> bool:
    return (got.status < 400 and bytes_of(got).strip() == data.strip()
            and not header(got, "content-disposition").lower().lstrip().startswith("attachment"))


class UploadRaceValidator(UploadLeg):
    name = "upload_race"
    finding_class = "upload_race"
    finding_classes = {"upload_race", "upload race", "upload race condition"}
    cwe = "CWE-367"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = 8        # four uploads, and a removal for each that is kept

    async def examine(self, up: Uploads) -> ValidationResult:
        started = time.monotonic()
        kept = await up.put(f"probe-{secrets.token_hex(6)}.txt", self._words(), "text/plain")
        took = time.monotonic() - started
        if kept is None:
            return self._not_tested("the application refused a small text file")
        if not await up.find(kept, lambda got: _serves(got, kept.data)):
            return self._not_tested("the uploaded text file was not found again, or is served as a download")
        folder, _, last = kept.url.rpartition("/")
        if urlsplit(kept.url).query or unquote(last) != kept.name:
            return self._not_tested("an upload is not served under the name it came with, so the address of a refused one is not known")
        if {kept.mark, quote(kept.id, safe="")} & set(urlsplit(folder).path.split("/")):
            return self._not_tested("each upload has a folder of its own, so the address of a refused one is not known")
        for _ in range(READ_REPEATS):
            if not _serves(await up.read(kept.url), kept.data):
                return self._not_tested("the uploaded text file was not served on every read")
        for ending in ENDINGS:
            first = await self._round(up, folder, ending, took)
            if first.forbidden:
                break
        else:
            return self._nothing("the application keeps a script and a page, so there is no moment to catch")
        return await self._judge(up, folder, ending, first)

    async def _judge(self, up: Uploads, folder: str, ending: str, first: _Round) -> ValidationResult:
        rounds = [first]
        while len(rounds) < ROUNDS and rounds[-1].gone:
            rounds.append(await self._round(up, folder, ending, rounds[-1].took))
        if any(r.refused and not r.gone for r in rounds):
            return self._lead(f"a file ending in {ending} was refused and is served all the same")
        if not all(r.gone for r in rounds):
            return self._lead(f"a file ending in {ending} was removed after one upload and kept after another")
        caught = [r for r in rounds if r.caught is not None]
        if not caught:
            return self._nothing(f"no file ending in {ending} was served during its upload ({ROUNDS} uploads, {LOOKS} reads each)")
        if len(caught) == 1:
            return self._lead(f"one of {ROUNDS} files ending in {ending} was served during its upload, and not after it")
        at = urlsplit(up.exchange.url).path
        return self._result(
            "confirmed", f"A forbidden file uploaded at {at} is served until it is removed ({self.cwe})", confidence=0.9,
            severity_cap="medium", raw={"upload": at, "ending": ending},
            evidence=f"{len(caught)} of {ROUNDS} files ending in {ending} (random words, no code) were served under their own name "
                     f"during their upload. Each address served nothing of it before, nor in any of {READ_REPEATS} reads after. A text "
                     f"file was served {READ_REPEATS} of {READ_REPEATS} times. Whether a script would run there was not tried."
        ).with_artifacts(baseline=artifact_id_of(up.kept[0].got), attack=artifact_id_of(caught[0].caught),
                         controls=tuple(artifact_id_of(r.before) for r in caught))

    @staticmethod
    def _words() -> bytes:
        return f"{word()} {word()}\n".encode()

    async def _round(self, up: Uploads, folder: str, ending: str, took: float) -> _Round:
        name, data = f"probe-{secrets.token_hex(6)}{ending}", self._words()
        url = f"{folder}/{name}"
        done, span = _Round(await up.read(url)), min(max(took, _LEAST), _MOST) * 1.2

        async def look(turn: int) -> Any:
            await asyncio.sleep(span * turn / LOOKS)
            return await up.read(url)

        async def put() -> Stored | None:
            started = time.monotonic()
            try:
                return await up.put(name, data, ENDINGS[ending])
            finally:
                done.took = time.monotonic() - started
        # Every request ends before anything is judged: a file whose upload is still on its way could not be cleared.
        stored, *looks = await asyncio.gather(put(), *map(look, range(LOOKS)), return_exceptions=True)
        served = [got for got in looks if not isinstance(got, BaseException) and _serves(got, data)]
        done.caught = served[0] if served else None
        kept = stored if isinstance(stored, Stored) else None
        if kept is not None:
            kept.maybe = url
            if served:
                kept.url, kept.got = url, served[0]
        elif stored is None:        # refused: whether it went is for the reads below, or for the clearing, to say
            up.kept.append(kept := Stored(name, data, done.before, url=url, got=done.caught))
            done.refused = True
        if failed := next((e for e in (stored, *looks) if isinstance(e, BaseException)), None):
            raise failed
        assert kept is not None
        done.gone = await self._went(up, url, data)
        if done.gone and done.refused:
            up.kept.remove(kept)
        else:
            kept.url = await self._elsewhere(up, kept, url) if done.gone else url
        return done

    @staticmethod
    async def _elsewhere(up: Uploads, kept: Stored, url: str) -> str:
        """The address of an accepted file that is not served under its own name now: perhaps the one the answer gives; its own
        when a look caught it there; "" when nothing ever served it."""
        for place in up.places(kept):
            if place != url and _serves(await up.read(place), kept.data):
                return place
        kept.sought = True
        return url if kept.got is not None else ""

    @staticmethod
    async def _went(up: Uploads, url: str, data: bytes) -> bool:
        for wait in _WAITS:
            await asyncio.sleep(wait)
            if not _serves(await up.read(url), data):
                break
        else:
            return False
        for _ in range(READ_REPEATS):
            if _serves(await up.read(url), data):
                return False
        return True


__all__ = ["UploadRaceValidator"]
