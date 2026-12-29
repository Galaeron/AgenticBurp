"""An archive whose entry leaves the folder it is unpacked in (validators.upload_depth.archive_paths; CWE-22). Practice targets only.

An application that unpacks an uploaded ZIP or TAR and follows `../` in the name of an entry writes where the uploader likes. The
entry of this check goes one level up, never to an absolute path, has a random name, and holds two random words.

First a harmless archive shows where entries are served. Confirmed when each of ROUNDS archives with `../<name>` put its file one
level above that folder, at an address that did not serve it before, and none of ROUNDS archives with `<name>` did, though their
entry was unpacked; in a secret random order. The folder must not be the root of the site: one level above it would be outside.
At most eleven uploads.

A captured DELETE does not reach a file one level up, so the target must be marked resettable. What stays is named first.
A TAR that is unpacked is also asked whether its symbolic link is made; the link points at the run's own file in the same archive.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .random_order import out_of_step
from .upload_leg import Stored, UploadLeg, Uploads, bytes_of
from .upload_probe_files import archive
from .value_probe import word

ROUNDS = 3
KINDS = {"zip": "application/zip", "tar": "application/x-tar"}
_MOST_FOLDERS = 12


def _entry() -> tuple[str, bytes]:
    return f"probe-{secrets.token_hex(6)}.txt", f"{word()} {word()}\n".encode()


@dataclass
class _Unpacked:
    """Where the entries of one kind of archive are served. `folder` may name the archive ({stem}) or its id ({id})."""
    up: Uploads
    kind: str
    folder: str = ""
    lost: list[str] = field(default_factory=list)       # entries nobody saw again, which may lie anywhere

    async def put(self, entries: dict[str, bytes], link: tuple[str, str] | None = None) -> Stored | None:
        sent = await self.up.put(f"probe-{secrets.token_hex(6)}.{self.kind}", archive(self.kind, entries, link), KINDS[self.kind])
        if sent is not None and self.up.shape is None:      # it will stay: its address is said
            await self.up.find(sent, lambda got: bytes_of(got) == sent.data)
        return sent

    async def served(self, sent: Stored, url: str, name: str, data: bytes) -> Any:
        """The read of an entry's address, None when it does not serve the entry. A file seen here is one to clear."""
        got = await self.up.read(url)
        if got.status >= 400 or bytes_of(got) != data:
            return None
        if url not in {kept.url for kept in self.up.kept}:
            self.up.kept.append(Stored(name, data, sent.out, url=url, got=got))
        return got

    async def learn(self) -> str:
        """"" when an entry of a harmless archive was found again, else why not."""
        name, data = _entry()
        sent = await self.put({name: data})
        if sent is None:
            return f"the application refused a small {self.kind.upper()}"
        folders = [u.rpartition("/")[0] for u in self.up.places(Stored(name, data, sent.out)) if u.endswith("/" + name)]
        for url in self.up.places(sent):
            bare = url.split("?")[0].rstrip("/")
            folders += [bare.rpartition("/")[0], bare.removesuffix(f".{self.kind}")]
        for folder in list(dict.fromkeys(folders))[:_MOST_FOLDERS]:
            if await self.served(sent, f"{folder}/{name}", name, data) is not None:
                parts = ["{stem}" if part == sent.mark else "{id}" if sent.id and part == quote(sent.id, safe="") else part
                         for part in folder.split("/")]
                self.folder = "/".join(parts)
                return ""
        return f"no entry of an uploaded {self.kind.upper()} was found again (if it was unpacked, {name} is still there)"

    def folder_of(self, sent: Stored) -> str:
        return self.folder.replace("{stem}", sent.mark).replace("{id}", quote(sent.id, safe=""))

    def above(self) -> str:
        return self.folder.rpartition("/")[0]

    def out_of_reach(self) -> str:
        if not urlsplit(self.folder).path.strip("/"):
            return "entries are served from the root of the site, and one level above it is outside"
        return "the folder above the entries is another one for each archive" if "{" in self.above() else ""

    async def ask(self, climbs: bool) -> tuple[Any, bool, bool]:
        """One archive: (the read one level up, whether its entry is there, whether it is in the folder)."""
        up = self.up
        name, data = _entry()
        url = f"{self.above()}/{name}"
        before = await up.read(url)
        sent = await self.put({f"../{name}" if climbs else name: data})
        if sent is None or bytes_of(before) == data:
            return before, False, False
        higher = await self.served(sent, url, name, data)
        inside = await self.served(sent, f"{self.folder_of(sent)}/{name}", name, data)
        if higher is None and inside is None:
            self.lost.append(f"{name}, one level above the folder of {sent.name} if the application put it there")
        return higher or await up.read(url), higher is not None, inside is not None

    async def makes_links(self) -> bool:
        name, data = _entry()
        link = _entry()[0]
        sent = await self.put({name: data}, (link, name))
        if sent is None:
            return False
        folder = self.folder_of(sent)
        await self.served(sent, f"{folder}/{name}", name, data)
        return await self.served(sent, f"{folder}/{link}", link, data) is not None


class UploadArchiveValidator(UploadLeg):
    name = "upload_archive"
    finding_class = "archive_path_traversal"
    finding_classes = {"archive_path_traversal", "archive path traversal", "zip slip", "zip_slip", "tar slip"}
    cwe = "CWE-22"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    needs_reset = True
    least_writes = 16       # eight uploads, eight removals

    async def examine(self, up: Uploads) -> ValidationResult:
        lost: list[str] = []
        try:
            return await self._kinds(up, lost)
        finally:
            up.left += lost

    async def _kinds(self, up: Uploads, lost: list[str]) -> ValidationResult:
        said, unpacked, links = [], False, False
        for kind in KINDS:
            place = _Unpacked(up, kind, lost=lost)
            if why := await place.learn() or place.out_of_reach():
                said.append(why)
                continue
            unpacked = True
            attack, climbed, _ = await place.ask(True)
            if climbed:
                return await self._close(place, attack)
            said.append(f"an entry of a {kind.upper()} named ../ did not land one level up")
            links = kind == "tar" and await place.makes_links()
        told = "; ".join(said)
        if links:
            return self._lead(f"a symbolic link in a TAR is made, seen on one that points at the run's own file; {told}",
                              "Check in the code whether a link in an archive may point outside its folder.")
        return self._nothing(told) if unpacked else self._not_tested(told)

    async def _close(self, place: _Unpacked, attack: Any) -> ValidationResult:
        controls: list[Any] = []
        for climbs in out_of_step(ROUNDS):
            got, higher, inside = await place.ask(climbs)
            if climbs and not higher:
                return self._lead("an entry named ../ landed one level up, but not each time")
            if not climbs and (higher or not inside):
                return self._lead("an entry named ../ landed one level up, but the control "
                                  + ("without it did too" if higher else "without it was not unpacked"))
            if not climbs:
                controls.append(got)
        at, kind = urlsplit(place.up.exchange.url).path, place.kind.upper()
        return self._result(
            "confirmed", f"An entry of a {kind} uploaded at {at} is written outside the folder it is unpacked in ({self.cwe})",
            confidence=0.9, raw={"upload": at, "kind": place.kind},
            evidence=f"Each of {ROUNDS + 1} archives with an entry named ../ and a random name put that file one level above the folder "
                     f"their entries are served from, at an address that did not serve it before. Of {ROUNDS} archives with the "
                     "same kind of entry without ../ none did; theirs was unpacked in the folder (in a random order)."
        ).with_artifacts(baseline=artifact_id_of(place.up.kept[0].out), attack=artifact_id_of(attack),
                         controls=tuple(map(artifact_id_of, controls)))


__all__ = ["UploadArchiveValidator"]
