"""An archive whose entry leaves the folder it is unpacked in (validators.upload_depth.archive_paths; CWE-22). Practice targets only.

An application that unpacks an uploaded ZIP or TAR and follows `../` in the name of an entry writes where the uploader likes. The
entry of this check goes one level up, never to an absolute path, has a random name, and holds two random words.

First a harmless archive shows where entries are served. Confirmed when each of ROUNDS archives with `../<name>` put its file one
level above that folder, at an address that did not serve it before, and none of ROUNDS archives with `<name>` did, though their
entry was unpacked; in a secret random order. The folder must not be the root of the site: one level above it would be outside.
At most ten uploads.

A captured DELETE does not reach a file one level up, so the target must be marked resettable. What stays is named first, and so
is an entry that was sent and not seen again, with the addresses that were not read.
A TAR that is unpacked is also asked whether its symbolic link is made; the link points at the run's own file in the same archive.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .probe_leg import Stopped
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
class _Entry:
    """An entry that was sent, until reads show what became of it."""
    name: str
    of: str                     # where it was put
    unread: list[str] = field(default_factory=list)     # addresses that may serve it and were not read
    seen: bool = False

    def told(self) -> str:
        """How it is named in the result; "" when nothing of it is unknown."""
        if self.seen and not self.unread:
            return ""
        return f"{' or '.join(self.unread) or self.name}, {self.of} if the application unpacked it"


@dataclass
class _Unpacked:
    """Where the entries of one kind of archive are served. `folder` may name the archive ({stem}) or its id ({id})."""
    up: Uploads
    kind: str
    folder: str = ""
    sent: dict[str, _Entry] = field(default_factory=dict)

    async def put(self, entries: dict[str, bytes], link: tuple[str, str] | None = None) -> Stored | None:
        """Upload one archive. Its entries are noted before it goes out, and struck off when it was refused or never sent."""
        named, before = f"probe-{secrets.token_hex(6)}.{self.kind}", self.up.sender.sent
        noted = [_Entry(e.removeprefix("../"), f"one level above the folder of {named}" if e.startswith("../") else f"from {named}")
                 for e in (*entries, *(link or ())[:1])]
        self.sent |= {entry.name: entry for entry in noted}
        sent = None
        try:
            sent = await self.up.put(named, archive(self.kind, entries, link), KINDS[self.kind])
        except Stopped:
            if self.up.sender.sent > before:        # it went out, and nobody knows what became of it
                noted = []
            raise
        finally:
            if sent is None:
                for entry in noted:
                    del self.sent[entry.name]
        return sent

    async def served(self, sent: Stored, url: str, name: str, data: bytes) -> Any:
        """The read of an entry's address, None when it does not serve the entry. A file seen here is one to clear."""
        entry = self.sent[name]
        entry.unread = list(dict.fromkeys([*entry.unread, url]))
        got = await self.up.read(url)
        entry.unread.remove(url)
        if got.status >= 400 or bytes_of(got) != data:
            return None
        entry.seen = True
        if url not in {kept.url for kept in self.up.kept}:
            self.up.kept.append(Stored(name, data, sent.out, url=url, got=got))
        return got

    async def learn(self) -> str:
        """"" when an entry of a harmless archive was found again, else why not."""
        name, data = _entry()
        sent = await self.put({name: data})
        if sent is None:
            return f"the application refused a small {self.kind.upper()}"
        folders: list[str] = []         # beside the archive first
        for url in self.up.places(sent):
            bare = url.split("?")[0].rstrip("/")
            folders += [bare.rpartition("/")[0], bare.removesuffix(f".{self.kind}")]
        above = [folders[0].rpartition("/")[0]] if folders and urlsplit(folders[0]).path else []
        folders += [u.rpartition("/")[0] for u in self.up.places(Stored(name, data, sent.out)) if u.endswith("/" + name)]
        folders = list(dict.fromkeys(folders))[:_MOST_FOLDERS]
        folders += [folder for folder in above if folder not in folders]
        self.sent[name].unread = [f"{folder}/{name}" for folder in folders]
        for folder in folders:
            if await self.served(sent, f"{folder}/{name}", name, data) is not None:
                parts = ["{stem}" if part == sent.mark else "{id}" if sent.id and part == quote(sent.id, safe="") else part
                         for part in folder.split("/")]
                self.folder, self.sent[name].unread = "/".join(parts), []
                if not self.out_of_reach():     # some applications put each entry there too
                    await self.served(sent, f"{self.above()}/{name}", name, data)
                return ""
        return f"no entry of an uploaded {self.kind.upper()} was found again"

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
        within = f"{self.folder_of(sent)}/{name}"
        self.sent[name].unread = [url, within]
        higher = await self.served(sent, url, name, data)
        inside = await self.served(sent, within, name, data)
        return higher or await up.read(url), higher is not None, inside is not None

    async def makes_links(self) -> bool:
        name, data = _entry()
        link = _entry()[0]
        sent = await self.put({name: data}, (link, name))
        if sent is None:
            return False
        beside, made = (f"{self.folder_of(sent)}/{one}" for one in (name, link))
        self.sent[name].unread, self.sent[link].unread = [beside], [made]
        unpacked = await self.served(sent, beside, name, data) is not None
        linked = await self.served(sent, made, link, data) is not None
        if unpacked and not linked:     # its neighbour is served from there, so it was not made
            del self.sent[link]
        return linked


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
        entries: dict[str, _Entry] = {}
        try:
            return await self._kinds(up, entries)
        finally:
            up.left += filter(None, (entry.told() for entry in entries.values()))

    async def _kinds(self, up: Uploads, entries: dict[str, _Entry]) -> ValidationResult:
        said, unpacked, links = [], False, False
        for kind in KINDS:
            place = _Unpacked(up, kind, sent=entries)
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
