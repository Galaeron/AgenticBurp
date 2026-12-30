"""Containers of a hostile file, read in memory: zip, tar, cpio, asar, gzip, xz, bzip2, zstd.

Nothing is written to the disk, so no entry can leave a folder and no link is followed: an odd name is only reported. The
readers are our own over zlib, lzma and bz2, because the ones of the standard library believe sizes and counts a file states.
Every byte that comes out is counted against the limits, an entry before it is kept.
"""
from __future__ import annotations

import bz2
import json
import lzma
import re
import struct
import time
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import partial
from typing import Any
from xml.parsers.expat import ExpatError

MB = 1024 * 1024
RATIO = 200                 # out of one byte, past the first _FREE bytes of an entry
_FREE = 8 * MB
_STEP = MB
_LZMA_MEMORY = 128 * MB
BESIDE = "kept beside the archive, not in it"
BROKEN = (ValueError, LookupError, TypeError, AttributeError, OverflowError, EOFError, ArithmeticError, RecursionError,
          MemoryError, UnicodeError, struct.error, zlib.error, lzma.LZMAError, OSError, ExpatError)


class Spent(Exception):
    """A limit of the whole reading was reached; what was read until then stands."""


class Cut(ValueError):
    """One entry is not read to its end."""


@dataclass(frozen=True)
class Limits:
    max_file_mb: int = 400
    max_unpacked_mb: int = 1000
    max_entries: int = 60_000
    max_depth: int = 5
    max_seconds: int = 300


class Box:
    """The limits of one reading, and what it has used."""

    def __init__(self, limits: Limits, clock: Callable[[], float] = time.monotonic) -> None:
        self.limits, self.clock = limits, clock
        self.ends = clock() + limits.max_seconds
        self.room = limits.max_unpacked_mb * MB
        self.entries = 0

    def tick(self) -> None:
        if self.clock() > self.ends:
            raise Spent(f"the time of {self.limits.max_seconds} seconds is over (app_files.max_seconds)")

    def entry(self) -> None:
        self.entries += 1
        if self.entries > self.limits.max_entries:
            raise Spent(f"more than {self.limits.max_entries} entries (app_files.max_entries)")
        self.tick()

    def take(self, size: int) -> None:
        self.room -= size
        if self.room < 0:
            raise Spent(f"more than {self.limits.max_unpacked_mb} MB unpacked (app_files.max_unpacked_mb)")

    def unpack(self, packed: bytes | memoryview, kind: str) -> tuple[bytes, int, str]:
        """(what came out, how many packed bytes were used, why it stops early or "")."""
        make = _MAKERS.get(kind)
        if make is None:
            raise Cut(f"packed with {kind}, which is not read here")
        engine = make()
        out: list[bytes] = []
        size = at = 0
        why, pending = "", b""
        while not engine.eof:
            self.tick()
            piece = pending or packed[at:at + _STEP]
            at += 0 if pending else len(piece)
            try:
                got = engine.decompress(piece, _STEP)
            except BROKEN as exc:
                why = f"damaged ({type(exc).__name__})"
                break
            pending = engine.unconsumed_tail
            self.take(len(got))
            size += len(got)
            out.append(got)
            if size > _FREE and size > RATIO * max(at - len(pending), 1):
                why = f"a byte gives more than {RATIO}: it unpacks far larger than it is"
                break
            if not got and not piece and not engine.eof:
                why = "cut off before its end"
                break
        return b"".join(out), at - len(engine.unused_data or b"") - len(pending), why


class _Fed:
    """bz2, lzma and zstd with zlib's interface: a piece is only handed over when the engine asks for one, so none is lost."""

    def __init__(self, engine: Any) -> None:
        self.engine = engine
        self.unconsumed_tail = b""

    @property
    def eof(self) -> bool:
        return bool(self.engine.eof)

    @property
    def unused_data(self) -> bytes:
        return bytes(self.engine.unused_data)

    def decompress(self, piece: bytes, most: int) -> bytes:
        asked = self.engine.needs_input
        self.unconsumed_tail = b"" if asked else bytes(piece)
        return bytes(self.engine.decompress(piece if asked else b"", most))


def _zstd() -> Any:
    try:
        from compression import zstd    # type: ignore[import-not-found, unused-ignore]
    except ImportError:
        raise Cut("packed with zstd, which this Python does not read") from None
    return _Fed(zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 27}))


_MAKERS: dict[str, Callable[[], Any]] = {
    "deflate": lambda: zlib.decompressobj(-15), "zlib": zlib.decompressobj, "gzip": lambda: zlib.decompressobj(31),
    "bzip2": lambda: _Fed(bz2.BZ2Decompressor()),
    "xz": lambda: _Fed(lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=_LZMA_MEMORY)),
    "lzma": lambda: _Fed(lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=_LZMA_MEMORY)),
    "zstd": _zstd}


@dataclass(frozen=True)
class Entry:
    """One entry. `why` says what is odd or missing; `data` is None for what has no content of its own."""
    name: str
    data: bytes | None
    why: str = ""
    mode: int = 0
    link: str = ""      # what a link names; it is not followed


def odd_name(name: str) -> bool:
    parts = name.replace("\\", "/").split("/")
    return ".." in parts or name.startswith(("/", "\\")) or (len(name) > 1 and name[1] == ":")


def points_out(name: str, target: str) -> bool:
    """Whether a link leaves the folder: an address from the top stays inside the image it belongs to."""
    if target.startswith(("/", "\\")):
        return False
    depth = len([p for p in name.split("/")[:-1] if p not in ("", ".")])
    for part in target.replace("\\", "/").split("/"):
        depth += -1 if part == ".." else 0 if part in ("", ".") else 1
        if depth < 0:
            return True
    return False


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


# -- zip

_FIRST = re.compile(r"(?:^|/)(?:AndroidManifest\.xml|Info\.plist|package\.json|[^/]+\.(?:asar|dex|arsc|mobileprovision|yml|sol))$")
_ZIP_METHODS = {0: "", 8: "deflate", 12: "bzip2", 14: "zip-lzma", 93: "zstd"}


def zip_entries(data: bytes, box: Box) -> Iterator[Entry]:
    """By the directory at the end; where that is missing, by the headers in front of the entries."""
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65_557))
    if end < 0 or len(data) < end + 22:
        yield from _zip_stream(data, box)
        return
    size, start = struct.unpack_from("<II", data, end + 12)
    shift = end - size - start          # a program or a signature in front of the archive
    shift = shift if 0 < shift < end else 0
    at = start + shift
    found: list[tuple[bool, int, int, Callable[[], Entry]]] = []
    while data[at:at + 4] == b"PK\x01\x02":
        box.entry()
        flags, method = struct.unpack_from("<HH", data, at + 8)
        packed, unpacked, name_size, extra, comment = struct.unpack_from("<IIHHH", data, at + 20)
        attributes, header = struct.unpack_from("<II", data, at + 38)
        name = _text(data[at + 46:at + 46 + name_size])
        at += 46 + name_size + extra + comment
        found.append((not _FIRST.search(name), packed, len(found),
                      partial(_zip_entry, data, box, name, header + shift, method, packed, flags, attributes >> 16)))
    if at < end and at < start + size:
        yield Entry("", None, "the archive's directory is damaged")
    # What says most first, then the small ones: a limit then costs the least.
    for *_, make in sorted(found, key=lambda row: row[:3]):
        box.tick()
        yield make()


def _zip_entry(data: bytes, box: Box, name: str, header: int, method: int, packed: int, flags: int, mode: int) -> Entry:
    if name.endswith("/"):
        return Entry(name, None)
    if mode & 0o170000 == 0o120000:
        start = header + 30 + sum(struct.unpack_from("<HH", data, header + 26)) if len(data) >= header + 30 else header
        return Entry(name, None, "", mode, _text(data[start:start + min(packed, 1000)]) if method == 0 else "?")
    if data[header:header + 4] != b"PK\x03\x04":
        return Entry(name, None, "its header is missing")
    sizes = struct.unpack_from("<HH", data, header + 26)
    start = header + 30 + sum(sizes)
    content = memoryview(data)[start:start + packed]
    if flags & 1 and method != 8:       # some programs set the mark and encrypt nothing, to mislead readers
        return Entry(name, None, "encrypted", mode)
    if len(content) < packed:
        return Entry(name, bytes(content) if method == 0 else None, "cut off before its end", mode)
    kind = _ZIP_METHODS.get(method, f"method {method}")
    if not kind:
        box.take(len(content))
        return Entry(name, bytes(content), "", mode)
    try:
        out, _, why = box.unpack(content, kind)
    except Cut as exc:
        return Entry(name, None, str(exc), mode)
    return Entry(name, None, "encrypted", mode) if flags & 1 and why else Entry(name, out, why, mode)


def _zip_stream(data: bytes, box: Box) -> Iterator[Entry]:
    at = data.find(b"PK\x03\x04")
    yield Entry("", None, "the archive has no directory: it is cut off or damaged")
    while at >= 0:
        box.entry()
        if len(data) < at + 30:
            return
        flags, method = struct.unpack_from("<HH", data, at + 6)
        packed, _, name_size, extra = struct.unpack_from("<IIHH", data, at + 18)
        name, start = _text(data[at + 30:at + 30 + name_size]), at + 30 + name_size + extra
        if method == 8 and not flags & 1:
            out, used, why = box.unpack(memoryview(data)[start:], "deflate")
            yield Entry(name, out, why)
            at = data.find(b"PK\x03\x04", start + max(used, 0))
        else:
            if method == 0 and not flags & 9:
                box.take(min(packed, len(data)))
                yield Entry(name, data[start:start + packed], "" if len(data) >= start + packed else "cut off before its end")
            at = data.find(b"PK\x03\x04", start + (packed if not flags & 8 else 0))


# -- tar and cpio

def _number(raw: bytes) -> int:
    if raw[:1] >= b"\x80":
        return int.from_bytes(raw[1:], "big")
    return int(raw.split(b"\0")[0].strip() or b"0", 8)


def tar_entries(data: bytes, box: Box) -> Iterator[Entry]:
    at, long_name = 0, ""
    while len(head := data[at:at + 512]) == 512 and head.strip(b"\0"):
        box.entry()
        if sum(head) - sum(head[148:156]) + 256 != _number(head[148:156]):
            yield Entry("", None, "damaged: the check number of an entry is wrong")
            return
        size, kind, mode = _number(head[124:136]), head[156:157], _number(head[100:108])
        name = _text(head[:100].split(b"\0")[0])
        if head[257:262] == b"ustar" and head[262:263] == b"\0" and (prefix := head[345:500].split(b"\0")[0]):
            name = f"{_text(prefix)}/{name}"
        content = data[at + 512:at + 512 + size]
        at += 512 + (size + 511) // 512 * 512
        if kind in b"LK":
            long_name = _text(content.split(b"\0")[0]) if kind == b"L" else long_name
            continue
        if kind in b"xg":
            long_name = _pax_path(content) or long_name
            continue
        name, long_name = long_name or name, ""
        if kind == b"1" or kind == b"2":
            target = _text(head[157:257].split(b"\0")[0])
            yield Entry(name, None, "", mode, "/" + target if kind == b"1" and not odd_name(target) else target)
        elif kind in (b"0", b"\0", b"7") and not name.endswith("/"):
            box.take(len(content))
            yield Entry(name, content, "" if len(content) == size else "cut off before its end", mode)
    if len(head) < 512:
        yield Entry("", None, "the archive is cut off before its end")


def _pax_path(content: bytes) -> str:
    for line in content[:65_536].split(b"\n"):
        _, _, pair = line.partition(b" ")
        if pair.startswith(b"path="):
            return _text(pair[5:])
    return ""


def cpio_entries(data: bytes, box: Box) -> Iterator[Entry]:
    """The "newc" form, which Linux start images use."""
    at = 0
    while data[at:at + 6] in (b"070701", b"070702"):
        box.entry()
        fields = [int(data[at + 6 + i * 8:at + 14 + i * 8], 16) for i in range(13)]
        mode, size, name_size = fields[1], fields[6], fields[11]
        name = _text(data[at + 110:at + 110 + name_size].split(b"\0")[0])
        start = (at + 110 + name_size + 3) & ~3
        content = data[start:start + size]
        at = (start + size + 3) & ~3
        if name == "TRAILER!!!":
            return
        if mode & 0o170000 == 0o120000:
            yield Entry(name, None, "", mode, _text(content[:1000]))
        elif mode & 0o170000 == 0o100000:
            box.take(len(content))
            yield Entry(name, content, "" if len(content) == size else "cut off before its end", mode)
    yield Entry("", None, "the archive ends before its last entry")


# -- asar

def is_asar(data: bytes) -> bool:
    if len(data) < 20:
        return False
    four, whole, inner, size = struct.unpack_from("<IIII", data)
    return bool(four == 4 and inner + 4 == whole and size <= inner and data[16:17] == b"{")


def asar_entries(data: bytes, box: Box) -> Iterator[Entry]:
    _, whole, _, size = struct.unpack_from("<IIII", data)
    start = 8 + whole
    header = json.loads(data[16:16 + size])
    waiting: list[tuple[str, Any]] = [("", header)]
    while waiting:
        at, node = waiting.pop()
        for name, child in node["files"].items() if isinstance(node, dict) and isinstance(node.get("files"), dict) else ():
            box.entry()
            path = f"{at}{name}"
            if not isinstance(child, dict):
                continue
            if "files" in child:
                waiting.append((path + "/", child))
            elif "link" in child:
                yield Entry(path, None, "", 0, "/" + str(child["link"]) if not odd_name(str(child["link"])) else str(child["link"]))
            elif child.get("unpacked"):
                yield Entry(path, None, BESIDE)
            else:
                offset, length = int(child["offset"]), int(child["size"])
                if offset < 0 or length < 0:
                    yield Entry(path, None, "its place in the archive is wrong")
                    continue
                content = data[start + offset:start + offset + length]
                box.take(len(content))
                yield Entry(path, content, "" if len(content) == length else "cut off before its end")


__all__ = ["BESIDE", "BROKEN", "Box", "Cut", "Entry", "Limits", "MB", "Spent", "asar_entries", "cpio_entries", "is_asar", "odd_name", "points_out",
           "tar_entries", "zip_entries"]
