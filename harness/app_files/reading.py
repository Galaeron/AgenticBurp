"""One file, read to the end of its containers: what each part is by its content, and which reader takes it.

`read` never raises for what a file holds. A reader that fails, a limit that is reached and an entry that is cut off leave a line
in Report.incomplete, and what was found until then stands.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import urlsplit

from harness.advisory_snapshot import AdvisorySnapshot, known_flaws
from harness.scope_lock import host_in_scope

from . import android, apple, binaries, captures, electron, firmware, solidity
from .box import (BESIDE, MB, Box, Entry, Limits, Spent, asar_entries, cpio_entries, is_asar, odd_name, points_out, tar_entries,
                  zip_entries)
from .report import Part, Report
from .texts import Text, printable, scan, wide

_SIGNS: tuple[tuple[int, bytes, str], ...] = (
    (0, b"PK\x03\x04", "zip"), (0, b"PK\x05\x06", "zip"), (0, b"\x1f\x8b\x08", "gzip"), (0, b"\xfd7zXZ\0", "xz"), (0, b"BZh", "bzip2"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"), (257, b"ustar\0", "tar"), (257, b"ustar ", "tar"), (0, b"070701", "cpio"), (0, b"070702", "cpio"),
    (0, b"hsqs", "squashfs"), (0, b"\x7fELF", "elf"), (0, b"dex\n0", "dex"), (0, b"\x03\x00\x08\x00", "axml"), (0, b"\x02\x00\x0c\x00", "arsc"), (0, b"bplist00", "plist"),
    (0, b"\x89PNG", "picture"), (0, b"\xff\xd8\xff", "picture"), (0, b"GIF8", "picture"), (0, b"wOF", "font"), (0, b"OTTO", "font"),
    (0, b"\0\1\0\0\0", "font"), (0, b"OggS", "sound"), (0, b"ID3", "sound"), (4, b"ftyp", "film"))
_PACKED = ("gzip", "xz", "bzip2", "zstd")
_ENTRIES: dict[str, Callable[[bytes, Box], Iterator[Entry]]] = {
    "squashfs": firmware.squash_entries, "boot": firmware.boot_entries, "zip": zip_entries, "tar": tar_entries, "cpio": cpio_entries, "asar": asar_entries}
_MOST_JSON = 16 * MB
_VERSION = re.compile(r"^v?\d[\w.+\-~]{0,60}$")


def kind_of(data: bytes) -> str:
    """By the content alone: a name says what somebody wants the file to be."""
    for at, sign, kind in _SIGNS:
        if data[at:at + len(sign)] == sign:
            return kind
    if data[:4] == b"RIFF":
        return "sound" if data[8:12] == b"WAVE" else "picture"
    for kind, known in (("asar", is_asar), ("windows", binaries.is_windows), ("mach", binaries.is_mach), ("capture", captures.is_capture),
                        ("boot", firmware.is_boot_image)):
        if known(data):
            return kind
    head = data[:4096]
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "text"
    if b"\0" in head or sum(b < 32 and b not in b"\t\n\r\f\x1b" for b in head) * 20 > len(head):
        return "bytes"
    return "text"


def decoded(data: bytes) -> str:
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")


class Reading:
    def __init__(self, report: Report, box: Box) -> None:
        self.report, self.box = report, box
        self.tops: set[str] = {report.name}     # containers that need no name in front of their entries
        self.links = self.beside = 0

    def open(self, path: str, data: bytes, depth: int = 0) -> None:
        """Read `data`, and what it contains."""
        self.box.tick()
        kind = kind_of(data)
        if not depth:
            self.report.kind = self.report.kind or kind
        try:
            if kind in _ENTRIES or kind in _PACKED:
                self._container(path, data, kind, depth)
            elif kind == "text":
                self.text(path, decoded(data))
            elif kind not in ("picture", "font", "sound", "film"):
                self._binary(path, data, kind)
        except Spent:
            raise
        except Exception as exc:  # boundary: a hostile file; what failed is named in the report
            self.report.trouble(path, f"a damaged or unknown form of {kind} ({type(exc).__name__})")
            if kind != "text" and len(data) <= _MOST_JSON:
                scan(Text(path, printable(data), by_line=False), self.report, self.box)     # what it says is read all the same

    def _container(self, path: str, data: bytes, kind: str, depth: int) -> None:
        if depth >= self.box.limits.max_depth:
            self.report.trouble(path, f"not opened: more than {depth} containers inside each other (app_files.max_depth)")
            return
        if kind in _PACKED:
            content, used, why = self.box.unpack(data, kind)
            if why:
                self.report.trouble(path, why)
            inner = re.sub(r"\.(gz|tgz|xz|bz2|zst)$", "", path)
            if path in self.tops:
                self.tops.add(inner)
                self.report.kind = f"{kind_of(content)} in {kind}"
            self.open(inner, content, depth + 1)
            return
        for entry in _ENTRIES[kind](data, self.box):
            name = entry.name if path in self.tops else f"{path}!/{entry.name}"
            if entry.link:
                self.links += 1
                if points_out(entry.name, entry.link):
                    self.report.trouble(name, "a link that points out of the folder; it is not followed")
            self.beside += entry.why == BESIDE
            if entry.why and entry.why != BESIDE:
                self.report.trouble(name or path, entry.why)
            if odd_name(entry.name):
                self.report.trouble(name, "its name points out of the folder; nothing is written here, and it was read as any other")
            if entry.data:
                self.open(name, entry.data, depth + 1)

    def _binary(self, path: str, data: bytes, kind: str) -> None:
        if kind == "dex":
            android.dex(path, data, self.report, self.box)
        elif kind == "arsc":
            android.resources(path, data, self.report, self.box)
        elif kind == "axml":
            android.document(android.binary_xml(data), path, self.report)
        elif kind == "plist":
            apple.property_list(path, data, self.report)
        elif kind == "capture":
            captures.capture(path, data, self.report, self.box)
        elif path.endswith(".xml") and (root := android.packed_xml(data)) is not None:
            android.document(root, path, self.report)
        elif path.endswith(".mobileprovision"):
            apple.profile(path, data, self.report)
        else:
            if kind in ("elf", "windows", "mach"):
                binaries.protections(path, data, kind, self.report)
            if kind == "mach":
                apple.program(path, data, self.report)
            if kind == "bytes":
                self._inside(path, data)
            firmware.versions(path, data, self.report)
            scan(Text(path, printable(data), by_line=False), self.report, self.box)
            if (text := wide(data)):
                scan(Text(path, text, by_line=False, each_line=True, any_path=False), self.report, self.box)

    def _inside(self, path: str, data: bytes) -> None:
        """The containers inside bytes of no form of their own, as an image of a device has them."""
        if (name := firmware.named_only(data)):
            self.report.trouble(path, f"holds {name}, which is not read here")
        depth = path.count("!/") + 1
        found: dict[str, list[int]] = {}
        for at, kind, content in firmware.parts_inside(data, self.box):
            found.setdefault(kind, []).append(at)
            if depth >= self.box.limits.max_depth:
                self.report.trouble(path, "containers inside it were not opened (app_files.max_depth)")
                break
            self.open(f"{path}!/{at:#x}", content, depth)
        for kind, places in found.items():
            self.report.fact(f"{path}: {len(places)} times {kind} inside, first at byte {places[0]:#x}")

    def text(self, path: str, text: str) -> None:
        """A text of any kind: its routes and secrets, then what its own form says."""
        name = path.rpartition("/")[2]
        solidity.keys_in_scripts(path, text, self.report)
        code = electron.code(path, text) if name.endswith((".js", ".cjs", ".mjs", ".jsx", ".ts", ".html")) else text
        scan(Text(path, text), self.report, self.box, routes=code is text)
        if code is not text:
            scan(Text(path, code), self.report, self.box, secrets=False)
            electron.script(path, code, self.report)
        if name == "package.json" and len(text) <= _MOST_JSON:
            electron.package(path, json.loads(text), self.report)
        elif name in ("app-update.yml", "electron-builder.yml", "dev-app-update.yml"):
            electron.update_settings(path, text, self.report)
        elif text[:300].lstrip("\ufeff \r\n\t").startswith("<") and "<plist" in text[:1000]:
            apple.property_list(path, text.encode(), self.report)
        elif re.match(r"\s*<\?xml|\s*<(?:manifest|network-security-config|paths)\b", text[:300]) and len(text) <= _MOST_JSON:
            android.plain_xml(path, text, self.report)
        elif name.endswith(".sol") or solidity.is_source(text):
            solidity.source(path, text, self.report)
        elif name.endswith((".json", ".abi")) and len(text) <= _MOST_JSON and '"function"' in text:
            solidity.interface(path, json.loads(text), self.report)
        firmware.device_text(path, text, self.report)
        self._stated_version(path, name, text[:20_000])

    def _stated_version(self, path: str, name: str, text: str) -> None:
        """Files by which packages say what they are."""
        def field(word: str) -> str:
            found = re.search(rf"(?m)^{word}\s*[=:]\s*(\S+)\s*$", text)
            return found[1] if found else ""
        if name == "pom.properties":
            self.part(f"{field('groupId')}:{field('artifactId')}", field("version"), "maven", path)
        elif path.startswith("META-INF/") and name.endswith(".version") and "_" in name:
            group, _, artifact = name[:-8].partition("_")
            self.part(f"{group}:{artifact}", text.strip(), "maven", path)
        elif name in ("METADATA", "PKG-INFO") and re.search(r"\.(?:dist|egg)-info/|EGG-INFO/", path):
            self.part(field("Name"), field("Version"), "pip", path)

    def part(self, name: str, version: str, ecosystem: str, path: str) -> None:
        if name.strip(":") and _VERSION.match(version):
            self.report.part(Part(name, version, ecosystem, path))


def read(data: bytes, name: str, *, limits: Limits | None = None, allowed_hosts: Any = (), snapshot: AdvisorySnapshot | None = None,
         box: Box | None = None) -> Report:
    """Everything the readers say of one file. Sends nothing, runs nothing and writes nothing."""
    limits = limits or Limits()
    report = Report(name, len(data))
    if not data:
        report.trouble(name, "the file is empty")
        return report
    if len(data) > limits.max_file_mb * MB:
        report.trouble(name, f"larger than {limits.max_file_mb} MB (app_files.max_file_mb): not read")
        return report
    reading = Reading(report, box or Box(limits))
    try:
        reading.open(name, data)
    except Spent as exc:
        report.trouble(name, f"reading stopped: {exc}")
    report.together()
    report.protections()
    for count, words in ((reading.links, "links were not followed"), (reading.beside, "files are kept beside an asar archive and were read only if they came with it")):
        if count:
            report.fact(f"{count} {words}")
    _finish(report, allowed_hosts, snapshot)
    return report


def _finish(report: Report, allowed_hosts: Any, snapshot: AdvisorySnapshot | None) -> None:
    """The scope of each address, and what the operator's advisory file says of each part."""
    from dataclasses import replace
    hosts: dict[str, bool] = {}
    for i, route in enumerate(report.routes):
        standing = "no host"
        if "://" in route.address:
            parts = urlsplit(route.address)
            web = f"{'https' if parts.scheme in ('https', 'wss') else 'http'}://{parts.netloc}/"
            if web not in hosts:
                hosts[web] = host_in_scope(web, allowed_hosts, active_mode=True)
            standing = "in scope" if hosts[web] else "out of scope"
        report.routes[i] = replace(route, standing=standing)
    if snapshot:
        report.parts[:] = [replace(p, known=known_flaws(snapshot, p.ecosystem, p.name, p.version) if p.ecosystem else "") for p in report.parts]


__all__ = ["Reading", "decoded", "kind_of", "read"]
