"""Builders of the files harness.app_files reads: small ones, made by the test itself from what it wants them to say."""
from __future__ import annotations

import io
import json
import plistlib
import struct
import tarfile
import zipfile
from collections.abc import Iterable, Mapping
from typing import Any

# No key of anybody: made for these tests, never used, and parted so that no scanner of repositories takes them for one.
PEM_BODY = ("MC4CAQAwBQYDK2VwBCIEI" "CtbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tb")
PEM = "-----BEGIN " + "PRIVATE KEY-----\n" + PEM_BODY + "\n-----END " + "PRIVATE KEY-----\n"
TOKEN = "gh" + "p_" + "R4kT9vQz2LmX7cWb5NpY8sHd3JfG6aUe1BoV"
CHAIN_KEY = "7a2f91c4e8b35d06" "19fa4c7be2d8036a" "5c91e7f4b28d3a60" "f1c74e9b2a5d8036"


def archive(files: Mapping[str, bytes | str], *, stored: bool = False, links: Mapping[str, str] | None = None) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
        for name, target in (links or {}).items():
            info = zipfile.ZipInfo(name)
            info.create_system, info.external_attr = 3, 0o120777 << 16
            z.writestr(info, target)
    return out.getvalue()


def tar(files: Mapping[str, bytes | str], *, links: Mapping[str, str] | None = None) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, data in files.items():
            raw = data.encode() if isinstance(data, str) else data
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            t.addfile(info, io.BytesIO(raw))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            t.addfile(info)
    return out.getvalue()


def asar(files: Mapping[str, bytes | str], *, extra: Mapping[str, Any] | None = None) -> bytes:
    tree: dict[str, Any] = {}
    body = b""
    for name, data in files.items():
        raw = data.encode() if isinstance(data, str) else data
        *folders, last = name.split("/")
        at = tree
        for folder in folders:
            at = at.setdefault(folder, {"files": {}})["files"]
        at[last] = {"size": len(raw), "offset": str(len(body))}
        body += raw
    header = json.dumps({"files": {**tree, **(extra or {})}}).encode()
    padded = header + b"\0" * (-len(header) % 4)
    return struct.pack("<IIII", 4, len(padded) + 8, len(padded) + 4, len(header)) + padded + body


# -- Android

Xml = tuple[str, dict[str, Any], list[Any]]


def _pool(strings: list[str], eight: bool) -> bytes:
    offsets, body = [], b""
    for s in strings:
        offsets.append(len(body))
        if eight:
            raw = s.encode()
            body += b"".join(bytes([n]) if n < 128 else bytes([0x80 | n >> 8, n & 255]) for n in (len(s), len(raw))) + raw + b"\0"
        else:
            body += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0"
    body += b"\0" * (-len(body) % 4)
    start = 28 + 4 * len(strings)
    return (struct.pack("<HHIIIIII", 1, 28, start + len(body), len(strings), 0, 0x100 if eight else 0, start, 0)
            + struct.pack(f"<{len(strings)}I", *offsets) + body)


def binary_xml(root: Xml, *, numbers: Mapping[str, int] | None = None, eight: bool = False) -> bytes:
    """The packed XML of an APK. `numbers`: attributes that are known by their number only, their names taken out."""
    numbers = numbers or {}
    names = list(numbers)
    strings: list[str] = ["" for _ in names]

    def index(text: str) -> int:
        if text not in strings[len(names):]:
            strings.append(text)
        return strings.index(text, len(names))
    chunks: list[bytes] = []

    def element(node: Xml) -> None:
        name, values, children = node
        rows = b""
        for key, value in values.items():
            at = names.index(key) if key in numbers else index(key)
            kind, data = ((0x12, 0xFFFFFFFF if value else 0) if isinstance(value, bool) else (0x10, value) if isinstance(value, int) else (3, index(value)))
            rows += struct.pack("<IIIHBBI", 0xFFFFFFFF, at, data if kind == 3 else 0xFFFFFFFF, 8, 0, kind, data)
        body = struct.pack("<IIIIHHHHHH", 1, 0xFFFFFFFF, 0xFFFFFFFF, index(name), 20, 20, len(values), 0, 0, 0) + rows
        chunks.append(struct.pack("<HHI", 0x102, 16, 8 + len(body)) + body)
        for child in children:
            if isinstance(child, str):
                chunks.append(struct.pack("<HHIIIIII", 0x104, 16, 28, 1, 0xFFFFFFFF, index(child), 0x03000008, index(child)))
            else:
                element(child)
        chunks.append(struct.pack("<HHIIIII", 0x103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, index(name)))
    element(root)
    table = struct.pack(f"<HHI{len(names)}I", 0x180, 8, 8 + 4 * len(names), *numbers.values()) if names else b""
    inside = _pool(strings, eight) + table + b"".join(chunks)
    return struct.pack("<HHI", 3, 8, 8 + len(inside)) + inside


def _field(key: int, data: bytes) -> bytes:
    size, head = len(data), bytes([key << 3 | 2])
    while size > 127:
        head, size = head + bytes([size & 127 | 128]), size >> 7
    return head + bytes([size]) + data


def packed_xml(root: Xml) -> bytes:
    """The XML of an app bundle."""
    name, values, children = root
    body = _field(3, name.encode())
    for key, value in values.items():
        text = str(value).lower() if isinstance(value, bool) else str(value)
        body += _field(4, _field(2, key.encode()) + _field(3, text.encode()))
    for child in children:
        body += _field(5, _field(2, child.encode()) if isinstance(child, str) else packed_xml(child))
    return _field(1, body)


def dex(strings: Iterable[str]) -> bytes:
    texts, offsets, body = list(strings), [], b""
    start = 0x70 + 4 * len(texts)
    for s in texts:
        offsets.append(start + len(body))
        size, head = len(s), b""
        while size > 127:
            head, size = head + bytes([size & 127 | 128]), size >> 7
        body += head + bytes([size]) + s.encode() + b"\0"
    head = b"dex\n035\0" + b"\0" * 0x30 + struct.pack("<II", len(texts), 0x70)
    return head.ljust(0x70, b"\0") + struct.pack(f"<{len(texts)}I", *offsets) + body


def resources(values: Mapping[str, str]) -> bytes:
    """A resources.arsc with one package of named texts."""
    keys, texts = list(values), list(values.values())
    rows = b"".join(struct.pack("<HHIHBBI", 8, 0, i, 8, 0, 3, i) for i in range(len(keys)))
    start = 84 + 4 * len(keys)
    kind = (struct.pack("<HHIBBHII", 0x201, 84, start + len(rows), 1, 0, 0, len(keys), start) + b"\0" * 64
            + struct.pack(f"<{len(keys)}I", *(16 * i for i in range(len(keys)))) + rows)
    types, names = _pool(["string"], True), _pool(keys, True)
    package = struct.pack("<I", 0x7F) + b"\0" * 256 + struct.pack("<IIIII", 288, 1, 288 + len(types), len(keys), 0)
    inside = types + names + kind
    whole = struct.pack("<HHI", 0x200, 288, 288 + len(inside)) + package + inside
    table = _pool(texts, False) + whole
    return struct.pack("<HHII", 2, 12, 12 + len(table), 1) + table


def manifest(app: Mapping[str, Any], *parts: Any, target: int = 34, others: Iterable[Any] = ()) -> Xml:
    return ("manifest", {"package": "test.shop", "versionName": "1.2"},
            [("uses-sdk", {"minSdkVersion": 21, "targetSdkVersion": target}, []), *others, ("application", dict(app), list(parts))])


def plist(values: Mapping[str, Any], *, binary: bool = True) -> bytes:
    return plistlib.dumps(dict(values), fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)


__all__ = ["CHAIN_KEY", "PEM", "PEM_BODY", "TOKEN", "archive", "asar", "binary_xml", "dex", "manifest", "packed_xml", "plist", "resources", "tar"]
