"""Programs for Linux, Windows and Mac: which protections their maker switched on, by the file's own tables."""
from __future__ import annotations

import struct
from collections.abc import Iterator

from .box import BROKEN
from .report import Report

_CPUS = 20


def is_windows(data: bytes) -> bool:
    if data[:2] != b"MZ" or len(data) < 64:
        return False
    at = struct.unpack_from("<I", data, 60)[0]
    return data[at:at + 4] == b"PE\0\0"


def is_mach(data: bytes) -> bool:
    if data[:4] == b"\xca\xfe\xba\xbe":         # Java's classes begin with the same four bytes
        return len(data) > 8 and 0 < struct.unpack_from(">I", data, 4)[0] <= _CPUS
    return data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")


def protections(path: str, data: bytes, kind: str, report: Report) -> None:
    """Counts the program, and notes each protection it lacks."""
    if b"UPX!" in data[:4096] or b"UPX!" in data[-512:]:
        report.trouble(path, "packed with UPX: what is said of it holds for the wrapper only")
        return
    try:
        lacks = {"elf": _elf, "windows": _windows, "mach": _mach}[kind](data)
    except BROKEN as exc:
        report.trouble(path, f"its tables are damaged ({type(exc).__name__})")
        return
    if lacks is None:
        return
    report.programs += 1
    for name in lacks:
        report.lacks.setdefault(name, []).append(path)


def _elf(data: bytes) -> list[str] | None:
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    kind = struct.unpack_from(order + "H", data, 16)[0]
    if kind not in (2, 3):
        return None         # a module or a part of a program
    start = struct.unpack_from(order + ("Q" if wide else "I"), data, 32 if wide else 28)[0]
    step, count = struct.unpack_from(order + "HH", data, 54 if wide else 42)
    if step < (56 if wide else 32):
        raise ValueError("a table is too narrow")
    rows: list[tuple[int, ...]] = []
    for at in range(start, start + step * count, step):
        if wide:
            sort, flags, offset, address, _, size = struct.unpack_from(order + "IIQQQQ", data, at)
        else:
            sort, offset, address, _, size, _, flags = struct.unpack_from(order + "IIIIIII", data, at)
        rows.append((sort, flags, offset, address, size))
    if not rows:
        return None
    tags, names = _dynamic(data, rows, order, wide)
    runs = any(r[0] == 3 for r in rows) or kind == 2 or tags.get(0x6FFFFFFB, 0) & 0x08000000
    stack = next((r[1] for r in rows if r[0] == 0x6474E551), None)
    lacks = []
    if stack is None or stack & 1:
        lacks.append("a stack that cannot run code (NX)")
    if runs and kind == 2:
        lacks.append("a changing address (PIE)")
    if tags:
        now = 24 in tags or tags.get(30, 0) & 8 or tags.get(0x6FFFFFFB, 0) & 1
        if not any(r[0] == 0x6474E552 for r in rows):
            lacks.append("read-only tables (RELRO)")
        elif not now:
            lacks.append("full RELRO: a part of its tables stays writable")
        if b"__stack_chk_fail" not in names and b"__stack_chk_guard" not in names and b"runtime.main" not in data and b"libc" in names:
            lacks.append("a stack canary, or no function that would get one")
    return lacks


def _dynamic(data: bytes, rows: list[tuple[int, ...]], order: str, wide: bool) -> tuple[dict[int, int], bytes]:
    """(the entries of the table for the loader, the names in its table of strings)."""
    tags: dict[int, int] = {}
    for sort, _, offset, _, size in rows:
        if sort != 2:
            continue
        step = 16 if wide else 8
        for at in range(offset, min(offset + size, len(data) - step + 1, offset + step * 1000), step):
            tag, value = struct.unpack_from(order + ("QQ" if wide else "II"), data, at)
            if not tag:
                break
            tags[tag] = value
    where, size = tags.get(5, 0), tags.get(10, 0)
    for sort, _, offset, address, length in rows:
        if sort == 1 and address <= where < address + length:
            return tags, data[where - address + offset:where - address + offset + size]
    return tags, b""


def _windows(data: bytes) -> list[str] | None:
    at = struct.unpack_from("<I", data, 60)[0]
    machine, marks = struct.unpack_from("<H", data, at + 4)[0], struct.unpack_from("<H", data, at + 22)[0]
    head = at + 24
    wide = struct.unpack_from("<H", data, head)[0] == 0x20B
    switches = struct.unpack_from("<H", data, head + 70)[0]
    count = struct.unpack_from("<I", data, head + (108 if wide else 92))[0]

    def folder(number: int) -> tuple[int, int]:
        if number >= count:
            return 0, 0
        place, size = struct.unpack_from("<II", data, head + (112 if wide else 96) + 8 * number)
        return place, size
    lacks = []
    if not switches & 0x100:
        lacks.append("a stack that cannot run code (NX)")
    if not switches & 0x40 or marks & 1:
        lacks.append("a changing address (ASLR)")
    elif wide and not switches & 0x20:
        lacks.append("the full range of addresses (high entropy ASLR)")
    if not folder(14)[1] and machine in (0x14C, 0x8664, 0xAA64):      # .NET has guards of its own
        if not switches & 0x4000:
            lacks.append("Control Flow Guard")
        if not _cookie(data, at, head, folder(10), wide):
            lacks.append("a stack canary, or no function that would get one")
    if not folder(4)[1]:
        lacks.append("a signature inside the file")
    return lacks


def _cookie(data: bytes, at: int, head: int, place: tuple[int, int], wide: bool) -> bool:
    """Whether the load settings name a security cookie."""
    sections, size = struct.unpack_from("<H", data, at + 6)[0], struct.unpack_from("<H", data, at + 20)[0]
    for number in range(min(sections, 96)):
        row = head + size + 40 * number
        length, address, raw_size, raw = struct.unpack_from("<IIII", data, row + 8)
        if address <= place[0] < address + max(length, raw_size) and place[1]:
            where = place[0] - address + raw + (88 if wide else 60)
            return bool(struct.unpack_from("<Q" if wide else "<I", data, where)[0])
    return False


def _slices(data: bytes) -> Iterator[bytes]:
    if data[:4] == b"\xca\xfe\xba\xbe":
        for number in range(struct.unpack_from(">I", data, 4)[0]):
            _, _, offset, size, _ = struct.unpack_from(">IIIII", data, 8 + 20 * number)
            yield data[offset:offset + size]
    else:
        yield data


def _mach(data: bytes) -> list[str] | None:
    lacks: dict[str, None] = {}
    counted = False
    for part in _slices(data):
        if part[:4] not in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
            continue
        wide = part[:4] == b"\xcf\xfa\xed\xfe"
        kind, count, _, flags = struct.unpack_from("<IIII", part, 12)
        if kind not in (2, 6, 8):
            continue
        counted = True
        at, commands = 32 if wide else 28, set()
        for _ in range(min(count, 1000)):
            command, size = struct.unpack_from("<II", part, at)
            if size < 8:
                raise ValueError("a command has no size")
            commands.add(command)
            if command in (0x21, 0x2C) and struct.unpack_from("<I", part, at + 16)[0]:
                lacks["readable code: the App Store has encrypted it, so its texts say little"] = None
            at += size
        if kind == 2 and not flags & 0x200000:
            lacks["a changing address (PIE)"] = None
        if flags & 0x20000:
            lacks["a stack that cannot run code (NX)"] = None
        if 0x1D not in commands:
            lacks["a signature inside the file"] = None
        if b"___stack_chk_fail" not in part:
            lacks["a stack canary, or no function that would get one"] = None
    return list(lacks) if counted else None


__all__ = ["is_mach", "is_windows", "protections"]
