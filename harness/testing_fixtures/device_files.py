"""Builders of images, programs and network captures for harness.app_files: small ones, made by the test itself."""
from __future__ import annotations

import stat
import struct
import zlib
from collections.abc import Iterable, Mapping, Sequence


def cpio(files: Mapping[str, bytes], *, links: Mapping[str, str] | None = None) -> bytes:
    out = b""
    rows = [(n, d, stat.S_IFREG | 0o644) for n, d in files.items()] + [(n, t.encode(), stat.S_IFLNK | 0o777) for n, t in (links or {}).items()]
    for number, (name, data, mode) in enumerate([*rows, ("TRAILER!!!", b"", 0)], 1):
        raw = name.encode() + b"\0"
        out += b"070701" + b"".join(b"%08X" % n for n in (number, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0)) + raw
        out += b"\0" * (-len(out) % 4) + data
        out += b"\0" * (-len(out) % 4)
    return out


def boot_image(data: bytes, *, packing: int = 0, name: str = "Linux") -> bytes:
    rest = struct.pack(">IIIIIBBBB32s", 0, len(data), 0, 0, zlib.crc32(data), 5, 5, 2, packing, name.encode())
    return struct.pack(">II", 0x27051956, zlib.crc32(struct.pack(">II", 0x27051956, 0) + rest)) + rest + data


def squashfs(files: Mapping[str, bytes], *, links: Mapping[str, str] | None = None, block: int = 4096, pieces: bool = True, pack: bool = True) -> bytes:
    """SquashFS 4 with zlib, of the plain kinds of entries. `pieces`: the ends of files share a block."""
    def small(raw: bytes) -> bytes:
        return zlib.compress(raw) if pack else raw

    def meta(raw: bytes) -> tuple[bytes, list[int]]:
        """(the table in blocks of 8 KB, where each block starts)."""
        out, starts = b"", []
        for at in range(0, len(raw), 8192):
            starts.append(len(out))
            packed = small(raw[at:at + 8192])
            out += struct.pack("<H", len(packed) | (0 if pack else 0x8000)) + packed
        return out, starts
    mark = 0 if pack else 1 << 24
    body, shared, inodes, folders = b"\0" * 96, b"", b"", b""
    tree: dict[str, dict[str, tuple[int, int]]] = {"": {}}       # folder -> name -> (kind, offset of the inode)
    for name in [*files, *(links or {})]:
        parts = name.split("/")[:-1]
        for i in range(len(parts)):
            tree.setdefault("/".join(parts[:i + 1]), {})
    for name, data in files.items():
        start, sizes = len(body), []
        whole = len(data) // block * block if pieces else len(data)
        for at in range(0, whole, block):
            packed = small(data[at:at + block])
            sizes.append(len(packed) | mark)
            body += packed
        rest = data[whole:]
        folder, _, last = name.rpartition("/")
        tree[folder][last] = (2, len(inodes))
        inodes += struct.pack("<HHHHII", 2, 0o644, 0, 0, 0, 1) + struct.pack("<IIII", start, 0 if rest else 0xFFFFFFFF, len(shared), len(data))
        inodes += struct.pack(f"<{len(sizes)}I", *sizes)
        shared += rest
    for name, target in (links or {}).items():
        folder, _, last = name.rpartition("/")
        tree[folder][last] = (3, len(inodes))
        inodes += struct.pack("<HHHHII", 3, 0o777, 0, 0, 0, 1) + struct.pack("<II", 1, len(target)) + target.encode()
    root = 0
    if len(inodes) > 8000:
        raise ValueError("more entries than this builder has room for")
    for folder in sorted(tree, key=lambda f: (-f.count("/") - bool(f), f)):
        rows = sorted(tree[folder].items())
        listing = struct.pack("<III", len(rows) - 1, 0, 1) if rows else b""
        for last, (kind, at) in rows:
            listing += struct.pack("<HhHH", at, 0, kind, len(last.encode()) - 1) + last.encode()
        root = len(inodes)
        if folder:
            above, _, own = folder.rpartition("/")
            tree[above][own] = (1, root)
        inodes += struct.pack("<HHHHII", 1, 0o755, 0, 0, 0, 1) + struct.pack("<IIHHI", 0, 2, len(listing) + 3, len(folders), 1)
        folders += listing
    piece_at = len(body)
    packed_piece = small(shared) if shared else b""
    body += packed_piece
    inode_at = len(body)
    body += meta(inodes)[0]
    folder_at = len(body)
    body += meta(folders)[0]
    row_at = len(body)
    body += meta(struct.pack("<QII", piece_at, len(packed_piece) | mark, 0))[0]
    piece_table = len(body)
    body += struct.pack("<Q", row_at)
    owners_at = len(body)
    body += meta(bytes(4))[0]
    owners = len(body)
    body += struct.pack("<Q", owners_at)
    none = 0xFFFFFFFFFFFFFFFF
    head = struct.pack("<4sIIIIHHHHHHQQQQQQQQ", b"hsqs", len(files) + len(links or {}) + len(tree), 0, block, 1, 1, block.bit_length() - 1, 0, 1, 4, 0,
                       root, len(body), owners, none, inode_at, folder_at, piece_table, none)
    return head + body[96:]


# -- programs

def elf(*, stack: bool = True, pie: bool = True, relro: bool = True, now: bool = True, canary: bool = True, wide: bool = True, big: bool = False,
        kind: int | None = None, more: bytes = b"") -> bytes:
    order = ">" if big else "<"
    names = b"\0libc.so.6\0" + (b"__stack_chk_fail\0" if canary else b"") + b"puts\0"
    number = "Q" if wide else "I"
    head, step = (64, 56) if wide else (52, 32)
    count = 5 if relro else 4
    names_at = head + step * count
    dynamic_at = names_at + len(names)
    rows = [(5, names_at), (10, len(names)), *([(24, 0)] if now else []), (0, 0)]
    dynamic = b"".join(struct.pack(order + number * 2, *row) for row in rows)
    size = dynamic_at + len(dynamic) + len(more)

    def row(sort: int, flags: int, at: int, length: int) -> bytes:
        if wide:
            return struct.pack(order + "IIQQQQQQ", sort, flags, at, at, at, length, length, 1)
        return struct.pack(order + "IIIIIIII", sort, at, at, at, length, length, flags, 1)
    table = row(1, 5, 0, size) + row(3, 4, 0, 1) + row(2, 6, dynamic_at, len(dynamic)) + row(0x6474E551, 6 if stack else 7, 0, 0)
    table += row(0x6474E552, 4, dynamic_at, len(dynamic)) if relro else b""
    out = b"\x7fELF" + bytes([2 if wide else 1, 2 if big else 1, 1]) + bytes(9)
    out += struct.pack(order + "HHI" + number * 3 + "IHHHHHH", kind if kind is not None else 3 if pie else 2, 62, 1, 0, head, 0, 0, head, step, count, 0, 0, 0)
    return out + table + names + dynamic + more


def windows(*, switches: int = 0x4160, cookie: bool = True, signed: bool = True, more: bytes = b"") -> bytes:
    """A 64-bit program: one section that holds the settings of the loader."""
    folders = [(0, 0)] * 16
    folders[10] = (0x1000, 0x140)
    folders[4] = (0x400, 8) if signed else (0, 0)
    optional = struct.pack("<H", 0x20B) + bytes(68) + struct.pack("<H", switches) + bytes(36) + struct.pack("<I", 16)
    optional += b"".join(struct.pack("<II", *f) for f in folders)
    head = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(optional), 0x22) + optional
    head += b".rdata\0\0" + struct.pack("<IIII", 0x200, 0x1000, 0x200, 0x200) + bytes(16)
    settings = bytes(88) + struct.pack("<Q", 0x140002000 if cookie else 0)
    return head.ljust(0x200, b"\0") + settings.ljust(0x200, b"\0") + more


def mach(*, pie: bool = True, signed: bool = True, canary: bool = True, locked: bool = False, fat: bool = False) -> bytes:
    commands = [struct.pack("<IIII", 0x1D, 16, 0, 0)] if signed else []
    commands.append(struct.pack("<IIIIII", 0x2C, 24, 0, 0, int(locked), 0))
    out = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, len(commands), sum(map(len, commands)), 0x200000 if pie else 0, 0)
    out += b"".join(commands) + (b"\0___stack_chk_fail\0" if canary else b"\0_puts\0")
    return struct.pack(">IIIIIII", 0xCAFEBABE, 1, 0x0100000C, 0, 28, len(out), 0) + out if fat else out


# -- captures

Packet = tuple[str, int, str, int, bytes]      # from, port, to, port, content


def _ip(source: str, target: str, kind: int, body: bytes) -> bytes:
    ends = b"".join(bytes(map(int, a.split("."))) for a in (source, target))
    return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, kind, 0) + ends + body


def tcp(source: str, sport: int, target: str, dport: int, body: bytes, sequence: int = 1, flags: int = 0x18) -> bytes:
    return _ip(source, target, 6, struct.pack(">HHIIBBHHH", sport, dport, sequence, 0, 0x50, flags, 1000, 0, 0) + body)


def udp(source: str, sport: int, target: str, dport: int, body: bytes) -> bytes:
    return _ip(source, target, 17, struct.pack(">HHHH", sport, dport, 8 + len(body), 0) + body)


def connection(server: str, port: int, sent: Sequence[bytes], *, client: str = "10.0.0.9", sport: int = 40_000, back: bytes = b"") -> list[bytes]:
    """The packets of one connection: its start, then each of `sent`, then the answer."""
    out, at = [tcp(client, sport, server, port, b"", 100, 2)], 101
    for piece in sent:
        out.append(tcp(client, sport, server, port, piece, at))
        at += len(piece)
    return out + ([tcp(server, port, client, sport, back, 500)] if back else [])


def pcap(frames: Iterable[bytes], *, link: int = 101, big: bool = False) -> bytes:
    order = ">" if big else "<"
    out = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    return out + b"".join(struct.pack(order + "IIII", 0, 0, len(f), len(f)) + f for f in frames)


def pcapng(frames: Iterable[bytes], *, link: int = 101) -> bytes:
    def block(kind: int, body: bytes) -> bytes:
        body += b"\0" * (-len(body) % 4)
        size = struct.pack("<I", len(body) + 12)
        return struct.pack("<I", kind) + size + body + size
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", link, 0, 0))
    return out + b"".join(block(6, struct.pack("<IIIII", 0, 0, 0, len(f), len(f)) + f) for f in frames)


def ethernet(packet: bytes, *, vlan: bool = False) -> bytes:
    return bytes(12) + (b"\x81\0\0\5" if vlan else b"") + b"\x08\0" + packet


__all__ = ["boot_image", "connection", "cpio", "elf", "ethernet", "mach", "pcap", "pcapng", "squashfs", "tcp", "udp", "windows"]
