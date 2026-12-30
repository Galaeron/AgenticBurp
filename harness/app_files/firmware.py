"""Images of devices: SquashFS and U-Boot images, containers inside other bytes, and what a device's own files give away.

Accounts are named with the form of their password hash and never tried against words. A start script that opens telnet is shown by
the file where nothing around the line decides whether it runs, else it is a lead.
"""
from __future__ import annotations

import re
import struct
import zlib
from collections.abc import Iterator

from .box import BROKEN, Box, Cut, Entry
from .report import LEAD, LOOKS_LIKE, SHOWN, Note, Part, Report, Secret

_PACKING = {1: "zlib", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
_NONE = 0xFFFFFFFF


class _Squash:
    """SquashFS 4, little end first. Every place in it is looked up in the image, and nothing is trusted to end."""

    def __init__(self, data: bytes, box: Box) -> None:
        self.data, self.box = data, box
        head = struct.unpack_from("<4sIIIIHHHHHHQQQQQQQQ", data)
        self.block, self.fragments, packing, major = head[3], head[4], head[5], head[9]
        self.root, self.used = head[11], head[12]
        self.inodes, self.folders, self.pieces = head[15], head[16], head[17]
        if major != 4:
            raise Cut(f"SquashFS of version {major}, which is not read here")
        if not 4096 <= self.block <= 1 << 20:
            raise ValueError("the size of a block is wrong")
        self.packing = _PACKING.get(packing, f"method {packing}")
        self.metas: dict[int, tuple[bytes, int]] = {}
        self.last_piece: tuple[int, bytes] = (-1, b"")

    def _unpack(self, raw: bytes) -> bytes:
        out, _, why = self.box.unpack(raw, self.packing)
        if why:
            raise ValueError(why)
        return out

    def _meta(self, at: int) -> tuple[bytes, int]:
        """One packed block of tables at `at`, and where the next one starts."""
        if at not in self.metas:
            size = struct.unpack_from("<H", self.data, at)[0]
            raw = self.data[at + 2:at + 2 + (size & 0x7FFF)]
            if len(self.metas) > 20_000:
                self.metas.clear()
            self.metas[at] = (raw if size & 0x8000 else self._unpack(raw), at + 2 + (size & 0x7FFF))
        return self.metas[at]

    def _table(self, at: int, offset: int, size: int) -> bytes:
        out = b""
        while len(out) < offset + size:
            piece, at = self._meta(at)
            if not piece:
                raise ValueError("a table ends too early")
            out += piece
            if len(out) > 1 << 24:
                raise ValueError("a table is too long")
        return out[offset:offset + size]

    def files(self) -> Iterator[Entry]:
        waiting, seen = [("", self.root)], {self.root}
        while waiting:
            path, ref = waiting.pop()
            try:
                rows = list(self._folder(ref))
            except (Cut, *BROKEN) as exc:
                yield Entry(path.rstrip("/"), None, f"a folder could not be read ({type(exc).__name__}: {str(exc)[:80]})")
                continue
            for name, kind, child in rows:
                self.box.entry()
                full = path + name
                if kind == 1:
                    if child not in seen and full.count("/") < 60:
                        seen.add(child)
                        waiting.append((full + "/", child))
                elif kind in (2, 3):
                    try:
                        yield self._file(full, child)
                    except (Cut, *BROKEN) as exc:
                        yield Entry(full, None, f"not unpacked ({type(exc).__name__}: {str(exc)[:80]})")

    def _inode(self, ref: int, size: int) -> tuple[int, bytes]:
        raw = self._table(self.inodes + (ref >> 16), ref & 0xFFFF, 2)
        return struct.unpack("<H", raw)[0], self._table(self.inodes + (ref >> 16), ref & 0xFFFF, size)

    def _folder(self, ref: int) -> Iterator[tuple[str, int, int]]:
        kind, raw = self._inode(ref, 32)
        if kind == 1:
            start, _, size, offset = struct.unpack_from("<IIHH", raw, 16)
        elif kind == 8:
            _, size, start, _, _, offset = struct.unpack_from("<IIIIHH", self._inode(ref, 40)[1], 16)
        else:
            raise ValueError("no folder")
        rows = self._table(self.folders + start, offset, size - 3) if size > 3 else b""
        at = 0
        while at + 12 <= len(rows):
            count, block, _ = struct.unpack_from("<III", rows, at)
            at += 12
            for _ in range(min(count + 1, 256)):
                place, _, sort, length = struct.unpack_from("<HhHH", rows, at)
                yield rows[at + 8:at + 9 + length].decode("utf-8", "replace").replace("/", "?"), sort, block << 16 | place
                at += 9 + length

    def _file(self, path: str, ref: int) -> Entry:
        kind = self._inode(ref, 2)[0]
        if kind in (3, 10):
            size = struct.unpack_from("<I", self._inode(ref, 24)[1], 20)[0]
            return Entry(path, None, "", 0, self._inode(ref, 24 + min(size, 1000))[1][24:].decode("utf-8", "replace"))
        if kind == 2:
            start, piece, offset, size = struct.unpack_from("<IIII", self._inode(ref, 32)[1], 16)
            head = 32
        elif kind == 9:
            start, size, _, _, piece, offset, _ = struct.unpack_from("<QQQIIII", self._inode(ref, 56)[1], 16)
            head = 56
        else:
            return Entry(path, None)
        if size > max(self.box.room, 0):
            raise Cut("larger than what may still be unpacked")
        count = size // self.block if piece != _NONE else (size + self.block - 1) // self.block
        sizes = struct.unpack(f"<{count}I", self._inode(ref, head + 4 * count)[1][head:]) if count else ()
        out: list[bytes] = []
        for packed in sizes:
            length = packed & 0xFFFFFF
            raw = self.data[start:start + length]
            if len(raw) < length:
                return Entry(path, b"".join(out), "cut off before its end")
            if not packed:
                self.box.take(self.block)
                out.append(bytes(self.block))
            elif packed & 1 << 24:
                self.box.take(length)
                out.append(raw)
            else:
                out.append(self._unpack(raw))
            start += length
        if piece != _NONE:
            out.append(self._piece(piece)[offset:offset + size % self.block])
        return Entry(path, b"".join(out)[:size])

    def _piece(self, number: int) -> bytes:
        """The block that holds the ends of several files."""
        if self.last_piece[0] != number:
            if number >= self.fragments:
                raise ValueError("no such piece")
            table = struct.unpack_from("<Q", self.data, self.pieces + number // 512 * 8)[0]
            start, packed = struct.unpack("<QI", self._table(table, number % 512 * 16, 12))
            raw = self.data[start:start + (packed & 0xFFFFFF)]
            self.last_piece = (number, raw if packed & 1 << 24 else self._unpack(raw))
        return self.last_piece[1]


def squash_entries(data: bytes, box: Box) -> Iterator[Entry]:
    yield from _Squash(data, box).files()


_BOOT_PACKING = {0: "", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}


def is_boot_image(data: bytes, at: int = 0) -> bool:
    head = data[at:at + 64]
    return len(head) == 64 and head[:4] == b"\x27\x05\x19\x56" and zlib.crc32(head[:4] + bytes(4) + head[8:]) == struct.unpack_from(">I", head, 4)[0]


def boot_entries(data: bytes, box: Box) -> Iterator[Entry]:
    """A U-Boot image: a head of 64 bytes and one content."""
    box.entry()
    size = struct.unpack_from(">I", data, 12)[0]
    name = data[32:64].split(b"\0")[0].decode("latin-1") or "image"
    content, kind = data[64:64 + size], _BOOT_PACKING.get(data[31], f"method {data[31]}")
    why = "" if len(content) == size else "cut off before its end"
    if kind:
        content, _, trouble = box.unpack(content, kind)
        why = why or trouble
    else:
        box.take(len(content))
    yield Entry(name, content, why)


# -- containers inside other bytes

_INSIDE = re.compile(rb"hsqs|\x27\x05\x19\x56|\x1f\x8b\x08[\x00-\x1f]|\xfd7zXZ\0|07070[12][0-9a-fA-F]{8}|PK\x03\x04"
                     rb"|\x5d\x00\x00[\x00-\xff][\x00-\x08](?:\xff{8}|[\x00-\xff]{4}\x00{4})")
_NAMED = ((0, b"UBI#", "UBI"), (0, b"sqsh", "SquashFS, big end first"), (0, b"\x45\x3d\xcd\x28", "CramFS"), (0, b"-rom1fs-", "RomFS"),
          (1080, b"\x53\xef", "ext2 to ext4"), (1024, b"\xe2\xe1\xf5\xe0", "EROFS"), (0, b"\x85\x19", "JFFS2"), (32769, b"CD001", "ISO 9660"), (0, b"\xd0\x0d\xfe\xed", "a device tree"))
MOST_TRIES = 5_000


def named_only(data: bytes) -> str:
    """The name of a file system that is known and not read."""
    return next((name for at, sign, name in _NAMED if data[at:at + len(sign)] == sign), "")


def parts_inside(data: bytes, box: Box) -> Iterator[tuple[int, str, bytes]]:
    """(place, kind, content) of the containers that stand somewhere in the bytes of an image."""
    at = tries = 0
    while (m := _INSIDE.search(data, at)) and tries < MOST_TRIES:
        tries += 1
        box.tick()
        start, sign = m.start(), m[0]
        at = start + 1
        if sign == b"hsqs":
            if len(data) >= start + 96 and struct.unpack_from("<H", data, start + 28)[0] == 4:
                used = struct.unpack_from("<Q", data, start + 40)[0]
                yield start, "squashfs", data[start:start + used]
                at = start + max(min(used, len(data)), 96)
        elif sign[:1] == b"\x27":
            if is_boot_image(data, start):
                size = 64 + struct.unpack_from(">I", data, start + 12)[0]
                yield start, "boot", data[start:start + size]
                at = start + size
        elif sign[:2] in (b"07", b"PK"):
            last = b"TRAILER!!!" if sign[:2] == b"07" else b"PK\x05\x06"
            end = data.find(last, start)
            if end > 0:
                yield start, "cpio" if sign[:2] == b"07" else "zip", data[start:end + 22]
                at = end + 22
            else:
                at = start + len(data)      # none of this kind ends, and each entry begins with the sign
        else:
            kind = {b"\x1f": "gzip", b"\xfd": "xz", b"\x5d": "lzma"}[sign[:1]]
            try:
                content, used, why = box.unpack(memoryview(data)[start:], kind)
            except Cut:
                continue
            if len(content) >= 512 and (not why or len(content) > 100_000):
                yield start, kind, content
                at = start + max(used, 1)


# -- what the files of a device say

_HASHES = ((r"\$1\$", "MD5-crypt", "high"), (r"\$2[abxy]?\$", "bcrypt", "medium"), (r"\$5\$", "SHA-256-crypt", "medium"), (r"\$6\$", "SHA-512-crypt", "medium"),
           (r"\$y\$|\$7\$", "yescrypt or scrypt", "medium"), (r"_[./0-9A-Za-z]{19}$", "BSDi crypt", "high"), (r"[./0-9A-Za-z]{13}$", "DES crypt", "high"))
# What crypt gives for no password at all, with an empty salt: a constant that everybody knows.
_NO_PASSWORD = {"$1$$qRPK7m23GJusamGpoGLby/"}
_ACCOUNT = re.compile(r"(?m)^([A-Za-z_][\w.\-]{0,31}):([^:\s]{0,200}):(\d*):([^\n]{0,200})$")
_TELNET = re.compile(r"(?m)^(?![ \t]*#)([^\n#]{0,120}?\b(?:telnetd|utelnetd)\b[^\n]{0,200})$")
_NESTED = re.compile(r"(?m)^[ \t]*(?:(if|case|while|until|for)\b|(fi|esac|done)\b)|;[ \t]*(fi|esac|done)\b")
_SETS_PASSWORD = re.compile(r"""echo\s+(?:-e\s+)?["']?([\w\-]{1,32}):([^\s"'$|]{1,100})["']?\s*\|\s*(?:/usr/sbin/)?chpasswd""")
_START = re.compile(r"(?:^|/)etc/(?:init\.d/|rc|inittab$|inetd\.conf$|xinetd\.d/|init\.sh|rcS|preinit|profile$)|(?:^|/)(?:rcS|init)$")
_VERSIONS: tuple[tuple[str, re.Pattern[bytes]], ...] = tuple((name, re.compile(rx)) for name, rx in (
    ("busybox", rb"BusyBox v(\d[\w.\-]{1,20})"), ("dropbear", rb"SSH-2\.0-dropbear_(\d[\w.]{1,20})"), ("openssl", rb"OpenSSL (\d\.\d\.\d{1,2}[a-z]{0,2}) \d{1,2} \w{3} \d{4}"),
    ("dnsmasq", rb"dnsmasq-(\d\.\d[\w.]{0,12})"), ("lighttpd", rb"lighttpd/(\d[\d.]{1,12})"), ("nginx", rb"nginx/(\d[\d.]{1,12})"), ("boa", rb"Boa/(\d[\w.]{1,12})"),
    ("mini_httpd", rb"mini_httpd/(\d[\w.]{1,12})"), ("uhttpd", rb"uHTTPd/(\d[\w.]{1,12})"), ("linux", rb"Linux version (\d+\.\d+\.\d+)[\w.\-+]{0,60} \("),
    ("u-boot", rb"U-Boot (\d[\w.\-]{1,20}) \("), ("curl", rb"libcurl/(\d[\d.]{1,12})"), ("electron", rb"Electron/(\d+\.\d+\.\d+)\b"),
    ("wpa_supplicant", rb"wpa_supplicant v(\d[\w.\-]{1,20})"), ("hostapd", rb"hostapd v(\d[\w.\-]{1,20})"), ("openssh", rb"OpenSSH_(\d+\.\d+(?:p\d)?)\b"),
    ("samba", rb"Samba (\d+\.\d+\.\d+)\b"), ("miniupnpd", rb"MiniUPnPd/(\d[\d.]{1,12})")))


def versions(path: str, data: bytes, report: Report) -> None:
    """Known parts by the text a program carries. A licence or a manual with the same words is a text, and is not asked."""
    for name, rx in _VERSIONS:
        found = {m[1].decode("latin-1").rstrip(".-") for _, m in zip(range(50), rx.finditer(data))}
        for version in sorted(found)[:3]:
            report.part(Part(name, version, "npm" if name == "electron" else "other", path))


def device_text(path: str, text: str, report: Report) -> None:
    name = path.rpartition("/")[2]
    if re.fullmatch(r"(?:passwd|shadow)(?:[-.](?:bak|old|orig|default|sample))?-?", name):
        _accounts(path, text, name.startswith("shadow"), report)
    if name == "authorized_keys" and (count := len(re.findall(r"(?m)^(?:ssh-|ecdsa-|sk-)", text))):
        report.note(Note("auth", "CWE-798", "high", SHOWN, "A key that may log in is built into the image", path, "", f"{count} public keys"))
    for m in _SETS_PASSWORD.finditer(text[:2_000_000]):
        report.secret(Secret(f"Password a script sets for {m[1]}", f"({len(m[2])} chars)", path, f"line {text.count(chr(10), 0, m.start()) + 1}", "high", SHOWN), m[2])
    if _START.search(path) or text.startswith("#!") and "sh" in text[:40]:
        _start_script(path, text[:2_000_000], report)


def _accounts(path: str, text: str, shadow: bool, report: Report) -> None:
    for number, m in enumerate(_ACCOUNT.finditer(text[:1_000_000])):
        if number >= 500:
            return
        user, value, uid = m[1], m[2], m[3]
        place = f"line {text.count(chr(10), 0, m.start()) + 1}"
        root = user == "root" or not shadow and uid == "0"
        if value in _NO_PASSWORD or not value:
            shell = m[4].rpartition(":")[2]
            if not shadow and re.search(r"nologin|false", shell):
                continue
            report.note(Note("auth", "CWE-258", "high" if root else "medium", SHOWN, f"The account {user} has no password", path, place))
            continue
        kind = next(((k, s) for rx, k, s in _HASHES if re.match(rx, value)), None)
        if value[0] in "!*" or len(value) < 13 or kind is None:
            continue
        example = name_is_sample(path)
        report.secret(Secret(f"Password hash of the account {user}, {kind[0]}", f"({len(value)} chars)", path, place, "info" if example else kind[1],
                             LOOKS_LIKE if example else SHOWN, "a sample file" if example else "the same on every device with this image; it was not tried"), value)


def name_is_sample(path: str) -> bool:
    return bool(re.search(r"(?i)(?:\.sample|\.example)$|(?:^|/)(?:examples?|samples?|docs?|tests?)/", path))


def _start_script(path: str, text: str, report: Report) -> None:
    for number, m in enumerate(_TELNET.finditer(text)):
        if number >= 20:
            return
        line = m[1].strip()
        command = re.split(r"&&|\|\||[;)]|\b(?:then|do|else)\b", line.partition("telnetd")[0])[-1].strip()
        if re.match(r"(?:echo|printf|killall|kill|which|command|test|\[|pidof|pkill|rm|chmod|\w+=)", command):
            continue
        depth = 0
        for step in _NESTED.finditer(text, 0, m.start()):
            depth += 1 if step[1] else -1
        sure = depth <= 0 and not re.search(r"\bif\b|&&|\|\||\[", line.partition("telnetd")[0])
        bare = re.search(r"-l\s*(?:/bin/)?(?:sh|ash|bash)\b", line)
        report.note(Note("auth", "CWE-306" if bare else "CWE-319", "critical" if bare and sure else "high" if sure else "medium", SHOWN if sure else LEAD,
                         "A start script opens telnet" + (" with a shell and no login" if bare else ""), path, f"line {text.count(chr(10), 0, m.start()) + 1}",
                         "" if sure else "Something in the script decides whether it does."))


__all__ = ["boot_entries", "device_text", "is_boot_image", "named_only", "parts_inside", "squash_entries", "versions"]
