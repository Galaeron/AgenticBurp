"""The files of validators.upload_depth: small, with a random marker, and harmless.

The most any of them does is to print the product of two random numbers. None runs a command, opens a file or a
connection, or stays useful to anybody. The SVG asks for one picture at our own listener; the archives hold text
files of a few bytes; the settings files give one made-up extension the type plain text.
"""
from __future__ import annotations

import io
import secrets
import struct
import tarfile
import zipfile
from dataclasses import dataclass, field

from .value_probe import word

__all__ = ["LANGUAGES", "Computed", "archive", "gif_page", "photo", "same_place", "settings_text", "svg", "svg_twins"]

# language -> (extension, the product of two numbers in its own form)
LANGUAGES = {
    "php": (".php", "<?php echo {a}*{b}; ?>"),
    "jsp": (".jsp", "<%= {a}L*{b} %>"),
    "aspx": (".aspx", '<%@ Page Language="C#" %><%= {a}L*{b} %>'),
    "asp": (".asp", "<%= {a}*{b} %>"),
}


@dataclass
class Computed:
    """Two words with a product between them; `text` holds the two factors only."""
    first: str = field(default_factory=word)
    last: str = field(default_factory=word)
    a: int = field(default_factory=lambda: 10_007 + secrets.randbelow(80_000))
    b: int = field(default_factory=lambda: 10_007 + secrets.randbelow(80_000))

    @property
    def result(self) -> str:
        return f"{self.first}{self.a * self.b}{self.last}"

    def code(self, language: str) -> str:
        return LANGUAGES[language][1].format(a=self.a, b=self.b)

    def text(self, language: str) -> str:
        return f"{self.first}{self.code(language)}{self.last}"

    def plain(self) -> str:
        return f"{self.first}{self.a}*{self.b}{self.last}"

    def script(self) -> str:
        return f'<script>console.log("{self.first}"+({self.a}*{self.b})+"{self.last}")</script>'


def settings_text(server: str, extension: str, value: str) -> tuple[str, str]:
    """(file name, text): one made-up extension becomes plain text, with a random parameter that shows it."""
    kind = f"text/plain;probe={value}"
    if server == "iis":
        return "web.config", ("<configuration><system.webServer><staticContent>"
                              f'<mimeMap fileExtension="{extension}" mimeType="{kind}" />'
                              "</staticContent></system.webServer></configuration>\n")
    return ".htaccess", f'AddType "{kind}" {extension}\n'


def archive(kind: str, entries: dict[str, bytes], link: tuple[str, str] | None = None) -> bytes:
    """A ZIP or TAR in memory. An entry's name is relative; at most one `../` in front, for one level up.
    `link`: (name, the entry of the same archive it points at), in a TAR only."""
    for name in [*entries, *(link or ())]:
        bare = name.removeprefix("../")
        if not bare or "/" in bare or "\\" in bare or ":" in bare or ".." in bare:
            raise ValueError(f"no name for an entry: {name!r}")
    if link and link[1] not in entries:
        raise ValueError("a link may only point at a file of the same archive")
    out = io.BytesIO()
    if kind == "zip":
        with zipfile.ZipFile(out, "w") as z:
            for name, data in entries.items():
                z.writestr(name, data)
        return out.getvalue()
    with tarfile.open(fileobj=out, mode="w:gz" if kind == "tgz" else "w", format=tarfile.USTAR_FORMAT) as t:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            t.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo(link[0])
            info.type, info.linkname = tarfile.SYMTYPE, link[1]
            t.addfile(info)
    return out.getvalue()


_GIF = bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")


def gif_page(page: str) -> bytes:
    """A valid 1x1 GIF whose comment is `page`."""
    data = page.encode()
    blocks = b"".join(bytes([len(part)]) + part for part in (data[i:i + 255] for i in range(0, len(data), 255)))
    return _GIF[:19] + b"\x21\xfe" + blocks + b"\x00" + _GIF[19:]


def svg(inner: str) -> bytes:
    return ('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="16" height="16">'
            f'{inner}</svg>\n').encode()


def _picture(url: str) -> str:
    return f'<image width="16" height="16" xlink:href="{url}"/>'


def svg_twins(url: str, side: str) -> bytes:
    """`attack`: a picture at our address. `words`: the address as text. `signs`: the same picture in a comment."""
    return svg({"attack": _picture(url), "words": f"<text>image width 16 height 16 href {url}</text>",
                "signs": f"<!-- {_picture(url)} -->"}[side])


# An 8x8 grey picture (baseline JPEG).
_JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffdb004300100b0c0e0c0a100e0d0e1211101318281a181616183123251d"
                       "283a333d3c3933383740485c4e404457453738506d51575f626768673e4d71797064785c656763ffc0000b08000800080101"
                       "1100ffc40014000100000000000000000000000000000000ffc40014100100000000000000000000000000000000ffda0008"
                       "010100003f003fffd9")


def _rationals(order: str, numbers: list[int]) -> bytes:
    return b"".join(struct.pack(order + "II", n, 1000) for n in numbers)


def _place() -> list[int]:
    """A made-up place: degrees, minutes and seconds, each in thousandths."""
    return [1000 * (1 + secrets.randbelow(80)), 1000 * secrets.randbelow(60), 10_000 + secrets.randbelow(49_000)]


def photo(with_place: bool = True) -> tuple[bytes, list[int]]:
    """(a JPEG, its made-up latitude and longitude). Without a place: the same picture with another harmless tag."""
    numbers = _place() + _place()

    def ifd(entries: list[tuple[int, int, int, bytes]]) -> bytes:
        return struct.pack("<H", len(entries)) + b"".join(
            struct.pack("<HHI", tag, kind, count) + value for tag, kind, count, value in entries) + b"\0\0\0\0"
    if with_place:
        # IFD0 at 8 (one entry, 18 bytes), the GPS block at 26 (four entries, 54 bytes), its numbers at 80.
        gps = ifd([(1, 2, 2, b"N\0\0\0"), (2, 5, 3, struct.pack("<I", 80)),
                   (3, 2, 2, b"E\0\0\0"), (4, 5, 3, struct.pack("<I", 104))])
        body = ifd([(0x8825, 4, 1, struct.pack("<I", 26))]) + gps + _rationals("<", numbers)
    else:
        body = ifd([(0x0112, 3, 1, struct.pack("<HH", 1, 0))])
    exif = b"Exif\0\0II*\0\x08\0\0\0" + body
    return _JPEG[:2] + b"\xff\xe1" + struct.pack(">H", len(exif) + 2) + exif + _JPEG[2:], numbers


def same_place(data: bytes, numbers: list[int]) -> bool:
    """Whether both coordinates still stand in the picture, in either byte order."""
    return any(_rationals(order, numbers[:3]) in data and _rationals(order, numbers[3:]) in data for order in "<>")
