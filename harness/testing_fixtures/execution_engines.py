"""A tiny evaluator and a tiny object reader for tests of the execution proof.

They know the forms of validators/execution_proof_table.py and the arithmetic forms of ssti, and
nothing else: no engine runs here and no object is ever built. "Loading" is a plain GET of an address
on 127.0.0.1; "looking up" is one DNS query sent straight to the recorder of the test's own listener.
"""
from __future__ import annotations

import base64
import binascii
import re
import socket
import struct
import urllib.request
from collections.abc import Callable

_URL = r"(http://127\.0\.0\.1:\d+/[\w-]+)"
# engine -> (its arithmetic form, its loading form, its inert form)
ENGINES = {
    "smarty": (r"\{(\d+)\*(\d+)\}", rf"\{{fetch file='{_URL}'\}}", rf"\{{'{_URL}'\|default:''\}}"),
    "blade": (r"\{\{(\d+)\*(\d+)\}\}", rf"\{{\{{ Http::get\('{_URL}'\) \}}\}}", rf"\{{\{{ urldecode\('{_URL}'\) \}}\}}"),
    "erb": (r"<%= (\d+)\*(\d+) %>", rf"<%= Net::HTTP\.get\(URI\('{_URL}'\)\) %>", rf"<%= Kernel\.String\(URI\('{_URL}'\)\) %>"),
    "haml": (r"#\{(\d+)\*(\d+)\}", rf"#\{{Net::HTTP\.get\(URI\('{_URL}'\)\)\}}", rf"#\{{Kernel\.String\(URI\('{_URL}'\)\)\}}"),
}


def fetch(url: str) -> str:
    """One GET of a loopback address; "" when nobody answers."""
    if not re.fullmatch(_URL, url):
        return ""
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=2) as answer:  # noqa: S310
            return str(answer.read(200), "latin-1")
    except OSError:
        return ""


def render(engine: str, text: str, *, loads: bool = True) -> str:
    """`text` as `engine` would write it. `loads=False`: the engine has no loading function."""
    product, loading, inert = ENGINES[engine]
    text = re.sub(product, lambda m: str(int(m[1]) * int(m[2])), text)
    if loads:
        text = re.sub(loading, lambda m: fetch(m[1]), text)
    return re.sub(inert, lambda m: m[1], text)


def look_up(name: str, port: int) -> str:
    """One DNS query for `name` to 127.0.0.1:`port`, as a resolver would pass it on; the address it gives, "" for none."""
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(b"\x12\x34" + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1", ("127.0.0.1", port))
        try:
            answer = sock.recv(512)
        except OSError:
            return ""
    return socket.inet_ntoa(answer[-4:]) if answer[6:8] == b"\0\1" else ""


def decoded(value: str) -> bytes:
    try:
        return base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4), validate=True)
    except (binascii.Error, ValueError):
        return b""


def object_host(raw: bytes) -> tuple[str, int] | None:
    """(host, stored hash code) of the one object the table knows, read field by field from its bytes;
    None for any other bytes."""
    mark = raw.find(b"\x70\xff\xff\xff\xff\xff\xff\xff\xff\x74")
    if mark < 0:
        mark = raw.find(b"\x70\x00\x00\x00\x01\xff\xff\xff\xff\x74")
    if not raw.startswith(b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap") or b"java.net.URL" not in raw or mark < 0:
        return None
    stored = struct.unpack(">i", raw[mark + 1:mark + 5])[0]
    size = struct.unpack(">H", raw[mark + 10:mark + 12])[0]
    return raw[mark + 12:mark + 12 + size].decode("ascii"), stored


def read_object(value: str, lookup: Callable[[str], None]) -> bool:
    """What reading the object would do: look the host up when its hash code is not computed yet.
    True when the bytes are the object the table knows."""
    found = object_host(decoded(value))
    if found is None:
        return False
    if found[1] == -1:
        lookup(found[0])
    return True
