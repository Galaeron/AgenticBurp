"""Clean-twin pages: encrypted values an application reads back (validators.padding_oracle, validators.weak_cipher)."""
from __future__ import annotations

import hmac
import secrets
from hashlib import sha256
from typing import Any

from .clean_twin_core import Capture, Reply, Request, Twin, page

_KEY = b"the twin's key 1"
_G, _LEG = "ciphers", "padding_oracle"


def _cbc(iv: bytes) -> Any:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return Cipher(algorithms.AES(_KEY), modes.CBC(iv))


def seal(text: bytes, *, signed: bool = False) -> str:
    """`text` in AES-CBC behind its IV, in hexadecimal; one value for a text, as a capture has it (a fixed IV for each)."""
    iv, pad = sha256(b"iv" + text).digest()[:16], 16 - len(text) % 16
    worker = _cbc(iv).encryptor()
    raw: bytes = iv + worker.update(text + bytes([pad]) * pad) + worker.finalize()
    return (raw + (hmac.new(_KEY, raw, sha256).digest() if signed else b"")).hex()


def unseal(value: str) -> tuple[bool, bytes]:
    """(whether the padding was right, the text)."""
    raw = bytes.fromhex(value)
    worker = _cbc(raw[:16]).decryptor()
    text = worker.update(raw[16:]) + worker.finalize()
    pad = text[-1] if text else 0
    right = 1 <= pad <= 16 and text.endswith(bytes([pad]) * pad)
    return right, text[:-pad] if right else b""


def judged(value: str, *, tells: bool = False, signed: bool = False) -> tuple[int, str]:
    """The answer to an encrypted value: `tells` a wrong padding from a wrong text."""
    try:
        if signed:
            raw = bytes.fromhex(value)
            if not hmac.compare_digest(hmac.new(_KEY, raw[:-32], sha256).digest(), raw[-32:]):
                return 400, "This link is not valid"
            value = raw[:-32].hex()
        right, text = unseal(value)
    except ValueError:
        return 400, "This link is not valid"
    if text.startswith(b"order="):
        return 200, "Your order leaves the depot tomorrow"
    return (500, "The link could not be read") if tells and not right else (400, "This link is not valid")


@page("link", legs=_LEG, proves=_LEG, group=_G, captures=lambda vulnerable: (Capture("/link?t=" + seal(b"order=17")),),
      looks="reads an encrypted value and refuses every changed one in the same words")
def link(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    status, text = judged(req.query.get("t", ""), tells=vulnerable)
    return Reply(f"<html><body><p>{text}</p></body></html>", status=status)


@page("signed-link", legs=_LEG, proves="", group=_G, captures=lambda vulnerable: (Capture("/signed-link?t=" + seal(b"order=17", signed=True)),),
      looks="checks a signature before it decrypts, so that every change is refused alike")
def signed_link(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    status, text = judged(req.query.get("t", ""), tells=True, signed=True)
    return Reply(f"<html><body><p>{text}</p></body></html>", status=status)


def wrapped(text: str, *, weak: bool) -> str:
    """`text` encrypted, behind a new IV each time; `weak`: each block for itself."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    raw, iv = text.encode(), secrets.token_bytes(16)
    pad = 16 - len(raw) % 16
    worker = (Cipher(algorithms.AES(_KEY), modes.ECB()) if weak else _cbc(iv)).encryptor()
    return ((b"" if weak else iv) + worker.update(raw + bytes([pad]) * pad) + worker.finalize()).hex()


@page("wrapped-name", legs="weak_cipher", proves="weak_cipher", group=_G, captures=lambda vulnerable: (Capture("/wrapped-name?name=kim"),),
      looks="gives an encrypted value with our text in it, another one each time")
def wrapped_name(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return Reply(f"<html><body><a href='/next?v={wrapped(req.query.get('name', ''), weak=vulnerable)}'>next</a></body></html>")
