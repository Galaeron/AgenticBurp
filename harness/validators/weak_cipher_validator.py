"""Values an application makes with weak cryptography (CWE-327). validators.weak_cipher, off by default, reads only.

An input of ours goes into an encrypted value the page gives back (a cookie, a link, a field):
  ECB          one character repeated gives three equal blocks in a row; a random text of the same length gives none.
  constant IV  a text of which one character in the middle is changed gives a value with the same start, then other blocks
               from there on; another text gives another start.
An encoding (base64, a repeated key, compression) keeps the start as well, but one changed character changes a byte or two there and
not a whole block, and a repeated character gives few different bytes: `runs` and `same_start` ask for both.

A captured value that is a plain hash of another field of the same request: anybody can compute it. It counts only where the
application checks it: a random hash in its place is refused.

Nothing is decrypted and nobody else's value is computed. Tokens that are short or counted are judged by reset_token and computable_ids.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import secrets
import string
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from harness.models import Finding, HttpExchange
from . import effects as fx
from .injection_targets import current_value
from .padding_oracle_validator import cipher_of, sign
from .random_order import READ_REPEATS, follows
from .value_probe import CONFIRMED, NEGATIVE, Case, Probe, ValueProbeValidator

MOST_ASKED = 6
LENGTH = 96             # of the texts we send
_KEPT = 48              # characters before the one that is changed
_LEAST = 48             # bytes of a value that holds our text
_VALUE = re.compile(r"[A-Za-z0-9+/_-]{64,}={0,2}")
_LETTERS = string.ascii_lowercase + string.digits
_HASHES = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")
_WRITTEN: tuple[Callable[[bytes], str], ...] = (
    bytes.hex, lambda raw: raw.hex().upper(), lambda raw: base64.b64encode(raw).decode(),
    lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("="))


def text_of(length: int = LENGTH) -> str:
    return "".join(secrets.choice(_LETTERS) for _ in range(length))


def values_in(out: Any) -> list[bytes]:
    """The values of an answer that decode to blocks and are no text."""
    said = " ".join([str(v) for v in (out.headers or {}).values()] + [out.body or ""])
    found = (cipher_of(v) for v in dict.fromkeys(_VALUE.findall(unquote(said) if "%" in said else said)))
    return [c.raw for c in found if c is not None and len(c.raw) >= _LEAST]


def runs(raw: bytes) -> int:
    """The size of the blocks of which three in a row are equal and look like cipher text; 0 when there are none."""
    for size, different in ((16, 10), (8, 6)):
        blocks = [raw[i:i + size] for i in range(0, len(raw), size)]
        if any(a == b == c and len(set(a)) >= different for a, b, c in zip(blocks, blocks[1:], blocks[2:])):
            return size
    return 0


def same_start(one: list[bytes], two: list[bytes]) -> int:
    """How many groups of 8 bytes two values of the same length share before a group that differs as a whole, at most."""
    most = 0
    for a in one:
        for b in two:
            if len(a) != len(b) or a == b:
                continue
            at = next(i for i in range(0, len(a), 8) if a[i:i + 8] != b[i:i + 8])
            if sum(x != y for x, y in zip(a[at:at + 8], b[at:at + 8])) >= 7:
                most = max(most, at // 8)
    return most


def hash_of(value: str, fields: list[tuple[str, str]]) -> tuple[str, str, Callable[[bytes], str], int] | None:
    """(the hash, the field, how it is written, its bytes) when `value` is a plain hash of one of `fields`."""
    for name, text in fields:
        for form in dict.fromkeys((text, text.lower())):
            for algorithm in _HASHES:
                raw = hashlib.new(algorithm, form.encode(), usedforsecurity=False).digest()
                for write in _WRITTEN:
                    if form and write(raw) == value:
                        return algorithm, name, write, len(raw)
    return None


class WeakCipherValidator(ValueProbeValidator):
    name = "weak_cipher"
    mechanism_class = "weak_cipher"
    finding_classes = {"weak_cipher", "weak cipher", "ecb mode", "constant iv", "weak encryption of a value"}
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})
    TITLE = "The application protects a value with weak cryptography"
    SEVERITY = "medium"

    def __init__(self, *, max_requests_per_input: int = MOST_ASKED, seconds_between_requests: float = 0.2, **kw: Any) -> None:
        super().__init__(**kw)
        self.max_requests = max(1, min(int(max_requests_per_input), MOST_ASKED))
        self.pause = max(0.0, float(seconds_between_requests))

    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        return super().candidates(exchange, finding) if (exchange.method or "GET").upper() == "GET" else []

    async def examine(self, probe: Probe) -> Case:
        captured, parts = current_value(probe.exchange, probe.loc, probe.param), urlsplit(probe.exchange.url)
        fields = [(f"the parameter {k!r}", v) for k, v in parse_qsl(parts.query) if k != probe.param]
        fields += [("a part of the path", p) for p in parts.path.split("/") if p]
        if known := hash_of(captured, fields):
            return await self._hash(probe, captured, *known)
        first = values_in(await probe.ask(secrets.choice(_LETTERS) * LENGTH))
        if not first:
            return Case(NEGATIVE, "no answer held an encrypted value with our text in it")
        if any(map(runs, first)):
            return await self._ecb(probe, max(map(runs, first)))
        return await self._start(probe)

    async def _agree(self, probe: Probe, attack: Callable[[], str], fits: Callable[[Any], bool],
                     control: Callable[[], str], fits_not: Callable[[Any], bool]) -> tuple[bool, list[Any], list[Any]]:
        """Whether each side's answers are its own, 8 and 8 in a secret random order, and the answers."""
        sides: tuple[list[Any], list[Any]] = ([], [])

        def side(at: int, value: Callable[[], str], right: Callable[[Any], bool]) -> Callable[[], Awaitable[bool | None]]:
            async def one() -> bool:
                await asyncio.sleep(self.pause)
                sides[at].append(await probe._again(value()))
                return right(sides[at][-1])
            return one
        held = await follows(side(0, attack, fits), side(1, control, fits_not), READ_REPEATS) is True
        return held, *sides

    async def _ecb(self, probe: Probe, size: int) -> Case:
        held, hits, others = await self._agree(
            probe, lambda: secrets.choice(_LETTERS) * LENGTH, lambda out: any(map(runs, values_in(out))),
            text_of, lambda out: bool(values_in(out)) and not any(map(runs, values_in(out))))
        if not held:
            return Case(NEGATIVE, "equal blocks were there once, but not every time, or with a random text too", unsteady=True)
        return Case(CONFIRMED, "it encrypts equal blocks to equal blocks (ECB, or a key that repeats)",
                    f"One character repeated {LENGTH} times gave a value with three equal blocks of {size} bytes in a row, {READ_REPEATS} of "
                    f"{READ_REPEATS} times, and a random text of the same length never, in a random order. Such a value shows where its text "
                    "repeats, and its blocks can be put together anew without the key. Repair: authenticated encryption (AES-GCM) with a "
                    "new random nonce for each value.", hits[-1], (others[-1],))

    async def _start(self, probe: Probe) -> Case:
        text = text_of()
        base = values_in(await probe.ask(text))

        def changed() -> str:
            at = _KEPT + secrets.randbelow(16)
            return text[:at] + secrets.choice([c for c in _LETTERS if c != text[at]]) + text[at + 1:]
        near = same_start(base, values_in(await probe.ask(changed())))
        far = same_start(base, values_in(await probe.ask(text_of())))
        if near < far + 3:
            return Case(NEGATIVE, "neither equal blocks nor the same start for two texts that begin alike")
        held, hits, others = await self._agree(
            probe, changed, lambda out: same_start(base, values_in(out)) >= far + 3,
            text_of, lambda out: bool(values_in(out)) and same_start(base, values_in(out)) <= far)
        if not held:
            return Case(NEGATIVE, "two texts that begin alike gave the same start once, but not every time", unsteady=True)
        return Case(CONFIRMED, "it encrypts two texts that begin alike to the same start (a constant IV)",
                    f"One character of our text of {LENGTH} was changed after the first {_KEPT}: the value kept its first {near * 8} bytes, "
                    f"and the whole block after them was another, {READ_REPEATS} of {READ_REPEATS} times. Other texts gave another start "
                    f"({far * 8} bytes the same), in a random order. So the IV is the same each time, and a value shows which texts begin "
                    "alike. Repair: authenticated encryption (AES-GCM) with a new random nonce for each value.", hits[-1], (others[-1],))

    async def _hash(self, probe: Probe, captured: str, algorithm: str, field: str, write: Callable[[bytes], str], size: int) -> Case:
        right = sign(await probe.ask(captured), captured)
        wrong_value = write(secrets.token_bytes(size))
        wrong = sign(await probe.ask(wrong_value), wrong_value)
        found = f"it is the plain {algorithm} of {field}"
        if wrong == right:
            return Case(NEGATIVE, f"{found}, but a random one is answered alike: the application does not check it")
        sent: list[str] = []

        def random_hash() -> str:
            sent.append(write(secrets.token_bytes(size)))
            return sent[-1]
        held, hits, others = await self._agree(probe, lambda: captured, lambda out: sign(out, captured) == right,
                                               random_hash, lambda out: sign(out, sent[-1]) == wrong)
        if not held:
            return Case(NEGATIVE, f"{found}, but the answers did not follow it every time", unsteady=True)
        return Case(CONFIRMED, f"{found}, and the application checks it",
                    f"The value is the {algorithm} of {field} with no key in it, so anybody can compute the value for another one. The captured "
                    f"value was accepted {READ_REPEATS} of {READ_REPEATS} times and a random hash in its place refused as often, in a random "
                    "order. No value of anybody else was computed. Repair: an HMAC with a secret key, or a random value kept on the server.",
                    hits[-1], (others[-1],))


__all__ = ["LENGTH", "MOST_ASKED", "WeakCipherValidator", "hash_of", "runs", "same_start", "text_of", "values_in"]
