"""Does the application tell a wrong padding of an encrypted value from a right one (CWE-649)? validators.padding_oracle,
off by default, reads only.

CWE-649 (encrypted input without an integrity check) and not CWE-209: the message only shows it; hiding the message leaves
the flaw, a checked signature removes it.

In CBC the last byte of the block before the last decides the last byte of the plaintext, and a plaintext that ends in 01 has a
right padding whatever stands before it. A padding of p bytes ends in p, so one change of that byte out of `changes_for`, p ^ 1,
gives 01. The check sends each of them once, with the other bytes of the block at random. An application with the flaw answers
all of them alike but one. (Once in 256 values another one makes a longer right padding by chance; where two or three stand
out they are asked again.) A length that divides by 16 is read as blocks of 16 first, then as blocks of 8. Then that one and other changes go out eight times each, in a secret random order and with new
random bytes each time: what the value says is different in every request, only the padding stays right.

It says that the oracle is there. It decrypts nothing and makes no value that means something. A signed value is refused alike
whatever is changed. A difference in time is not looked at.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import dataclasses
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from harness.models import Finding, HttpExchange
from . import effects as fx
from .injection_targets import current_value
from .random_order import READ_REPEATS, follows, shuffled
from .value_probe import CONFIRMED, NEGATIVE, Case, Probe, ValueProbeValidator, texts

MOST_ASKED = 18         # the captured value twice, 16 changes; 8 more where blocks of 16 show nothing and blocks of 8 fit too
_LONGEST = 4096
_HEX = re.compile(r"(?:[0-9a-f]{2})+|(?:[0-9A-F]{2})+")
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_TOKEN = re.compile(r"[\w+/=-]{16,}")


@dataclass(frozen=True)
class Cipher:
    """A value that decodes to whole blocks, and how it was written."""
    raw: bytes
    size: int                       # of a block
    write: Callable[[bytes], str]

    def changed(self, last: int) -> str:
        """The value with `last` laid over the last byte of the block before the last, and random bytes over its others."""
        at = len(self.raw) - 2 * self.size
        over = secrets.token_bytes(self.size - 1) + bytes([last])
        block = bytes(a ^ b for a, b in zip(self.raw[at:], over))
        return self.write(self.raw[:at] + block + self.raw[at + self.size:])


def cipher_of(value: str) -> Cipher | None:
    """`value` as blocks; None when it is no such value, or is text once it is decoded."""
    def as_hex(raw: bytes) -> str:
        return raw.hex().upper() if value.upper() == value else raw.hex()

    def as_base64(raw: bytes) -> str:
        text = base64.b64encode(raw).decode()
        text = text.replace("+", "-").replace("/", "_") if "-" in value or "_" in value else text
        return text if "=" in value or len(value) % 4 == 0 else text.rstrip("=")
    if len(value) > _LONGEST:
        return None
    if _HEX.fullmatch(value):
        raw, write = bytes.fromhex(value), as_hex
    elif _BASE64.fullmatch(value):
        try:
            raw, write = base64.b64decode(value.rstrip("=").replace("-", "+").replace("_", "/") + "=" * (-len(value.rstrip("=")) % 4)), as_base64
        except (binascii.Error, ValueError):
            return None
        if write(raw) != value:
            return None
    else:
        return None
    size = 16 if len(raw) % 16 == 0 and len(raw) >= 32 else 8
    if len(raw) < 2 * size or len(raw) % size or all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return None
    return Cipher(raw, size, write)


def changes_for(size: int) -> list[int]:
    """The changes of the last byte of which exactly one gives a plaintext that ends in 01."""
    return [p ^ 1 for p in range(1, size + 1)]


def sign(out: Any, value: str) -> tuple:
    """What an answer says, without the value we sent, without numbers and without long random words."""
    text = min((t.replace(value, "") for t in texts(out.body)), key=len)
    moved = next((v for k, v in (out.headers or {}).items() if k.lower() == "location"), "").split("?")[0]
    return out.status, moved, re.sub(r"\d+", "0", " ".join(_TOKEN.sub("", text).split()))


class PaddingOracleValidator(ValueProbeValidator):
    name = "padding_oracle"
    mechanism_class = "padding_oracle"
    finding_classes = {"padding_oracle", "padding oracle", "cbc padding oracle"}
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})
    TITLE = "The application tells a wrong padding of an encrypted value from a right one"
    SEVERITY = "medium"

    def __init__(self, *, max_requests_per_input: int = MOST_ASKED, seconds_between_requests: float = 0.2, **kw: Any) -> None:
        super().__init__(**kw)
        self.max_requests = max(1, min(int(max_requests_per_input), MOST_ASKED))
        self.pause = max(0.0, float(seconds_between_requests))

    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        if (exchange.method or "GET").upper() != "GET":     # 16 changes and the repeats are more than a write may cost
            return []
        return [t for t in super().candidates(exchange, finding) if cipher_of(current_value(exchange, *t))]

    async def _looked(self, probe: Probe, cipher: Cipher) -> tuple[dict[int, tuple[Any, tuple]], tuple]:
        """Each change once, in a random order: its answer with what it says, and what most of them say."""
        changes = changes_for(cipher.size)
        answers: dict[int, tuple[Any, tuple]] = {}
        for i in shuffled(len(changes)):
            await asyncio.sleep(self.pause)
            value = cipher.changed(changes[i])
            out = await probe.ask(value)
            answers[changes[i]] = out, sign(out, value)
        signs = [s for _, s in answers.values()]
        return answers, max(signs, key=signs.count)

    async def examine(self, probe: Probe) -> Case:
        captured = current_value(probe.exchange, probe.loc, probe.param)
        cipher = cipher_of(captured)
        assert cipher is not None       # candidates() asked already
        as_captured = sign(await probe.ask(captured), captured)
        if sign(await probe.ask(captured), captured) != as_captured:
            return Case(NEGATIVE, "the page reads differently each time, so an answer cannot be told from another one")
        answers, refused = await self._looked(probe, cipher)
        if cipher.size == 16 and all(s == refused for _, s in answers.values()):
            in_eights = dataclasses.replace(cipher, size=8)     # a cipher with blocks of 8 did not see those changes
            probe.limit += len(changes_for(8))
            eights, refused_eights = await self._looked(probe, in_eights)
            if any(s != refused_eights for _, s in eights.values()):
                cipher, answers, refused = in_eights, eights, refused_eights
        odd = [change for change, (_, s) in answers.items() if s != refused]
        if not odd:
            same = "the value is not read" if refused == as_captured else "every changed value is refused alike"
            return Case(NEGATIVE, f"{same}: no change was answered in another way")

        async def asked(change: int) -> bool:
            """Whether the change is refused like the others, with new random bytes."""
            await asyncio.sleep(self.pause)
            value = cipher.changed(change)
            return sign(await probe._again(value), value) == refused
        if 1 < len(odd) <= 3 and refused != as_captured:    # one of them may have made a longer right padding by chance
            odd = [change for change in odd if not await asked(change)]
        if len(odd) != 1 or refused == as_captured:
            return Case(NEGATIVE, "the answers differ, but not as a padding does: that is one change, and only one")
        right, others = odd[0], [n for n in range(256) if n != odd[0]]

        async def attack() -> bool:
            return not await asked(right)

        async def control() -> bool:
            return await asked(secrets.choice(others))
        if await follows(attack, control, READ_REPEATS) is not True:
            return Case(NEGATIVE, "one change was answered in another way, but not every time", unsteady=True)
        out, wrong = answers[right][0], next(o for change, (o, _) in answers.items() if change != right)
        return Case(CONFIRMED, "a wrong padding is answered in another way than a right one",
                    f"The value is {len(cipher.raw)} bytes, blocks of {cipher.size}. Of {len(answers)} changes of the last byte of the block "
                    f"before the last, one was answered with status {out.status} and all others with {wrong.status} or another text; it is the "
                    f"change that makes the last block end in a right padding. {READ_REPEATS} requests a side in a random order, the other "
                    "bytes of that block random each time, all agreed. Such an answer lets somebody read and write encrypted values "
                    "without the key; nothing was decrypted here. Repair: check a signature over the value before it is decrypted.",
                    out, (wrong,))


__all__ = ["Cipher", "MOST_ASKED", "PaddingOracleValidator", "changes_for", "cipher_of", "sign"]
