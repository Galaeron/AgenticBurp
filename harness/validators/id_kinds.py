"""Identifiers that carry their own order (RFC 9562 for UUIDs; ULID, ObjectId and Snowflake from their
descriptions; all from memory): which kind a row of ids is, and which ids lie between two of them. Pure.

One id proves nothing: a random value can look like any kind. So a kind needs two ids or more that agree
on what the kind keeps the same (the node of a UUID 1, the machine part of an ObjectId) and whose times
are real ones.
"""
from __future__ import annotations

import re
import time
import uuid
from collections.abc import Iterable

COUNTER, UUID1, UUID7, ULID, OBJECT_ID, SNOWFLAKE = "counter", "UUID version 1", "UUID version 7", "ULID", "ObjectId", "Snowflake"
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_EPOCHS_MS = (1288834974657, 1420070400000)         # Twitter's and Discord's
_SINCE = 1262304000                                 # 2010
_UUID_EPOCH = 0x01B21DD213814000                    # 1582 to 1970, in 100 ns


def _real(seconds: float) -> bool:
    return _SINCE < seconds < time.time() + 86400


def _uuid(text: str) -> uuid.UUID | None:
    return uuid.UUID(text) if re.fullmatch(r"[0-9a-f]{8}(-?[0-9a-f]{4}){3}-?[0-9a-f]{12}", text, re.I) else None


def _ulid(text: str) -> int | None:
    if not re.fullmatch(r"[0-7][0-9A-HJKMNP-TV-Z]{25}", text.upper()):
        return None
    number = 0
    for char in text.upper():
        number = number * 32 + _CROCKFORD.index(char)
    return number


def _ulid_text(number: int) -> str:
    out = ""
    for _ in range(26):
        number, digit = divmod(number, 32)
        out = _CROCKFORD[digit] + out
    return out


def kind_of(ids: Iterable[str]) -> str:
    """The kind all of these ids are, or "" (also for fewer than two)."""
    row = sorted(set(map(str, ids)))
    if len(row) < 2:
        return ""
    uuids = [_uuid(i) for i in row]
    if all(uuids):
        found = [u for u in uuids if u]
        if all(u.version == 1 and _real((u.time - _UUID_EPOCH) / 1e7) for u in found) and len({u.node for u in found}) == 1:
            return UUID1
        return UUID7 if all(u.version == 7 and _real((u.int >> 80) / 1000) for u in found) else ""
    if all(re.fullmatch(r"[0-9a-f]{24}", i, re.I) for i in row):
        same = len({i[8:18].lower() for i in row}) == 1
        return OBJECT_ID if same and all(_real(int(i[:8], 16)) for i in row) else ""
    ulids = [_ulid(i) for i in row]
    if all(u is not None and _real((u >> 80) / 1000) for u in ulids):
        return ULID
    return _number_kind(row) if all(re.fullmatch(r"[1-9]\d{0,19}", i) for i in row) else ""


def _number_kind(row: list[str]) -> str:
    numbers = [int(i) for i in row]
    if min(numbers) >= 10 ** 14:
        for epoch in _EPOCHS_MS:
            times = [((n >> 22) + epoch) / 1000 for n in numbers]
            if all(map(_real, times)) and max(times) - min(times) < 30 * 86400:
                return SNOWFLAKE
        return ""
    return COUNTER if max(numbers) - min(numbers) <= 1000 else ""


def between(first: str, last: str, kind: str, most: int) -> tuple[list[str], int | None]:
    """(the ids strictly between two of ours, how many there are). The list is empty when there are more
    than `most`; the count is None when what lies between is random and cannot be computed."""
    if kind == COUNTER:
        low, high = sorted((int(first), int(last)))
        total = max(high - low - 1, 0)
        return ([str(n) for n in range(low + 1, high)] if total <= most else []), total
    if kind == SNOWFLAKE:
        low, high = sorted((int(first), int(last)))
        if low >> 12 & 0x3FF != high >> 12 & 0x3FF:
            return [], None                         # two machines
        machine = low & 0x3FF000
        times = range(low >> 22, (high >> 22) + 1)
        total = len(times)
        if total > most:
            return [], total
        numbers = {t << 22 | machine | s for t in times for s in range(max(low & 0xFFF, high & 0xFFF) + 1)}
        found = sorted(n for n in numbers if low < n < high)
        return ([str(n) for n in found] if len(found) <= most else []), len(found)
    if kind == OBJECT_ID:
        older, newer = sorted((first.lower(), last.lower()), key=lambda i: (int(i[:8], 16), int(i[18:], 16)))
        times = range(int(older[:8], 16), int(newer[:8], 16) + 1)
        counters = range(int(older[18:], 16) + 1, int(newer[18:], 16))
        total = len(times) * len(counters)
        return ([f"{t:08x}{older[8:18]}{c:06x}" for c in counters for t in times] if total <= most else []), total
    if kind == UUID1:
        a, b = sorted((uuid.UUID(first), uuid.UUID(last)), key=lambda u: u.time)
        total = max(b.time - a.time - 1, 0)
        if total > most or a.clock_seq != b.clock_seq:
            return [], total if a.clock_seq == b.clock_seq else None
        rest = a.fields[3:]
        return [str(uuid.UUID(fields=(t & 0xFFFFFFFF, t >> 32 & 0xFFFF, t >> 48 & 0xFFF | 0x1000, *rest)))
                for t in range(a.time + 1, b.time)], total
    if kind in (ULID, UUID7):           # computable only where one is the last plus one
        read = (lambda i: _ulid(i) or 0) if kind == ULID else (lambda i: uuid.UUID(i).int)
        low, high = sorted((read(first), read(last)))
        if low >> 80 != high >> 80 or high - low > 2 ** 20:
            return [], None
        total = max(high - low - 1, 0)
        show = _ulid_text if kind == ULID else (lambda n: str(uuid.UUID(int=n)))
        return ([show(n) for n in range(low + 1, high)] if total <= most else []), total
    return [], None


__all__ = ["COUNTER", "OBJECT_ID", "SNOWFLAKE", "ULID", "UUID1", "UUID7", "between", "kind_of"]
