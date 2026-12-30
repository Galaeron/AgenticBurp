"""The identifier of `engagement.client`: the one thing a client's file is found by."""
from __future__ import annotations

import re
from typing import Any

_CLIENT = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?")
# Names Windows gives to devices, whatever follows the dot.
_DEVICE_NAMES = frozenset({"con", "prn", "aux", "nul", *(f"{d}{n}" for d in ("com", "lpt") for n in range(10))})


def client_id(value: Any) -> str:
    """`engagement.client` as an identifier, "" for none; ValueError for anything else."""
    if value in (None, ""):
        return ""
    if not isinstance(value, str) or not _CLIENT.fullmatch(value) or value in _DEVICE_NAMES:
        raise ValueError("engagement.client takes a short identifier: lower-case letters, digits and "
                         "inner hyphens, 40 at most (for example acme-2027)")
    return value
