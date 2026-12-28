"""placeholder_values.py -- whether a value in a secret-named field stands for "not shown".

A leaf module: the redactors, the write-ups and the validators read it.
"""
from __future__ import annotations

import html
import re

# Words an API writes in place of a value, compared without case, spaces and punctuation.
_WORDS = frozenset(
    "redacted hidden masked null nil none undefined na notavailable notapplicable removed deleted "
    "filtered scrubbed sanitized obfuscated protected encrypted confidential restricted classified "
    "omitted withheld suppressed stripped censored unavailable unset notset notshown notdisplayed "
    "empty blank placeholder accessdenied denied forbidden unauthorized notauthorized notallowed "
    "nopermission true false string".split())
_MASK = "*•●∙·█▪■"
_ONLY_MASK = re.compile(rf"[{re.escape(_MASK)}xX#._\-\s]+")
_PARTLY_MASKED = re.compile(rf"[{re.escape(_MASK)}]{{3}}|[•●█▪■]|^[xX]{{4}}|(?:…|\.\.\.)$")
_BRACKETED = re.compile(r"<[^<>]*>|\[[^\[\]]*\]|\{+[^{}]*\}+|\([^()]*\)|%[^%\s]+%|\$\{[^{}]*\}", re.DOTALL)


def _plain(text: str) -> str:
    return re.sub(r"[\W_]+", "", text).lower()


def is_placeholder(name: str, value: str) -> bool:
    """A value that stands for "not shown": empty, masked wholly or partly, one character
    repeated, bracketed, a word such as "hidden", or the field's own name."""
    text = html.unescape(value).strip()
    return (not text or len(set(text)) == 1 or bool(_ONLY_MASK.fullmatch(text))
            or bool(_PARTLY_MASKED.search(text)) or bool(_BRACKETED.fullmatch(text))
            or _plain(text) in _WORDS or _plain(text) == _plain(name))
