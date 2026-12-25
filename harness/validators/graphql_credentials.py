"""Whether the values a GraphQL answer holds in credential-named fields are credentials.

Shared by both paths of the graphql leg (the schema's names and the suggested names). Every
decision is made from the values; only the field and the rule that applied are ever reported.
"""
from __future__ import annotations

import html
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

CREDENTIAL = re.compile(
    r"(?i)^(?:.*_)?(?:password|passwd|pwd|password_?hash|hashed_?password|secret|client_?secret"
    r"|api_?key|private_?key|access_?token|refresh_?token|reset_?token|auth_?token|otp_?secret"
    r"|totp_?secret|token)$")
_MAX_RECORDS = 200

PLACEHOLDER = "a placeholder, not a credential"
SAME_WORD = "the same word in every record"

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
_PLAIN_WORD = re.compile(r"[^\W\d_]+(?:[ _-][^\W\d_]+){0,3}")


def _plain(text: str) -> str:
    return re.sub(r"[\W_]+", "", text).lower()


def is_placeholder(name: str, value: str) -> bool:
    """A value that stands for "not shown": empty, masked wholly or partly, one character
    repeated, bracketed, a word such as "hidden", or the field's own name."""
    text = html.unescape(value).strip()
    return (not text or len(set(text)) == 1 or bool(_ONLY_MASK.fullmatch(text))
            or bool(_PARTLY_MASKED.search(text)) or bool(_BRACKETED.fullmatch(text))
            or _plain(text) in _WORDS or _plain(text) == _plain(name))


def _records(value: Any) -> Iterator[dict]:
    if isinstance(value, list):
        for item in value[:_MAX_RECORDS]:
            yield from _records(item)
    elif isinstance(value, dict):
        yield value


@dataclass
class Judged:
    """The fields that hold a credential, and why other filled ones do not count."""
    proved: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)      # "passwordHash: <rule>"; never a value


def judge(root: str, value: Any, names: tuple[str, ...]) -> Judged:
    """Read the credential fields `names` in what the root field `root` returned."""
    found, records = Judged(), list(_records(value))
    for name in names:
        filled = [r[name] for r in records if isinstance(r.get(name), str) and r[name].strip()]
        real = [v for v in filled if not is_placeholder(name, v)]
        rule = ""
        if not real:
            rule = PLACEHOLDER if filled else ""
        elif len(records) > 1 and len(real) == len(records) and len(set(real)) == 1 \
                and _PLAIN_WORD.fullmatch(real[0].strip()):
            rule = SAME_WORD
        else:
            found.proved.add(name)
        if rule:
            found.notes.append(f"{root}.{name}: {rule}")
    return found
