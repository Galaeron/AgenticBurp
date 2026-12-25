"""Whether the values a GraphQL answer holds in credential-named fields are credentials.

Shared by both paths of the graphql leg (the schema's names and the suggested names). Every
decision is made from the values; only the field and the rule that applied are ever reported.
"""
from __future__ import annotations

import base64
import html
import re
from collections.abc import Container, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_plus

CREDENTIAL = re.compile(
    r"(?i)^(?:.*_)?(?:password|passwd|pwd|password_?hash|hashed_?password|secret|client_?secret"
    r"|api_?key|private_?key|access_?token|refresh_?token|reset_?token|auth_?token|otp_?secret"
    r"|totp_?secret|token)$")
_MAX_RECORDS = 200

PLACEHOLDER = "a placeholder, not a credential"
SAME_WORD = "the same word in every record"
OWN_TOKEN = "a token that may be the caller's own"
CARRIED = "a value the request itself carried"

# Tokens an account is meant to read back for itself. A password, a hash, a private key or a
# client or one-time-password secret is not one: it counts in any object, the caller's included.
_TOKEN = re.compile(r"(?i)(?:^|_|(?<=[a-z]))(?:token|api_?key)$")
# Root fields about the caller: its account, or a list of its own sessions, tokens and keys.
_OWN_WORDS = frozenset(
    "me my mine myself viewer current own self whoami login signin auth session sessions token tokens "
    "key keys device devices".split())
_OWN_PREFIX = re.compile(r"(?i)^(?:get_?)?(?:current|viewer|whoami|my(?=session|token|account|profile|key))")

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


def _about_caller(root: str) -> bool:
    words = {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", root)}
    return bool(words & _OWN_WORDS) or bool(_OWN_PREFIX.match(root))


class Carried:
    """The text of the request the leg replays: its headers, address and body."""

    def __init__(self, texts: Iterable[str]):
        whole = []
        for text in texts:
            whole += [text, unquote_plus(text)]
            for coded in re.findall(r"(?i)\bbasic\s+([A-Za-z0-9+/=]+)", text):
                try:
                    whole.append(base64.b64decode(coded, validate=True).decode("utf-8", "replace"))
                except ValueError:
                    pass
        self._text = "\n".join(whole)
        self._parts = frozenset(re.split(r"[\s;,=&\"':{}?/]+", self._text))

    def __contains__(self, value: object) -> bool:
        # A short value is compared with whole words only: it could be part of any text.
        return isinstance(value, str) and (value in self._parts or (len(value) >= 8 and value in self._text))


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


def judge(root: str, value: Any, names: tuple[str, ...], carried: Container[str] = (), *,
          anonymous: bool = False) -> Judged:
    """Read the credential fields `names` in what the root field `root` returned. A token counts
    only in a list that holds two different ones, so at least one belongs to someone else; a
    single object is never shown to be another account's. A list under a root field about the
    caller may be one account's own tokens, unless the request was `anonymous`: then the caller
    has no account to own them."""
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
        elif all(v in carried for v in real):
            rule = CARRIED
        elif _TOKEN.search(name) and (
                len(set(real)) < 2 or (_about_caller(root) and not anonymous)):
            rule = OWN_TOKEN
        else:
            found.proved.add(name)
        if rule:
            found.notes.append(f"{root}.{name}: {rule}")
    return found
