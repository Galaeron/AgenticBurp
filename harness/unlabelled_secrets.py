"""Secrets nothing labels: masked before a prompt leaves this machine (`ollama.mask_unlabelled_secrets`).

cloud_redaction masks by name and by the run's own values; `mask` adds what neither shows:

- PEM private keys (`PRIVATEKEY`) and the published key formats of common issuers (`APIKEY`);
- strings of 20 or more characters that look random (`RANDOM`): random_strings scores each step
  from character to character, and a part counts by its length, character mix and total. A value
  that is percent-encoded, has JSON-escaped slashes, or is split by one line break is read whole.

What stays readable, because the agents reason with it (`_kept`, `_readable`):

- UUIDs, and numbers that fit in 64 bits:                /orders/3f2504e0-4f89-41d3-9a0c-0305e82c3301
- MongoDB ids, ULIDs, CUIDs and KSUIDs where a record id stands (record_ids):  "orderId": "..."
- advisory ids:                                          GHSA-jfh8-c2jp-5v3q
- a hash in the name of a script, style, font or image:  main.9f86d081884c7d659a2f.js
- an ETag's value, and a digest that says so:            ETag: "9f86d0...", sha384-oqVuAf...
- class, bundle and identifier names: they are words, or their random part is short:  css-1q2w3e4
- base64 or hex that decodes to text or to a serialised object: kept as it is, with only the
  secrets inside replaced and the text encoded again (in a serialised object at the same length);
- the harness's own markers, ids and exchange references:  harness_authz_..., "lead_id": "..."

Shorter secrets, secrets made of words, a secret written as a UUID and personal data are not
found. Every step reads the text a fixed number of times; no pattern backtracks over it.
"""
from __future__ import annotations

import base64
import binascii
import re
import weakref
from collections.abc import Callable
from typing import Any

from harness import random_strings, record_ids

RANDOM, PRIVATE_KEY, API_KEY, JWT = "RANDOM", "PRIVATEKEY", "APIKEY", "JWT"
MIN_LENGTH = 20
_MAX_DEPTH = 3            # base64 inside base64

Place = Callable[[str, str], str]       # (value, kind) -> placeholder

# Quarter bits a stretch needs (random_strings), by what it is made of. Digits between letters
# are rare in names; upper and lower case without a digit is also how identifiers look.
_SCORE_SOLID, _SCORE_DIGITS, _SCORE_LETTERS = 8, 24, 32
_MIN_DISTINCT = 6
_MAX_JOINS = 64          # neighbours a value is widened by, each way

# -- published formats ----------------------------------------------------------

# Not inside a longer word; the "n" of a JSON-escaped line break before the key is no word.
_EDGE = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))"
_ISSUED = re.compile(_EDGE + r"""(?:
      sk-(?:ant-|proj-|or-|svcacct-)?[A-Za-z0-9_-]{16,}+      # model providers
    | (?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![0-9A-Za-z])      # AWS
    | gh[pousr]_[A-Za-z0-9]{30,}+ | github_pat_[A-Za-z0-9_]{30,}+ | gl[a-z]{2,8}-[A-Za-z0-9_-]{20,}+
    | xox[a-z]-[A-Za-z0-9-]{10,}+ | xapp-[A-Za-z0-9-]{20,}+   # Slack
    | AIza[0-9A-Za-z_-]{35} | GOCSPX-[A-Za-z0-9_-]{20,}+ | ya29\.[A-Za-z0-9_-]{20,}+      # Google
    | (?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}+ | whsec_[A-Za-z0-9+/=]{16,}+           # Stripe
    | SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16,}+           # SendGrid
    | npm_[A-Za-z0-9]{30,}+ | pypi-[A-Za-z0-9_-]{40,}+ | hf_[A-Za-z0-9]{30,}+ | dop_v1_[0-9a-f]{40,}+
    | shp(?:at|ca|pa|ss)_[0-9a-fA-F]{24,}+ | sq0[a-z]{3}-[A-Za-z0-9_-]{20,}+ | hv[sb]\.[A-Za-z0-9_-]{20,}+
    | (?:AC|SK)[0-9a-f]{32}(?![0-9A-Za-z]) | key-[0-9a-f]{32}(?![0-9A-Za-z]) | [0-9a-f]{32}-us[0-9]{1,2}
    | [0-9]{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])          # Telegram
    | \$2[abxy]?\$[0-9]{2}\$[A-Za-z0-9./]{53}                # a bcrypt hash
    | AGE-SECRET-KEY-1[0-9A-Z]{50,}+)""", re.X)
_JWT = re.compile(r"(?:(?<![A-Za-z0-9_-])|(?<=\\[nrt]))eyJ[A-Za-z0-9_-]{4,}+\.eyJ[A-Za-z0-9_-]{4,}+\.[A-Za-z0-9_-]*+")
_PEM = re.compile(r"(-----BEGIN(?:%20|[A-Z0-9 +]){1,40}?PRIVATE(?:%20|[ +])KEY(?:(?:%20|[ +])BLOCK)?-----)"
                  r"((?:[A-Za-z0-9+/=\s\\:,.()%]|-(?!----))++)(?=-----END)")

# -- the candidates -------------------------------------------------------------

# A string of the base64 alphabets, also percent-encoded (more than once) or with the slashes,
# pluses and equal signs JSON may escape. Second alternative: an escape sequence, so that its
# letter is not read as part of the string behind it.
_RUN = re.compile(r"((?:[A-Za-z0-9+/_=-]++|%(?:25)*+[0-9A-Fa-f]{2}|\\++(?:/|u00(?:2[bBfF]|3[dD])))++)"
                  r"|\\++(?:u[0-9A-Fa-f]{4}|[A-Za-z])?")
_CODED = re.compile(r"%(?:25)*+([0-9A-Fa-f]{2})|\\++(?:/|u00([0-9A-Fa-f]{2}))")
# One value over a line break (real or JSON-escaped). The first half has text before it on its
# line: values listed one a line are not joined.
_WRAPPED = re.compile(r"(?<![A-Za-z0-9+/_\\\n-])([A-Za-z0-9+/_-]{2,}+)"
                      r"((?:\r?\n|(?:\\++r)?+\\++n)[ \t]{0,16})([A-Za-z0-9+/_-]{2,}+)")
_UUID = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}(?![0-9a-fA-F])")
_ADVISORY = re.compile(r"(?<![A-Za-z0-9])GHSA(?:-[2-9cfghjmpqrvwx]{4}){3}(?![A-Za-z0-9])")
# A digest that names itself ("sha384-..."): in one string with its value.
_NAMED_DIGEST = re.compile(r"(?i)(?<![a-z0-9])sha-?(?:1|256|384|512)-[a-z0-9+/_-]{20,88}")
_ONE_CASE = re.compile(r"(?<![A-Za-z0-9])(?:[0-9a-z]{20,}+|[0-9A-Z]{20,}+)(?![A-Za-z0-9])")
# A name of capitalised words ("GetNumItemsButton"): a value of 20 random letters is hardly ever one.
_COMPOUND = re.compile(r"(?:[a-z]++)?+(?:[A-Z][a-z]{2,}+)++")
_DIGITS_OR_NOT = re.compile(r"[0-9]++|[^0-9]++")
_PIECE = re.compile(r"[A-Za-z0-9]++")
_WORD = re.compile(r"[A-Za-z0-9+/_-]{12,}+")
_NOT_RANDOM = re.compile(r"[^A-Za-z0-9+/_-]")

# -- what stays readable --------------------------------------------------------

_BEFORE, _AFTER = 64, 64
_NAMED_BEFORE = re.compile(r"(?i)etag|match|range|sha|boundary")
_ETAG = re.compile(r"(?i)(?:etag|if-none-match|if-match|if-range)[\\\"'\s:=/W*]{1,16}$")
_DIGEST = re.compile(r"(?i)sha-?(?:1|256|384|512)[\\\"']{0,6}[-:]\s?[\\\"']{0,6}$")
_ASSET = re.compile(r"(?:[.-][A-Za-z0-9_-]{1,24}){0,2}\.(?:m?js|css|map|wasm|woff2?|ttf|otf|eot|png|jpe?g|gif|svg"
                    r"|webp|avif|ico)(?![A-Za-z0-9])")
_MARKER = re.compile(r"[-_]*(?:harness|HARNESS|agb|oob|hx|av_|hrs)[A-Za-z_]{0,20}[0-9a-f]{16,32}")
_OWN_ID = re.compile(r"(?:[a-z]+_[a-z_]{4,60}:|(?:lead|finding|group)_id[\\\"'=:\s]{1,8})$")
_BOUNDARY = re.compile(r"(?i)boundary[=\"\\-]{0,6}$")
_WORD_TAIL = re.compile(r"[A-Za-z0-9_-]{0,40}$")
# Files in base64: their first bytes name the type and stay.
_FILE_HEAD = ("iVBORw0KGgo", "R0lGOD", "UEsDB", "H4sI", "d09GM", "/9j/4")
# Java, pickle, .NET BinaryFormatter and ViewState objects.
_OBJECT_HEAD = ("rO0AB", "gASV", "gAN", "gAR", "AAEAAAD/////", "/wEP", "/wEW", "/wEX")

_reference_owners: "weakref.WeakValueDictionary[int, Any]" = weakref.WeakValueDictionary()


def keep_references(owner: Any) -> None:
    """Keep the references `owner` issued readable while it lives: `owner.issued(value)`."""
    _reference_owners[id(owner)] = owner


def _issued_here(value: str) -> bool:
    return any(owner.issued(value) for owner in list(_reference_owners.values()))


def _kept(text: str, start: int, end: int, value: str) -> bool:
    """Whether the random-looking `value` at text[start:end] is one the agents need."""
    before, after = text[max(0, start - _BEFORE):start], text[end:end + _AFTER]
    if _NAMED_BEFORE.search(before) and (
            _ETAG.search(before) or _DIGEST.search(before) or _BOUNDARY.search(before)):
        return True
    if "boundary" in value.lower():
        return True
    is_hex = not value.strip("0123456789abcdefABCDEF")
    if len(value) <= (64 if is_hex else 24) and _ASSET.match(after):
        return True
    if is_hex and len(value) == 20 and _OWN_ID.search(before):
        return True
    tail = _WORD_TAIL.search(before)
    if _MARKER.fullmatch((tail[0] if tail else "") + value):
        return True
    return is_hex and _issued_here(value)


def _printable(data: bytes) -> str | None:
    """`data` as text when all of it is text."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text.translate({9: 32, 10: 32, 13: 32}).isprintable() else None


def _fit(placeholder: str, size: int) -> str:
    return placeholder[:size].ljust(size, "*")


def _strings(data: str) -> list[tuple[int, int]]:
    """The printable strings of a serialised object. A length written before one (as most
    formats do) bounds it, so its neighbours and the length itself are left alone."""
    found = []
    for run in re.finditer(r"[!-~]{16,}+", data):
        at, end = run.span()
        while at < end:
            if at and MIN_LENGTH <= ord(data[at - 1]) <= end - at:
                size = ord(data[at - 1])
            elif MIN_LENGTH <= ord(data[at]) <= end - at - 1 and at and data[at - 1] == "\0":
                at, size = at + 1, ord(data[at])
            else:
                size = end - at
            found.append((at, at + size))
            at += size
    return found


class _Masker:
    def __init__(self, place: Place, inner: Callable[[str], str], depth: int):
        self.place, self.inner, self.depth = place, inner, depth
        self.ids = record_ids.RecordIds()

    # -- encoded text and objects

    def _object(self, data: bytes) -> bytes:
        """A serialised object with the random strings in it replaced at the same length."""
        text = data.decode("latin-1")
        out, last = [], 0
        for start, end in _strings(text):
            clean = mask(text[start:end], lambda v, k: _fit(self.place(v, k), len(v)), self.inner,
                         self.depth + 1)
            out += [text[last:start], _fit(clean, end - start)]
            last = end
        return ("".join(out) + text[last:]).encode("latin-1")

    def _readable(self, word: str, padded: bool = False) -> str | None:
        """`word` with only the secrets inside it replaced, when it encodes text or a
        serialised object; None when it does neither."""
        if self.depth >= _MAX_DEPTH:
            return None
        if len(word) >= 40 and len(word) % 2 == 0 and not word.strip("0123456789abcdefABCDEF"):
            data = bytes.fromhex(word)
            text = _printable(data)
            if text is not None:
                clean = self.inner(text)
                return word if clean == text else clean.encode().hex()
            return self._object(data).hex() if data.startswith(b"\xac\xed\0\5") else None
        is_object = word.startswith(_OBJECT_HEAD)
        if len(word) < MIN_LENGTH and not word.startswith("eyJ"):
            return None
        whole = len(word) // 4 * 4 if len(word) % 4 == 1 else len(word)
        url_safe = "-" in word or "_" in word
        try:
            data = binascii.a2b_base64(word[:whole].translate({45: 43, 95: 47}) + "=" * (-whole % 4))
        except binascii.Error:
            return None
        if is_object:
            clean_data = self._object(data)
        else:
            text = _printable(data)
            if text is None:
                return None
            clean_data = self.inner(text).encode()
        if clean_data == data:
            return word
        coded = (base64.urlsafe_b64encode if url_safe else base64.b64encode)(clean_data).decode()
        # Padding where the original had it, or had no need of it.
        return coded.rstrip("=") + word[whole:] + ("=" * coded.count("=") if padded else "")

    # -- random strings

    def _parts(self, plain: str) -> list[tuple[int, int]]:
        """(start, end) of the random-looking parts of `plain`, a string whose characters
        outside the alphabet are blanks."""
        found = [m.span() for m in _ONE_CASE.finditer(plain) if _mixed(m[0])]
        done = 0
        for start, end, score in random_strings.spans(plain):
            if end <= done:
                continue            # already inside the last value
            core = plain[start:end]
            steps = [(start, end, score)]
            if "/" in core and (core == core.lower() or core == core.upper()):
                # A path of short ids, not base64: each step for itself.
                steps = [(start + m.start() + a, start + m.start() + b, s)
                         for m in re.finditer(r"[^/]++", core) for a, b, s in random_strings.spans(m[0])]
            for step in steps:
                value = _value(plain, *step)
                if value is not None:
                    found.append(value)
                    done = value[1]
        apart, last = [], 0
        for start, end in sorted(found, key=lambda span: (span[0], -span[1])):
            if start >= last:
                apart.append((start, end))
                last = end
        return apart

    def run(self, match: re.Match[str]) -> str:
        """One candidate string, with its secrets replaced."""
        raw = match[0]
        if len(raw) < 12 or match[1] is None:
            return raw
        text, at = match.string, match.start()
        plain, places = raw, None
        if "%" in raw or "\\" in raw:
            plain, places = _uncoded(raw)
        coded, plain = plain, _NOT_RANDOM.sub(" ", plain)
        edits: list[tuple[int, int, str]] = []

        def add(start: int, end: int, new: str) -> None:
            edits.append((places[start], places[end], new) if places else (start, end, new))

        if plain.count("-") >= 4:
            plain = _UUID.sub(lambda m: " " * 36, plain)
        if "-" in plain:
            plain = _ADVISORY.sub(lambda m: " " * len(m[0]), plain)
            plain = _NAMED_DIGEST.sub(lambda m: " " * len(m[0]), plain)
        for word in _WORD.finditer(plain):
            steps = [word.span()]
            if "/" in word[0] and self._readable(word[0]) is None:
                steps = [(word.start() + m.start(), word.start() + m.end())
                         for m in re.finditer(r"[^/]{12,}+", word[0])]
            for start, end in steps:
                old = plain[start:end]
                equals = len(coded[end:end + 2]) - len(coded[end:end + 2].lstrip("="))
                new = self._readable(old, bool(equals) or len(old) % 4 == 0)
                if new is not None:
                    if new != old:
                        add(start, end + equals, new)
                    plain = plain[:start] + " " * (end - start) + plain[end:]
        if not plain.isspace():
            for start, end in self._parts(plain):
                value = plain[start:end]
                first, last = (places[start], places[end]) if places else (start, end)
                if (self.ids.holds(text, at + first, at + last, value)
                        or _kept(text, at + first, at + last, value)):
                    continue
                head = next((len(h) for h in _FILE_HEAD if value.startswith(h)), 0)
                add(start + head, end, self.place(value[head:], RANDOM))
        if not edits:
            return raw
        out, last = [], 0
        for start, end, new in sorted(edits):
            if start >= last:
                out += [raw[last:start], new]
                last = end
        return "".join(out) + raw[last:]

    def wrapped(self, match: re.Match[str]) -> str:
        """Two halves of one value around a line break; each half alone may be too short."""
        first, second = match[1], match[3]
        cut, both = len(first), first + second
        if (match.start() == 0 or len(both) < MIN_LENGTH or min(cut, len(second)) >= MIN_LENGTH
                or first.startswith("REDACTED-")
                or record_ids.RecordIds().holds(match.string, match.start(1), match.end(1), first)
                or _kept(match.string, match.start(1), match.end(1), first)):
            return match[0]
        for start, end, score in random_strings.spans(both):
            if start < cut - 1 and end > cut + 1:
                value = _value(both, start, end, score)
                if value is not None and value[0] < cut < value[1]:
                    start, end = value
                    return both[:start] + self.place(both[start:end], RANDOM) + match[2] + both[end:]
        return match[0]


def _mixed(value: str) -> bool:
    """Whether 20 or more letters of one case and digits are mixed as only a generated value
    mixes them, whatever the letters spell."""
    if len(set(value)) < _MIN_DISTINCT:
        return False
    if value.isdigit():                 # a number: an id while it fits in 64 bits
        return int(value[:21]) >= 2 ** 64
    return _digit_changes(value) >= (1 if not value.lower().strip("0123456789abcdef") else 3)


def _digit_changes(value: str) -> int:
    """How often `value` changes between a digit and anything else."""
    return len(_DIGITS_OR_NOT.findall(value)) - 1


def _word_like(piece: str) -> bool:
    """A piece that reads as a word: of one case, or a compound name ("checkoutContainer")."""
    if len(piece) < 2:
        return False
    total = random_strings.total(piece)
    if piece.isalpha() and piece in (piece.lower(), piece.upper()):
        return len(piece) < 4 or total <= 0
    return total < -24


def _grown(plain: str, start: int, end: int) -> tuple[int, int]:
    """The scored part as the value it belongs to: with the letters and digits it is attached
    to, without a word at either edge ("polyfills-H0umS..."), and in a mixed-case
    string with the neighbours behind a `-`, `_`, `+` or `/` that do not read as words, since
    base64 has those characters anywhere."""
    size = len(plain)
    while start and plain[start - 1].isalnum():
        start -= 1
    while end < size and plain[end].isalnum():
        end += 1
    pieces = [m.span() for m in _PIECE.finditer(plain, start, end)]
    while len(pieces) > 1 and _word_like(plain[slice(*pieces[0])]):
        del pieces[0]
    while len(pieces) > 1 and _word_like(plain[slice(*pieces[-1])]):
        del pieces[-1]
    if not pieces:
        return start, end
    start, end = pieces[0][0], pieces[-1][1]
    core = plain[start:end]
    if core == core.lower() or core == core.upper():
        return start, end
    return _start_with_neighbours(plain, start), _end_with_neighbours(plain, end)


def _end_with_neighbours(plain: str, end: int) -> int:
    size = len(plain)
    for _ in range(_MAX_JOINS):
        edge = end
        while edge < size and plain[edge] in "-_+/":
            edge += 1
        stop = edge
        while stop < size and plain[stop].isalnum():
            stop += 1
        if edge == end or not (stop - edge < 4 or _joins(
                plain[edge:stop], plain[end:edge], stop == size or plain[stop] == " ")):
            break
        end = stop
    return end


def _start_with_neighbours(plain: str, start: int) -> int:
    for _ in range(_MAX_JOINS):
        edge = start
        while edge and plain[edge - 1] in "-_+/":
            edge -= 1
        stop = edge
        while stop and plain[stop - 1].isalnum():
            stop -= 1
        # Behind a slash a short step may be one of the path: "/v1/".
        if edge == start or not (_joins(plain[stop:edge], plain[edge:start]) or (
                edge - stop < 4 and "/" not in plain[edge:start] and not plain[stop:edge].islower())):
            break
        start = stop
    return start


def _joins(piece: str, separator: str, last: bool = False) -> bool:
    """Whether a neighbour belongs to a mixed-case random value. A slash usually divides a
    path, so a step behind one must look about random itself, unless it is the short end."""
    if len(piece) < 4 or _word_like(piece):
        return False
    irregular = any(c.isupper() or c.isdigit() for c in piece[1:])
    if "/" in separator:
        return random_strings.total(piece) > -8 or (last and len(piece) < 10 and irregular)
    return random_strings.total(piece) > -16 or (len(piece) < 8 and irregular)


def _value(plain: str, start: int, end: int, score: int) -> tuple[int, int] | None:
    """(start, end) of the value a scored part belongs to, when it is a secret by its length,
    character mix and total; else None."""
    start, end = _grown(plain, start, end)
    value = plain[start:end]
    if len(set(value)) < _MIN_DISTINCT:
        return None
    lower, upper = value != value.upper(), value != value.lower()
    size = end - start
    if lower and upper and start and plain[start - 1] in "/-_+":
        # "ab/" may open a base64 value or be a name before it: it counts for the length, and stays.
        size += len(plain[max(0, start - 4):start].rpartition(" ")[2])
    if size < MIN_LENGTH:
        return None
    one_case = value.isalnum() and not (lower and upper)
    if not one_case and (_COMPOUND.fullmatch(value) or random_strings.total(value) <= 0):
        return None         # one odd spot in a compound name
    if one_case:
        needed = _SCORE_SOLID
    elif not (lower and upper):
        needed = _SCORE_DIGITS
    else:
        needed = (_SCORE_SOLID if _digit_changes(value) >= 3
                  else _SCORE_DIGITS if any(c.isdigit() for c in value) else _SCORE_LETTERS)
    return (start, end) if score >= needed else None


def _uncoded(raw: str) -> tuple[str, list[int]]:
    """`raw` decoded, and where each of its characters starts in `raw` (and the end)."""
    out: list[str] = []
    places: list[int] = []
    last = 0
    for code in _CODED.finditer(raw):
        out.append(raw[last:code.start()])
        places += range(last, code.start())
        number = code[1] or code[2]
        out.append(chr(int(number, 16)) if number else "/")
        places.append(code.start())
        last = code.end()
    out.append(raw[last:])
    places += range(last, len(raw) + 1)
    return "".join(out), places


def mask(text: str, place: Place, inner: Callable[[str], str], depth: int = 0) -> str:
    """`text` with its unlabelled secrets replaced by `place(value, kind)`. `inner` redacts
    text found inside an encoded value; `depth` counts how deep that is."""
    if "PRIVATE" in text:
        text = _PEM.sub(lambda m: m[1] + place(m[2].strip(), PRIVATE_KEY), text)
    text = _JWT.sub(lambda m: place(m[0], JWT), text)
    text = _ISSUED.sub(lambda m: place(m[0], API_KEY), text)
    masker = _Masker(place, inner, depth)
    text = _WRAPPED.sub(masker.wrapped, text)
    return _RUN.sub(masker.run, text)
