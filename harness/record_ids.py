"""Record ids that look like secrets, told apart by their format and the place they stand in.

An agent that tests object access has to read and write out the ids of a record. Some databases
make them as long random-looking strings, so unlabelled_secrets keeps one readable when both hold:

- its format is one of these, with a creation time from 2009 to 2040 inside:
      MongoDB ObjectId   24 hex digits, the first 8 a time
      ULID               26 characters of Crockford's base32, the first 10 a time
      CUID               "c" and 24 lower-case letters or digits, the first 8 of them a time
      KSUID              27 letters or digits, 20 bytes that start with a time
- it is a whole path segment (/orders/<id>), or the whole value of a query, form or JSON field
  whose name ends in id, uuid, guid or ref (order_id=<id>, "_id": "<id>"), or an element of a
  JSON array under the plural of such a name ("orderIds": ["<id>", ...]);

and never when that name, or the path segment before it, speaks of a secret (`session_id`,
/reset-password/<id>). A random secret of the same format in such a place does pass: how many is
measured by `python -m harness.testing_fixtures.secret_sample ids`.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

_FIRST = int(datetime(2009, 1, 1, tzinfo=timezone.utc).timestamp())
_LAST = int(datetime(2041, 1, 1, tzinfo=timezone.utc).timestamp())      # to the end of 2040

_OBJECT_ID = re.compile(r"[0-9a-f]{24}|[0-9A-F]{24}")
_ULID = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}|[0-7][0-9a-hjkmnp-tv-z]{25}")
_CUID = re.compile(r"c[0-9a-z]{24}")
_KSUID = re.compile(r"[0-9A-Za-z]{27}")
_CROCKFORD = {c: i for i, c in enumerate("0123456789ABCDEFGHJKMNPQRSTVWXYZ")}
_BASE62 = {c: i for i, c in enumerate("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")}
_KSUID_EPOCH = 1_400_000_000

# A name in its words: orderId, order_id, order-id, ORDER_ID.
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_ID_WORDS = frozenset({"id", "uuid", "guid", "ref"})
# Lower-case names run together: "orderid". These end in "id" and name something else.
_NOT_AN_ID = re.compile(r"(?:valid|paid|void|grid|android|bid|kid|solid|fluid|raid|avoid|hid|rapid|liquid)$")
_SECRET_NAME = re.compile(
    r"sess|token|secret|passw|pwd|apikey|verif|confirm|invit|activat|unsubscri|magic|credential|[cx]srf|signature"
    r"|auth(?!or(?:s|ed|ity|ities|id|ids|ship)?$)")
_SECRET_WORDS = frozenset({"sid", "key", "keys", "reset", "resets", "api", "apis", "jwt", "otp", "nonce", "sig", "hmac"})

_NAME = r"([A-Za-z_$][A-Za-z0-9_$.-]{0,63})"
_FIELD = re.compile(rf"(?<![A-Za-z0-9_$.-]){_NAME}(?:=|\\*[\"']?\s?:\s?\\*[\"'])$")
_ARRAY = re.compile(rf"(?<![A-Za-z0-9_$.-]){_NAME}\\*[\"']?\s?:\s?\[\s{{0,16}}\\*[\"']$")
_NEXT_ELEMENT = re.compile(r"\\*[\"']\s{0,16}(?:\\+[rn]\s{0,16}){0,2},\s{0,16}(?:\\+[rn]\s{0,16}){0,2}\\*[\"']")
_NOT_SEGMENT = re.compile(r"[/\s\"'<>()=&?#,;\\]")
_ENDS_SEGMENT = re.compile(r"(?:[/?#\s\"'\\<>(),;&]|$)")
_ENDS_VALUE = re.compile(r"(?:[&#\s\"'\\<>,;]|$)")
BEFORE = 128             # how much text before a value decides


def _in_range(seconds: int) -> bool:
    return _FIRST <= seconds < _LAST


def _number(digits: str, alphabet: dict[str, int]) -> int:
    value = 0
    for c in digits:
        value = value * len(alphabet) + alphabet[c]
    return value


def has_format(value: str) -> bool:
    """Whether `value` is a record id of a known format with a plausible creation time."""
    if _OBJECT_ID.fullmatch(value):
        return _in_range(int(value[:8], 16))
    if _ULID.fullmatch(value):
        return _in_range(_number(value[:10].upper(), _CROCKFORD) // 1000)
    if _CUID.fullmatch(value):
        return _in_range(int(value[1:9], 36) // 1000)
    if _KSUID.fullmatch(value):
        number = _number(value, _BASE62)
        return number < 2 ** 160 and _in_range((number >> 128) + _KSUID_EPOCH)
    return False


def _words(name: str) -> list[str]:
    return [w.lower() for w in _WORDS.findall(name)]


def names_a_secret(name: str) -> bool:
    lowered = name.lower()
    words = _words(name)
    return (not _SECRET_WORDS.isdisjoint(words) or any(_SECRET_NAME.search(w) for w in words)
            or bool(_SECRET_NAME.search(re.sub(r"[^a-z]", "", lowered))))


def names_an_id(name: str, *, plural: bool = False) -> bool:
    """Whether a field called `name` holds a record id (with `plural`, a list of them)."""
    words = _words(name)
    if not words or names_a_secret(name):
        return False
    last = words[-1]
    if plural:
        if not last.endswith("s"):
            return False
        last = last[:-1]
    return last in _ID_WORDS or (last.endswith(("id", "uuid")) and not _NOT_AN_ID.search(last))


class RecordIds:
    """The rule for one text, read from its start to its end. An array is followed from element
    to element, so a long one costs no more than its length."""

    def __init__(self) -> None:
        self._element_end = -1

    def holds(self, text: str, start: int, end: int, value: str) -> bool:
        if len(value) not in (24, 25, 26, 27) or not has_format(value):
            return False
        before = text[max(0, start - BEFORE):start]
        after = text[end:end + 1]
        if before.endswith("/"):
            segment = _NOT_SEGMENT.split(before[:-1].rstrip("\\"))[-1]
            # "//<value>" is a host, not a path.
            return bool(_ENDS_SEGMENT.match(after) and not before.endswith("//")
                        and not names_a_secret(segment))
        if not _ENDS_VALUE.match(after):
            return False
        field = _FIELD.search(before)
        if field:
            return names_an_id(field[1])
        array = _ARRAY.search(before)
        inside = bool(array and names_an_id(array[1], plural=True)) or (
            self._element_end >= 0 and start - self._element_end <= 64
            and _NEXT_ELEMENT.fullmatch(text, self._element_end, start) is not None)
        self._element_end = end if inside else -1
        return inside
