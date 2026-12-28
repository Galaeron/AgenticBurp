"""Which parts of a string look random: the score behind the unlabelled-secret mask.

`spans(text)` finds the stretches of a string of letters, digits and `+ / - _` that look
generated rather than written. Each step from one character to the next gets a weight: how much
likelier it is in a random string than in an ordinary one, in quarter bits. Words, identifiers,
paths, numbers and dates run up a negative total; random text of any common alphabet (hex, base32,
base62, base64) a positive one, about five quarter bits a character. A stretch counts when its
total reaches MIN_SCORE.

Two tables hold the weights, one for the letter pair whatever its case and one for the kind of
character. They were counted by `python -m harness.testing_fixtures.secret_sample table` on two thirds of
its sample. One pass, constant work a character, no pattern matching.
"""
from __future__ import annotations

import string

# Row = the first letter, column = the second; ascii_letters[26 + weight].
_LETTERS = (
    "UEzAYJyZzZHtxtZxWtwrCFJHFZ vKJJwMMVyyTrISsLWzwKrZXXyX wSHSxQVsCZvvNUoTZyFsCRSZFZ wILGqKALqUWEDLwFWyvIALQRBZ "
    "BOAxKGDRKQXwAtNCGrpvNCIAJZ vONRxzMXnZZyVOtNXtHAxWXNKZ uNJWmLEBvZWEIACNTxyGzQSZQU pNRRnVUSwZZRMLrLMCHAIZZZHL "
    "EKywzFAZWWSyBqwDUAutWAZJZH wNSNnRRHITMLPItMSSpGzRwTRK FGLGlCKVtQRDQxGIONwGDSHZOR uIPArxVUsZTvILtOZNAAALVZAZ "
    "rDOHoLMTuZVFCPuuYQzPDYZZNZ xNxtuzuRCLHEKHwIYLxrGGWZMZ FBDzNEEZHXDyApBAZsAzwDzNWZ sMNDsOTGyZUuOUuyZsBwDSRSDZ "
    "NQUPMXXQRUTrOXPOTNIOjROOSV vODBoIFYvZHFBCtLZEyyzDSZBZ DRBUpMYBxVIKKOBBKJvoAWGZKZ wNENoLQvtZZILQwIYxwBBSNPCZ "
    "CEEBuMHZzZZxCrQxZtusYZZYVU pTSYlWQXtZYVWZEWZSMSGZZZUZ wQMLtNOyrVSAMtuDXvwBOWKUTW wQtMuJYHyQWOEPJsWMAoUOWDBV "
    "CCBGzHIPBGRxzxDrVHqwPLERNB tNMEkOWJzJNKJSCSGLIMLLNMIC"
).split()
# Lower case, upper case, digit, "-", "_", "/", "+"; the same order across.
_KINDS = (
    "yMTresN vBSoiwI CQxfhgA yKBjUEC vJSZHJU wKGwqrZ xJBeixs"
).split()

BREAK = " "               # a character outside the alphabet: it ends every stretch
MIN_SCORE = 8             # quarter bits; the caller asks for more by what a stretch is made of
_DROP = 48                # a total this far below its best ends the stretch
_NO = -10_000


def _weights() -> list[int]:
    def kind(c: str) -> int:
        return (0 if c in string.ascii_lowercase else 1 if c in string.ascii_uppercase
                else 2 if c in string.digits else 3 + "-_/+".index(c))

    alphabet = string.ascii_letters + string.digits + "-_/+"
    unit = {c: i - 26 for i, c in enumerate(string.ascii_letters)}
    table = [_NO] * (128 * 128)
    for a in alphabet:
        for b in alphabet:
            weight = unit[_KINDS[kind(a)][kind(b)]]
            if a.isalpha() and b.isalpha():
                weight += unit[_LETTERS[ord(a.lower()) - 97][ord(b.lower()) - 97]]
            table[ord(a) * 128 + ord(b)] = weight
    return table


def total(text: str) -> int:
    """The weights of `text` added up: above 0 when it looks more random than written."""
    data = text.encode("ascii", "replace")
    return sum(_WEIGHTS[a * 128 + b] for a, b in zip(data, data[1:]))


_WEIGHTS = _weights()


def spans(text: str) -> list[tuple[int, int, int]]:
    """(start, end, score) of every stretch of ASCII `text` that looks random."""
    out: list[tuple[int, int, int]] = []
    weights = _WEIGHTS
    total = best = start = end = 0
    previous = 32
    for i, char in enumerate(text.encode("ascii", "replace")):
        total += weights[previous * 128 + char]
        previous = char
        if total > best:
            best, end = total, i + 1
        elif total <= 0 or total < best - _DROP:
            if best >= MIN_SCORE:
                out.append((start, end, best))
            total = best = 0
            start = i
    if best >= MIN_SCORE:
        out.append((start, end, best))
    return out
