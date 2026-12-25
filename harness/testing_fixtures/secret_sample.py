"""The labelled sample the unlabelled-secret rule was tuned and measured on (P03).

Secrets are generated from a seed, never stored. Ordinary tokens come from this repository's
documents, tests, sources, API description and word lists; the kinds the agents reason with
(ids, hashes in file names, bundles, encoded objects) are built below with the text around them.

A third of both is held back: a token by its own hash, a generated secret by its seed. The rule
and its table were fitted on the other two thirds only.

    python -m harness.testing_fixtures.secret_sample report      caught and wrongly masked, per kind
    python -m harness.testing_fixtures.secret_sample ids         random secrets that pass as a record id
    python -m harness.testing_fixtures.secret_sample table       the bigram table of random_strings
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import random
import re
import string
import sys
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
SOURCES = ("docs/**/*.md", "harness/test_*.py", "harness/testing_fixtures/*", "harness/agents/*.py",
           "harness/validators/*.py", "burp-extension/src/**/*.java", "tools/seclists/*", "api/*.json")
TOKEN = re.compile(r"[A-Za-z0-9+/_=.~%-]{4,}")

LOWER, UPPER, DIGITS = string.ascii_lowercase, string.ascii_uppercase, string.digits
BASE62 = LOWER + UPPER + DIGITS

ALPHABETS: dict[str, str] = {
    "hex": "0123456789abcdef", "hex, upper case": "0123456789ABCDEF",
    "letters and digits": BASE62, "lower case and digits": LOWER + DIGITS,
    "upper case and digits": UPPER + DIGITS, "base32": UPPER + "234567",
    "mixed-case letters": LOWER + UPPER, "lower-case letters": LOWER,
}


def held_back(token: str) -> bool:
    return hashlib.sha256(token.encode()).digest()[0] % 3 == 0


def secrets_of(kind: str, count: int, *, held: bool, low: int = 20, high: int = 64) -> list[str]:
    """`count` generated secrets of `kind`, each `low` to `high` characters."""
    rng = random.Random(f"p03:{kind}:{'held back' if held else 'tuning'}")   # noqa: S311 - a test sample
    out = []
    for _ in range(count):
        size = rng.randint(low, high)
        if kind.startswith("base64"):
            raw = rng.randbytes(max(15, size * 3 // 4))
            coded = base64.urlsafe_b64encode(raw) if "url" in kind else base64.b64encode(raw)
            out.append(coded.decode().rstrip("=") if "url" in kind else coded.decode())
        else:
            out.append("".join(rng.choice(ALPHABETS[kind]) for _ in range(size)))
    return out


SECRET_KINDS = (*ALPHABETS, "base64", "base64url")


def repository_tokens() -> Iterator[str]:
    """Every distinct token of the listed files (never an answer key, never a target)."""
    seen: set[str] = set()
    for pattern in SOURCES:
        for path in sorted(ROOT.glob(pattern)):
            if "answer_key" in path.name.lower() or not path.is_file() or path.name == Path(__file__).name:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for token in TOKEN.findall(text):
                if token not in seen:
                    seen.add(token)
                    yield token


# -- what the agents reason with, with the text around it ------------------------

def _hex(rng: random.Random, n: int) -> str:
    return rng.randbytes((n + 1) // 2).hex()[:n]


def _word(rng: random.Random) -> str:
    return rng.choice(("vendor", "main", "runtime", "checkout", "profile", "account", "orders",
                       "dashboard", "settings", "polyfills", "product", "invoice", "navigation"))


def _b62(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(BASE62) for _ in range(n))


def _b64(data: str | bytes) -> str:
    return base64.b64encode(data.encode() if isinstance(data, str) else data).decode()


KEPT: dict[str, Callable[[random.Random], str]] = {
    "UUID as an id": lambda r: f"GET /api/orders/{uuid.UUID(int=r.getrandbits(128), version=4)}/items",
    "UUID in JSON": lambda r: json.dumps({"id": str(uuid.UUID(int=r.getrandbits(128), version=4)), "qty": 2}),
    "numeric id": lambda r: f'{{"id": {r.randint(1, 2**63)}, "user": {r.randint(1, 10**9)}}}',
    "hash in a file name": lambda r: f'<script src="/static/js/{_word(r)}.{_hex(r, r.choice((8, 16, 20, 32, 40, 64)))}.js">',
    "hash as a bundle name": lambda r: f'<link href="/assets/{_word(r)}-{_b62(r, r.choice((8, 10, 20, 22)))}.css" rel=x>',
    "ETag": lambda r: f'ETag: W/"{_hex(r, r.choice((20, 32, 40)))}"\r\nVary: Accept',
    "ETag in JSON": lambda r: json.dumps({"headers": {"ETag": f'"{_hex(r, 32)}"', "Server": "nginx"}}),
    "integrity hash": lambda r: f'integrity="sha384-{_b64(r.randbytes(48))}" crossorigin',
    "CSS classes": lambda r: (f'class="{_word(r).title()}_{_word(r)}__{_b62(r, 5)} css-{_hex(r, 7)}-{_word(r)}Container '
                              f'sc-{_b62(r, 6)} MuiButtonBase-root-{r.randint(1, 999)}"'),
    "base64 JSON": lambda r: "state=" + _b64(json.dumps({"user": _word(r), "role": "customer", "page": r.randint(1, 99)})),
    "base64 text": lambda r: "data: " + _b64(f"{_word(r)}:{_word(r)} page {r.randint(1, 99)} of the {_word(r)} list"),
    "PHP object": lambda r: 'O:4:"User":2:{s:4:"name";s:%d:"%s";s:5:"admin";b:0;}' % (len(w := _word(r)), w),
    "timestamps and versions": lambda r: (f"2026-0{r.randint(1, 9)}-1{r.randint(0, 9)}T0{r.randint(0, 9)}:14:07.{r.randint(100, 999)}Z "
                                          f"v{r.randint(1, 20)}.{r.randint(0, 40)}.{r.randint(0, 9)}-beta.{r.randint(1, 9)} {r.randint(10**12, 2 * 10**12)}"),
    "harness markers": lambda r: (f"harness_authz_{_hex(r, 24)} av_{_hex(r, 24)}:attack: oob{_hex(r, 32)} hx{_hex(r, 20)} "
                                  f"<<<UNTRUSTED-DATA-{_hex(r, 16)}>>> race-{_hex(r, 12)}@example.test"),
    "harness ids": lambda r: f'"finding_id": "{_hex(r, 16)}", "id": "sql_injection_validation:{_hex(r, 20)}", "att-{_hex(r, 16)}"',
}


def kept_samples(kind: str, count: int, *, held: bool) -> list[str]:
    rng = random.Random(f"p03:kept:{kind}:{'held back' if held else 'tuning'}")   # noqa: S311
    return [KEPT[kind](rng) for _ in range(count)]


# -- record ids (record_ids.py) ---------------------------------------------------

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _digits(number: int, alphabet: str, size: int) -> str:
    out = ""
    for _ in range(size):
        number, rest = divmod(number, len(alphabet))
        out = alphabet[rest] + out
    return out


def record_id(kind: str, rng: random.Random, at: int = 0) -> str:
    """A record id made at `at` (seconds; a time from 2012 to 2030 when 0)."""
    at = at or rng.randint(1_325_376_000, 1_893_456_000)
    ms = at * 1000 + rng.randrange(1000)
    if kind == "ObjectId":
        return f"{at:08x}" + _hex(rng, 16)
    if kind in ("ULID", "ULID, lower case"):
        value = _digits(ms, CROCKFORD, 10) + "".join(rng.choice(CROCKFORD) for _ in range(16))
        return value if kind == "ULID" else value.lower()
    if kind == "CUID":
        return "c" + _digits(ms, DIGITS + LOWER, 8) + "".join(rng.choice(DIGITS + LOWER) for _ in range(16))
    return _digits(((at - 1_400_000_000) << 128) + rng.getrandbits(128), DIGITS + UPPER + LOWER, 27)


ID_KINDS = ("ObjectId", "ULID", "ULID, lower case", "CUID", "KSUID")
ID_PLACES = {"path segment": "GET /orders/{}/items", "query or form value": "?page=2&order_id={}&x=1",
             "JSON value": '{{"orderId": "{}", "qty": 2}}', "JSON array": '{{"orderIds": ["{}"], "qty": 2}}',
             "anywhere else": "the code is {} today"}
# Random strings with the length and alphabet of each format.
ID_LOOKALIKES = {"24 hex digits": ("0123456789abcdef", 24), "26 of base32 (ULID)": (CROCKFORD, 26),
                 "25 lower-case letters and digits (CUID)": (LOWER + DIGITS, 25),
                 "27 letters and digits (KSUID)": (BASE62, 27)}


def id_report(count: int = 4000) -> list[tuple[str, str, int, int]]:
    """(look-alike, place, still readable, total): random secrets that pass as a record id."""
    from harness.cloud_redaction import redact_pair
    rows = []
    for name, (alphabet, size) in ID_LOOKALIKES.items():
        rng = random.Random(f"p03:ids:{name}")   # noqa: S311
        values = ["".join(rng.choice(alphabet) for _ in range(size)) for _ in range(count)]
        for place, text in ID_PLACES.items():
            left = sum(v in redact_pair("", text.format(v), known=[])[1] for v in values)
            rows.append((name, place, left, count))
    return rows


# -- the table -------------------------------------------------------------------

CLASSES = "aA0-_/+"      # lower case, upper case, digit, then the four separators


def _klass(c: str) -> int:
    return 0 if c in LOWER else 1 if c in UPPER else 2 if c in DIGITS else CLASSES.index(c)


def _counts(tokens: Iterator[str]) -> tuple[Counter[str], Counter[tuple[int, int]]]:
    letters: Counter[str] = Counter()
    classes: Counter[tuple[int, int]] = Counter()
    for token in tokens:
        for part in re.split(r"[^A-Za-z0-9+/_-]+", token):
            for a, b in zip(part, part[1:]):
                classes[_klass(a), _klass(b)] += 1
                if a.isalpha() and b.isalpha():
                    letters[(a + b).lower()] += 1
    return letters, classes


def table() -> tuple[list[str], list[str]]:
    """(letter rows, class rows) in quarter bits, `ascii_letters[26 + value]`: log2 of how much likelier
    a step is in a random string than in an ordinary one."""
    plain = _counts(t for t in repository_tokens() if not held_back(t))
    rand = _counts(s for kind in SECRET_KINDS for s in secrets_of(kind, 4000, held=False))

    def row(a: object, others: list[object], ordinary: Counter[Any], generated: Counter[Any],
            key: Callable[[object, object], object]) -> str:
        total_o = sum(ordinary[key(a, b)] for b in others) + len(others)
        total_g = sum(generated[key(a, b)] for b in others) + len(others)
        steps = [math.log2(((generated[key(a, b)] + 1) / total_g) / ((ordinary[key(a, b)] + 1) / total_o))
                 for b in others]
        return "".join(string.ascii_letters[26 + max(-26, min(25, round(4 * s)))] for s in steps)
    return ([row(a, list(LOWER), plain[0], rand[0], lambda x, y: f"{x}{y}") for a in LOWER],
            [row(a, list(range(len(CLASSES))), plain[1], rand[1], lambda x, y: (x, y))
             for a in range(len(CLASSES))])


# -- the report ------------------------------------------------------------------

def leaked(secret: str, text: str) -> bool:
    """Whether 8 characters in a row of `secret` are still in `text`."""
    return any(secret[i:i + 8] in text for i in range(len(secret) - 7))


def report(*, held: bool, count: int = 2000) -> list[tuple[str, str, int, int]]:
    """(part, kind, masked, total) rows for one part of the sample."""
    from harness.cloud_redaction import redact_pair
    rows = []
    for kind in SECRET_KINDS:
        sample = secrets_of(kind, count, held=held)
        rows.append(("secret", kind, sum(not leaked(s, redact_pair("", f'{{"note": "{s}"}}', known=[])[1])
                                         for s in sample), len(sample)))
    for kind in KEPT:
        texts = kept_samples(kind, count // 4, held=held)
        rows.append(("kept", kind, sum(redact_pair("", t, known=[])[1] != t for t in texts), len(texts)))
    tokens = [t for t in repository_tokens() if held_back(t) == held]
    wrong = {t for t in tokens if redact_pair("", f"see {t} here", known=[])[1] != f"see {t} here"}
    for name, chosen in (("repository tokens, all", tokens),
                         ("repository tokens of 20 or more characters", [t for t in tokens if len(t) >= 20])):
        rows.append(("ordinary", name, sum(t in wrong for t in chosen), len(chosen)))
    return rows


def main(argv: list[str]) -> int:
    if argv[:1] == ["table"]:
        for rows in table():
            print("\n".join(repr(r) for r in rows), end="\n\n")
        return 0
    if argv[:1] == ["ids"]:
        for name, place, left, total in id_report():
            print(f"  {name:42} {place:20} {left:5} of {total:5}  {100 * left / total:6.2f} %")
        return 0
    for held in (False, True):
        print("held back" if held else "tuning part")
        for part, kind, masked, total in report(held=held):
            print(f"  {part:9} {kind:45} {masked:6} of {total:6}  {100 * masked / total:6.2f} %")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
