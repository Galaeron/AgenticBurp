"""Secrets nothing labels are masked, and what the agents reason with stays readable
(harness/unlabelled_secrets.py, harness/random_strings.py).

Secrets are generated here (testing_fixtures/secret_sample.py), never written down. Controls: the
same text with the switch off, and each look-alike that must stay as it is.
"""
from __future__ import annotations

import base64
import json
import pickle
import random
import re
import struct
import time
import unittest
from urllib.parse import quote

from harness import cloud_redaction, masked_values, unlabelled_secrets
from harness.testing_fixtures import secret_sample as sample
from harness.testing_fixtures.machine_speed import allowance
from harness.unsafe_agent.traffic import TrafficLog, stored_doc


def clean(text: str, *, unlabelled: bool = True) -> str:
    return cloud_redaction.redact_pair("", text, known=[], unlabelled=unlabelled)[1]


def secret(kind: str = "letters and digits", size: int = 32, n: int = 0) -> str:
    return sample.secrets_of(kind, n + 1, held=False, low=size, high=size)[n]


class CaughtTests(unittest.TestCase):
    def test_a_secret_is_masked_wherever_it_stands(self):
        for kind in ("hex", "letters and digits", "base64", "base64url"):
            s = secret(kind, 40)
            for place in ('{{"note": "{0}"}}', "X-Build-Info: {0}\r\nHost: a.test", "GET /reset/{0}/confirm HTTP/1.1",
                          "GET /r?next=%2Fhome&k={0}&page=2", "the page shows {0} to everyone", "({0}).",
                          '<input name="ref" value="{0}" data-page="2">', "<a data-x='{0}'>",
                          "var cfg = {{k: '{0}', n: 2}};", 'init("{0}");', "`{0}`", "id:{0};", "{0}"):
                with self.subTest(kind=kind, place=place):
                    text = place.format(s)
                    self.assertEqual(clean(text), place.format("[REDACTED-RANDOM-1]"
                                                               + s[len(s.rstrip("=")):]))
                    self.assertEqual(clean(text, unlabelled=False), text)

    def test_encoded_and_escaped_values_are_read_whole(self):
        s = next(x for x in sample.secrets_of("base64", 200, held=False) if "/" in x and "+" in x)
        same = "[REDACTED-RANDOM-1]"
        for text in (quote(s, safe=""), quote(quote(s, safe=""), safe=""), "".join(f"%{ord(c):02x}" for c in s),
                     s.replace("/", "\\/"), s.replace("+", "\\u002b").replace("/", "\\\\/")):
            with self.subTest(text=text):
                self.assertTrue(clean(f'k="{text}" and {s}').startswith(f'k="{same}'))
                self.assertIn(f"and {same}", clean(f'k="{text}" and {s}'))   # one value, one placeholder
        # The letter of an escape is not read as the first letter of the value.
        self.assertEqual(clean(json.dumps(f"a\n{secret()}")), json.dumps(f"a\n{same}"))

    def test_a_value_split_by_a_line_break(self):
        s = secret(size=26)
        for gap in ("\n", "\r\n", "\n    ", "\\n", "\\r\\n", "\\\\n"):
            with self.subTest(gap=gap):
                out = clean(f"the code is {s[:13]}{gap}{s[13:]} today")
                self.assertFalse(sample.leaked(s[:13], out) or sample.leaked(s[13:], out), out)
                self.assertTrue(out.endswith(" today"))
        # Control: short references listed one a line are values of their own.
        listed = "".join(f"{secret('hex', 12, n)}\n" for n in range(6))
        self.assertEqual(clean(listed), listed)

    def test_private_keys_and_published_formats(self):
        body = "\n".join(secret("base64", 64, n)[:64] for n in range(4))
        for gap in ("\n", "\\n"):
            for name in ("RSA PRIVATE KEY", "PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"):
                pem = f"-----BEGIN {name}-----\n{body}\n-----END {name}-----".replace("\n", gap)
                self.assertEqual(clean(f"x {pem} y"), f"x -----BEGIN {name}-----[REDACTED-PRIVATEKEY-1]"
                                                      f"-----END {name}----- y")
        token = ".".join(base64.urlsafe_b64encode(part).decode().rstrip("=") for part in (
            b'{"alg":"HS256"}', b'{"sub":"alice"}', secret(size=24).encode()))
        self.assertEqual(clean(json.dumps(f"\n{token}")), '"\\n[REDACTED-JWT-1]"')
        letters = secret(size=36)
        for key in ("sk" + "_live_" + letters[:24], "SG" + f".{letters[:22]}.{letters}", "npm" + "_" + letters,
                    "GOC" + "SPX-" + letters[:28], "ASIA" + secret("upper case and digits", 20)[:16],
                    "sk" + "-or-" + letters):
            with self.subTest(prefix=key[:6]):
                self.assertEqual(clean(f"use {key} here"), "use [REDACTED-APIKEY-1] here")
                self.assertEqual(clean(json.dumps(f"\n{key}")), '"\\n[REDACTED-APIKEY-1]"')

    def test_the_measured_targets_hold(self):
        """Every kind of generated secret is masked but for one in a thousand, on both parts."""
        for held in (False, True):
            for kind in sample.SECRET_KINDS:
                values = sample.secrets_of(kind, 1000, held=held)
                left = [s for s in values if sample.leaked(s, clean(f"v={s};"))]
                self.assertLessEqual(len(left), 1, (kind, held, left))


class KeptTests(unittest.TestCase):
    def test_what_the_agents_reason_with_arrives_unchanged(self):
        for kind in sample.KEPT:
            texts = sample.kept_samples(kind, 200, held=False) + sample.kept_samples(kind, 200, held=True)
            changed = [t for t in texts if clean(t) != t]
            self.assertLessEqual(len(changed), len(texts) // 100, (kind, changed[:2]))

    def test_ordinary_tokens_of_the_repository(self):
        tokens = random.Random(5).sample(sorted(sample.repository_tokens()), 6000)
        wrong = [t for t in tokens if clean(t) != t]
        self.assertLessEqual(len(wrong), 60, wrong[:20])

    def test_a_context_keeps_only_what_it_names(self):
        digest = secret("hex", 32)
        for kept in (f'ETag: "{digest}"', f'\\"etag\\": \\"W/\\\\\\"{digest}', f"/js/app.{digest}.js",
                     f"/js/app.{digest}.chunk.min.css", f"sha256:{digest}{digest}"):
            self.assertEqual(clean(kept), kept)
        for masked in (f'X-Tag: "{digest}"', f"/files/{digest}.pdf", f"/js/app/{digest}/x.js",
                       f"/js/{secret(size=40)}.js", f"etag of the page and then {digest}"):
            with self.subTest(text=masked):
                self.assertIn("[REDACTED-RANDOM-1]", clean(masked))

    def test_names_paths_and_boundaries(self):
        for text in ("simWaitForWorkThreads", "R15/R19/R20/R21/R25/R28", "a" * 40, "ABABABABABABABABABABAB",
                     "----WebKitFormBoundary" + secret(size=16), "boundary=" + secret(size=24)):
            self.assertEqual(clean(text), text)

    def test_a_file_in_base64_keeps_the_bytes_that_name_its_type(self):
        self.assertEqual(clean("data:image/png;base64,iVBORw0KGgo" + secret()),
                         "data:image/png;base64,iVBORw0KGgo[REDACTED-RANDOM-1]")

    def test_advisory_ids(self):
        link = "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"
        self.assertEqual(clean(link), link)
        self.assertNotEqual(clean(link + secret()), link + secret())

    def test_numbers_are_ids_while_they_fit_in_64_bits(self):
        for number in ("18446744073709551615", "9007199254740993", "4111111111111111"):
            self.assertEqual(clean(f'"id": {number}'), f'"id": {number}')
        self.assertIn("[REDACTED-RANDOM-1]", clean("k=" + "8263917450" * 3))

    def test_no_prompt_or_payload_of_the_harness_changes(self):
        from harness import payload_library
        from harness.agents import get_all_agent_classes
        from harness.unsafe_agent.loop import SYSTEM_PROMPT
        from harness.unsafe_agent.shell import PROMPT
        prompts = [cls(None, "m")._system_prompt() for cls in get_all_agent_classes().values()]
        prompts += [p.read_text(encoding="utf-8") for p in (sample.ROOT / "harness/prompts").rglob("*.md")]
        self.assertGreater(len(prompts), 40)
        sent = [p.value for c in payload_library._LIBRARY for p in payload_library.payloads(c)]
        self.assertGreater(len(sent), 10)
        for text in [*prompts, *sent, SYSTEM_PROMPT, PROMPT]:
            self.assertEqual(clean(text), clean(text, unlabelled=False))

    def test_the_unsafe_agents_references_stay_only_while_its_log_lives(self):
        log = TrafficLog()
        ref = log.add(stored_doc(method="GET", url="http://a.test/"))
        other = secret("hex", 64)
        self.assertEqual(clean(f'"ref": "{ref}", "x": "{other}"'), f'"ref": "{ref}", "x": "[REDACTED-RANDOM-1]"')
        del log
        self.assertNotIn(ref, clean(f'"ref": "{ref}"'))


class EncodedObjectTests(unittest.TestCase):
    def test_readable_text_keeps_its_structure(self):
        s = secret()
        for coded, back in ((lambda b: base64.b64encode(b).decode(), base64.b64decode),
                            (lambda b: base64.urlsafe_b64encode(b).decode().rstrip("="),
                             lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))),
                            (bytes.hex, bytes.fromhex)):
            plain = json.dumps({"user": "alice", "role": "admin", "k": s})
            out = clean("state=" + coded(plain.encode()))
            self.assertEqual(json.loads(back(out[6:])), {"user": "alice", "role": "admin", "k": "[REDACTED-RANDOM-1]"})
            # Control: nothing secret inside, nothing changed.
            harmless = "state=" + coded(b'{"user": "alice", "role": "admin", "page": 3}')
            self.assertEqual(clean(harmless), harmless)

    def test_serialised_objects_still_parse(self):
        s = secret(size=33)
        text = "o=" + base64.b64encode(pickle.dumps({"user": "bob", "key": s, "n": 3}, 4)).decode()
        value = pickle.loads(base64.b64decode(clean(text)[2:]))   # noqa: S301 - our own bytes
        self.assertEqual((value["user"], value["n"], len(value["key"])), ("bob", 3, 33))
        self.assertTrue(value["key"].startswith("[REDACTED-RANDOM-1]"))

    def test_text_behind_a_secret_in_an_object_stays_in_its_place(self):
        data = b"\xac\xed\0\5t\0\x30id=" + secret(size=30).encode() + b";role=customer"
        out = base64.b64decode(clean("s=" + base64.b64encode(data).decode())[2:])
        self.assertEqual((len(out), out[-14:]), (len(data), b";role=customer"))

    def test_a_java_object_keeps_every_byte_but_the_secret(self):
        for size in (24, 48, 60, 90):       # the length byte is a space, a digit, "<", "Z"
            s = secret(size=size)
            head = b"\xac\xed\0\5sr\0\x10com.shop.Session" + bytes(7) + b"\1\2\0\0xpt" + struct.pack(">H", size)
            data = head + s.encode() + b"t\0\5alice"
            out = base64.b64decode(clean("s=" + base64.b64encode(data).decode())[2:])
            with self.subTest(size=size):
                self.assertEqual((len(out), out[:len(head)], out[-8:]), (len(data), head, data[-8:]))
                self.assertNotIn(s[:8].encode(), out)
                self.assertIn(b"[REDACTED-RANDOM-1]", out)


class RuleTests(unittest.TestCase):
    def test_switch_off_is_the_masking_there_was(self):
        s = secret()
        text = f"Cookie: sid={s}\nnote: {s[::-1]}\nX-Api-Key: {s}x"
        out, counts = cloud_redaction.redact_pair("", text, known=[], unlabelled=False)[1:]
        self.assertEqual(out, f"Cookie: sid=[REDACTED-COOKIE-1]\nnote: {s[::-1]}\nX-Api-Key: [REDACTED-CREDENTIAL-1]")
        self.assertEqual(counts, {"COOKIE": 1, "CREDENTIAL": 1})

    def test_numbering_and_counts(self):
        a, b = secret(n=0), secret(n=1)
        system, user, counts = cloud_redaction.redact_pair(f"see {a}", f"{b} {a}\nCookie: s={a}", known=[])
        self.assertEqual((system, user), ("see [REDACTED-RANDOM-1]", "[REDACTED-RANDOM-2] [REDACTED-RANDOM-1]\n"
                                                                     "Cookie: s=[REDACTED-RANDOM-1]"))
        self.assertEqual(counts, {"RANDOM": 2})

    def test_a_value_found_two_ways_counts_once(self):
        text = f"Qz7Kd_{secret('hex', 24)}_Xk9Lm"
        out, counts = cloud_redaction.redact_pair("", text, known=[])[1:]
        self.assertEqual((out, counts), ("[REDACTED-RANDOM-1]", {"RANDOM": 1}))

    def test_masking_twice_changes_nothing_more(self):
        once = clean(" ".join(secret(k, 40) for k in sample.SECRET_KINDS) + f"\nCookie: a={secret(n=3)}")
        self.assertEqual(clean(once), once)

    def test_every_kind_is_one_the_senders_refuse(self):
        kinds = {unlabelled_secrets.RANDOM, unlabelled_secrets.PRIVATE_KEY, unlabelled_secrets.API_KEY,
                 unlabelled_secrets.JWT}
        with open(cloud_redaction.__file__, encoding="utf-8") as f:
            source = f.read()
        kinds |= set(re.findall(r'placeholder\([^()]*(?:\([^()]*\))?[^()]*, [\'"]([A-Z]+)[\'"]\)', source))
        self.assertEqual(kinds, set(masked_values.KINDS))


class SpeedTests(unittest.TestCase):
    """1 MB in under a second, and no text that makes a pattern go over it again and again."""
    SIZE = 1_000_000

    def _seconds(self, unit: str) -> float:
        text = (unit * (self.SIZE // len(unit) + 1))[:self.SIZE]
        best = 9.0
        for _ in range(3):          # another process may hold the machine for one of them
            started = time.process_time()
            clean(text)
            best = min(best, time.process_time() - started)
            if best < 0.5:
                break
        return best

    def test_prose_json_and_secrets(self):
        manual = (sample.ROOT / "docs/USER_MANUAL.md").read_text(encoding="utf-8")
        api = json.dumps(json.dumps(json.loads((sample.ROOT / "api/openapi.json").read_text(encoding="utf-8"))))
        many = "\n".join(f'"note": "{s}", "page": 2, "text": "a sentence of ordinary words"'
                         for s in sample.secrets_of("base64url", 3000, held=False))
        for name, text in (("prose", manual), ("json", api), ("secrets", many),
                           ("one value", "".join(sample.secrets_of("base64", 24000, held=False)))):
            with self.subTest(name):
                self.assertLess(self._seconds(text), allowance(1.0))

    def test_hostile_text(self):
        for unit in ("\n", " ", "\\", "%", "%25", "%41", "ab\\/", "-", "a-", "aB1/", "aBx9-_", "-eyJaaaa",
                     "eyJaaaa.", "-----BEGIN PRIVATE KEY-----", "-----BEGIN ", "9", "ab\nc", "ab\\n", '"a":"\\"',
                     "a", "3f2504e0-4f89-", "sha256-", "rO0AB", "etag: "):
            with self.subTest(unit=unit):
                self.assertLess(self._seconds(unit), allowance(1.0))

    def test_the_rewritten_patterns_match_what_the_old_ones_did(self):
        old_cookie = re.compile(r"(?im)^(\s*(set-cookie|cookie)\s*:\s*)(.*)$")
        old_header = re.compile(r"(?m)^(\s*([A-Za-z][A-Za-z0-9_-]*)\s*:[ \t]*)(\S.*)$")
        old_jwt = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
        rng, tokens = random.Random(3), 0

        def shown(m):
            return f"{m[1]}<{m[2]}|{m[3]}>"
        for _ in range(8000):
            text = "".join(rng.choices(["\n", " ", "\r", "\t", "\x0b", "\u2028", "Cookie", ":", "a=b", "X-Key", "é"],
                                       k=rng.randint(1, 12)))
            self.assertEqual(old_cookie.sub(shown, text), cloud_redaction._COOKIE_LINE_RE.sub(shown, text))
            self.assertEqual(old_header.sub(shown, text), cloud_redaction._HEADER_LINE_RE.sub(shown, text))
            text = "".join(rng.choices(["eyJ", "aaaa", "a", "-", ".", "é", "_", " "],
                                       weights=[5, 5, 1, 1, 5, .3, .5, .3], k=rng.randint(3, 16)))
            expected = old_jwt.sub("<T>", text)
            tokens += expected != text
            self.assertEqual(expected, cloud_redaction._JWT_RE.sub(lambda m: m[1] + "<T>", text))
        self.assertGreater(tokens, 50)


if __name__ == "__main__":
    unittest.main()
