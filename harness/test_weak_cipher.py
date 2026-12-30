"""validators.weak_cipher: what confirms, what only looks like it, and what chance gives (P26)."""
import asyncio
import base64
import functools
import hashlib
import hmac
import random
import unittest
import zlib
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_run import make_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import value_probe, weak_cipher_validator
from harness.validators.weak_cipher_validator import MOST_ASKED, WeakCipherValidator, runs

setUpModule, tearDownModule = module_temp_store()
KEY = bytes(range(16))


async def _no_wait(*_a, **_kw):
    return None


def aes(mode, text, *, before=b"user=", size=16):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    raw = before + text.encode()
    pad = size - len(raw) % size
    worker = Cipher(algorithms.AES(KEY), mode).encryptor()
    return worker.update(raw + bytes([pad]) * pad) + worker.finalize()


class WeakCipherTests(unittest.TestCase):
    def ask(self, app, *, query=(("name", "kim"),), method="GET", run=None, seed=0, header=False):
        """The result of the check and how many requests it sent, against `app(query) -> (status, text)`."""
        sent, drawn, orders = [], random.Random(f"bytes {seed}"), random.Random(f"order {seed}")
        run = run or make_run()
        run.probed_inputs.clear()
        exchange = HttpExchange(url="http://127.0.0.1/make?" + urlencode(query), method=method, response_status=200, response_body="")
        finding = Finding(vulnerability_class="weak_cipher", severity="medium", confidence=0.5, summary="s", evidence="",
                          suggested_test="", basis="derived", finding_id="f1")

        async def execute(request, **_kw):
            sent.append(dict(parse_qsl(urlsplit(request.url).query)))
            status, text = app(sent[-1])
            return SimpleNamespace(executed=True, ok=True, status=status, body="<p>made</p>" if header else f"<p v='{text}'>made</p>",
                                   headers={"Set-Cookie": f"v={text}; Path=/"} if header else {}, artifact_id="", error="", outcome="ok")
        with mock.patch.object(run, "target_transport", lambda: SimpleNamespace(execute=execute)), \
                mock.patch.object(value_probe.global_throttle, "acquire", _no_wait), \
                mock.patch("harness.validators.random_order.secrets", SimpleNamespace(SystemRandom=lambda: orders)), \
                mock.patch.object(weak_cipher_validator, "secrets", SimpleNamespace(token_bytes=drawn.randbytes, choice=drawn.choice,
                                                                                   randbelow=drawn.randrange)):
            check = WeakCipherValidator(allowed_hosts=["127.0.0.1"], run_context=run, seconds_between_requests=0.0)
            return asyncio.run(check.validate(finding, exchange)), sent

    @staticmethod
    def made(make):
        return lambda q: (200, make(q["name"]))

    def test_a_text_of_ours_in_weak_encryption_confirms(self):
        from cryptography.hazmat.primitives.ciphers import modes
        from cryptography.hazmat.primitives.ciphers.modes import CBC
        for name, make, words in (
                ("ECB in hexadecimal", lambda t: aes(modes.ECB(), t).hex(), "ECB"),
                ("ECB in base64", lambda t: base64.b64encode(aes(modes.ECB(), t)).decode(), "ECB"),
                ("ECB signed", lambda t: (lambda raw: (raw + hmac.digest(KEY, raw, "sha256")).hex())(aes(modes.ECB(), t)), "ECB"),
                ("a constant IV", lambda t: aes(CBC(b"1" * 16), t).hex(), "constant IV"),
                ("a constant IV in front", lambda t: (b"1" * 16 + aes(CBC(b"1" * 16), t, before=b"")).hex(), "constant IV")):
            for header in (False, True):
                with self.subTest(name, header=header):
                    result, sent = self.ask(self.made(make), header=header)
                    self.assertEqual(result.status, "confirmed", result.summary)
                    self.assertIn(words, result.summary + result.evidence)
                    self.assertLessEqual(len(sent), MOST_ASKED + 16 + 1)

    def test_look_alikes_stay_unconfirmed(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV
        from cryptography.hazmat.primitives.ciphers.modes import CBC
        rng = random.Random(5)

        def fresh(text):
            iv = rng.randbytes(16)
            return (iv + aes(CBC(iv), text)).hex()

        def gcm(text):
            nonce = rng.randbytes(16)
            return (nonce + AESGCM(KEY).encrypt(nonce, text.encode(), None)).hex()
        fixed = "ab" * 8 + rng.randbytes(72).hex() + "cd" * 48
        for name, make in (
                ("a new IV each time", fresh),
                ("a new IV for each text, kept", functools.lru_cache(fresh)),
                ("AES-GCM", gcm),
                ("AES-SIV: the same text gives the same value", lambda t: AESSIV(bytes(32)).encrypt(t.encode(), None).hex()),
                ("no encryption, base64", lambda t: base64.b64encode(b"\x01\x02" + t.encode() * 2).decode()),
                ("no encryption, base32 in hexadecimal", lambda t: base64.b32encode(t.encode()).hex()),
                ("compressed", lambda t: (lambda raw: raw + bytes(-len(raw) % 8))(zlib.compress(t.encode() + bytes(range(256)))).hex()),
                ("a keyed hash", lambda t: hmac.digest(KEY, t.encode(), "sha512").hex()),
                ("a plain hash given out", lambda t: hashlib.sha512(t.encode()).hexdigest()),
                ("a value that has nothing to do with it", lambda t: fixed),
                ("random", lambda t: rng.randbytes(96).hex()),
                ("nothing encrypted", lambda t: "hello " + t)):
            with self.subTest(name):
                self.assertEqual(self.ask(self.made(make))[0].status, "not_confirmed")

    def test_a_plain_hash_confirms_only_when_it_is_checked(self):
        right = {"md5": hashlib.md5(b"17").hexdigest(), "sha256": base64.b64encode(hashlib.sha256(b"17").digest()).decode()}
        for name, value in right.items():
            def checks(q, value=value):
                return (200, "order 17") if q["sig"] == value else (403, "no")
            result, sent = self.ask(checks, query=(("id", "17"), ("sig", value)))
            self.assertEqual(result.status, "confirmed", (name, result.summary))
            self.assertTrue(all(q["id"] == "17" for q in sent if q["sig"] != value))        # nobody else's is asked for
        value = right["md5"]
        self.assertNotEqual(self.ask(lambda q: (200, "order"), query=(("id", "17"), ("sig", value)))[0].status, "confirmed")
        keyed = hmac.digest(KEY, b"17", "md5").hex()
        self.assertNotEqual(self.ask(lambda q: (200, "order 17") if q["sig"] == keyed else (403, "no"),
                                     query=(("id", "17"), ("sig", keyed)))[0].status, "confirmed")

    def test_a_form_is_not_sent(self):
        result, sent = self.ask(self.made(str), method="POST")
        self.assertEqual((result.status, sent), ("skipped", []))

    def test_equal_blocks_are_blocks(self):
        block = random.Random(1).randbytes(16)
        self.assertEqual([runs(b"x" * 16 + block * 3), runs(block[:8] * 3), runs(block * 2), runs(b"a" * 64), runs(b"abcd" * 16)], [16, 8, 0, 0, 0])

    def test_chance_and_turns(self):
        """Pages that give a weak value now and then, whatever is asked: each fits the first look and must fail the repeats."""
        from cryptography.hazmat.primitives.ciphers import modes
        ecb = aes(modes.ECB(), "a" * 96).hex()
        weak, value, tries = aes(modes.ECB(), "b" * 96), hashlib.md5(b"17").hexdigest(), 400
        run = make_run(max_requests=10 ** 6)
        for p in (0.1, 0.3, 0.5, 0.7, 0.9):
            for name in ("ecb", "start", "hash"):
                got = 0
                for seed in range(tries):
                    rng = random.Random(f"{name} {p} {seed}")

                    def app(q, rng=rng, name=name, p=p):
                        if name == "hash":
                            return (200, "order") if rng.random() < p else (403, "no")
                        if name == "ecb":
                            return 200, ecb if rng.random() < p else rng.randbytes(len(weak)).hex()
                        return 200, ((weak[:48] if rng.random() < p else rng.randbytes(48)) + rng.randbytes(64)).hex()
                    query = (("id", "17"), ("sig", value)) if name == "hash" else (("name", "kim"),)
                    got += self.ask(app, query=query, run=run, seed=seed)[0].status == "confirmed"
                self.assertEqual(got, 0, (name, p))

    def test_shipped_off(self):
        import yaml
        from harness.testing_fixtures.dispatch import _CONFIG
        from harness.validators.factory import ValidatorFactory
        config = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))
        self.assertFalse(ValidatorFactory(config).enabled("weak_cipher"))
        self.assertEqual(MOST_ASKED, config["validators"]["weak_cipher"]["max_requests_per_input"])


if __name__ == "__main__":
    unittest.main()
