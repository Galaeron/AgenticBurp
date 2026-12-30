"""validators.padding_oracle: what confirms, what only looks like it, and what chance gives (P26)."""
import asyncio
import functools
import random
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness.models import Finding, HttpExchange
from harness.testing_fixtures.clean_twin_ciphers import judged, seal
from harness.testing_fixtures.fake_run import make_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import padding_oracle_validator, value_probe
from harness.validators.padding_oracle_validator import MOST_ASKED, PaddingOracleValidator, changes_for, cipher_of

setUpModule, tearDownModule = module_temp_store()


def _eights(iv):
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
    return Cipher(TripleDES(bytes(range(1, 25))), modes.CBC(iv))


def seal_eights(text):
    pad, worker = 8 - len(text) % 8, _eights(b"8 bytes.").encryptor()
    return (b"8 bytes." + worker.update(text + bytes([pad]) * pad) + worker.finalize()).hex()


def judged_eights(value, *, tells):
    raw = bytes.fromhex(value)
    worker = _eights(raw[:8]).decryptor()
    text = worker.update(raw[8:]) + worker.finalize()
    right = 1 <= text[-1] <= 8 and text.endswith(text[-1:] * text[-1])
    if right and text.startswith(b"order=") and text[6:-text[-1]].strip(b"7") == b"":
        return 200, "Your order leaves the depot tomorrow"
    return (500, "The link could not be read") if tells and not right else (400, "This link is not valid")


async def _no_wait(*_a, **_kw):
    return None


def page(answer):
    status, text = answer
    return SimpleNamespace(executed=True, ok=True, status=status, body=f"<p>{text}</p>", headers={}, artifact_id="", error="",
                           outcome="ok")


class PaddingTests(unittest.TestCase):
    def ask(self, app, value, *, method="GET", run=None, seed=0, token_bytes=None):
        """The result of the check and the values it sent, against `app(value) -> (status, text)`. The orders and the random
        bytes are those of `seed`."""
        sent, drawn = [], random.Random(f"bytes {seed}")
        orders = random.Random(f"order {seed}")
        run = run or make_run()
        run.probed_inputs.clear()           # a run asks an input once, and 20 inputs at most
        exchange = HttpExchange(url="http://127.0.0.1/link?" + urlencode({"t": value}), method=method, response_status=200, response_body="")
        finding = Finding(vulnerability_class="padding_oracle", severity="medium", confidence=0.5, summary="s", evidence="",
                          suggested_test="", basis="derived", finding_id="f1")

        async def execute(request, **_kw):
            sent.append(dict(parse_qsl(urlsplit(request.url).query))["t"])
            return page(app(sent[-1]))
        with mock.patch.object(run, "target_transport", lambda: SimpleNamespace(execute=execute)), \
                mock.patch.object(value_probe.global_throttle, "acquire", _no_wait), \
                mock.patch("harness.validators.random_order.secrets", SimpleNamespace(SystemRandom=lambda: orders)), \
                mock.patch.object(padding_oracle_validator, "secrets", SimpleNamespace(token_bytes=token_bytes or drawn.randbytes, choice=drawn.choice)):
            check = PaddingOracleValidator(allowed_hosts=["127.0.0.1"], run_context=run, seconds_between_requests=0.0)
            return asyncio.run(check.validate(finding, exchange)), sent

    def test_every_length_of_padding_confirms(self):
        for length in range(16):
            value = seal(b"order=" + b"7" * length)
            result, sent = self.ask(functools.partial(judged, tells=True), value)
            self.assertEqual(result.status, "confirmed", (length, result.summary))
            # The captured value once more at the end; two or three more where another change made a right padding as well.
            self.assertIn(len(sent), {MOST_ASKED + 16 + 1 + again for again in (0, 2, 3)})
            self.assertTrue(all(s[:len(value) - 64] == value[:-64] and s[-32:] == value[-32:] for s in sent))   # one block changes

    def test_a_second_right_padding_by_chance_is_asked_again(self):
        # The plaintext ends in 08 08. With 08 ^ 02 over the byte before the last, the change 08 ^ 02 gives 02 02: right as well.
        fixed, drawn, calls = bytes(14) + bytes([8 ^ 2]), random.Random(3), []

        def token_bytes(n):
            calls.append(n)
            return fixed if len(calls) <= 16 else drawn.randbytes(n)
        result, sent = self.ask(functools.partial(judged, tells=True), seal(b"order=17"), token_bytes=token_bytes)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(len(sent), MOST_ASKED + 2 + 16 + 1)

    def test_blocks_of_eight(self):
        for length in range(16):
            for tells in (True, False):
                value = seal_eights(b"order=" + b"7" * length)
                result, sent = self.ask(functools.partial(judged_eights, tells=tells), value, seed=length)
                self.assertEqual(result.status, "confirmed" if tells else "not_confirmed", (length, result.summary))
                twice = len(value) % 32 == 0 and len(value) >= 64
                self.assertLessEqual(len(sent), (MOST_ASKED + 8 if twice else 10) + (16 + 1 + 3 if tells else 0))

    def test_look_alikes_stay_unconfirmed(self):
        value = seal(b"order=17")
        blocks, noise = bytes.fromhex(value), random.Random(1).randbytes(48).hex()

        def by_text(asked):             # a stream cipher: another number is another order, and only one other exists
            digit = blocks[15] ^ bytes.fromhex(asked)[15] ^ ord("3")
            rest = bytes.fromhex(asked)[:15] == blocks[:15]
            return (200, "Your order leaves tomorrow") if rest and digit in (ord("3"), ord("5")) else (404, "No such order")
        for name, app, asked in (
                ("one answer for every wrong value", judged, value),
                ("a signature is checked first", functools.partial(judged, tells=True, signed=True), seal(b"order=17", signed=True)),
                ("the value is not read", lambda v: (200, "Welcome"), value),
                ("the value is repeated", lambda v: (200, f"You sent {v}"), value),
                ("it says invalid for everything", lambda v: (400, "invalid padding"), value),
                ("random bytes", lambda v: (200, "ok") if v == noise else (400, "unknown"), noise),
                ("a stream cipher", by_text, value)):
            with self.subTest(name):
                self.assertEqual(self.ask(app, asked)[0].status, "not_confirmed")

    def test_nothing_is_sent_where_it_does_not_fit(self):
        for value, method in (("hello", "GET"), ("17", "GET"), ("aGVsbG8gd29ybGQsIGhlbGxvIQ==", "GET"), ("0" * 34, "GET"), (seal(b"order=17"), "POST")):
            result, sent = self.ask(judged, value, method=method)
            self.assertEqual((result.status, sent), ("skipped", []), value)

    def test_a_value_is_written_as_it_was(self):
        import base64
        raw = random.Random(7).randbytes(48)
        for value in (raw.hex(), raw.hex().upper(), base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw[:32]).decode(),
                      base64.urlsafe_b64encode(raw[:32]).decode().rstrip("=")):
            cipher = cipher_of(value)
            self.assertEqual(cipher.write(cipher.raw), value)
            self.assertEqual(len(cipher.changed(3)), len(value))
        self.assertEqual(sorted(changes_for(8)), [0, 2, 3, 4, 5, 6, 7, 9])

    def test_chance_and_turns(self):
        value, tries = seal(b"order=17"), 400

        def by_chance(p, silent=0.0):
            def make(rng):
                return lambda v: (429, "") if rng.random() < silent else (500, "an error") if v != value and rng.random() < p else judged(v)
            return make

        def by_turns(n):
            def make(rng):
                at = [rng.randrange(n)]

                def app(v):
                    at[0] += 1
                    return (500, "an error") if at[0] % n == 0 and v != value else judged(v)
                return app
            return make
        run = make_run(max_requests=10 ** 6)
        for name, make in ((f"chance {p}", by_chance(p)) for p in (0.03, 0.06, 0.2, 0.5, 0.94)):
            self.none_confirms(name, make, value, tries, run)
        self.none_confirms("failing", by_chance(0.06, 0.02), value, tries, run)
        for n in (2, 3, 8, 16, 17, 18):
            self.none_confirms(f"every {n}th", by_turns(n), value, tries, run)

    def none_confirms(self, name, make, value, tries, run):
        got = asked = 0
        for seed in range(tries):
            result, sent = self.ask(make(random.Random(seed)), value, run=run, seed=seed)
            got, asked = got + (result.status == "confirmed"), asked + (len(sent) > 1)
        self.assertEqual(got, 0, name)
        self.assertGreater(asked, 0.9 * tries, name)      # the checks did run

    def test_shipped_off(self):
        import yaml
        from harness.testing_fixtures.dispatch import _CONFIG
        from harness.validators.factory import ValidatorFactory
        config = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))
        self.assertFalse(ValidatorFactory(config).enabled("padding_oracle"))
        config["validators"]["padding_oracle"]["enabled"] = True
        self.assertTrue(ValidatorFactory(config).enabled("padding_oracle"))
        self.assertEqual(padding_oracle_validator.MOST_ASKED, config["validators"]["padding_oracle"]["max_requests_per_input"])


if __name__ == "__main__":
    unittest.main()
