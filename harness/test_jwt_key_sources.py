"""validators.jwt_forge.key_sources: does the server take a token's key from the token?

A made-up server on 127.0.0.1 per behaviour: it takes the key from any address, from an allowed address
only, from its own table, by an unsafe path or query lookup; it fetches and still refuses; it accepts
everything or nothing. Every key and token is made here.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import unittest
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from harness import global_throttle
from harness.collaborator import Collaborator, Settings
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import effects as fx
from harness.validators import jwt_key_sources as ks
from harness.validators.base import ValidationResult
from harness.validators.factory import ValidatorFactory
from harness.validators.random_order import READ_REPEATS

setUpModule, tearDownModule = module_temp_store()

_RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_EC = ec.generate_private_key(ec.SECP256R1())
_HMAC = secrets.token_bytes(32)
_CLAIMS = {"sub": "ann", "plan": "basic", "since": 2021}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _token(alg: str = "RS256", **header) -> str:
    parts = ".".join(_b64(json.dumps(p).encode()) for p in ({"alg": alg, "typ": "JWT", **header}, _CLAIMS))
    data = parts.encode()
    if alg == "RS256":
        sig = _RSA.sign(data, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        r, s = utils.decode_dss_signature(_EC.sign(data, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = hmac.new(_HMAC, data, hashlib.sha256).digest()
    return f"{parts}.{_b64(sig)}"


def _public_ok(key, data: bytes, sig: bytes) -> bool:
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            key.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                       data, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def _from_jwk(jwk: dict):
    def number(name):
        return int.from_bytes(_unb64(jwk[name]), "big")
    if jwk["kty"] == "RSA":
        return rsa.RSAPublicNumbers(number("e"), number("n")).public_key()
    return ec.EllipticCurvePublicNumbers(number("x"), number("y"), ec.SECP256R1()).public_key()


class _Target:
    """GET /me with a bearer token. `mode` is how it finds the key."""

    def __init__(self, mode: str):
        self.mode, self.tokens, self.fetches, self.lock = mode, [], [], threading.Lock()
        self.seen_foreign = False
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                token = auth[7:] if auth.startswith("Bearer ") else ""
                with outer.lock:
                    outer.tokens.append((self.path, token))
                status, doc = 404, {"error": "not found"}
                if self.path == "/me":
                    status, doc = outer.answer(token)
                if not status:
                    self.close_connection = True        # no answer at all
                    return
                body = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/me"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def answer(self, token: str):
        ok = self.mode == "public" or (self.mode != "nothing" and bool(token) and self.verify(token))
        if ok:
            return 200, {"account": "ann", "plan": "basic", "orders": ["lamp", "desk"], "credit": 125}
        named = bool(token) and any(k in json.loads(_unb64(token.split(".")[0])) for k in ("jku", "x5u"))
        if named and self.mode == "drops":
            return 0, {}
        if named and self.mode == "another_page":
            return 200, {"shop": "open", "offers": ["rug", "chair", "table"], "guest": True}
        if self.mode == "always_errors" or named and self.mode == "errors":
            return 500, {"message": "Something went wrong."}
        return 401, {"error": "invalid token"}

    def fetch(self, url: str) -> bytes:
        self.fetches.append(url)
        with urllib.request.urlopen(url, timeout=10) as answer:
            return answer.read()

    def verify(self, token: str) -> bool:
        try:
            head, body, signature = token.split(".")
            header, sig, data = json.loads(_unb64(head)), _unb64(signature), f"{head}.{body}".encode()
            foreign = any(k in header for k in ("jku", "x5u"))
            own = {"RS256": _RSA, "ES256": _EC}.get(header["alg"])
            if header["alg"] == "HS256":
                return hmac.compare_digest(hmac.new(self.hmac_key(header), data, hashlib.sha256).digest(), sig)
            if own is None:
                return False
            if self.mode == "logs_out" and self.seen_foreign and not foreign:
                return False
            if foreign and self.mode not in ("table", "allowed_only"):
                self.seen_foreign = True
                return self.foreign(header, data, sig)
            return _public_ok(own.public_key(), data, sig)
        except (ValueError, KeyError, OSError, sqlite3.Error):
            return False

    def foreign(self, header: dict, data: bytes, sig: bytes) -> bool:
        if self.mode == "any_signature":     # only a signature of the wrong length is refused
            return len(sig) == 256 and header["kid"].startswith("key-") and self.count("jku") < 3
        if self.mode == "no_fetch":     # it knows the key some other way
            return _public_ok(_from_jwk(json.loads(ks.key_set(header["alg"], ""))["keys"][0]), data, sig)
        if "jku" in header:
            if self.mode == "x5u_only":
                return False
            key = next(_from_jwk(k) for k in json.loads(self.fetch(header["jku"]))["keys"] if k["kid"] == header["kid"])
        else:
            key = x509.load_pem_x509_certificate(self.fetch(header["x5u"])).public_key()
        return self.mode not in ("fetch_and_refuse", "drops", "another_page") and _public_ok(key, data, sig)

    def count(self, member: str) -> int:
        return sum(1 for _p, t in self.tokens if t and member in json.loads(_unb64(t.split(".")[0])))

    def hmac_key(self, header: dict) -> bytes:
        kid = header.get("kid", "main")
        if self.mode == "kid_path" and kid != "main":
            if kid.endswith("/dev/null"):
                return b""
            raise ValueError("no such file")
        if self.mode == "kid_query":
            db = sqlite3.connect(":memory:")
            try:
                db.execute("CREATE TABLE keys (kid TEXT, secret TEXT)")
                db.execute("INSERT INTO keys VALUES ('main', ?)", (_HMAC.hex(),))
                row = db.execute(f"SELECT secret FROM keys WHERE kid = '{kid}'").fetchone()
            finally:
                db.close()
            if row is None:
                raise ValueError("no such key")
            return _HMAC if row[0] == _HMAC.hex() else row[0].encode()
        if kid != "main":
            raise ValueError("no such key")
        return _HMAC


class _Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = Collaborator()
        cls.addClassCleanup(cls.shared.stop)

    def setUp(self):
        stats = global_throttle.throttle.stats()
        self.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                        stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)
        late = patch.object(ks, "_LATE_FETCH", 0.1)     # these servers fetch before they answer
        late.start()
        self.addCleanup(late.stop)

    def target(self, mode: str) -> _Target:
        target = _Target(mode)
        self.addCleanup(target.close)
        return target

    def listener(self, **kwargs) -> Collaborator:
        listener = Collaborator(settings=Settings(**kwargs))
        self.addCleanup(listener.stop)
        return listener

    def check(self, target, tokens=None, *, on=True, listener=None, url="", **validators):
        """The verdict per token, in one run, from the leg the factory builds."""
        tokens = tokens or [_token()]
        config = {"validators": {"active_enabled": True, "jwt_forge": {"key_sources": on}, **validators},
                  "server": {"allowed_hosts": ["127.0.0.1"]}}

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True}) as run:
                leg = ValidatorFactory(config, collaborator=listener or self.shared).build(
                    "jwt_forge", run_context=run)
                return [await leg.validate(
                    Finding(vulnerability_class="jwt", confidence=0.5, summary="s", evidence="", suggested_test="",
                            basis="derived"),
                    HttpExchange(url=url or target.url, method="GET",
                                 request_headers={"Authorization": f"Bearer {token}"}, request_body="",
                                 response_status=200, response_headers={}, response_body="")) for token in tokens]
        return asyncio.run(go())

    def one(self, target, token=None, **kwargs):
        return self.check(target, [token or _token()], **kwargs)[0]

    def assertQuietAbout(self, result, *secrets_):
        text = " ".join((result.summary, result.evidence, result.raw_output, result.limitation,
                         result.manual_verification))
        for value in secrets_:
            self.assertNotIn(value, text)


class AddressTests(_Case):
    def test_a_key_from_any_address_confirms(self):
        for alg in ("RS256", "ES256"):
            with self.subTest(alg=alg):
                target, token = self.target("any"), _token(alg, kid="main")
                result = self.one(target, token)
                self.assertEqual(result.status, "confirmed", result.evidence)
                self.assertIn("(jku)", result.summary)
                self.assertRegex(result.summary, "^JWT signature not verified")
                self.assertIn("fetch that address", result.evidence)
                self.assertQuietAbout(result, token, token.split(".")[1], token.split(".")[2])
                self.assertTrue(result.baseline_artifact_id and result.attack_artifact_id)
                self.assertEqual(len(result.control_artifact_ids), 2)
                forged = [t for _p, t in target.tokens if t and "jku" in json.loads(_unb64(t.split(".")[0]))]
                # The forged one, the second key, the garbage one; then each side again.
                self.assertEqual(len(forged), 3 + 2 * READ_REPEATS)
                self.assertEqual({t.split(".")[1] for t in forged},
                                 {_b64(json.dumps(_CLAIMS, separators=(",", ":")).encode())})
                self.assertEqual(target.tokens[-1 - 2 * READ_REPEATS][1], token)    # the captured one afterwards

    def test_a_certificate_from_any_address_confirms(self):
        for alg in ("RS256", "ES256"):
            with self.subTest(alg=alg):
                result = self.one(self.target("x5u_only"), _token(alg))
                self.assertEqual(result.status, "confirmed", result.evidence)
                self.assertIn("(x5u)", result.summary)

    def test_servers_that_choose_their_own_key_do_not_confirm(self):
        for mode in ("allowed_only", "table"):
            with self.subTest(mode=mode):
                target = self.target(mode)
                result = self.one(target)
                # They ignore the address and verify with their own key: refused, nothing fetched.
                self.assertEqual((result.status, target.fetches), ("not_confirmed", []), result.evidence)
                self.assertNotIn("OBSERVATION", result.summary)

    def test_fetched_and_refused_is_a_lead(self):
        target = self.target("fetch_and_refuse")
        result = self.one(target)
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("OBSERVATION (not confirmed): the server fetched an address", result.summary)
        self.assertIn("jku and x5u", result.summary)
        self.assertEqual(result.control_outcome, "inconclusive")
        self.assertTrue(result.manual_verification)
        self.assertEqual(len(target.fetches), 2)

    def test_accepted_without_a_fetch_is_undecided(self):
        result = self.one(self.target("no_fetch"))
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("without a fetch of the address", result.limitation)
        self.assertEqual(result.control_outcome, "")

    def test_a_second_key_that_is_accepted_too_is_undecided(self):
        result = self.one(self.target("any_signature"))
        self.assertEqual(result.status, "not_confirmed", result.evidence)
        self.assertIn("signed with an unrelated key", result.limitation)

    def test_a_captured_token_refused_afterwards_is_undecided(self):
        result = self.one(self.target("logs_out"))
        self.assertEqual(result.status, "not_confirmed", result.evidence)
        self.assertIn("not accepted afterwards", result.limitation)

    def test_a_garbage_signature_that_is_accepted_is_undecided(self):
        with patch.object(ks, "_garbage", lambda token: token):
            result = self.one(self.target("any"))
        self.assertEqual(result.status, "not_confirmed", result.evidence)
        self.assertIn("was not refused", result.limitation)

    def test_no_answer_or_another_page_is_neither_a_lead_nor_a_refusal(self):
        target = self.target("drops")
        result = self.one(target)
        self.assertTrue(target.fetches)
        self.assertNotIn("OBSERVATION", result.summary)
        self.assertIn("Key sources undecided: jku", result.limitation)
        with patch.object(_Target, "fetch", lambda *a: b"{}"):
            result = self.one(self.target("another_page"))
        self.assertEqual((result.status, result.control_outcome), ("not_confirmed", ""), result.evidence)
        self.assertIn("jku: the forged token got HTTP 200", result.limitation)

    def test_a_server_error_is_a_refusal_only_where_every_bad_signature_gets_it(self):
        result = self.one(self.target("errors"))
        self.assertEqual(result.status, "not_confirmed", result.evidence)
        self.assertIn("was not refused", result.limitation)
        result = self.one(self.target("always_errors"))
        self.assertEqual(result.status, "confirmed", result.evidence)

    def test_a_public_page_and_one_that_accepts_nothing(self):
        self.assertEqual(self.one(self.target("public")).status, "skipped")
        target = self.target("nothing")
        result = self.one(target)
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("the captured token is not accepted now", result.limitation)
        self.assertEqual(target.count("jku") + target.count("x5u"), 0)


class ListenerTests(_Case):
    def test_no_listener_is_not_tested_with_the_reason(self):
        target = self.target("any")
        result = self.one(target, oob_callbacks_enabled=False)
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("oob_callbacks_enabled", result.limitation)
        stopped = self.listener()
        stopped.stop()
        self.assertIn("listener is stopped", self.one(target, listener=stopped).limitation)
        self.assertEqual((target.count("jku"), target.count("x5u")), (0, 0))

    def test_a_loopback_listener_is_not_offered_to_another_host(self):
        source = ks.KeySources(self.listener())
        self.assertIn("non-loopback", source._listener("http://app.invalid/me")[1])
        self.assertEqual(source._listener("http://127.0.0.1:1/me")[1], "")

    def test_an_address_that_was_not_fetched_says_reachability_is_unproven(self):
        self.assertIn("reachability", self.one(self.target("table")).limitation)

    def test_the_address_is_gone_after_the_case(self):
        target = self.target("any")
        self.one(target)
        self.assertEqual(len(set(target.fetches)), 1)
        # The listener of the case still answers, but not with the key.
        listener = self.listener()
        target = self.target("any")
        self.one(target, listener=listener)
        with urllib.request.urlopen(target.fetches[0], timeout=10) as answer:
            self.assertEqual(answer.read(), b"ok")


class KeyNameTests(_Case):
    def test_an_unsafe_path_or_query_confirms(self):
        # The legs without the switch try the path with raised claims; the query is new.
        for mode, said in (("kid_query", "a query that returns a constant"),):
            with self.subTest(mode=mode):
                result = self.one(self.target(mode), _token("HS256", kid="main"))
                self.assertEqual(result.status, "confirmed", result.evidence)
                self.assertIn("(kid)", result.summary)
                self.assertIn(said, result.evidence)

    def test_the_path_confirms_with_the_captured_claims(self):
        target = self.target("kid_path")
        real = target.verify

        def known_users_only(token):        # an account it looks up: raised claims name nobody
            return json.loads(_unb64(token.split(".")[1])).get("sub") == "ann" and real(token)
        target.verify = known_users_only
        self.assertEqual(self.one(target, _token("HS256", kid="main"), on=False).status, "not_confirmed")
        result = self.one(target, _token("HS256", kid="main"))
        self.assertEqual(result.status, "confirmed", result.evidence)
        self.assertIn("a path to an empty file", result.evidence)

    def test_a_correct_key_table_refuses_every_name(self):
        target = self.target("table")
        result = self.one(target, _token("HS256", kid="main"))
        self.assertEqual((result.status, result.limitation), ("not_confirmed", ""), result.evidence)
        self.assertIn("naming their own key by kid were refused", result.evidence)
        self.assertEqual(target.count("jku"), 0)        # an HMAC token has no public key to serve

    def test_the_names_only_select_a_constant_or_an_empty_file(self):
        for forgery in ks.name_forgeries({"alg": "HS512", "jku": "http://x.invalid"}, _CLAIMS):
            header = json.loads(_unb64(forgery.token.split(".")[0]))
            self.assertEqual(set(header), {"alg", "kid"})
            self.assertEqual(header["alg"], "HS512")
            self.assertRegex(header["kid"], r"^(\.\./)+dev/null$|^NUL$|^none-\w+' UNION SELECT 'agb\w+('-- -)?$")


class LimitTests(_Case):
    def test_off_sends_what_it_sent_before(self):
        def shape(target):
            out = []
            for path, token in target.tokens:
                header = json.loads(_unb64(token.split(".")[0])) if token else {}
                kid = str(header.get("kid", ""))
                out.append((path, header.get("alg", ""), "jwk" in header, "jku" in header or "x5u" in header,
                            "null" in kid, kid.startswith("harnesskid"), kid.startswith("/nonexistent")))
            return out
        no = (False, False)
        for alg in ("RS256", "HS256"):
            with self.subTest(alg=alg):
                off, on = self.target("table"), self.target("table")
                self.one(off, _token(alg, kid="main"), on=False)
                self.one(on, _token(alg, kid="main"))
                asked = [("/me", "", *no, *no, False), ("/me", alg, *no, *no, False)]
                keys = [("/jwks.json", "", *no, *no, False), ("/.well-known/jwks.json", "", *no, *no, False)]
                own = [("/me", "RS256", True, False, *no, False)] * 2
                hs = "HS256"
                expected = (asked + (keys if alg == "RS256" else [])
                            + [("/me", "none", *no, *no, False), ("/me", alg, *no, *no, False)]
                            + (own if alg == "RS256" else [])
                            + [("/me", hs, *no, False, True, False), ("/me", hs, *no, True, False, False),
                               ("/me", hs, *no, True, False, False), ("/me", hs, *no, False, False, True)])
                self.assertEqual(shape(off), expected)
                self.assertEqual(shape(on)[:len(expected)], expected)
                self.assertGreater(len(on.tokens), len(off.tokens))

    def test_shipped_switch_is_off_and_starts_no_listener(self):
        leg = ValidatorFactory(None).build("jwt_forge")
        self.assertIsNone(leg.key_sources)
        self.assertTrue(leg.resend_after_park)
        self.assertNotIn(fx.OUT_OF_BAND, leg.effects)
        on = ValidatorFactory({"validators": {"jwt_forge": {"key_sources": True}}}).build("jwt_forge")
        self.assertFalse(on.resend_after_park)
        self.assertIn(fx.OUT_OF_BAND, on.effects)

    def extra(self, mode: str, tokens) -> tuple[Counter, list]:
        """Requests per token that the switch adds, and the verdicts."""
        on, off = self.target(mode), self.target(mode)
        verdicts = self.check(on, tokens)
        for token in tokens:
            self.check(off, [token], on=False)
        return Counter({"all": len(on.tokens)}) - Counter({"all": len(off.tokens)}), verdicts

    def test_at_most_fourteen_requests_for_a_token(self):
        for mode in ("any", "table", "fetch_and_refuse", "no_fetch", "any_signature", "logs_out"):
            with self.subTest(mode=mode):
                extra, _ = self.extra(mode, [_token()])
                proof = 2 * READ_REPEATS if mode == "any" else 0       # only for what is about to be confirmed
                self.assertTrue(proof < extra["all"] <= ks.MAX_SENDS + proof, extra)

    def test_the_limit_stops_a_case_that_could_not_finish(self):
        with patch.object(ks, "MAX_SENDS", 6):
            target = self.target("no_fetch")
            result = self.one(target)
        self.assertEqual(target.count("jku"), 3)
        self.assertEqual(target.count("x5u"), 0)
        self.assertIn("limit of 6 requests per token", result.limitation)

    def test_three_tokens_in_a_run_each_once(self):
        tokens = [_token(kid=f"k{n}") for n in range(4)]
        target = self.target("table")
        results = self.check(target, [*tokens, tokens[0]])
        self.assertEqual(target.count("jku"), 3)
        self.assertIn("3 other tokens were already tested", results[3].limitation)
        self.assertIn("on another route", results[4].limitation)

    def test_every_request_is_a_get_of_the_captured_route(self):
        target = self.target("table")
        self.one(target)
        self.assertEqual({p for p, _t in target.tokens}, {"/me", "/jwks.json", "/.well-known/jwks.json"})


class KeyMaterialTests(unittest.TestCase):
    def test_every_algorithm_signs_a_token_its_document_verifies(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        for alg in ("RS256", "RS512", "PS256", "ES256", "ES384", "ES512", "EdDSA"):
            with self.subTest(alg=alg):
                forgery = ks.address_forgery({"alg": alg, "x5t": "old"}, _CLAIMS, "jku", "http://l.invalid/a", "k1")
                header = json.loads(_unb64(forgery.token.split(".")[0]))
                self.assertEqual(header, {"alg": alg, "kid": "k1", "jku": "http://l.invalid/a"})
                self.assertEqual(forgery.token.rpartition(".")[0], forgery.second.rpartition(".")[0])
                public = x509.load_pem_x509_certificate(ks.certificate(alg)).public_key()
                for token, good in ((forgery.token, True), (forgery.second, False)):
                    data, sig = token.rpartition(".")[0].encode(), _unb64(token.rpartition(".")[2])
                    self.assertEqual(self.verifies(alg, public, data, sig, ed25519), good)
                jwk = json.loads(ks.key_set(alg, "k1"))["keys"][0]
                self.assertEqual((jwk["alg"], jwk["kid"]), (alg, "k1"))
                self.assertLessEqual(set(jwk), {"kty", "n", "e", "crv", "x", "y", "use", "alg", "kid"})
                self.assertNotIn(b"PRIVATE", ks.certificate(alg))

    def verifies(self, alg, public, data, sig, ed25519):
        digest = getattr(hashes, "SHA" + alg[2:])() if alg != "EdDSA" else None
        try:
            if isinstance(public, ed25519.Ed25519PublicKey):
                public.verify(sig, data)
            elif alg.startswith("ES"):
                half = len(sig) // 2
                public.verify(utils.encode_dss_signature(int.from_bytes(sig[:half], "big"),
                                                         int.from_bytes(sig[half:], "big")), data, ec.ECDSA(digest))
            else:
                pad = padding.PKCS1v15() if alg.startswith("RS") else padding.PSS(padding.MGF1(digest), digest.digest_size)
                public.verify(sig, data, pad, digest)
        except InvalidSignature:
            return False
        return True

    def test_an_unknown_algorithm_has_no_key(self):
        self.assertIsNone(ks._key_pair("XX999", "served"))


class VerdictTests(unittest.TestCase):
    def test_only_an_undecided_case_or_a_lead_unsets_a_held_control(self):
        plain = ValidationResult("jwt_forge", "not_confirmed", "jwt", confidence=0.6, summary="s",
                                 control_outcome="control_held")
        case = SimpleNamespace(header={"alg": "RS256"}, token="a.b.c")
        for found, outcome in (({"settled": ["kid"]}, "control_held"), ({"untested": ["jku: x"]}, "control_held"),
                               ({"undecided": ["jku: x"]}, ""), ({"leads": ["jku"]}, "inconclusive")):
            with self.subTest(found=found):
                self.assertEqual(ks._verdict(ks._Stage(None, case, 5, **found), plain).control_outcome, outcome)
        self.assertEqual(plain.control_outcome, "control_held")


class DocumentTests(unittest.TestCase):
    """The listener's side: one document, one address, one case."""

    def setUp(self):
        self.listener = Collaborator()
        self.addCleanup(self.listener.stop)

    def get(self, url, method="GET"):
        with urllib.request.urlopen(urllib.request.Request(url, method=method), timeout=10) as answer:
            return answer.read(), answer.headers.get("Content-Type")

    def test_two_cases_at_once_do_not_see_each_others_fetch(self):
        with self.listener.document(b"one", "text/a") as one, self.listener.document(b"two", "text/b") as two:
            self.assertNotEqual(one.url, two.url)
            self.assertEqual(self.get(two.url), (b"two", "text/b"))
            self.assertEqual((one.fetched, two.fetched), (False, True))
            self.assertEqual(self.get(one.url), (b"one", "text/a"))
            self.assertTrue(one.fetched)

    def test_an_address_is_dead_after_its_case(self):
        with self.listener.document(b"key", "text/plain") as served:
            pass
        self.assertEqual(self.get(served.url)[0], b"ok")
        self.assertFalse(served.fetched)

    def test_only_a_get_of_the_exact_address_counts(self):
        with self.listener.document(b"key", "text/plain") as served:
            self.get(served.url, "HEAD")
            self.get(served.url + "x")
            self.assertFalse(served.fetched)
            self.assertFalse(self.listener.was_hit(served.url.rsplit("/", 1)[1]))


if __name__ == "__main__":
    unittest.main()
