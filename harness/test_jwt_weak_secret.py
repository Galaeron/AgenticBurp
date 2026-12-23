"""A guessable HMAC secret: recovered offline, then proven with one re-signed token."""
import asyncio
import json
import re
import secrets
import unittest

from harness import global_throttle
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators import jwt_weak_secret as jws
from harness.validators.jwt_forge_validator import JwtForgeValidator


def token(key, alg="HS256", **claims):
    return jws.sign({"alg": alg, "typ": "JWT"}, {"sub": "ann", "role": "user", **claims}, key)


def verifying_app(key, known=("ann",)):
    """A server that verifies the signature and looks the subject up."""
    def handler(method, raw, headers, body):
        found = re.search(r"Bearer (\S+)", headers.get("authorization", ""))
        parts = found[1].split(".") if found else []
        if len(parts) == 3:
            head, claims = (json.loads(jws._decode(p)) for p in parts[:2])
            if head.get("alg") in jws.DIGESTS and jws.sign(head, claims, key) == found[1] \
                    and claims["sub"] in known:
                return 200, {}, json.dumps({"account": claims["sub"], "balance": 1200, "plan": "basic"})
        return 401, {}, '{"error": "unauthorized"}'
    return LoopbackApp(handler)


class RecoverTests(unittest.TestCase):
    def test_listed_derived_and_base64_secrets(self):
        for key, alg in ((b"secret", "HS256"), (b"changeme", "HS384"), (b"keyboard cat", "HS512"),
                         (b"acme-secret", "HS256"), (__import__("base64").b64decode("password"), "HS256")):
            with self.subTest(key):
                self.assertEqual(key, jws.recover(token(key, alg), "https://shop.acme.test/me"))

    def test_nothing_else_matches(self):
        strong = token(secrets.token_bytes(32))
        unsigned = strong.rsplit(".", 1)[0] + "."
        for text in (strong, unsigned, "a.b.c", "", strong.replace(".", "")):
            self.assertIsNone(jws.recover(text, "https://acme.test/"))


class ForgeWithTheSecretTests(unittest.TestCase):
    def run_leg(self, key):
        global_throttle.configure(0)
        with verifying_app(key) as app:
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True})
            finding = Finding(vulnerability_class="jwt", confidence=0.4, severity="high", summary="s",
                              evidence="e", suggested_test="t", basis="derived", finding_id="f")
            return asyncio.run(JwtForgeValidator(run_context=ctx).validate(finding, HttpExchange(
                url=app.base + "/me", method="GET", request_headers={"Authorization": f"Bearer {token(key)}"},
                response_status=200, response_body="{}")))

    def test_a_guessable_secret_confirms_and_is_not_quoted(self):
        result = self.run_leg(b"supersecretkey")
        self.assertTrue(result.confirmed, result.summary)
        self.assertIn("guessable HMAC secret", result.summary)
        self.assertNotIn("supersecretkey", result.summary + result.evidence)
        self.assertTrue(result.attack_artifact_id and result.baseline_artifact_id)

    def test_a_strong_secret_is_a_negative(self):
        self.assertEqual("not_confirmed", self.run_leg(secrets.token_bytes(32)).status)


if __name__ == "__main__":
    unittest.main()
