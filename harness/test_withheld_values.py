"""What is withheld by name, and what a write-up may call disclosed.

Requests go through the views the model providers use (security.sanitized_exchange and
sanitize_for_inference); write-ups through a real cross-identity confirmation."""
from __future__ import annotations

import json
import unittest

from harness import security, test_writeups, writeups
from harness.evidence_redaction import redaction_findings
from harness.models import HttpExchange
from harness.placeholder_values import is_placeholder
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()
SECRET = "Zq8-rT5vK1"
CRLF = "\r\n"


def _multipart(*parts, end=True):
    lines = []
    for name, value, extra in parts:
        lines += ["--XbOuNd", f'Content-Disposition: form-data; name="{name}"{extra}', "", value]
    return CRLF.join(lines + (["--XbOuNd--", ""] if end else []))


class SentToAModelTests(unittest.TestCase):
    def _sent(self, **fields):
        exchange = HttpExchange(url="https://shop.example.com/x", method="POST", **fields)
        view = security.sanitized_exchange(exchange)
        prompt = json.dumps([view.request_headers, view.response_headers]) + "\n" + (view.request_body or "")
        return view, security.sanitize_for_inference("s", prompt)

    def test_token_headers_are_withheld_and_ordinary_ones_are_not(self):
        secret = ("X-CSRF-Token", "X-XSRF-TOKEN", "X-Amz-Security-Token", "X-Goog-Api-Key",
                  "X-Goog-Iam-Authorization-Token", "X-Goog-Iap-Jwt-Assertion", "Api-Key", "Private-Token",
                  "X-Access-Token", "X-Session-Id", "Ocp-Apim-Subscription-Key", "X-Vault-Token", "X-Client-Secret")
        public = {"X-Requested-With": "XMLHttpRequest", "WWW-Authenticate": "Bearer realm=x", "Idempotency-Key": "i1",
                  "Access-Control-Allow-Credentials": "true", "Sec-WebSocket-Key": "abc", "X-Bypass-Cache": "1",
                  "X-Authenticated-User": "bob", "X-Goog-User-Project": "p1"}
        view, sent = self._sent(request_headers={**dict.fromkeys(secret, SECRET), **public})
        self.assertEqual({view.request_headers[n] for n in secret}, {security.REDACTED_PLACEHOLDER})
        self.assertEqual({n: view.request_headers[n] for n in public}, public)
        self.assertNotIn(SECRET, json.dumps(sent))
        for name in secret:      # the last check before a provider also reads plain header lines
            self.assertNotIn(SECRET, json.dumps(security.sanitize_for_inference("s", f"GET / HTTP/1.1\n{name}: {SECRET}")))

    def test_multipart_passwords_are_withheld_and_payloads_kept(self):
        payload = "<script>alert(1)</script>"
        body = _multipart(("user", "bob", ""), ("password", SECRET + "\n--x", ""), ("bio", payload, ""),
                          ("new-password", SECRET, "; charset=utf-8"), ("token", SECRET, '; filename="t.txt"'))
        view, sent = self._sent(request_headers={"Content-Type": "multipart/form-data; boundary=XbOuNd"},
                                request_body=body)
        self.assertNotIn(SECRET, view.request_body + json.dumps(sent))
        self.assertEqual(view.request_body.count(security.SECRET_VALUE_PLACEHOLDER), 3)
        for kept in ("bob", payload, 'name="password"', "--XbOuNd--"):
            self.assertIn(kept, view.request_body)
        plain = _multipart(("bio", payload, ""))
        self.assertEqual(security.redact_secrets_in_body(plain), plain)

    def test_a_cut_off_multipart_body_does_not_take_the_text_after_it(self):
        body = security.redact_secrets_in_body(_multipart(("password", SECRET, ""), end=False))
        self.assertNotIn(SECRET, body)
        self.assertIn("after the body", security.sanitize_text(body + "\n\nafter the body"))

    def test_a_model_is_not_told_that_a_value_looked_like_a_placeholder(self):
        view, sent = self._sent(request_body=json.dumps({"password": "password"}))
        self.assertEqual(json.loads(view.request_body), {"password": security.SECRET_VALUE_PLACEHOLDER})
        stored = security.redact_secrets_in_body(json.dumps({"password": "password"}))
        self.assertIn(security.SECRET_STAND_IN, stored)                    # evidence keeps it
        self.assertNotIn("placeholder value", json.dumps(security.sanitize_for_inference("s", stored)))

    def test_a_captured_identity_does_not_change_with_a_page_token(self):
        from harness.store_layout import captured_principal_id
        ids = {captured_principal_id(HttpExchange(url="https://x.example/", method="GET", request_headers={
            "Cookie": "a=1", "X-CSRF-Token": token})) for token in ("one", "two")}
        self.assertEqual(len(ids), 1)


class PlaceholderTests(unittest.TestCase):
    def test_redaction_keeps_the_difference_between_no_secret_and_a_secret(self):
        body = json.dumps({"password": None, "token": "", "api_key": "****", "secret": "hidden",
                           "session": True, "auth": SECRET, "csrf": 12345})
        clean = json.loads(security.redact_secrets_in_body(body))
        self.assertEqual(clean, {"password": None, "token": "", "api_key": security.SECRET_STAND_IN,
                                 "secret": security.SECRET_STAND_IN, "session": security.SECRET_STAND_IN,
                                 "auth": security.SECRET_VALUE_PLACEHOLDER, "csrf": security.SECRET_VALUE_PLACEHOLDER})
        self.assertEqual(json.loads(security.redact_secrets_in_body(json.dumps(clean))), clean)
        self.assertEqual(json.loads(security.sanitize_text(json.dumps(clean))), clean)
        self.assertEqual(redaction_findings({"body": clean}), [])

    def test_is_placeholder(self):
        for value in ("", "  ", "********", "ab***", "<hidden>", "[Filtered]", "N/A", "password", "xxxx1", "…"):
            self.assertTrue(is_placeholder("password", value), value)
        for value in (SECRET, "correct horse", "hunter2", "eyJhbGciOi"):
            self.assertFalse(is_placeholder("password", value), value)

    def test_a_list_with_one_real_secret_among_empty_ones_counts(self):
        body = json.dumps([{"password": None}, {"password": SECRET}])
        fields = writeups._response_fields({"body": security.redact_secrets_in_body(body)})
        self.assertTrue(writeups._is_redacted(fields["password"]))


class WriteupDisclosureTests(unittest.TestCase):
    """The proven cross-owner read of test_writeups, with other values in the object's
    `secret` field."""
    setUp = test_writeups.WriteupCallerTests.setUp
    _prove_cross_owner_read = test_writeups.WriteupCallerTests._prove_cross_owner_read
    _export = test_writeups.WriteupCallerTests._export
    _writeup = test_writeups.WriteupCallerTests._writeup

    def _impact_with(self, value):
        self.h.fx._markers["7"] = value
        self._prove_cross_owner_read()
        return self._writeup()["markdown"]

    def test_null_empty_and_placeholder_secrets_are_not_written_up_as_disclosed(self):
        for value in (None, "", "********", "redacted"):
            with self.subTest(value=value):
                self.setUp()                                        # a store and fixture of its own
                md = self._impact_with(value)
                self.assertIn("read `alice`'s object", md)          # the read itself stays proven
                self.assertNotIn("`secret`", md)
                self.assertNotIn("values redacted here", md)
                self.assertIn('"secret": ' + ("null" if value is None else '"'), md)

    def test_control_a_real_secret_is(self):
        md = self._impact_with(SECRET)
        self.assertIn("including `secret` (values redacted here)", md)
        self.assertNotIn(SECRET, md)


if __name__ == "__main__":
    unittest.main()
