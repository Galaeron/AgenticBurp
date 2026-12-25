"""What is withheld by name, and what a write-up may call disclosed.

Requests go through the views the model providers use (security.sanitized_exchange and
sanitize_for_inference); write-ups through a real cross-identity confirmation."""
from __future__ import annotations

import json
import time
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
        for newline in (CRLF, "\n"):                    # an empty secret stays empty, and only it
            empty = _multipart(("password", "", ""), ("bio", payload, "")).replace(CRLF, newline)
            self.assertEqual(security.redact_secrets_in_body(empty), empty)
        swapped = '--b\r\nContent-Disposition: form-data; filename="t"; name=token\r\n\r\n' + SECRET + "\r\n--b--\r\n"
        self.assertEqual(security.redact_secrets_in_body(swapped), swapped.replace(SECRET, security.SECRET_VALUE_PLACEHOLDER))
        named = 'Content-Disposition: form-data; name="{}"\n'
        for kept in ("--b\n" + named.format("password") + "\n--b\n" + named.format("bio") + "\nkept\n--b--\n",
                     "--b\n" + named.format("password") + "--b\nX-Part: form-data\n\nkept\n--b--\n"):
            self.assertEqual(security.redact_secrets_in_body(kept), kept)      # no content line; no name of its own
        dashes = _multipart(("password", "a\n--x\n" + SECRET, ""), ("bio", payload, ""))
        self.assertNotIn(SECRET, security.redact_secrets_in_body(dashes))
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


class HostileTextTests(unittest.TestCase):
    """A target controls the text, so the time to clean it grows with its length only."""
    SIZE, LIMIT_S = 1_000_000, 5.0      # each takes well under a second; quadratic code takes minutes

    def _timed(self, function, text):
        started = time.perf_counter()
        result = function(text)
        self.assertLess(time.perf_counter() - started, self.LIMIT_S)
        return result

    def _fill(self, unit, head="form-data \n"):
        return head + unit * (self.SIZE // len(unit))

    def test_multipart_shapes(self):
        part = '--b\nContent-Disposition: form-data; name="{}"\n\nv\n'
        texts = {
            "dash lines": self._fill("--a\n"),
            "dash and header lines": self._fill("--a\nB: c\n"),
            "headers never closed": self._fill('--a\nContent-Disposition: form-data; name="password"\n'),
            "many secret parts": self._fill(part.format("password")),
            "many boundaries": "form-data\n" + "".join(
                f'--{i}\nContent-Disposition: form-data; name="token"\n\n' for i in range(15_000)),
            "many boundaries, public": "form-data\n" + "".join(
                f'--{i}\nContent-Disposition: form-data; name="bio"\n\nx\n' for i in range(15_000)),
            "CR only": self._fill('--a\rContent-Disposition: form-data; name="password"\r\rv\r'),
            "many parameters": "--a\nContent-Disposition: form-data" + "; x=y" * 200_000 + "\n\nv\n--a--\n",
            "empty parameters": "--a\nContent-Disposition: form-data" + "; " * 500_000 + "\n\nv\n--a--\n",
            "blank parameters": "--a\nContent-Disposition: form-data;" + " " * self.SIZE + "\n\nv\n--a--\n",
            "withheld already": self._fill(part.format("password").replace("v", security.SECRET_VALUE_PLACEHOLDER)),
        }
        for name, text in texts.items():
            for function in (security.redact_secrets_in_body, security.sanitize_text):
                with self.subTest(text=name, function=function.__name__):
                    self._timed(function, text)

    def test_a_secret_after_hostile_text_is_still_withheld(self):
        body = self._fill("--a\n") + _multipart(("password", SECRET, ""), ("bio", "kept", ""))
        clean = self._timed(security.redact_secrets_in_body, body)
        self.assertNotIn(SECRET, clean)
        self.assertIn("kept", clean)

    def test_header_lines_and_names(self):
        for text in ("a" * self.SIZE, "a-" * (self.SIZE // 2), "token" * (self.SIZE // 5) + "!",
                     "-token" * (self.SIZE // 6) + "!", " " * self.SIZE + ":", "a" + " " * self.SIZE):
            with self.subTest(text=text[:12]):
                self._timed(security.is_secret_header_name, text)
                self._timed(security._HEADER_LINE_RE.findall, text)
        self.assertTrue(self._timed(security.is_secret_header_name, "a" * self.SIZE + "-token"))
        for unit in ("X-CSRF-Token: v\n", "a:\n", "\n", " \n", "a"):
            with self.subTest(unit=unit):
                self._timed(lambda text: security._HEADER_LINE_RE.sub(security._redact_header_line, text),
                            self._fill(unit, ""))

    def test_the_other_patterns_of_this_module_family(self):
        from harness import fast_path, issues, placeholder_values
        from harness.store_maintenance import _event_host
        for unit in ("http://", "https:/", "h", " "):
            with self.subTest(pattern="url", unit=unit):
                self._timed(lambda text: _event_host(text, {}), self._fill(unit, ""))
        for unit in ("{", "[", "(", "<", "%a", "${", "*", "x", ".", " a"):
            with self.subTest(pattern="placeholder", unit=unit):
                self._timed(lambda text: placeholder_values.is_placeholder("password", text), self._fill(unit, ""))
        for text in (" " * self.SIZE, "application/" + "a+" * (self.SIZE // 2), "application/" + "a" * self.SIZE):
            with self.subTest(pattern="xml", text=text[:14]):
                self._timed(fast_path._XML_TYPE_RE.match, text)
                self._timed(fast_path._XML_BODY_RE.match, text)
        json_secret = next(p for p, _ in issues._SECRET_PATTERNS if "null" in p.pattern)
        for text in (self._fill('"secret":null ', ""), '"secret"' + " " * self.SIZE, '"secret":' + " " * self.SIZE):
            with self.subTest(pattern="export", text=text[:14]):
                self._timed(lambda t: json_secret.sub("", t), text)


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
