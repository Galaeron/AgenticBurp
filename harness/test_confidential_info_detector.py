"""Tests for the A4 confidential-info response detector."""
import unittest

import harness.confidential_info_detector as cid
from harness.token_text import masked
from harness.models import HttpExchange
from harness.testing_fixtures.server_app import make_app, server_of


def _ex(body="", headers=None):
    return HttpExchange(url="https://shop.test/api/x", method="GET", request_headers={},
                        request_body="", response_status=200,
                        response_headers=headers or {}, response_body=body)


class ScanTests(unittest.TestCase):
    def _cats(self, body="", headers=None):
        return {m.category for m in cid.scan_response(_ex(body, headers))}

    def test_aws_key_detected(self):
        self.assertIn("secret", self._cats("id=AKIAIOSFODNN7EXAMPLE more"))

    def test_private_key_block_critical(self):
        ms = cid.scan_response(_ex("-----BEGIN RSA PRIVATE KEY-----\nMIIabc"))
        self.assertTrue(any(m.severity == "critical" for m in ms))

    def test_jwt_detected(self):
        body = '{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcDEFghiJKL"}'
        self.assertIn("secret", self._cats(body))

    def test_connection_string_creds(self):
        self.assertIn("secret", self._cats("mongodb://admin:s3cretpw@10.0.0.5:27017/db"))

    def test_private_ip_low(self):
        ms = cid.scan_response(_ex("host is 192.168.1.50 internally"))
        self.assertTrue(any(m.category == "internal_host" and m.severity == "low" for m in ms))

    def test_internal_hostname(self):
        self.assertIn("internal_host", self._cats("proxy: db01.internal:5432"))

    def test_filesystem_path(self):
        self.assertIn("internal_path", self._cats("stack trace at /var/www/app/config.php line 3"))

    def test_credit_card_luhn_valid_matches(self):
        # 4111 1111 1111 1111 is a Luhn-valid test Visa.
        self.assertIn("pii", self._cats("card 4111 1111 1111 1111 on file"))

    def test_credit_card_luhn_invalid_rejected(self):
        # 16 digits but not Luhn-valid -> not a card (avoids matching random ids).
        self.assertNotIn("pii", self._cats("order 1234567812345678 shipped"))

    def test_ssn(self):
        self.assertIn("pii", self._cats("ssn 123-45-6789"))

    def test_clean_response_no_matches(self):
        self.assertEqual(cid.scan_response(_ex('{"status":"ok","items":[1,2,3]}')), [])

    def test_header_scanned(self):
        ms = cid.scan_response(_ex("", {"X-Debug-Path": "/etc/passwd loaded"}))
        self.assertTrue(any(m.location.startswith("header:") for m in ms))

    def test_set_cookie_header_skipped(self):
        # a token in Set-Cookie isn't treated as a server-side leak here
        ms = cid.scan_response(_ex("", {"Set-Cookie": "session=eyJhbGciOi.eyJzdWIi.abcdefgh"}))
        self.assertEqual(ms, [])


class RedactionTests(unittest.TestCase):
    def test_secret_value_never_echoed(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        ms = cid.scan_response(_ex(f"key={secret}"))
        for m in ms:
            self.assertNotIn(secret, m.redacted)
        self.assertTrue(any("…" in m.redacted for m in ms))

    def test_what_a_mask_shows(self):
        for value, shown in (("a", "(1 chars)"), ("abcdefghi", "(9 chars)"), ("a" * 19, "(19 chars)"), ("wxyzabcdefghijklmnop", "wxyz… (20 chars)"), ("", "")):
            self.assertEqual(masked(value), shown)

    def shown(self, body, category):
        return [m.redacted for m in cid.scan_response(_ex(body)) if m.category == category]

    def test_an_address_a_host_and_a_path_are_shown(self):
        self.assertEqual(self.shown("see 10.0.3.7 and db1.corp now", "internal_host"), ["10.0.3.7", "db1.corp"])
        self.assertEqual(self.shown("in /var/www/shop/config.php line 3; s3://shop-backups/2026/a.zip", "internal_path"),
                         ["s3://shop-backups/2026/a.zip", "/var/www/shop/config.php"])
        finding = next(f for f in cid.findings_from_exchange(_ex("see 10.0.3.7")) if "internal_host" in f.summary)
        self.assertIn("10.0.3.7", finding.evidence)

    def test_a_secret_piece_of_a_path_is_masked(self):
        key, sign = "AKIA" + "Q3RTYUIOP7LKJHG2", "sig9secretsig9secretsig9"
        for body, want in ((f"/var/keys/{key}/x", "/var/keys/AKIA… (20 chars)/x"), ("s3://bob:hunter2x@store/a", "s3://(12 chars)@store/a"),
                           ("s3://bob:hun?ter2x@store/a", "s3://(13 chars)@store/a"), ("s3://bob:hun/ter2x@store/a", "s3://(13 chars)@store/a"),
                           (f"https://shop.blob.core.windows.net/a?sig={sign}", "https://shop.blob.core.windows.net/a?sig=… (28 chars)"),
                           (f"s3://shop/a#{sign}", "s3://shop/a#sig9… (24 chars)")):
            with self.subTest(body):
                self.assertEqual(self.shown(body, "internal_path"), [want])

    def test_a_long_path_and_control_characters(self):
        self.assertEqual(self.shown("/var/" + "abcdefghi/" * 30, "internal_path"), ["/var/" + "abcdefghi/" * 11 + "…"])
        self.assertEqual(self.shown("/var/" + "a" * 300, "internal_path"), ["/var/…"])
        self.assertEqual(self.shown("/var/" + "a/" * 1500, "internal_path"), ["/var… (3005 chars)"])
        self.assertEqual(self.shown("s3://shop/a\x1b[2J\x00b", "internal_path"), ["s3://shop/a?[2J?b"])
        self.assertEqual(self.shown("a" * 200 + ".corp", "internal_host"), ["aaaa… (205 chars)"])

    def test_a_model_outside_gets_the_same_as_from_the_answer(self):
        """The mask on the send path treats these texts alike, whether a finding or the captured answer holds them."""
        from harness.cloud_redaction import redact_pair
        token = "qX7vR2mK9pLw4TzB8nHc3YdF6sGj1AeU"
        for value in ("10.0.3.7", "db1.corp", "/var/www/shop/config.php", f"/var/sessions/{token}/data", "/home/" + "folder/" * 15 + token):
            with self.subTest(value):
                body = f"at {value} now"
                evidence = "\n".join(f.evidence for f in cid.findings_from_exchange(_ex(body)))
                for text in (body, evidence):
                    self.assertNotIn(token[:8], redact_pair("", text, known=[])[1])
                if token not in value:
                    self.assertTrue(all(value in redact_pair("", text, known=[])[1] for text in (body, evidence)))

    def test_two_values_of_one_length_stay_two(self):
        body = 'password: "hunter2x1", password: "hunter3x2", password: "hunter2x1"'
        ms = [m for m in cid.scan_response(_ex(body)) if m.pattern == "Password field in body"]
        self.assertEqual(len(ms), 2)
        self.assertEqual(ms[0].redacted, ms[1].redacted)
        self.assertEqual(set(ms[0].to_dict()), {"pattern", "category", "severity", "location", "redacted", "confidence"})
        self.assertNotIn(ms[0].mark, repr(ms[0]))

    def test_findings_evidence_is_redacted(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        findings = cid.findings_from_exchange(_ex(f"key={secret}"))
        self.assertTrue(findings)
        for f in findings:
            self.assertNotIn(secret, f.evidence)


class FindingTests(unittest.TestCase):
    def test_findings_grouped_by_category(self):
        body = "AKIAIOSFODNN7EXAMPLE and host 10.1.2.3"
        findings = cid.findings_from_exchange(_ex(body))
        classes = {f.severity for f in findings}
        # a high-severity secret finding and a low-severity internal_host finding
        self.assertIn("high", classes)
        self.assertIn("low", classes)
        self.assertTrue(all(f.vulnerability_class == "info_disclosure" for f in findings))

    def test_no_findings_on_clean(self):
        self.assertEqual(cid.findings_from_exchange(_ex('{"ok":true}')), [])

    def test_findings_not_confirmed(self):
        findings = cid.findings_from_exchange(_ex("AKIAIOSFODNN7EXAMPLE"))
        self.assertTrue(all(not f.confirmed for f in findings))


class ScanEndpointTests(unittest.TestCase):
    def setUp(self):
        srv = server_of(make_app())
        from fastapi.testclient import TestClient
        # state-changing routes require the bearer token even from
        # loopback; attach the (ephemeral, in this test env) token.
        self.client = TestClient(srv.app, base_url="http://localhost",
                                 headers={"Authorization": f"Bearer {srv._mutation_token()}"})

    def test_scan_confidential_endpoint_redacts(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        r = self.client.post("/scan/confidential", json={
            "url": "https://t.test/x", "method": "GET", "request_headers": {}, "request_body": "",
            "response_status": 200, "response_headers": {}, "response_body": f"key={secret}"})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertGreaterEqual(body["match_count"], 1)
        self.assertNotIn(secret, r.text)  # redacted everywhere in the response

    def test_scan_clean_response(self):
        r = self.client.post("/scan/confidential", json={
            "url": "https://t.test/x", "method": "GET", "request_headers": {}, "request_body": "",
            "response_status": 200, "response_headers": {}, "response_body": '{"ok":true}'})
        self.assertEqual(r.json()["match_count"], 0)


class CardNumberInsideANumberTests(unittest.TestCase):
    """A Luhn-valid digit run that is part of a float, an exponent or a run longer
    than 19 digits is not a card (Prometheus `/metrics` output). Every run below
    is Luhn-valid on its own."""

    def _cards(self, body):
        return [m for m in cid.scan_response(_ex(body)) if m.pattern == "Credit-card number"]

    def test_fraction_of_a_prometheus_float_is_not_a_card(self):
        self.assertEqual(self._cards("process_cpu_seconds_total 4.123456789012347\n"), [])

    def test_integer_part_of_a_float_is_not_a_card(self):
        self.assertEqual(self._cards('nodejs_heap_bytes{app="x"} 4111111111111111.5\n'), [])

    def test_exponent_of_a_float_is_not_a_card(self):
        self.assertEqual(self._cards("go_gc_ratio 1.5e-4111111111111111\n"), [])

    def test_grouped_run_longer_than_19_digits_is_not_a_card(self):
        self.assertEqual(self._cards("ref 4111 1111 1111 1111 1111 1111 end"), [])

    def test_prometheus_exposition_through_the_scan_route_has_no_card(self):
        server_module = server_of(make_app())
        from fastapi.testclient import TestClient
        client = TestClient(server_module.app, base_url="http://localhost",
                            headers={"Authorization": f"Bearer {server_module._mutation_token()}"})
        body = ("# TYPE process_cpu_seconds_total counter\n"
                'process_cpu_seconds_total{app="juiceshop"} 4.123456789012347\n'
                'nodejs_eventloop_lag_mean_seconds{app="juiceshop"} 0.4111111111111111\n')
        r = client.post("/scan/confidential", json={
            "url": "http://127.0.0.1:3002/metrics", "method": "GET", "request_headers": {},
            "request_body": "", "response_status": 200,
            "response_headers": {"Content-Type": "text/plain; version=0.0.4"}, "response_body": body})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("Credit-card number", r.text)

    # -- controls: real card-shaped strings still match
    def test_control_standard_test_pans_still_match(self):
        for body in ("card 4111111111111111 on file", "card 4111 1111 1111 1111 on file",
                     "card 5555-5555-5555-4444 on file", "amex 378282246310005",
                     "card 378282246310005.", '{"card":"4111111111111111","exp":"12/30"}',
                     '{"pan": 5555555555554444}', "<td>5555-5555-5555-4444</td>",
                     "<li>4111 1111 1111 1111</li>"):
            with self.subTest(body=body):
                self.assertEqual(len(self._cards(body)), 1, body)


if __name__ == "__main__":
    unittest.main()
