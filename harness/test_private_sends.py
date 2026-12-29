"""private_sends: what a check hides of its own sends reaches no record of them."""
import json
import logging
import unittest

from harness import private_sends, security
from harness.private_sends import HIDDEN, Keeper, hiding
from harness.safety_gate import SafetyGate, SafetyGateConfig

URL = "https://idp.test/cb?code=c0de-1234567&state=s-7654321&scope=openid+profile&client_id=shop"


class KeeperTests(unittest.TestCase):
    def test_an_address_keeps_only_what_was_asked(self):
        shown = Keeper().url(URL)
        self.assertEqual(shown, f"https://idp.test/cb?code={HIDDEN}&state={HIDDEN}&scope=openid+profile&client_id=shop")
        self.assertEqual(Keeper().url("https://a.test/cb#access_token=t0ken-123&expires_in=9"),
                         f"https://a.test/cb#access_token={HIDDEN}&expires_in={HIDDEN}")
        self.assertEqual(Keeper().url("https://u:p@a.test/?tick3t-value"), f"https://{HIDDEN}@a.test/?{HIDDEN}")

    def test_a_kept_value_is_cut_out_of_any_text_also_encoded(self):
        keeper = Keeper()
        keeper.keep("p/ss w+rd", None, "", "abc")
        for text in ("said p/ss w+rd here", "p%2Fss%20w%2Brd", "p%2Fss+w%2Brd"):
            self.assertIn(HIDDEN, keeper.text(text))
        self.assertEqual(keeper.text("abc stays"), "abc stays")
        self.assertNotIn("w+rd", keeper.url("https://a.test/x?scope=p%2Fss+w%2Brd"))
        keeper.forget()
        self.assertEqual(keeper.text("said p/ss w+rd"), "said p/ss w+rd")

    def test_a_debug_log_of_an_answer(self):
        line = "[(b'Location', b'/login?ticket=t1cket-value#a'), (b'Set-Cookie', b'idp=c00kie-value; Path=/'), (b'Date', b'x')]"
        shown = Keeper().text(line)
        self.assertEqual(shown, f"[(b'Location', b'/login?ticket={HIDDEN}'), (b'Set-Cookie', b'{HIDDEN}'), (b'Date', b'x')]")

    def test_headers_and_bodies(self):
        keeper = Keeper()
        self.assertEqual(keeper.headers({"Location": URL, "X-A": "b"}), {"Location": keeper.url(URL), "X-A": "b"})
        self.assertEqual(keeper.body("grant_type=authorization_code&code=c0de-1234567"), f"grant_type=authorization_code&code={HIDDEN}")
        self.assertEqual(json.loads(keeper.body('{"scope": "a", "access_token": "t0ken-123", "n": {"deep": 1}}')),
                         {"scope": "a", "access_token": HIDDEN, "n": HIDDEN})
        self.assertEqual(keeper.body("<html>c0de-1234567</html>"), HIDDEN)

    def test_outside_a_block_everything_is_as_it_was(self):
        headers = {"Location": URL}
        self.assertIs(private_sends.shown_url(URL), URL)
        self.assertIs(private_sends.shown_text(URL), URL)
        self.assertIs(private_sends.shown_headers(headers), headers)
        self.assertIs(private_sends.shown_body(URL), URL)
        with hiding(Keeper()):
            self.assertNotIn("c0de", private_sends.shown_url(URL))
        self.assertIs(private_sends.shown_url(URL), URL)


class RecordTests(unittest.TestCase):
    def test_the_gate_and_the_client_log(self):
        gate = SafetyGate(SafetyGateConfig(allowed_hosts=["idp.test"], active_enabled=True))
        record = logging.LogRecord("httpx", logging.INFO, "", 0, "HTTP Request: GET %s", (URL,), None)
        with hiding(Keeper()), self.assertLogs("harness.safety_gate", "INFO") as logs:
            self.assertTrue(gate.authorize(validator_name="x", method="GET", url=URL).allowed)
            security.PrivacyLogFilter().filter(record)
        self.assertNotIn("c0de", "".join(logs.output) + gate.audit_log[-1].url + record.getMessage())
        gate.authorize(validator_name="x", method="GET", url=URL)
        self.assertEqual(gate.audit_log[-1].url, URL)


if __name__ == "__main__":
    unittest.main()
