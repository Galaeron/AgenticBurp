"""oauth_validator's redirect_uri probe: what is kept of the address the server answers with.

A server that sends its answer to the changed address puts a code or a token there. The finding, its
stored proof, the evidence of the exchange and the export say that one was there, and where; the values
stay out of all of them.
"""
import json
import sqlite3
import unittest
from contextlib import closing
from urllib.parse import parse_qs, urlsplit

from harness import store, store_writer
from harness.report_generator import export_issues_for_host
from harness.test_access_shown_callers import _CallerCase
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.oauth_validator import judge_redirect_probe

PATH = ("/authorize?response_type=code&client_id=web&state=st4te-0123456789&code_challenge=x&redirect_uri="
        "https%3A%2F%2Fshop.test%2Fcb")
VALUES = {"code": "c0de-5b1f0c9d72e8", "access_token": "acc3ss-77a1c04be2", "id_token": "id-t0ken-3be1907c55",
          "refresh_token": "refr3sh-9d27ae11"}


def _server(mark):
    def handler(method, path, headers, body):
        asked = parse_qs(urlsplit(path).query)
        if not asked["redirect_uri"][0].endswith("oauth-validator-probe"):
            return 200, {}, "<p>Sign in</p>"        # the capture, which is stored as it was made
        answer = "&".join(f"{k}={v}" for k, v in {**VALUES, "state": asked["state"][0]}.items())
        return 302, {"Location": f"{asked['redirect_uri'][0]}{mark}{answer}"}, ""
    return handler


class ProbeEvidenceTests(_CallerCase, unittest.TestCase):
    def test_no_value_is_stored_or_exported(self):
        for mark in ("?", "#"):
            with self.subTest(mark), LoopbackApp(_server(mark)) as app:
                response = self.analyze(app, PATH, "oauth", token="", keep=("oauth",))
                confirmed = [f for r in response.agent_reports for f in r.findings if f.confirmed]
                self.assertTrue(confirmed)
                store_writer.drain_deferred_writes()
                with closing(sqlite3.connect(store._DB_PATH)) as conn:
                    tables = [r[0] for r in conn.execute("select name from sqlite_master where type='table'")]
                    rows = "\n".join(str([bytes(c).decode("utf-8", "replace") if isinstance(c, bytes) else c for c in row])
                                     for t in tables for row in conn.execute(f'select * from "{t}"'))
                places = {"store": rows, "export": json.dumps(export_issues_for_host(app.base), default=str),
                          "result": response.model_dump_json()}
                for place, text in places.items():
                    self.assertIn("oauth-validator-probe" if place == "store" else "/authorize", text, place)
                    self.assertEqual([k for k, v in VALUES.items() if v in text], [], place)

    def test_the_evidence_names_the_address_and_what_was_there(self):
        sent = "https://shop.test/cb/oauth-validator-probe"
        for mark in "?#":
            answer = "&".join(f"{k}={v}" for k, v in VALUES.items())
            result = judge_redirect_probe(sent, 302, f"{sent}{mark}{answer}&state=st4te-0123456789")
            self.assertTrue(result.vulnerable)
            self.assertIn(f"Location: {sent}", result.evidence)
            for name, value in {**VALUES, "state": "st4te-0123456789"}.items():
                self.assertIn(f"{name}=", result.evidence)
                self.assertNotIn(value, result.evidence)
        self.assertFalse(judge_redirect_probe(sent, 302, "https://shop.test/cb?error=x").vulnerable)


if __name__ == "__main__":
    unittest.main()
