"""VG-6: outside a run, subdomain_takeover fetches nothing and is not a negative."""
import asyncio
import unittest
from unittest.mock import patch

import httpx

from harness.models import Finding, HttpExchange
from harness.validators.subdomain_takeover_validator import SubdomainTakeoverValidator


class NoRunTests(unittest.TestCase):
    def test_no_run_sends_nothing_and_is_not_a_negative(self):
        ex = HttpExchange(url="http://shop.invalid/help", method="GET", request_headers={},
                          response_body='<a href="https://acme-docs.github.io/">docs</a>')
        finding = Finding(vulnerability_class="subdomain_takeover", confidence=0.5, summary="s",
                          evidence="e", suggested_test="t", basis="derived")
        sent = []

        async def fake_get(client, url, **kwargs):
            sent.append(str(url))
            return httpx.Response(404, text="nothing here", request=httpx.Request("GET", url))

        with patch.object(httpx.AsyncClient, "get", fake_get):
            res = asyncio.run(SubdomainTakeoverValidator(timeout=1.0).validate(finding, ex))
        self.assertEqual(sent, [])
        self.assertFalse(res.confirmed)
        self.assertNotEqual(res.status, "not_confirmed")
        self.assertIn("nothing was sent", res.summary)


if __name__ == "__main__":
    unittest.main()
