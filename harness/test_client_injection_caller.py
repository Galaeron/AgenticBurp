"""client_injection through its caller: the engagement's coverage drive runs it on captured pages,
its proofs become findings, and with the switch off a run sends what it sent without the check.
"""
import re
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from harness import browser_driver, orchestrator_chain_coverage
from harness.coverage_model import CellStatus
from harness.test_browser_messages import Target
from harness.test_browser_messages_caller import ROLE, drive
from harness.testing_fixtures import injection_pages as ip
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import factory

setUpModule, tearDownModule = module_temp_store()
MARKUP, TEMPLATE, CLOBBERING, POLLUTION = "WSTG-CLNT-03", "WSTG-CLNT-15", "WSTG-CLNT-16", "AV-CLNT-PROTO-01"
PAGES = {"/results": ip.TEMPLATE_FLAWS["from_script"], "/facets": ip.POLLUTION_FLAWS["query"],
         "/banner": ip.CLOBBER_FLAWS["script_address"], "/comment": ip.MARKUP_FLAWS["form"][0],
         "/plain": ip.MARKUP_LEADS["keeps_bold"]}
QUERY = dict.fromkeys(PAGES, "?q=red")


@unittest.skipUnless(chromium_available(), NOT_INSTALLED)
class CoverageDriveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        slow = browser_driver.PlaywrightDriver(launch_timeout_ms=60_000)
        with Target(PAGES) as target, patch.object(browser_driver, "default_driver", lambda *a, **k: slow):
            cls.matrix, result = drive(target, on=True, pages=tuple(PAGES), leg="client_injection", query=QUERY,
                                       max_pages=200, wait_ms=100)
        cls.sent = list(target.sent)
        cls.findings = [f for f in result["findings"] if f.get("confirmed")]

    def status(self, path, check):
        found = {r.status for _, r in self.matrix.cases_for_cell(ROLE.principal_id(), f"GET {path}", check)}
        self.assertTrue(found, f"no {check} case for {path}")
        return found

    def test_each_flaw_is_confirmed_on_its_own_row_and_the_others_are_not(self):
        flaws = {("/results", TEMPLATE), ("/facets", POLLUTION), ("/banner", CLOBBERING), ("/comment", MARKUP)}
        for path in PAGES:
            for check in (MARKUP, TEMPLATE, CLOBBERING, POLLUTION):
                with self.subTest(page=path, check=check):
                    self.assertEqual(CellStatus.CONFIRMED in self.status(path, check), (path, check) in flaws)

    def test_the_proofs_become_findings_and_nothing_else_does(self):
        self.assertEqual({(f["vulnerability_class"], urlsplit(f["url"]).path) for f in self.findings},
                         {("client_template_injection", "/results"), ("client_prototype_pollution", "/facets"),
                          ("dom_clobbering", "/banner"), ("html_injection", "/comment")})

    def test_no_write_reached_the_target(self):
        self.assertEqual({method for method, _ in self.sent}, {"GET"})


class OffTests(unittest.TestCase):
    def test_off_a_run_sends_what_it_sent_without_the_check(self):
        def refuse(*a, **k):
            raise AssertionError("a browser was asked for")
        legs = orchestrator_chain_coverage._REGISTRY_LEGS
        seen = []
        with patch.object(browser_driver.PlaywrightDriver, "page_probe", refuse):
            for specs, names in ((factory.SPECS, legs),
                                 ({k: v for k, v in factory.SPECS.items() if k != "client_injection"},
                                  tuple(x for x in legs if x != "client_injection"))):
                with Target(PAGES) as target, patch.object(factory, "SPECS", specs), \
                        patch.object(orchestrator_chain_coverage, "_REGISTRY_LEGS", names):
                    drive(target, on=False, pages=tuple(PAGES), leg="client_injection", query=QUERY,
                          legs=("cors", "path_traversal", "header_injection"))
                    seen.append(sorted((m, re.sub(r"[0-9a-f]{8,}", "*", urlsplit(p).path)) for m, p in target.sent))
        self.assertGreater(len(seen[0]), 10, "the run sent next to nothing")
        self.assertEqual(seen[0], seen[1])


if __name__ == "__main__":
    unittest.main()
