"""The clean twin's register and the checks no model finding reaches (P01).

The pages themselves are run by test_clean_twin_<group>.py, one module per group so that the
unit tier runs them side by side. Here: every registered leg has a page or a written reason,
every leg is claimed by the over-claiming model, the twin switch changes one page only, and the
coverage drive's passive legs judge every page.
"""
import asyncio
import re
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from harness.categories import CANONICAL_CATEGORIES
from harness.testing_fixtures import clean_twin
from harness.testing_fixtures.clean_twin import DRIVE_ONLY, NO_PAGE, PAGES, Twin, groups
from harness.testing_fixtures.clean_twin_run import captured, run_twin, twin_config
from harness.testing_fixtures.fake_model import OVER_CLAIMS, OverClaimingModel
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.base import ValidationResult
from harness.validators.factory import SPECS, ValidatorFactory
from harness.validators.registry import lead_finding
from harness.validators.ssti_validator import SstiValidator

setUpModule, tearDownModule = module_temp_store()


def register_problems(legs, pages, reasons) -> list[str]:
    """What is wrong with a register of `pages` (name -> Page) and `reasons` for `legs`."""
    paged = {leg for p in pages.values() for leg in p.legs}
    return ([f"{leg}: no page and no reason" for leg in legs if leg not in paged and not reasons.get(leg)]
            + [f"{leg}: a page and a reason for having none" for leg in sorted(paged & set(reasons))]
            + [f"{leg}: not a registered leg" for leg in sorted((paged | set(reasons)) - set(legs))])


class RegisterTests(unittest.TestCase):
    def test_every_registered_leg_has_a_page_or_a_reason(self):
        self.assertEqual(register_problems(SPECS, PAGES, NO_PAGE), [])

    def test_the_guard_reports_a_new_leg_a_stale_reason_and_a_misspelt_leg(self):
        found = register_problems([*SPECS, "new_leg"], PAGES, {**NO_PAGE, "ssrf": "x", "gone": "x"})
        self.assertEqual(found, ["new_leg: no page and no reason", "ssrf: a page and a reason for having none",
                                 "gone: not a registered leg"])

    def test_a_leg_on_by_default_is_not_excused_as_off(self):
        factory = ValidatorFactory(None)
        off = {leg for leg, why in NO_PAGE.items() if why.startswith("off by default")}
        self.assertEqual({leg for leg in off if factory.enabled(leg)}, set())

    def test_each_leg_with_a_page_has_a_vulnerable_form_or_says_why_not(self):
        shown = {leg for p in PAGES.values() if p.proves for leg in p.legs}
        self.assertEqual({leg for p in PAGES.values() for leg in p.legs} - shown,
                         {"csrf", "http_request_smuggling",
                          # one HTTP server cannot disagree with itself: two_servers.py is their flawed pair (test_desync_checks)
                          "desync_http2", "desync_length", "request_capture", "pseudo_headers"})

    def test_only_the_noisy_group_has_no_vulnerable_form(self):
        shown = {p.group for p in PAGES.values() if p.proves}
        self.assertEqual(set(groups()) - shown, {"noisy", "framing"})

    def test_every_group_has_its_test_module(self):
        for group in groups():
            path = Path(__file__).with_name(f"test_clean_twin_{group}.py")
            self.assertIn(f'group = "{group}"', path.read_text(encoding="utf-8"))

    def test_the_instructions_stay_short(self):
        steps = re.search(r"To add a safe look-alike.*", clean_twin.__doc__, re.S)[0]
        self.assertLessEqual(len(steps.strip().splitlines()), 15)


class OverClaimTests(unittest.TestCase):
    def test_every_leg_that_takes_a_finding_is_claimed(self):
        labels = [label for claims in OVER_CLAIMS.values() for label in claims]
        findings = [lead_finding(SimpleNamespace(vulnerability_class=c)) for c in labels]
        reached = set()
        for name, p in PAGES.items():
            with Twin([name] if p.proves else []) as twin:
                factory = ValidatorFactory(twin_config(twin.port, [name], active=True))
                exchanges = captured(twin, name)
            for leg in set(p.legs) - reached:
                if any(factory.build(leg).applies(f, e) for f in findings for e in exchanges):
                    reached.add(leg)
        self.assertEqual({leg for p in PAGES.values() for leg in p.legs} - reached - set(DRIVE_ONLY), set())

    def test_each_agent_is_recognised_and_claims_all_its_classes(self):
        from harness.agents.plugin import get_plugin_system
        self.assertEqual(set(get_plugin_system().list_agents()) - set(OVER_CLAIMS), set())
        agents = {n: SimpleNamespace(specialty_prompt=f"You look for {n} only.") for n in OVER_CLAIMS}
        model = OverClaimingModel().learn(agents)
        prompt = {"messages": [{"role": "system", "content": "Rules.\nYou look for sqli only."},
                               {"role": "user", "content": "URL: http://t/x?q=1&r=2\nRESPONSE STATUS: 200\n"}]}
        reply = model._answer(None, prompt)
        self.assertEqual([f["vulnerability_class"] for f in reply["findings"]], list(OVER_CLAIMS["sqli"]))
        self.assertEqual(reply, model._answer(None, prompt))
        self.assertEqual(model._answer(None, {"messages": [{"role": "system", "content": "Plan."}]})["findings"], [])


class TwinSwitchTests(unittest.TestCase):
    def test_all_pages_are_safe_unless_named(self):
        self.assertEqual(Twin().vulnerable, frozenset())
        with self.assertRaises(ValueError):
            Twin(["no-such-page"])

    def test_the_switch_changes_only_the_named_page(self):
        seen = []

        def serve(name):
            def handler(twin, request, vulnerable):
                seen.append((name, vulnerable))
                return clean_twin.Reply("ok")
            return handler
        with Twin(["orders"]) as twin:
            twin._roots = [(root, replace(p, handler=serve(p.name))) for root, p in twin._roots]
            for name in PAGES:
                captured(twin, name)
        self.assertEqual({name for name, vulnerable in seen if vulnerable}, {"orders"})
        self.assertEqual({name for name, _ in seen}, set(PAGES))


class DriveOnlyLegTests(unittest.TestCase):
    """The passive legs the coverage drive hands a capture; they take no model finding."""

    def judge(self, twin, name):
        factory = ValidatorFactory(twin_config(twin.port, [name], active=False))
        finding = lead_finding(SimpleNamespace(vulnerability_class="misconfig"))
        found = []
        for exchange in captured(twin, name):
            for leg in DRIVE_ONLY:
                if asyncio.run(factory.build(leg).validate(finding, exchange)).confirmed:
                    found.append(leg)
        return found

    def test_no_safe_page_is_confirmed(self):
        with Twin() as twin:
            self.assertEqual({name: self.judge(twin, name) for name in PAGES}, {name: [] for name in PAGES})

    def test_their_vulnerable_forms_are(self):
        shown = set()
        for name, p in PAGES.items():
            if p.proves and set(p.legs) & set(DRIVE_ONLY):
                with self.subTest(page=name), Twin([name]) as twin:
                    found = set(self.judge(twin, name))
                    self.assertTrue(found and found <= set(p.legs), found)
                    shown |= found
        self.assertEqual(shown, set(DRIVE_ONLY))


class PlantedDefectTests(unittest.TestCase):
    """A check that confirms whatever it is handed must not get past the twin (BN-1's shape)."""

    def run_with(self, status):
        async def validate(leg, finding, exchange):
            return ValidationResult(leg.name, status, "ssti", confidence=0.9, summary="planted", evidence="planted")
        with patch.object(SstiValidator, "validate", new=validate):
            return run_twin(self, ["greeting"], legs=["ssti"])

    def test_a_leg_that_always_confirms_is_reported_and_exported(self):
        out = self.run_with("confirmed")
        self.assertIn(("greeting", "ssti", "ssti"), out.confirmed)
        self.assertTrue(out.exported)

    def test_the_same_leg_without_the_defect_is_quiet(self):
        out = self.run_with("not_confirmed")
        self.assertEqual((out.confirmed, out.exported), ([], []))
        self.assertEqual(out.judged["greeting"], {"ssti"})
        self.assertGreater(out.claims, 50)


class ClassTests(unittest.TestCase):
    def test_proved_classes_are_claimed(self):
        from harness.testing_fixtures.clean_twin_cases import _class
        claimed = {c for claims in OVER_CLAIMS.values() for label in claims for c in _class(label)}
        proved = {c for p in PAGES.values() for c in p.proves}
        self.assertEqual(proved - claimed, set())
        self.assertTrue({"sqli", "xss", "idor", "ssrf"} <= proved & set(CANONICAL_CATEGORIES))


if __name__ == "__main__":
    unittest.main()
