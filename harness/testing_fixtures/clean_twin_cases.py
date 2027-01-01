"""The clean-twin tests of one group of pages; harness/test_clean_twin_<group>.py names the group."""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from harness.categories import canonicalize, finding_class
from harness.validators.factory import SPECS

from .clean_twin import DRIVE_ONLY, PAGES, pages
from .clean_twin_run import Outcome, run_twin
from .fake_model import OVER_CLAIMS

REAL_BROWSER = ("browser", "messages", "injected", "isolation", "storage", "storage_scripts", "uploads", "uploads_practice")      # groups whose pages Chromium opens, when installed

# A plain mixin at run time: as a TestCase it would be collected with no group.
if TYPE_CHECKING:
    _Base = unittest.TestCase
else:
    _Base = object


def _class(label: str) -> set[str]:
    spelled = label.lower().replace(" ", "_").replace("-", "_")
    return {spelled, canonicalize(label) or "", finding_class(label) or ""} - {""}


def claims_for(proves: tuple[str, ...]) -> set[str]:
    """The model's labels for the classes a page proves: that very name, else its canonical class."""
    labels = [c for claims in OVER_CLAIMS.values() for c in claims]
    return ({c for c in labels if c.lower().replace(" ", "_") in proves}
            or {c for c in labels if _class(c) & set(proves)})


class GroupCases(_Base):
    """Mixed into a TestCase with `group` set."""
    group = ""

    def assert_quiet(self, out: Outcome, names: list[str]) -> None:
        self.assertEqual(out.problems, [])
        self.assertGreaterEqual(out.claims, len(names) * sum(map(len, OVER_CLAIMS.values())),
                                "the model did not claim every class on every capture")
        self.assertEqual(out.confirmed, [], "a safe page was confirmed")
        self.assertEqual(out.exported, [], "a safe page was exported as proven")

    def check_safe_pages_at_the_shipped_defaults(self) -> None:
        names = pages(self.group)
        out = run_twin(self, names, active=False)
        self.assert_quiet(out, names)
        self.assertEqual(out.sent, 0, "the passive defaults sent a request")

    def check_safe_pages_with_every_active_check(self, without: str = "") -> None:
        """`without`: the legs whose flaw these pages do have; the caller says why."""
        names = pages(self.group)
        legs = [leg for leg in SPECS if leg not in without.split()] if without else None
        out = run_twin(self, names, legs=legs, real_browser=self.group in REAL_BROWSER)
        self.assert_quiet(out, names)
        self.assertGreater(out.sent, 10 * len(names))
        self.assertEqual({n for n in names if not out.judged.get(n)}, set(), "no leg judged these pages")

    def check_each_vulnerable_form(self) -> None:
        names = pages(self.group)
        for name in names:
            page = PAGES[name]
            if not page.proves or page.legs[0] in DRIVE_ONLY:
                continue        # no vulnerable form (its `looks` says so), or test_clean_twin has it
            with self.subTest(page=name):
                claims = claims_for(page.proves)
                self.assertTrue(claims, "no agent claims a class this page proves")
                out = run_twin(self, names, vulnerable=[name], legs=page.legs, claims=claims,
                               real_browser=self.group in REAL_BROWSER)
                self.assertEqual(out.problems, [])
                self.assertEqual({p for p, _, _ in out.confirmed}, {name}, out.said)
                self.assertTrue(any(_class(c) & set(page.proves) for _, _, c in out.confirmed), out.confirmed)
                self.assertTrue(out.exported, "confirmed, but not exported as proven")
                if page.passive:
                    quiet = run_twin(self, [name], vulnerable=[name], active=False)
                    self.assertTrue(quiet.confirmed)
                    self.assertEqual(quiet.sent, 0)
