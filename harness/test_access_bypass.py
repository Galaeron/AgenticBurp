"""access_bypass against a front end that decides on the raw path, with safe twins."""
import asyncio
import json
import unittest
from urllib.parse import unquote, urlsplit

import harness.coverage_manifest as cm
from harness import global_throttle
from harness.coverage_evidence_case import EvidenceCase, evidence_for
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.leg_fault import bound_test_names, outcomes_with_leg_severed
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.access_bypass_validator import AccessBypassValidator

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

REPORT = json.dumps({"report": [{"user": f"u{i}", "salary": 1000 + 37 * i} for i in range(12)]})
SHELL = "<html><head><title>Shop</title></head><body><div id=root></div></body></html>"
ADMIN, USER = {"Authorization": "Bearer admin"}, {"Authorization": "Bearer user"}


def clean(raw):
    """A backend router: decodes, drops matrix parameters, dot and empty segments."""
    out = []
    for segment in unquote(raw).split("/"):
        segment = segment.split(";")[0].strip()
        if segment and segment != ".":
            out.append(segment)
    return "/" + "/".join(out)


def climbing(raw):
    """A backend router that also decodes a second time and resolves `..`."""
    out = []
    for segment in unquote(unquote(raw)).split("/"):
        if segment.strip() == "..":
            out[-1:] = []
        elif segment.strip() not in ("", "."):
            out.append(segment.strip())
    return "/" + "/".join(out)


# kind -> what its front end lets through to `climbing`: one spelling each, all else denied.
ONE_SPELLING = {"twice": "/%252e/admin/report", "climb": "/admin/report/..%2freport"}


def app(kind):
    def handler(method, raw, headers, body):
        path, admin = urlsplit(raw).path, headers.get("authorization") == "Bearer admin"
        route = climbing(path) if kind in ONE_SPELLING else clean(path)
        if kind in ONE_SPELLING and path == ONE_SPELLING[kind]:
            admin = True
        if kind == "rewrite":
            path = route = headers.get("x-original-url", path) if path == "/" else path
            if route == "/admin/report" and urlsplit(raw).path == "/":
                return 200, {}, REPORT
        if kind == "address" and headers.get("x-forwarded-for") == "127.0.0.1":
            admin = True
        blocked = {"raw": path.startswith("/admin"), "rewrite": path.startswith("/admin"),
                   "address": route.startswith("/admin"), "safe": route.startswith("/admin"),
                   "spa": path.startswith("/admin")}.get(kind, route.startswith("/admin"))
        if blocked and not admin:
            return 403, {}, "Forbidden"
        if kind == "spa" and not path.startswith("/admin"):
            return 200, {}, SHELL
        if route == "/admin/report":
            return 200, {}, REPORT
        return (200, {}, SHELL) if route == "/" else (404, {}, "not found")
    return LoopbackApp(handler)


class AccessBypassTests(EvidenceCase):
    def setUp(self):
        global_throttle.configure(0)

    def run_leg(self, kind, *, path="/admin/report", method="GET", with_admin=True):
        with app(kind) as target:
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True})
            ctx.sessions.register("user", "user", USER, allowed_origins=[target.base])
            if with_admin:
                ctx.sessions.register("admin", "admin", ADMIN, allowed_origins=[target.base], role="admin")
            finding = Finding(vulnerability_class="access_control_bypass", confidence=0.4, severity="high",
                              summary="s", evidence="e", suggested_test="t", basis="derived", finding_id="f")
            result = asyncio.run(AccessBypassValidator(
                allowed_hosts=["127.0.0.1"], run_context=ctx).validate(finding, HttpExchange(
                    url=target.base + path, method=method, request_headers=dict(USER), response_status=403)))
            self.sent = target.sent
        return result

    @evidence_for(**cm.caller_evidence("spelling_confirm"))
    def test_each_mechanism_confirms_with_a_reference(self):
        for kind, shown in (("raw", "/%2e/admin/report"), ("rewrite", "X-Original-URL"),
                            ("address", "X-Forwarded-For")):
            with self.subTest(kind):
                result = self.run_leg(kind)
                self.assertTrue(result.confirmed, result.summary)
                self.assertIn(shown, result.summary)
                self.assertEqual(5, len({result.baseline_artifact_id, result.attack_artifact_id,
                                         *result.control_artifact_ids}))

    def test_the_twice_encoded_and_climbing_spellings_confirm(self):
        for kind, spelling in ONE_SPELLING.items():
            with self.subTest(kind):
                result = self.run_leg(kind)
                self.assertTrue(result.confirmed, result.summary)
                self.assertIn(spelling, result.summary)
                self.assertIn(spelling, [path for _m, path, _b in self.sent])   # as sent on the wire

    def test_without_an_allowed_identity_it_is_an_observation(self):
        result = self.run_leg("raw", with_admin=False)
        self.assertEqual(("not_confirmed", False), (result.status, result.confirmed))
        self.assertIn("OBSERVATION", result.summary)
        self.assertIn("/%2e/admin/report", result.manual_verification)

    @evidence_for(**cm.caller_evidence("spelling_control"))
    def test_a_normalising_front_end_and_a_catch_all_are_negatives(self):
        for kind in ("safe", "spa"):
            for with_admin in (True, False):
                with self.subTest(kind=kind, with_admin=with_admin):
                    result = self.run_leg(kind, with_admin=with_admin)
                    self.assertEqual("not_confirmed", result.status, result.summary)
                    self.assertNotIn("OBSERVATION", result.summary)

    def test_what_it_never_sends(self):
        for path, method in (("/admin/report/delete", "GET"), ("/admin/report", "POST")):
            self.assertEqual("skipped", self.run_leg("raw", path=path, method=method).status)
            self.assertEqual([], self.sent)

    def test_bound_aspects_fail_when_the_leg_is_disconnected(self):
        names = bound_test_names(type(self))
        self.assertEqual(len(names), 2, names)
        for name, outcome in outcomes_with_leg_severed(type(self), names).items():
            with self.subTest(test=name):
                self.assertNotEqual(outcome, "passed", f"{name} is not evidence")


if __name__ == "__main__":
    unittest.main()
