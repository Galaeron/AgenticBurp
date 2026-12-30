"""access_bypass against a front end that decides on the raw path, with safe twins."""
import asyncio
import hashlib
import json
import unittest
from urllib.parse import parse_qs, unquote, urlsplit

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
LAYOUT = "<html><body>" + "".join(
    f"<li>{hashlib.sha256(str(i).encode()).hexdigest()}</li>" for i in range(30)) + "<p>%s</p></body></html>"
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
                   "spa": path.startswith("/admin"), "soft": path.startswith("/admin")}.get(kind, route.startswith("/admin"))
        if blocked and not admin:
            return 403, {}, "Forbidden"
        if kind == "spa" and not path.startswith("/admin"):
            return 200, {}, SHELL
        if route == "/admin/report" and kind == "soft":
            return 200, {}, LAYOUT % ("Salaries: 1000, 1037" if admin else "You may not see this")
        if route == "/admin/report":
            return 200, {}, REPORT
        return (200, {}, SHELL) if route == "/" else (404, {}, "not found")
    return LoopbackApp(handler)


class AccessBypassTests(EvidenceCase):
    def setUp(self):
        global_throttle.configure(0)

    def run_leg(self, kind, *, path="/admin/report", method="GET", with_admin=True, as_admin=False, with_user=True):
        with app(kind) as target:
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True})
            if with_user:
                ctx.sessions.register("user", "user", USER, allowed_origins=[target.base])
            if with_admin:
                ctx.sessions.register("admin", "admin", ADMIN, allowed_origins=[target.base], role="admin")
            finding = Finding(vulnerability_class="access_control_bypass", confidence=0.4, severity="high",
                              summary="s", evidence="e", suggested_test="t", basis="derived", finding_id="f")
            result = asyncio.run(AccessBypassValidator(
                allowed_hosts=["127.0.0.1"], run_context=ctx).validate(finding, HttpExchange(
                    url=target.base + path, method=method, request_headers=dict(ADMIN if as_admin else USER),
                    response_status=200 if as_admin else 403)))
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

    def test_a_capture_of_the_allowed_identity_is_asked_as_the_refused_one(self):
        for kind in ("raw", "rewrite", "address", *ONE_SPELLING):
            with self.subTest(kind):
                result = self.run_leg(kind, as_admin=True)
                self.assertTrue(result.confirmed, result.summary)
                self.assertIn("'admin' is allowed", result.summary)
                self.assertIn("identity 'user'", result.evidence)
        for kind in ("safe", "spa", "soft"):
            with self.subTest(kind):
                self.assertFalse(self.run_leg(kind, as_admin=True).confirmed)

    def test_where_nobody_is_refused_only_the_other_identities_are_asked(self):
        self.assertEqual(self.run_leg("raw", as_admin=True, with_user=False).status, "skipped")
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.run_leg("raw", as_admin=True, path="/shop").status, "skipped")
        self.assertEqual([p for _m, p, _b in self.sent], ["/shop"] * 2)

    def test_a_refused_caller_costs_what_it_did(self):
        self.run_leg("safe")
        self.assertEqual(len(self.sent), 20)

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

    def test_a_back_end_that_refuses_with_a_200_in_the_same_layout_is_a_negative(self):
        result = self.run_leg("soft")
        self.assertIn("/%2e/admin/report", [path for _m, path, _b in self.sent])
        self.assertFalse(result.confirmed, result.summary)

    def test_what_it_never_sends(self):
        for path, method in (("/admin/report/delete", "GET"), ("/admin/report", "POST")):
            self.assertEqual("skipped", self.run_leg("raw", path=path, method=method).status)
            self.assertEqual([], self.sent)

    def run_version(self, kind, *, on=True, with_admin=True):
        """A v3 report denied to the user. `kind` decides what the older versions do."""
        def handler(method, raw, headers, body):
            path, admin = urlsplit(raw).path, headers.get("authorization") == "Bearer admin"
            if path == "/api/v3/report":
                return (200, {}, REPORT) if admin else (403, {}, "Forbidden")
            if path == "/api/v1/report" and kind == "forgotten":
                return 200, {}, REPORT
            if path == "/api/v1/report" and kind == "other":
                return 200, {}, json.dumps({"notice": "Version one was retired in March. Please move on."})
            if path.startswith("/api/v1/") and kind == "shell":
                return 200, {}, REPORT
            return 404, {}, "not found"
        from harness.validators import factory
        with LoopbackApp(handler) as target:
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True})
            ctx.sessions.register("user", "user", USER, allowed_origins=[target.base])
            if with_admin:
                ctx.sessions.register("admin", "admin", ADMIN, allowed_origins=[target.base], role="admin")
            section = {"older_api_versions": True} if on else {}
            leg = factory.build_validator("access_bypass", run_context=ctx, config={
                "server": {"allowed_hosts": ["127.0.0.1"]}, "validators": {"access_bypass": section}})
            finding = Finding(vulnerability_class="access_control_bypass", confidence=0.4, severity="high",
                              summary="s", evidence="e", suggested_test="t", basis="derived", finding_id="f")
            result = asyncio.run(leg.validate(finding, HttpExchange(
                url=target.base + "/api/v3/report", method="GET", request_headers=dict(USER), response_status=403)))
            self.older = [p for _m, p, _b in target.sent if p.startswith(("/api/v1/", "/api/v2/"))]
        return result

    def test_an_older_version_that_forgot_the_check_confirms_only_when_asked(self):
        result = self.run_version("forgotten")
        self.assertTrue(result.confirmed, result.summary)
        self.assertIn("/api/v1/report (older API version v1)", result.summary)
        self.assertEqual("not_confirmed", self.run_version("forgotten", on=False).status)
        self.assertEqual([], self.older, "nothing is sent to an older version by default")

    def test_older_versions_that_prove_nothing(self):
        for kind in ("held", "shell"):
            with self.subTest(kind):
                result = self.run_version(kind)
                self.assertFalse(result.confirmed)
                self.assertNotIn("OBSERVATION", result.summary)
                self.assertTrue(self.older)
        for kind, with_admin in (("other", True), ("forgotten", False)):
            with self.subTest(kind=kind, with_admin=with_admin):
                result = self.run_version(kind, with_admin=with_admin)
                self.assertFalse(result.confirmed)
                self.assertIn("OBSERVATION", result.summary)

    def test_older_versions_of_a_path(self):
        from harness.validators.access_bypass_validator import older_versions
        self.assertEqual(["/api/v2/a/v9/x", "/api/v1/a/v9/x"], [p for _l, p in older_versions("/api/v3/a/v9/x")])
        for path in ("/api/v1/a", "/api/a", "/v2", "/api/version2/a"):
            self.assertEqual([], older_versions(path))

    def run_duplicate(self, kind, *, on=True, seen_as=USER):
        """An account read refused by query value. `kind` names the copy the check reads."""
        accounts = {"1001": "ann", "2002": "bob"}

        def handler(method, raw, headers, body):
            values = parse_qs(urlsplit(raw).query).get("account") or [""]
            admin = headers.get("authorization") == "Bearer admin"
            checked, used = {"first": (values[0], values[-1]), "last": (values[-1], values[0])}.get(
                kind, (values[0], values[0]))
            if urlsplit(raw).path != "/statement":
                return 404, {}, "not found"
            if not admin and (checked != "1001" or (kind == "each" and set(values) != {"1001"})):
                return 403, {}, "Forbidden"
            if used not in accounts:
                return 404, {}, "no such account"
            return 200, {}, json.dumps({"owner": accounts[used], "lines": [f"{used}-{i * 7}" for i in range(9)]})
        from harness.validators import factory
        with LoopbackApp(handler) as target:
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True})
            ctx.sessions.register("user", "user", USER, allowed_origins=[target.base])
            ctx.sessions.register("admin", "admin", ADMIN, allowed_origins=[target.base], role="admin")
            ctx.experiment_context = {"captured": [HttpExchange(
                url=target.base + "/statement?account=1001", method="GET", request_headers=dict(seen_as),
                response_status=200, response_body="{}")]}
            leg = factory.build_validator("access_bypass", run_context=ctx, config={
                "server": {"allowed_hosts": ["127.0.0.1"]},
                "validators": {"access_bypass": {"duplicate_parameters": True} if on else {}}})
            finding = Finding(vulnerability_class="access_control_bypass", confidence=0.4, severity="high",
                              summary="s", evidence="e", suggested_test="t", basis="derived", finding_id="f")
            result = asyncio.run(leg.validate(finding, HttpExchange(
                url=target.base + "/statement?account=2002", method="GET", request_headers=dict(USER),
                response_status=403)))
            self.doubled = [p for _m, p, _b in target.sent if p.count("account=") == 2]
        return result

    def test_a_refused_value_beside_an_allowed_one(self):
        for kind, query in (("first", "account=1001&account=2002"), ("last", "account=2002&account=1001")):
            with self.subTest(kind):
                result = self.run_duplicate(kind)
                self.assertTrue(result.confirmed, result.summary)
                self.assertIn(f"/statement?{query} (duplicated parameter account)", result.summary)

    def test_duplicates_that_prove_nothing(self):
        for kind in ("each", "same"):       # every copy checked; one copy both checked and used
            with self.subTest(kind):
                result = self.run_duplicate(kind)
                self.assertEqual("not_confirmed", result.status)
                self.assertNotIn("OBSERVATION", result.summary)
                self.assertTrue(self.doubled)
        for kw in ({"on": False}, {"seen_as": ADMIN}):      # off; nothing this user was seen reading
            with self.subTest(**kw):
                self.assertEqual("not_confirmed", self.run_duplicate("first", **kw).status)
                self.assertEqual([], self.doubled)

    def test_bound_aspects_fail_when_the_leg_is_disconnected(self):
        names = bound_test_names(type(self))
        self.assertEqual(len(names), 2, names)
        for name, outcome in outcomes_with_leg_severed(type(self), names).items():
            with self.subTest(test=name):
                self.assertNotEqual(outcome, "passed", f"{name} is not evidence")


if __name__ == "__main__":
    unittest.main()
