"""Golden routing test: label -> validator(s) must not move.

The fixture (testing_fixtures/validator_routing_golden.json) was recorded from the
code BEFORE validator routing moved to class declarations (c1d0db35):
- `registry`: ValidatorRegistry.for_finding names, per config state x capture x label;
- `engagement`: the leg the engagement path's `_confirm` dispatched each label to
  (its old if/elif chain, copied verbatim into the recorder), per capture.
Labels are every class the agents, detectors and validators name, plus their
spaced Title Case forms and the model's typical free-text titles.

Regenerate only on an intended routing change, and say so in the commit.

Coverage: every canonical category and synonym target must be declared by a validator,
reach a validator or engagement leg on some capture (live routing, not the fixture), or
have a catalog tool; NO_ROUTE_BY_DESIGN lists the exceptions. A class added without a
route fails.
"""
from __future__ import annotations

import json
import os
import unittest

from harness.models import Finding, HttpExchange

FIXTURE = os.path.join(os.path.dirname(__file__), "testing_fixtures",
                       "validator_routing_golden.json")

# Free-text titles the model writes (seen in run reports), beyond the class tables.
MODEL_TITLES = (
    "Verbose Error", "Verbose Error Message", "Stack Trace Disclosure", "Missing CSRF Token",
    "JWT None Algorithm", "JWT Algorithm Confusion", "Weak Token", "DOM-based XSS",
    "DOM XSS", "Client-Side XSS", "Stored XSS", "Reflected XSS", "Cross-Site Scripting",
    "Cross Site Request Forgery", "Broken Authentication", "Remote Code Execution", "RCE",
    "Code Injection", "Shell Injection", "OS Command Injection", "Information Disclosure",
    "Server-Side Template Injection", "Server-Side Request Forgery", "XML External Entity",
    "Insecure Direct Object Reference", "Broken Object Level Authorization",
    "Broken Access Control", "Privilege Escalation", "Privilege Escalation Race",
    "Race Condition", "Time-of-check Time-of-use", "Check-then-act race",
    "Mass Assignment", "API Security", "Insecure Deserialization", "Python Pickle",
    "Object Injection", "Session Fixation", "Weak Password Policy", "User Enumeration",
    "Username Enumeration", "Account Enumeration", "Enumeration of users",
    "Broken Object Enumeration", "2FA Bypass", "MFA Bypass", "Two-Factor Bypass",
    "Second Factor Bypass", "Logout Does Not Invalidate Session", "Session Not Invalidated",
    "Excessive Trust in Client-Side Controls", "Price Manipulation", "Business Logic Flaw",
    "Logic Flaw", "Rate Limit Missing", "No Account Lockout", "Brute Force",
    "Predictable Reset Token", "Reset Token", "Weak Token Entropy", "Token Entropy",
    "Open Redirect", "Unvalidated Redirect", "Path Traversal", "Local File Inclusion", "LFI",
    "Directory Traversal", "SQL Injection", "Blind SQL Injection", "NoSQL Injection",
    "MongoDB Injection", "Mongo Injection", "Missing Authentication",
    "Unauthenticated Access", "Unauthenticated Admin Exposure", "Exposed Admin Data",
    "Admin Panel Disclosure", "Cross Identity Write", "Forged Authorship",
    "Security Misconfiguration", "Missing Security Headers", "CORS Misconfiguration",
    "Clickjacking", "Content Security Policy", "HTTP Request Smuggling",
    "Web Cache Poisoning", "Subdomain Takeover", "WebSocket Hijacking", "File Upload",
    "Unrestricted File Upload", "Header Injection", "CRLF Injection", "Sensitive Data Exposure",
    "Directory Listing", "Metrics Exposure", "Exposed .git", "Challenge Echo",
    "Password Change Session", "Session Timeout", "Session Expiry", "Recon",
    "Totally Unrelated Thing", "",
)


def _title(label: str) -> str:
    return " ".join(w.capitalize() for w in label.replace("_", " ").replace("-", " ").split())


def collect_labels() -> list[str]:
    """Every label routing can see: class tables, validator declarations, the
    proactive-leg classes, and their spaced Title Case forms."""
    from harness import categories
    from harness.validators.factory import SPECS, validator_class
    labels: set[str] = set(MODEL_TITLES)
    labels |= set(categories.CANONICAL_CATEGORIES)
    labels |= set(categories._SYNONYMS) | set(categories._SYNONYMS.values())
    labels |= set(categories._DEDUP_SYNONYMS) | set(categories._DEDUP_SYNONYMS.values())
    labels |= set(categories.all_known_phrases())
    for name in SPECS:
        cls = validator_class(name)
        labels |= {str(c) for c in (getattr(cls, "finding_classes", ()) or ())}
        labels.add(name)
    labels |= {"auth_bypass", "idor", "jwt", "xxe", "ssrf", "sqli", "command_injection",
               "ssti", "xss", "path_traversal", "open_redirect", "deserialization",
               "mass_assignment", "nosql", "race_condition", "csrf", "client_trust",
               "challenge_echo", "username_enumeration", "rate_limit"}
    labels |= {_title(label) for label in list(labels)}
    return sorted(labels)


def captures() -> dict[str, HttpExchange]:
    pickle_b64 = "gASVBQAAAAAAAACMAWGULg=="   # base64 of a pickle of "a"
    return {
        "get_object": HttpExchange(
            method="GET", url="http://127.0.0.1:3000/api/items/1?q=x&next=http://a.example/",
            request_headers={"Cookie": f"session={pickle_b64}",
                             "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"},
            response_status=200, response_headers={"Content-Type": "application/json"},
            response_body='{"id": 1, "owner": "alice"}'),
        "post_login": HttpExchange(
            method="POST", url="http://127.0.0.1:3000/rest/user/login",
            request_headers={"Content-Type": "application/x-www-form-urlencoded"},
            request_body="email=a%40b.c&password=x",
            response_status=200, response_headers={"Content-Type": "text/html"},
            response_body="<html>ok</html>"),
        "post_create": HttpExchange(
            method="POST", url="http://127.0.0.1:3000/api/Feedbacks",
            request_headers={"Content-Type": "application/json"},
            request_body='{"comment": "x", "rating": 5, "price": 3}',
            response_status=201, response_headers={"Content-Type": "application/json"},
            response_body='{"id": 7, "comment": "x"}'),
        "polling": HttpExchange(
            method="GET", url="http://127.0.0.1:3000/socket.io/?EIO=4&transport=polling&t=abc",
            response_status=200, response_body="0{}"),
    }


def configs() -> dict[str, dict]:
    hosts = {"server": {"allowed_hosts": ["127.0.0.1"]}}
    return {
        "default": {**hosts, "validators": {}},
        "active": {**hosts, "validators": {"active_enabled": True}},
        "active_writes_xid": {**hosts, "validators": {
            "active_enabled": True, "allow_mutating_replay": True,
            "cross_identity": {"enabled": True}}},
        "active_some_off": {**hosts, "validators": {
            "active_enabled": True, "sqlmap": {"enabled": False},
            "write_integrity": {"enabled": False}, "browser_xss": {"enabled": False}}},
    }


def registry_routes() -> dict[str, str]:
    from harness.validators.registry import ValidatorRegistry
    labels, out = collect_labels(), {}
    for cname, config in configs().items():
        registry = ValidatorRegistry(config)
        for xname, exchange in captures().items():
            for label in labels:
                finding = Finding(vulnerability_class=label, confidence=0.5, severity="medium",
                                  summary=label or "x", evidence="", suggested_test="",
                                  basis="derived")
                names = [getattr(v, "name", "?") for v in
                         registry.for_finding(finding, exchange.model_copy())]
                out[f"{cname}|{xname}|{label}"] = ",".join(names)
    return out


def engagement_routes() -> dict[str, str]:
    from harness.validators.routing import engagement_leg
    labels, out = collect_labels(), {}
    for xname, exchange in captures().items():
        for wi_on in (True, False):
            for label in labels:
                out[f"{xname}|wi={int(wi_on)}|{label}"] = engagement_leg(
                    label, (exchange.method or "GET").upper(), exchange,
                    write_integrity_enabled=wi_on)
    return out


# Canonical classes no validator, engagement leg or catalog tool confirms, by design.
# An entry may only go (the test fails on a stale one); a new class needs a route.
NO_ROUTE_BY_DESIGN = {
    "ai_llm": "an agent family with no confirming leg; its findings stay leads",
    "anomaly": "the catch-all for unclassified behaviour; nothing can confirm it",
    "insecure_transport": "a host-wide header observation recorded from the capture",
    "missing_headers": "a host-wide header observation recorded from the capture",
}


def required_classes() -> set[str]:
    """The classes that must route somewhere: canonical categories and synonym targets."""
    from harness import categories
    return set(categories.CANONICAL_CATEGORIES) | set(categories._SYNONYMS.values())


def unrouted(classes) -> list[str]:
    """The classes nothing takes: no validator declares the class, no validator (every leg
    enabled) or engagement leg takes it or its spaced Title Case on any capture, and the
    tool catalog recommends no tool for it. A validator that attaches by request shape
    alone (it also takes an unrelated label on that capture, e.g. open_redirect on a
    URL-valued parameter) does not count as a route."""
    from harness import tool_catalog
    from harness.validators.factory import SPECS, validator_class
    from harness.validators.registry import ValidatorRegistry
    from harness.validators.routing import engagement_leg
    registry = ValidatorRegistry(configs()["active_writes_xid"])
    declared = {str(c) for name in SPECS
                for c in (getattr(validator_class(name), "finding_classes", ()) or ())}

    def names(label: str, exchange: HttpExchange) -> set[str]:
        finding = Finding(vulnerability_class=label, confidence=0.5, severity="medium",
                          summary=label or "x", evidence="", suggested_test="", basis="derived")
        return {getattr(v, "name", "?") for v in registry.for_finding(finding, exchange.model_copy())}

    shape_only = {x: names("Totally Unrelated Thing", exchange) for x, exchange in captures().items()}

    def live(label: str) -> bool:
        return any(names(label, exchange) - shape_only[x]
                   or engagement_leg(label, (exchange.method or "GET").upper(), exchange,
                                     write_integrity_enabled=True)
                   for x, exchange in captures().items())

    return [c for c in sorted(classes)
            if c not in declared and not tool_catalog.recommend_for(c)
            and not live(c) and not live(_title(c))]


class ValidatorRoutingGoldenTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(FIXTURE, encoding="utf-8") as fh:
            cls.golden = json.load(fh)

    def _diff(self, got: dict, want: dict) -> list[str]:
        # The fixture omits empty routes (no validator / no leg): a missing key is "".
        keys = sorted(set(got) | set(want))
        return [f"{k}: {want.get(k, '')!r} -> {got.get(k, '')!r}" for k in keys
                if got.get(k, "") != want.get(k, "")]

    def test_labels_cover_spaced_title_case(self):
        labels = set(collect_labels())
        self.assertIn("Verbose Error", labels)
        self.assertIn("Command Injection", labels)
        self.assertGreater(len(self.golden["engagement"]), 1000)
        self.assertGreater(len(self.golden["registry"]), 1000)

    def test_registry_routing_unchanged(self):
        diff = self._diff(registry_routes(), self.golden["registry"])
        self.assertEqual(diff[:20], [], f"{len(diff)} registry routes moved")

    def test_engagement_routing_unchanged(self):
        diff = self._diff(engagement_routes(), self.golden["engagement"])
        self.assertEqual(diff[:20], [], f"{len(diff)} engagement routes moved")

    def test_negative_control_detects_a_moved_route(self):
        """The comparison is live: a changed declaration shows up as a diff."""
        from harness.validators.ssrf_validator import SsrfValidator
        from harness.validators.routing import LabelRule
        saved = SsrfValidator.__dict__.get("engagement_labels")
        SsrfValidator.engagement_labels = LabelRule(phrases=("no-such-label",))
        try:
            diff = self._diff(engagement_routes(), self.golden["engagement"])
        finally:
            if saved is None:
                del SsrfValidator.engagement_labels
            else:
                SsrfValidator.engagement_labels = saved
        self.assertTrue(any("Server-Side Request Forgery" in d for d in diff))


    def test_every_class_routes_to_a_validator_leg_or_tool(self):
        classes = required_classes()
        self.assertIn("sqli", classes)
        missing = set(unrouted(classes))
        self.assertEqual(sorted(missing - set(NO_ROUTE_BY_DESIGN)), [],
                         "a finding class no validator, leg or tool takes: route it")
        self.assertEqual(sorted(set(NO_ROUTE_BY_DESIGN) - missing), [],
                         "now routed: delete its NO_ROUTE_BY_DESIGN entry")

    def test_negative_control_an_unrouted_class_fails(self):
        """A category added to the class table without a route is reported, and a label
        only a shape-triggered validator takes is not mistaken for a route."""
        from unittest.mock import patch
        from harness import categories
        added = categories.CANONICAL_CATEGORIES + ("quantum_entanglement_flaw",)
        with patch.object(categories, "CANONICAL_CATEGORIES", added):
            classes = required_classes()
        self.assertIn("quantum_entanglement_flaw", unrouted(classes))
        self.assertNotIn("sqli", unrouted(classes))

if __name__ == "__main__":
    unittest.main()
