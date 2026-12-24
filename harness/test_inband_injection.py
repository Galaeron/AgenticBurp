"""inband_injection against real SQLite, a real XPath engine and an LDAP filter evaluator,
each behind a loopback server, with a safe twin of every vulnerable route."""
import asyncio
import json
import re
import sqlite3
import unittest
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

import harness.coverage_manifest as cm
from harness import cvss_profiles, global_throttle
from harness.coverage_evidence_case import EvidenceCase, evidence_for
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.leg_fault import bound_test_names, outcomes_with_leg_severed
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators.inband_injection_validator import InbandInjectionValidator

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

_ROWS = [(1, "lamp", "home"), (2, "desk", "home"), (3, "drill", "tools")]


def sql(query, args=()):
    db = sqlite3.connect(":memory:")
    db.execute("create table items (id integer, name text, kind text)")
    db.executemany("insert into items values (?,?,?)", _ROWS)
    try:
        return db.execute(query, args).fetchall()
    finally:
        db.close()


# --- a tiny LDAP filter evaluator (RFC 4515 subset): and/or/not, equality, wildcard ---
_PEOPLE = [{"uid": "ann", "objectclass": "person", "mail": "ann@x"},
           {"uid": "bob", "objectclass": "person", "mail": "bob@x"}]


def ldap(text):
    def node(i):
        if text[i:i + 1] != "(":
            raise ValueError("Bad search filter (-7)")
        op = text[i + 1:i + 2]
        if op in ("&", "|", "!"):
            i, kids = i + 2, []
            while text[i:i + 1] == "(":
                kid, i = node(i)
                kids.append(kid)
            if text[i:i + 1] != ")" or not kids:
                raise ValueError("Bad search filter (-7)")
            test = {"&": lambda e: all(k(e) for k in kids), "|": lambda e: any(k(e) for k in kids),
                    "!": lambda e: not kids[0](e)}[op]
            return test, i + 1
        m = re.compile(r"\((\w+)=([^()]*)\)").match(text, i)
        if not m:
            raise ValueError("Bad search filter (-7)")
        pattern = "".join(".*" if c == "*" else re.escape(c) for c in m[2])
        attribute = m[1].lower()
        return (lambda e: attribute in e and bool(re.fullmatch(pattern, e[attribute]))), m.end()
    test, end = node(0)
    if end != len(text):
        raise ValueError("Bad search filter (-7)")
    return [e["mail"] for e in _PEOPLE if test(e)]


def handler(method, raw_path, headers, body):
    parts = urlsplit(raw_path)
    q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
    path, v = parts.path, q.get("q", "")

    def page(rows, status=200):
        return status, {"Content-Type": "application/json"}, json.dumps({"query": v, "rows": rows})
    try:
        if path == "/sql/string":
            return page(sql(f"select * from items where name = '{v}'"))
        if path == "/sql/like":
            return page(sql(f"select * from items where name like '%{v}%' order by id limit 5"))
        if path == "/sql/number":
            return page(sql(f"select * from items where id = {v}"))
        if path.startswith("/sql/item/"):
            return page(sql(f"select * from items where id = {unquote(path.split('/')[3])}"))
        if path == "/sql/verbose":      # only the error leaks: every answer is the same page
            sql(f"select * from items where name = '{v}'")
            return 200, {}, "<p>saved</p>"
        if path == "/sql/write":
            doc = json.loads(body)
            return page(sql(f"select * from items where name = '{doc['name']}'"))
        if path == "/sql/random":
            handler.n += 1
            return 200, {}, "word " * (handler.n * 97)
        if path == "/safe/string":
            return page(sql("select * from items where name = ?", (v,)))
        if path == "/safe/stripped":    # quotes removed, then a word search
            words = set(re.sub(r"[^\w ]", "", v).lower().split())
            return page([r for r in _ROWS if words & set(map(str, r))])
        if path == "/safe/typed":       # a bound value the database refuses by type
            if not v.isdigit():
                return page(f'invalid input syntax for type integer: "{v}"', 500)
            return page(sql("select * from items where id = ?", (int(v),)))
        if path == "/ldap/search":
            return page(ldap(f"(&(uid={v})(objectClass=person))"))
        if path == "/ldap/quiet":        # a parser error is swallowed: only the filter decides
            try:
                return page(ldap(f"(&(uid={v})(objectClass=person))"))
            except ValueError:
                return page([])
        if path == "/ldap/safe":
            safe = "".join(f"\\{ord(c):02x}" if c in "()*\\" else c for c in v)
            return page(ldap(f"(&(uid={safe})(objectClass=person))"))
    except (sqlite3.Error, ValueError) as error:
        if path == "/sql/verbose":
            return 500, {}, f"sqlite3.OperationalError: {error}"
        if path == "/ldap/search":
            return page(str(error), 500)
        return page("server error", 500)
    except Exception:
        return page("server error", 500)
    return page([], 404)


handler.n = 0


class InbandInjectionTests(EvidenceCase):
    @classmethod
    def setUpClass(cls):
        global_throttle.configure(0)
        cls.app = LoopbackApp(handler).__enter__()
        cls.addClassCleanup(cls.app.__exit__)

    def run_leg(self, path, cls="sqli", *, method="GET", body="", ceiling=12, mutating=True, **named):
        self.app.sent.clear()
        finding = Finding(vulnerability_class=cls, confidence=0.4, severity="high", summary="s",
                          evidence="e", suggested_test="t", basis="derived", finding_id="f-1", **named)
        exchange = HttpExchange(url=self.app.base + path, method=method, request_body=body,
                                request_headers={"Content-Type": "application/json"} if body else {},
                                response_status=200, response_body="")
        ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={
            "active_enabled": True, "allow_mutating_replay": mutating,
            "mutating_ceiling_by_check": {"inband_injection": ceiling}})
        return asyncio.run(InbandInjectionValidator(
            allowed_hosts=["127.0.0.1"], run_context=ctx).validate(finding, exchange))

    def assert_confirmed(self, result, cls):
        self.assertTrue(result.confirmed, result.summary)
        self.assertEqual((cls,), result.mechanism_classes)
        ids = {result.baseline_artifact_id, result.attack_artifact_id, *result.control_artifact_ids}
        self.assertNotIn("", ids)
        self.assertGreaterEqual(len(ids), 4)

    @evidence_for(**cm.caller_evidence("sql_inband_confirm"))
    def test_sql_contexts(self):
        for path in ("/sql/string?q=lamp", "/sql/string?q=nothing", "/sql/like?q=d", "/sql/number?q=2",
                     "/sql/item/2", "/sql/verbose?q=lamp"):
            with self.subTest(path):
                self.assert_confirmed(self.run_leg(path), "sqli")

    @evidence_for(**cm.caller_evidence("ldap_confirm"))
    def test_ldap_filter(self):
        self.assert_confirmed(self.run_leg("/ldap/search?q=ann", "LDAP Injection"), "ldap_injection")

    @evidence_for(**cm.caller_evidence("xpath_confirm"))
    def test_xpath_differential_with_a_fake_engine(self):
        """The XPath families (no XPath engine is a dependency): an evaluator that knows both pairs."""
        def answer(method, raw, headers, body):
            v = dict(parse_qsl(urlsplit(raw).query)).get("q", "")
            if v.count("'") % 2:
                return 200, {}, "none"      # a quiet engine: no error text
            m = re.fullmatch(r"ann' and (?:count\(/\*\)=(\d) and )?'1'='(\d)", v)
            hit = v == "ann" or (m and m[1] in (None, "1") and m[2] == "1")
            return 200, {}, "admin" if hit else "none"
        with LoopbackApp(answer) as app:
            saved, type(self).app = self.app, app
            try:
                self.assert_confirmed(self.run_leg("/u?q=ann", "xpath_injection"), "xpath_injection")
                # The same engine is not a SQL one.
                self.assertFalse(self.run_leg("/u?q=ann", "sqli").confirmed)
            finally:
                type(self).app = saved

    def assert_negative(self, path, cls):
        with self.subTest(path=path, cls=cls):
            result = self.run_leg(path, cls)
            self.assertEqual("not_confirmed", result.status, result.summary)

    def test_a_sql_boolean_differential_records_the_impact_fact(self):
        """Owner answer 2026-12-02 (q38): the true/false pairs, held by the false members,
        are a proven boolean differential (the structured impact fact calibration reads)."""
        result = self.run_leg("/sql/string?q=lamp")
        self.assert_confirmed(result, "sqli")
        self.assertIn("Boolean differential", result.evidence)
        self.assertEqual(result.impact_facts, {"boolean_differential": True})
        # Owner answer 2026-12-24 (14): the same proof on an LDAP filter counts too.
        quiet = self.run_leg("/ldap/quiet?q=ann", "LDAP Injection")
        self.assert_confirmed(quiet, "ldap_injection")
        self.assertIn("Boolean differential", quiet.evidence)
        self.assertEqual(quiet.impact_facts, {"boolean_differential": True})
        row = {"vulnerability_class": "ldap_injection", "validator": "inband_injection",
               "confirmed": True, "proof_observed_result": quiet.summary}
        for facts in ({}, {"proof_impact_facts": quiet.impact_facts}):   # wording, structured
            derived = cvss_profiles.derive({**row, **facts}, confirmed=True)
            self.assertEqual(derived.impact_facts, ("query_boolean_differential",))
            self.assertEqual((derived.vector.string.split("/")[6], derived.band), ("C:H", "high"))
        # Negative controls: a syntax-error proof records none, in either language.
        verbose = self.run_leg("/sql/verbose?q=lamp")
        self.assert_confirmed(verbose, "sqli")
        self.assertNotIn("Boolean differential", verbose.evidence)
        self.assertIsNone(verbose.impact_facts)
        error = self.run_leg("/ldap/search?q=ann", "LDAP Injection")
        self.assertNotIn("Boolean differential", error.evidence)
        self.assertIsNone(error.impact_facts)
        self.assertEqual(cvss_profiles.derive({**row, "proof_observed_result": error.summary},
                                              confirmed=True).impact_facts, ())

    @evidence_for(**cm.caller_evidence("sql_inband_control"))
    def test_parameterized_sql_is_a_negative(self):
        for path in ("/safe/string?q=lamp", "/safe/stripped?q=lamp", "/safe/stripped?q=1", "/safe/typed?q=2"):
            self.assert_negative(path, "sqli")

    @evidence_for(**cm.caller_evidence("ldap_control"))
    def test_an_escaped_ldap_filter_is_a_negative(self):
        self.assert_negative("/ldap/safe?q=ann", "ldap_injection")

    @evidence_for(**cm.caller_evidence("xpath_control"))
    def test_an_input_outside_xpath_is_a_negative(self):
        self.assert_negative("/safe/string?q=lamp", "xpath_injection")

    def test_an_unstable_page_gives_no_verdict(self):
        self.assertEqual("skipped", self.run_leg("/sql/random?q=a").status)

    def test_write_needs_the_ceiling_and_never_widens(self):
        body = json.dumps({"name": "lamp"})
        refused = self.run_leg("/sql/write", method="POST", body=body, ceiling=3)
        self.assertEqual(("skipped", []), (refused.status, self.app.sent))
        done = self.run_leg("/sql/write", method="POST", body=body, ceiling=20)
        self.assert_confirmed(done, "sqli")
        self.assertFalse([b for _, _, b in self.app.sent if " OR " in b])

    def test_a_named_parameter_is_tested_alone(self):
        result = self.run_leg("/safe/string?q=lamp&page=1", parameter_name="page",
                              parameter_location="query", parameter_only=True)
        self.assertEqual((("query", "page"),), result.tested_parameters)
        self.assertTrue(all("q=lamp" in p for _, p, _ in self.app.sent))

    def test_a_path_case_is_bound_to_its_segment(self):
        result = self.run_leg("/sql/item/2?q=lamp", parameter_name="object_id",
                              parameter_location="path", parameter_only=True)
        self.assert_confirmed(result, "sqli")
        self.assertEqual((("path", "object_id"),), result.tested_parameters)
        self.assertTrue(all(p.endswith("q=lamp") for _, p, _ in self.app.sent))

    def test_bound_aspects_fail_when_the_leg_is_disconnected(self):
        names = bound_test_names(type(self))
        self.assertEqual(len(names), 6, names)
        for name, outcome in outcomes_with_leg_severed(type(self), names).items():
            with self.subTest(test=name):
                self.assertNotEqual(outcome, "passed", f"{name} is not evidence")


if __name__ == "__main__":
    unittest.main()
