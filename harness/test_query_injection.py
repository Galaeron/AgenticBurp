"""Query-language injection (WSTG-INJT-06 LDAP, WSTG-INJT-09 XPath, AV-QLI-01) through
the real dispatch (Orchestrator._validate_findings -> validators/registry.py inside an
entered RunContext) against owned 127.0.0.1 fixtures, each with a matched negative.

lxml and an LDAP server are not assumed: each fixture app concatenates the search
value into an expression string, the way a vulnerable app does, and evaluates it
with a minimal evaluator written here:
  jsonpath  `@.status == '<value>'` (|| && == != quoted strings, @.prop, parentheses)
  xpath     `status='<value>'`      (or and = != quoted strings, child names)
  ldap      `(&(objectClass=person)(dept=<value>))` (& | ! = presence, * substrings,
            RFC 4515 escapes)
A malformed expression answers 400 with a parser error, as a real parser would.
The "safe" variant of each compares the value as data (parameterised), and the
"fuzzy" app is an intended advanced search: `||` / `&&` between terms, each word
matching any record key or value.
What it does not emulate: real JSONPath/XPath/LDAP engines beyond this subset,
Lucene, OData and Cypher servers (their cells run and must stay data here).
"""
import asyncio
import itertools
import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from harness.models import AgentReport, Finding, HttpExchange
from harness.test_r11_8b_session_legs import _LegBase
from harness.validators.query_injection_validator import QueryInjectionValidator
from harness.validators.random_order import READ_REPEATS

# A confirmation is sent again before it stands: both sides READ_REPEATS times.
_CLOSING = 2 * READ_REPEATS
_RECS = [
    {"id": 1, "name": "ann", "status": "active", "dept": "sales"},
    {"id": 2, "name": "bob", "status": "active", "dept": "eng"},
    {"id": 3, "name": "cyd", "status": "locked", "dept": "sales"},
    {"id": 4, "name": "dee", "status": "pending", "dept": "ops"},
]


class QuerySyntaxError(ValueError):
    pass


# ---------------------------------------------------------------- mini evaluators
_TOKEN = re.compile(r"\s*(?:(\|\||&&|==|!=|\(|\))|'([^']*)'|\"([^\"]*)\"|@\.(\w+)|(['\"]))")


def jsonpath_eval(expr: str, rec: dict) -> bool:
    """Evaluate a JS-style filter expression against one record."""
    toks, pos = [], 0
    while pos < len(expr):
        if expr[pos:].strip() == "":
            break
        m = _TOKEN.match(expr, pos)
        if not m or m.group(5):
            raise QuerySyntaxError(f"JSONPath syntax error at {pos}: unexpected token")
        if m.group(1):
            toks.append(("op", m.group(1)))
        elif m.group(2) is not None or m.group(3) is not None:
            toks.append(("str", m.group(2) if m.group(2) is not None else m.group(3)))
        else:
            toks.append(("path", m.group(4)))
        pos = m.end()
    return _BoolParser(toks, rec, ("||", "&&", "==", "!=")).run()


_XTOKEN = re.compile(r"\s*(?:(!=|=|\(|\))|'([^']*)'|\"([^\"]*)\"|([A-Za-z_]\w*)|(['\"]))")


def xpath_eval(expr: str, rec: dict) -> bool:
    toks, pos = [], 0
    while pos < len(expr):
        if expr[pos:].strip() == "":
            break
        m = _XTOKEN.match(expr, pos)
        if not m or m.group(5):
            raise QuerySyntaxError(f"XPathException: invalid expression at {pos}")
        if m.group(1):
            toks.append(("op", "==" if m.group(1) == "=" else m.group(1)))
        elif m.group(2) is not None or m.group(3) is not None:
            toks.append(("str", m.group(2) if m.group(2) is not None else m.group(3)))
        elif m.group(4) in ("or", "and"):
            toks.append(("op", "||" if m.group(4) == "or" else "&&"))
        else:
            toks.append(("path", m.group(4)))
        pos = m.end()
    return _BoolParser(toks, rec, ("||", "&&", "==", "!=")).run()


class _BoolParser:
    _MISSING = object()

    def __init__(self, toks, rec, _ops):
        self.toks, self.rec, self.i = toks, rec, 0

    def run(self):
        value = self.or_()
        if self.i != len(self.toks):
            raise QuerySyntaxError("syntax error: trailing tokens")
        return self.truthy(value)

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def take(self):
        tok = self.peek()
        if tok[0] is None:
            raise QuerySyntaxError("syntax error: unexpected end")
        self.i += 1
        return tok

    def truthy(self, v):
        return v is not self._MISSING and bool(v)

    def or_(self):
        v = self.and_()
        while self.peek() == ("op", "||"):
            self.take()
            rhs = self.and_()
            v = self.truthy(v) or self.truthy(rhs)
        return v

    def and_(self):
        v = self.cmp()
        while self.peek() == ("op", "&&"):
            self.take()
            rhs = self.cmp()
            v = self.truthy(v) and self.truthy(rhs)
        return v

    def cmp(self):
        lhs = self.atom()
        if self.peek() in (("op", "=="), ("op", "!=")):
            op = self.take()[1]
            rhs = self.atom()
            if lhs is self._MISSING or rhs is self._MISSING:
                return False
            return (lhs == rhs) if op == "==" else (lhs != rhs)
        return lhs

    def atom(self):
        kind, val = self.take()
        if kind == "str":
            return val
        if kind == "path":
            return self.rec.get(val, self._MISSING)
        if (kind, val) == ("op", "("):
            v = self.or_()
            if self.take() != ("op", ")"):
                raise QuerySyntaxError("syntax error: expected )")
            return v
        raise QuerySyntaxError(f"syntax error: unexpected {val!r}")


def ldap_escape(value: str) -> str:
    out = []
    for c in value:
        out.append({"\\": r"\5c", "*": r"\2a", "(": r"\28", ")": r"\29", "\0": r"\00"}.get(c, c))
    return "".join(out)


def ldap_eval(flt: str, rec: dict) -> bool:
    node, pos = _ldap_parse(flt, 0)
    if pos != len(flt):
        raise QuerySyntaxError("Bad search filter: trailing characters (ldap)")
    return _ldap_match(node, {**rec, "objectClass": "person"})


def _ldap_parse(s, i):
    if i >= len(s) or s[i] != "(":
        raise QuerySyntaxError("Bad search filter (ldap)")
    i += 1
    if i < len(s) and s[i] in "&|!":
        op, i, subs = s[i], i + 1, []
        while i < len(s) and s[i] == "(":
            sub, i = _ldap_parse(s, i)
            subs.append(sub)
        if i >= len(s) or s[i] != ")" or not subs or (op == "!" and len(subs) != 1):
            raise QuerySyntaxError("Bad search filter (ldap)")
        return (op, subs), i + 1
    j = i
    while j < len(s) and s[j] not in "()":
        j += 1
    if j >= len(s) or s[j] != ")" or "=" not in s[i:j]:
        raise QuerySyntaxError("Bad search filter (ldap)")
    attr, raw = s[i:j].split("=", 1)
    segments, cur, k = [], "", 0
    while k < len(raw):
        if raw[k] == "\\":
            cur += chr(int(raw[k + 1:k + 3], 16))
            k += 3
        elif raw[k] == "*":
            segments.append(cur)
            cur = ""
            k += 1
        else:
            cur += raw[k]
            k += 1
    segments.append(cur)
    return ("=", attr, segments), j + 1


def _ldap_match(node, rec):
    if node[0] == "&":
        return all(_ldap_match(n, rec) for n in node[1])
    if node[0] == "|":
        return any(_ldap_match(n, rec) for n in node[1])
    if node[0] == "!":
        return not _ldap_match(node[1][0], rec)
    _eq, attr, segments = node
    if attr not in rec:
        return False
    value = str(rec[attr]).lower()
    if len(segments) == 1:
        return value == segments[0].lower()
    pattern = ".*".join(re.escape(seg.lower()) for seg in segments)
    return re.fullmatch(pattern, value, re.S) is not None


def fuzzy_match(query: str, rec: dict) -> bool:
    words = lambda t: [w for w in re.findall(r"[a-z]{3,}", t.lower())]   # noqa: E731
    hay = " ".join([*rec.keys(), *map(str, rec.values())]).lower()
    return any(all(any(w in hay for w in words(part)) for part in term.split("&&")
                   if words(part))
               for term in query.split("||") if words(term))


# ---------------------------------------------------------------------- fixture
class _SearchApp:
    """GET /api/users?<param>=<value>&page=1 -> {"data": [records], "page": 1}."""

    def __init__(self, mode, param="status"):
        self.mode, self.param = mode, param
        self.received = []
        self.calls = itertools.count()
        app = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _serve(self):
                url = urlsplit(self.path)
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode() if size else ""
                query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
                if self.command == "POST" and body:
                    query.update(json.loads(body))
                app.received.append((self.command, url.path, query))
                status, doc = app.handle(url.path, query)
                raw = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def values(self):
        return [q.get(self.param) for _m, _p, q in self.received]

    def handle(self, path, query):
        if path != "/api/users":
            return 404, {"error": "not found"}
        value = str(query.get(self.param, ""))
        p = self.param
        try:
            if self.mode == "jsonpath":
                hits = [r for r in _RECS if jsonpath_eval(f"@.{p} == '{value}'", r)]
            elif self.mode == "xpath":
                hits = [r for r in _RECS if xpath_eval(f"{p}='{value}'", r)]
            elif self.mode == "ldap":
                hits = [r for r in _RECS
                        if ldap_eval(f"(&(objectClass=person)({p}={value}))", r)]
            elif self.mode == "ldap_safe":
                hits = [r for r in _RECS
                        if ldap_eval(f"(&(objectClass=person)({p}={ldap_escape(value)}))", r)]
            elif self.mode == "fuzzy":
                hits = [r for r in _RECS if fuzzy_match(value, r)]
            elif self.mode == "parser_error":
                if "'" in value or '"' in value:
                    raise QuerySyntaxError("JSONPath parse error: unexpected token")
                hits = [r for r in _RECS if str(r.get(p)) == value]
            elif self.mode == "unstable":
                hits = [r for r in _RECS if str(r.get(p)) == value]
                if next(self.calls) % 2:
                    hits = list(reversed(hits))
            else:   # "safe": the value is compared as data (a bound parameter)
                hits = [r for r in _RECS if str(r.get(p)) == value]
        except QuerySyntaxError as exc:
            return 400, {"error": str(exc)}
        return 200, {"data": hits, "page": 1}


def _search(origin, param="status", value="active", method="GET", response=None):
    body = ""
    url = f"{origin}/api/users?{param}={value}&page=1"
    headers = {}
    if method == "POST":
        url = f"{origin}/api/users/search"
        body = json.dumps({param: value})
        headers = {"Content-Type": "application/json"}
    hits = [r for r in _RECS if str(r.get(param)) == value]
    return HttpExchange(url=url, method=method, request_headers=headers, request_body=body,
                        response_status=200,
                        response_headers={"Content-Type": "application/json"},
                        response_body=response if response is not None
                        else json.dumps({"data": hits, "page": 1}))


def _finding(cls="query language injection"):
    return Finding(vulnerability_class=cls, confidence=0.6, severity="medium",
                   summary=cls, evidence="", suggested_test="", basis="derived")


class QueryInjectionDispatchTests(_LegBase, unittest.TestCase):   # named for the static checks
    def fixture(self, mode, **kw):
        app = _SearchApp(mode, **kw)
        self.addCleanup(app.close)
        return app

    def run_leg(self, app, *, cls="query language injection", exchange=None, gate=None,
                leg_cfg=None, setup=None, orch=None):
        """Dispatch one finding; returns (report, the leg's own ValidationResult)."""
        orch = orch or self.orch("query_injection", **{"enabled": True, **(leg_cfg or {})})
        captured = []
        original = QueryInjectionValidator._decide

        def spy(validator, *a, **k):
            result = original(validator, *a, **k)
            captured.append(result)
            return result

        with mock.patch.object(QueryInjectionValidator, "_decide", spy):
            report = self.run_finding(orch, exchange or _search(app.origin), _finding(cls),
                                      gate=gate, setup=setup)
        raw = json.loads(captured[-1].raw_output) if captured else None
        return report, raw

    # -- JSONPath -----------------------------------------------------------------
    def test_vulnerable_jsonpath_filter_confirms_with_identities_in_the_proof(self):
        app = self.fixture("jsonpath")
        report, raw = self.run_leg(app)
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertTrue(report.confirmed)
        self.assertIn("CWE-943", report.summary)
        self.assertIn("jsonpath", report.summary)
        self.assertEqual(raw["family"], "jsonpath")
        self.assertEqual(raw["class"], "query_language_injection")
        (inp,) = raw["inputs"]
        self.assertEqual((inp["location"], inp["parameter"], inp["property"]),
                         ("query", "status", "status"))
        kinds = [(c["kind"], c["value"]) for c in inp["cells"]]
        self.assertEqual(kinds[:3], [("baseline", "active"), ("baseline", "active"),
                                     ("no_match", kinds[2][1])])
        self.assertNotEqual(kinds[2][1], "active")
        self.assertEqual(kinds[3:], [
            ("true", "active' || @.status == @.status || 'active"),
            ("false", "active' && @.status != @.status && 'active"),
            ("true_repeat", "active' || @.status == @.status || 'active"),
            ("twin", "activex || @.status == @.status || xactive"),
        ])
        cells = {c["kind"]: c for c in inp["cells"]}
        self.assertEqual(cells["baseline"]["ids"], ["id=1", "id=2"])
        self.assertEqual(cells["true"]["ids"], ["id=1", "id=2", "id=3", "id=4"])
        self.assertEqual(cells["false"]["ids"], [])
        self.assertEqual(cells["twin"]["ids"], [])
        self.assertEqual(inp["broadened"], ["id=3", "id=4"])
        for c in inp["cells"]:
            self.assertEqual(c["status"], 200)
            self.assertEqual(c["count"], len(c["ids"]))
        # Every send kept the sibling (page) fixed and went to the one input.
        self.assertEqual(len(app.received), 7 + _CLOSING)
        self.assertEqual(raw["sends_per_input"], [7 + _CLOSING])
        self.assertTrue(all(q.get("page") == "1" for _m, _p, q in app.received))
        self.assertEqual(app.values()[:7], [c["value"] for c in inp["cells"]])
        # The closing proof: the true value as often as the false value and the twin together.
        closing = app.values()[7:]
        self.assertEqual(closing.count(cells["true"]["value"]), READ_REPEATS)
        self.assertEqual(set(closing) - {cells[k]["value"] for k in ("true", "false", "twin")}, set())

    def test_parameterised_jsonpath_does_not_confirm(self):
        app = self.fixture("safe")
        report, raw = self.run_leg(app)
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertNotEqual(report.control_outcome, "control_held")
        self.assertIn("not a proof of safety", report.summary)
        (inp,) = raw["inputs"]
        self.assertEqual(inp["verdict"], "negative")
        # Every cell of every generic family ran before the input was closed.
        self.assertEqual(inp["family_order"], ["jsonpath", "odata", "lucene", "cypher"])
        pairs = [(c["family"], c["style"], c["kind"]) for c in inp["cells"]
                 if c["kind"] in ("true", "false")]
        self.assertEqual(len(pairs), 12)
        self.assertEqual(raw["sends_per_input"], [15])
        self.assertEqual(len(app.received), 15)
        self.assertFalse(any(c["kind"] == "twin" for c in inp["cells"]))

    # -- XPath and LDAP -----------------------------------------------------------
    def test_vulnerable_xpath_confirms_as_xpath_injection(self):
        app = self.fixture("xpath")
        report, raw = self.run_leg(app, cls="xpath injection")
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("CWE-643", report.summary)
        self.assertEqual(raw["class"], "xpath_injection")
        self.assertEqual(raw["cwe"], "CWE-643")
        self.assertEqual(raw["family"], "xpath")
        cells = {c["kind"]: c for c in raw["inputs"][0]["cells"]}
        self.assertEqual(cells["true"]["value"], "active' or status=status or 'active")
        self.assertEqual(cells["false"]["ids"], [])
        self.assertEqual(raw["sends_per_input"], [7 + _CLOSING])

    def test_parameterised_xpath_does_not_confirm(self):
        app = self.fixture("safe")
        report, raw = self.run_leg(app, cls="xpath injection")
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(raw["inputs"][0]["family_order"], ["xpath"])
        self.assertEqual(raw["sends_per_input"], [7])   # 3 baselines + 2 quote styles x 2

    def test_vulnerable_ldap_filter_confirms_as_ldap_injection(self):
        app = self.fixture("ldap", param="dept")
        report, raw = self.run_leg(app, cls="ldap injection",
                                   exchange=_search(app.origin, "dept", "sales"))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("CWE-90", report.summary)
        self.assertEqual(raw["class"], "ldap_injection")
        self.assertEqual(raw["family"], "ldap")
        inp = raw["inputs"][0]
        cells = {c["kind"]: c for c in inp["cells"]}
        self.assertEqual(cells["baseline"]["ids"], ["id=1", "id=3"])
        self.assertEqual(cells["true"]["value"], "*)(|(dept=*)(dept=sales)")
        self.assertEqual(cells["false"]["value"], "sales)(&(dept=sales)(!(dept=*))")
        self.assertEqual(cells["twin"]["value"], "*xx|xdept=*xxdept=salesx")
        self.assertEqual(inp["broadened"], ["id=2", "id=4"])
        self.assertEqual(raw["sends_per_input"], [7 + _CLOSING])

    def test_escaped_ldap_filter_does_not_confirm(self):
        app = self.fixture("ldap_safe", param="dept")
        report, raw = self.run_leg(app, cls="ldap injection",
                                   exchange=_search(app.origin, "dept", "sales"))
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(raw["inputs"][0]["verdict"], "negative")
        self.assertEqual(raw["sends_per_input"], [5])

    # -- held control and availability -------------------------------------------
    def test_fuzzy_search_whose_twin_broadens_is_refuted(self):
        app = self.fixture("fuzzy")
        report, raw = self.run_leg(app)
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(report.control_outcome, "control_held")
        self.assertIn("Refuted", report.summary)
        self.assertIn("twin", report.summary)
        inp = raw["inputs"][0]
        self.assertEqual(inp["verdict"], "refuted")
        twin = next(c for c in inp["cells"] if c["kind"] == "twin")
        self.assertEqual(sorted(twin["ids"]), ["id=1", "id=2", "id=3", "id=4"])

    def test_unstable_baseline_is_unavailable_not_negative(self):
        app = self.fixture("unstable")
        report, raw = self.run_leg(app)
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertFalse(report.confirmed)
        self.assertNotEqual(report.control_outcome, "control_held")
        self.assertIn("Unavailable", report.summary)
        self.assertIn("unstable data or ordering", report.summary)
        self.assertEqual(raw["inputs"][0]["verdict"], "unavailable")
        self.assertEqual(len(app.received), 2)
        # Negative control: the same data in a stable order is decided.
        stable = self.fixture("safe")
        report, _raw = self.run_leg(stable)
        self.assertEqual(report.status, "not_confirmed", report.summary)

    def test_no_collection_baseline_is_unavailable(self):
        app = self.fixture("safe")
        exchange = _search(app.origin)
        exchange = exchange.model_copy(update={"url": exchange.url.replace("/api/users", "/x")})
        report, raw = self.run_leg(app, exchange=exchange)
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("did not answer a JSON collection", report.summary)
        self.assertEqual(len(app.received), 1)

    def test_parser_error_without_a_differential_is_a_lead(self):
        app = self.fixture("parser_error")
        report, raw = self.run_leg(app)
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertTrue(report.summary.startswith("Lead, not confirmed"), report.summary)
        self.assertIn("jsonpath", report.summary)
        self.assertTrue(report.manual_verification)
        self.assertNotEqual(report.control_outcome, "control_held")
        self.assertTrue(raw["lead"])
        errors = [c for c in raw["inputs"][0]["cells"] if c["kind"] in ("true", "false")]
        self.assertTrue(all(c["status"] == 400 and c["parser_error"] for c in errors))

    # -- gates --------------------------------------------------------------------
    def test_active_disabled_sends_nothing(self):
        app = self.fixture("jsonpath")
        from harness.run_context import RunContext
        validator = QueryInjectionValidator()

        async def go():
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50,
                                    gate_config={"active_enabled": False})
            validator.run_context = run
            async with run:
                result = await validator.validate(_finding(), _search(app.origin))
            await run.aclose()
            return result

        result = asyncio.run(go())
        self.assertEqual(result.status, "skipped", result.summary)
        self.assertIn("active_enabled", result.summary)
        self.assertEqual(app.received, [])

    def test_passive_only_profile_forces_the_leg_off(self):
        from harness.config_schema import resolve_operating_profile
        from harness.coverage_model import CHECKS_BY_ID
        from harness.safety_gate import reset_default_gate
        from harness.test_default_history_caller import _config
        from harness.validators.registry import ValidatorRegistry
        app = self.fixture("jsonpath")
        cfg = _config()
        cfg["validators"].update(active_enabled=True)
        cfg["validators"]["query_injection"] = {"enabled": True}
        effective = resolve_operating_profile(cfg, "passive-only")
        self.assertFalse(effective["validators"]["active_enabled"])
        try:
            registry = ValidatorRegistry(effective)
            for check_id in ("WSTG-INJT-06", "WSTG-INJT-09", "AV-QLI-01"):
                decision = registry.capability_for_check(CHECKS_BY_ID[check_id],
                                                         _search(app.origin))
                self.assertEqual(decision["reason_code"], "active_disabled", decision)
            self.assertEqual(registry.for_finding(_finding(), _search(app.origin)), [])
        finally:
            reset_default_gate()
        self.assertEqual(app.received, [])

    def test_post_search_needs_mutating_replay(self):
        app = self.fixture("jsonpath")
        report, _raw = self.run_leg(app, exchange=_search(app.origin, method="POST"),
                                    gate={"allow_mutating_replay": False})
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("allow_mutating_replay", report.summary)
        self.assertEqual(app.received, [])

    def test_send_cap_is_respected(self):
        app = self.fixture("safe")
        report, raw = self.run_leg(app, leg_cfg={"max_sends_per_input": 6})
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertFalse(report.confirmed)
        self.assertIn("send cap (6 per input", report.summary)
        self.assertEqual(len(app.received), 6)
        self.assertEqual(raw["inputs"][0]["verdict"], "incomplete")
        # Negative control: the default cap lets every cell run.
        app2 = self.fixture("safe")
        report, raw = self.run_leg(app2)
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertEqual(len(app2.received), 15)

    # -- impact fact ----------------------------------------------------------------
    def test_broadened_records_of_another_owner_are_an_impact_fact(self):
        from harness.principals import OwnershipLedger
        app = self.fixture("jsonpath")
        orch = self.orch("query_injection", enabled=True)
        ledger = OwnershipLedger()
        ledger.declare(app.origin + "/api/users/3", owner="bob")
        orch.validator_registry.set_ownership(ledger)
        report, raw = self.run_leg(app, orch=orch)
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertEqual(raw["other_owner_records"], {"count": 1, "ids": ["id=3"]})
        self.assertIn("declared to another owner", report.summary)
        # Negative control: with no declaration nothing is claimed.
        app2 = self.fixture("jsonpath")
        report, raw = self.run_leg(app2)
        self.assertNotIn("other_owner_records", raw)

    def test_other_owner_records_travel_as_structured_impact_facts(self):
        """Owner answer 2026-12-02 (q42): the leg records the other-owner count as
        `impact_facts`; the orchestrator's proof carries it into the store row, where
        calibration reads it before the wording."""
        from harness import cvss_profiles, store
        from harness.principals import OwnershipLedger
        proofs = []
        original = store.persist_proof_record

        def spy(record):
            proofs.append(record)
            return original(record)

        def run(declare):
            app = self.fixture("jsonpath")
            orch = self.orch("query_injection", enabled=True)
            if declare:
                ledger = OwnershipLedger()
                ledger.declare(app.origin + "/api/users/3", owner="bob")
                orch.validator_registry.set_ownership(ledger)
            proofs.clear()
            with mock.patch.object(store, "persist_proof_record", spy):
                report, _raw = self.run_leg(app, orch=orch)
            self.assertEqual(report.status, "confirmed", report.summary)
            confirmed = [p for p in proofs if p.confirmed and p.validator == "query_injection"]
            self.assertEqual(len(confirmed), 1, proofs)
            return confirmed[0], app

        proof, app = run(declare=True)
        self.assertEqual(proof.impact_facts, {"records": 1})
        exchange = _search(app.origin)
        store.persist_findings(exchange, "injection", [Finding(
            vulnerability_class="query_language_injection", confidence=0.9, severity="high",
            summary="s", evidence="e", suggested_test="t", basis="derived", confirmed=True,
            case_id=proof.case.case_id, proof_id=proof.proof_id)])
        row = next(r for r in store.all_host_findings(exchange.url)
                   if r.get("proof_id") == proof.proof_id)
        self.assertEqual(row["proof_impact_facts"], {"records": 1})
        wording = {k: v for k, v in row.items() if k != "proof_impact_facts"}
        self.assertEqual(cvss_profiles.proof_facts(row), cvss_profiles.proof_facts(wording))
        # Negative control: with no ownership declaration the leg records no impact fact.
        proof, _app = run(declare=False)
        self.assertIsNone(proof.impact_facts)

    # -- owner answer 2026-12-02 (q36): caller-independent rows ------------------------
    def test_query_language_rows_are_caller_independent_as_nosql_is(self):
        from harness.coverage_model import CHECKS_BY_ID, _CALLER_INDEPENDENT_CHECKS
        for cid in ("WSTG-INJT-06", "WSTG-INJT-09", "WSTG-INJT-05.6", "AV-QLI-01"):
            self.assertIn(cid, _CALLER_INDEPENDENT_CHECKS)
            self.assertTrue(CHECKS_BY_ID[cid].caller_independent, cid)
            self.assertEqual(CHECKS_BY_ID[cid].confirmation,
                             "nosql" if cid.endswith("05.6") else "query_injection")
        # Negative control: an access-control row is identity-bound.
        self.assertFalse(CHECKS_BY_ID["WSTG-ATHZ-03"].caller_independent)

    def test_an_identity_without_a_capture_is_credited_for_the_query_language_rows(self):
        from harness import test_r11_10_identity_credit as credit
        calls = []
        report = credit._drive(calls=calls)
        a, b = credit._rows(report, "userA"), credit._rows(report, "userB")
        for cid in ("WSTG-INJT-06", "WSTG-INJT-09", "WSTG-INJT-05.6", "AV-QLI-01"):
            self.assertEqual(a[cid]["terminal_reason"], "conclusive", cid)
            self.assertEqual(b[cid]["terminal_reason"], "covered_by_identity", cid)
            self.assertEqual(b[cid]["covered_by"], "userA", cid)
            self.assertEqual(b[cid]["fresh_sends"], 0, cid)
        self.assertNotIn(("userB", "WSTG-INJT-06"), calls)
        self.assertNotIn(("userB", "WSTG-INJT-09"), calls)
        self.assertNotIn(("userB", "AV-QLI-01"), calls)
        # Negative control: an identity-bound row keeps missing_principal.
        self.assertEqual(b["WSTG-ATHZ-03"]["terminal_reason"], "missing_principal")


class QueryInjectionUnitTests(unittest.TestCase):
    def test_capability_gates(self):
        from harness.coverage_model import CHECKS_BY_ID
        from harness.safety_gate import reset_default_gate
        from harness.test_default_history_caller import _config
        from harness.validators.registry import ValidatorRegistry
        cfg = _config()
        cfg["validators"].update(active_enabled=True)
        cfg["validators"]["query_injection"] = {"enabled": True}
        try:
            registry = ValidatorRegistry(cfg)
            check = CHECKS_BY_ID["AV-QLI-01"]
            ready = registry.capability_for_check(check, _search("http://127.0.0.1:1"))
            self.assertEqual(ready["status"], "ready", ready)
            self.assertEqual(ready["mechanism_id"], "query_injection.balanced_matrix")
            put = _search("http://127.0.0.1:1").model_copy(update={"method": "PUT"})
            self.assertEqual(registry.capability_for_check(check, put)["status"], "unsupported")
            bare = _search("http://127.0.0.1:1").model_copy(
                update={"url": "http://127.0.0.1:1/api/users?page=1"})
            self.assertEqual(registry.capability_for_check(check, bare)["reason_code"],
                             "missing_parameter")
        finally:
            reset_default_gate()

    def test_family_order_follows_evidence(self):
        from harness.validators import query_injection_grammar as g
        order, why = g.family_order(g.GENERIC_FAMILIES, query_names=["$filter", "q"])
        self.assertEqual(order[0], "odata")
        order, _ = g.family_order(g.GENERIC_FAMILIES,
                                  texts=['{"error": "javax.naming.directory.InvalidSearchFilterException"}'])
        self.assertEqual(order[0], "ldap")
        order, _ = g.family_order(g.GENERIC_FAMILIES)
        self.assertEqual(order, ["jsonpath", "odata", "lucene", "cypher"])
        # A row restricted to one family never adds another.
        order, _ = g.family_order((g.XPATH,), texts=["javax.naming error"])
        self.assertEqual(order, ["xpath"])

    def test_identities_and_property_mapping(self):
        from harness.validators import query_injection_grammar as g
        recs = g.records(json.dumps({"value": [{"name": "a", "tag": "x-red"},
                                               {"name": "b", "tag": "red"}]}))
        self.assertEqual(len(recs), 2)
        self.assertTrue(g.identity(recs[0]).startswith("sha256:"))
        self.assertEqual(g.identity({"userId": 7, "n": 1}), "userId=7")
        self.assertEqual(g.map_property("filters.tag", "red", recs)[0], "tag")
        self.assertEqual(g.map_property("q", "zzz", recs)[0], "")
        self.assertIsNone(g.records("<html>"))
        self.assertEqual(g.leaf_name("filter[status]"), "status")
        self.assertEqual(g.records("[]"), [])

    def test_every_value_is_balanced_and_uses_field_comparisons(self):
        from harness.validators import query_injection_grammar as g
        for family in g.FAMILIES:
            for pair in g.pairs(family, "V", "p"):
                for value in (pair.true_value, pair.false_value):
                    self.assertIn("p", value.replace("V", ""))
                    self.assertNotIn("1=1", value.replace(" ", ""))
                    self.assertNotIn("--", value)
                    if family == "ldap":
                        self.assertEqual(value.count("("), value.count(")"))
                    else:
                        self.assertEqual(value.count(pair.style) % 2, 0, value)
                self.assertNotIn(pair.style if pair.style != "paren" else "(", pair.twin)


if __name__ == "__main__":
    unittest.main()
