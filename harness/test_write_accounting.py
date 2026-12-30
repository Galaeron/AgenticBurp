"""A write that belongs to a finding counts against that finding's write ceiling.

- Source: every client a check opens, and every send it makes through its run, names the finding it
  belongs to. A burst is counted copy by copy as it is sent, not when it is authorized.
- Each check that writes: the gate's count equals the writes the target received; with a ceiling
  below its need it says so before its first request and sends nothing; as shipped it runs.
- The gate: a request that undoes an earlier one still goes out at the ceiling, once for each write.
"""
from __future__ import annotations

import ast
import asyncio
import base64
import json
import pathlib
import pickle
import unittest
from unittest.mock import patch

import httpx

from harness.models import Finding, HttpExchange
from harness.safety_gate import DEFAULT_MUTATING_CEILING_BY_CHECK, GatedAsyncClient, SafetyGate, SafetyGateBlocked, SafetyGateConfig
from harness.test_call_proof import Listener
from harness.testing_fixtures.fake_run import bind_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.api_security_validator import ApiSecurityValidator
from harness.validators.auth_sequence_validator import WRITES_NEEDED, AuthSequenceValidator
from harness.validators.challenge_echo_validator import ChallengeEchoValidator
from harness.validators.client_trust_validator import ClientTrustValidator
from harness.validators.deserialization_oob_validator import DeserializationOobValidator
from harness.validators.file_upload_validator import FileUploadValidator
from harness.validators.http_request_smuggling_validator import HttpRequestSmugglingValidator
from harness.validators.jndi_injection_validator import JndiInjectionValidator
from harness.validators.nosql_validator import NosqlValidator
from harness.validators.open_redirect_validator import OpenRedirectValidator
from harness.validators.race_condition_validator import RaceConditionValidator
from harness.validators.rate_limit_validator import RateLimitValidator
from harness.validators.reset_token_validator import ResetTokenValidator
from harness.validators.sequence_validator import SequenceValidator
from harness.validators.ssrf_validator import SsrfValidator
from harness.validators.stored_xss_validator import StoredXssValidator
from harness.validators.toctou_validator import ToctouValidator
from harness.validators.verb_tamper_validator import VerbTamperValidator
from harness.validators.xxe_validator import XxeValidator

setUpModule, tearDownModule = module_temp_store()

HERE = pathlib.Path(__file__).parent
READS = ("GET", "HEAD", "OPTIONS")
FINDING = "finding-1"
JSON = {"Content-Type": "application/json"}


# -- the source ----------------------------------------------------------------------------

def _reads_only(function: ast.AST) -> bool:
    """Whether every request the function sends has a reading method written out."""
    sends = [n for n in ast.walk(function) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
             and n.func.attr in ("request", "post", "put", "patch", "delete")]
    return bool(sends) and all(n.func.attr == "request" and n.args and isinstance(n.args[0], ast.Constant)
                               and n.args[0].value in READS for n in sends)


def uncounted_clients(source: str) -> list[int]:
    """The lines that open a GatedAsyncClient for writes and name no finding for them."""
    tree = ast.parse(source)
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    found = []
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and getattr(call.func, "id", getattr(call.func, "attr", "")) == "GatedAsyncClient"):
            continue
        named = next((k.value for k in call.keywords if k.arg == "case_ref"), None)
        if named is not None and not (isinstance(named, ast.Constant) and not named.value):
            continue
        around = [f for f in functions if f.lineno <= call.lineno <= (f.end_lineno or f.lineno)]
        if not around or not _reads_only(max(around, key=lambda f: f.lineno)):
            found.append(call.lineno)
    return found


RUN_SENDS = {"execute", "execute_burst", "send", "send_creds", "send_raw_h1", "send_h2_single_packet"}


def _reading(node: ast.AST | None) -> bool:
    """Whether an argument is a request, or a method, written out as a read."""
    if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "TypedRequest":
        node = node.args[0] if node.args else None
    return isinstance(node, ast.Constant) and node.value in READS


def _loops_over_reads(tree: ast.AST, call: ast.Call, node: ast.AST | None) -> bool:
    """Whether `node` is the variable of a loop around `call` over reads that are written out."""
    return isinstance(node, ast.Name) and any(
        isinstance(loop, ast.For) and getattr(loop.target, "id", "") == node.id and isinstance(loop.iter, (ast.List, ast.Tuple))
        and all(_reading(e) for e in loop.iter.elts) and loop.lineno <= call.lineno <= (loop.end_lineno or 0)
        for loop in ast.walk(tree))


def _callers_read(tree: ast.AST, function) -> bool:
    """Whether every call of a helper that takes a `method` gives it a read (or leaves its default, a read)."""
    names = [a.arg for a in function.args.args]
    if "method" not in names:
        return False
    at, first = names.index("method") - (names[0] == "self"), len(names) - len(function.args.defaults)
    default = function.args.defaults[names.index("method") - first] if names.index("method") >= first else None
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == function.name]
    given = [(c, next((k.value for k in c.keywords if k.arg == "method"), c.args[at] if len(c.args) > at else default))
             for c in calls]
    return bool(calls) and all(_reading(m) or _loops_over_reads(tree, c, m) for c, m in given)


def uncounted_sends(source: str) -> list[int]:
    """The lines that send through the run, may write, and name no finding for it."""
    tree = ast.parse(source)
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    found = []
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and getattr(call.func, "attr", "") in RUN_SENDS):
            continue
        given = {k.arg: k.value for k in call.keywords}
        named = given.get("case_ref")
        if "capability" not in given and None not in given:     # a check's own helper, not the run
            continue
        if named is not None and not (isinstance(named, ast.Constant) and not named.value):
            continue
        around = [f for f in functions if f.lineno <= call.lineno <= (f.end_lineno or f.lineno)]
        if (call.args and _reading(call.args[0])) or (
                around and _callers_read(tree, max(around, key=lambda f: f.lineno))):
            continue
        found.append(call.lineno)
    return found


class SourceTests(unittest.TestCase):
    def test_every_send_through_the_run_that_may_write_names_its_finding(self):
        left = {}
        for path in sorted((HERE / "validators").glob("*.py")):
            if lines := uncounted_sends(path.read_text(encoding="utf-8")):
                left[path.name] = lines
        self.assertEqual(left, {}, "a write sent here would not count against its finding's ceiling: pass case_ref")

    def test_the_search_finds_a_send_without_one(self):
        def lines(request, more="", tail=""):
            return uncounted_sends(f"class C:\n    async def f(self, run, method):\n        await run.executor().execute("
                                   f"TypedRequest({request}, 'u'), capability='x'{more})\n{tail}")
        self.assertEqual(lines("method"), [3])
        self.assertEqual(lines("'POST'", ", case_ref=''"), [3])
        self.assertEqual(lines("method", ", case_ref=ref"), [])
        self.assertEqual(lines("'GET'"), [])
        self.assertEqual(lines("method", tail="    async def g(self):\n        await self.f(1, 'GET')\n"), [])
        self.assertEqual(lines("method", tail="    async def g(self):\n        await self.f(1, 'PUT')\n"), [3])

    def test_a_burst_is_counted_by_its_copies_and_not_again(self):
        """authorize_burst decides the size; naming the finding there too would count each copy twice."""
        for path in sorted((HERE / "validators").glob("*.py")):
            for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "authorize_burst":
                    self.assertNotIn("finding_id", [k.arg for k in call.keywords], f"{path.name}:{call.lineno}")

    def test_every_client_that_may_write_names_its_finding(self):
        left = {}
        for path in sorted([*HERE.glob("*.py"), *(HERE / "validators").glob("*.py")]):
            if not path.name.startswith("test_") and (lines := uncounted_clients(path.read_text(encoding="utf-8"))):
                left[path.name] = lines
        self.assertEqual(left, {}, "a write sent here would not count against its finding's ceiling: pass case_ref")

    def test_the_search_finds_a_client_without_one(self):
        send = "async def f(gate, run, finding, method):\n    async with GatedAsyncClient(gate, 'x', run_context=run{}) as c:\n        await c.request({}, 'u')\n"
        self.assertEqual(uncounted_clients(send.format("", "method")), [2])
        self.assertEqual(uncounted_clients(send.format(", case_ref=''", "'POST'")), [2])
        self.assertEqual(uncounted_clients(send.format(", case_ref=finding.finding_id", "method")), [])
        self.assertEqual(uncounted_clients(send.format("", "'GET'")), [])


# -- the checks ----------------------------------------------------------------------------

def _xml(**kw):
    return XxeValidator(timeout=0, collaborator=Listener(), **kw)


def _jndi(**kw):
    listener = Listener()
    listener.dns_endpoint = lambda: ("127.0.0.1", 5353)
    return JndiInjectionValidator(timeout=0, collaborator=listener, **kw)


PICKLE = base64.b64encode(pickle.dumps({"cart": [1, 2, 3]})).decode()
LOGIN = ("/login", json.dumps({"username": "ann", "password": "pw"}), JSON)
UPLOAD = ("/upload", "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\n"
                     "Content-Type: text/plain\r\n\r\nhello\r\n--b--\r\n", {"Content-Type": "multipart/form-data; boundary=b"})

# name -> (the check, its finding's class, (path, body, headers), method, the writes it needs)
CASES = {
    "xxe": (_xml, "xxe", ("/xml", "<order><id>1</id></order>", {"Content-Type": "application/xml"}), "POST", 8),
    "jndi_injection": (_jndi, "jndi_injection", ("/log", '{"note": "x"}', JSON), "POST", 8),
    "deserialization_oob": (lambda **kw: DeserializationOobValidator(timeout=0, collaborator=Listener(), **kw), "deserialization",
                            ("/cart", "a=1", {"Cookie": f"cart={PICKLE}", "Content-Type": "application/x-www-form-urlencoded"}),
                            "POST", 8),
    "open_redirect": (OpenRedirectValidator, "open_redirect", ("/go", json.dumps({"next": "/home"}), JSON), "POST", 6),
    "ssrf": (lambda **kw: SsrfValidator(timeout=0, collaborator=Listener(), **kw), "ssrf",
             ("/fetch", json.dumps({"url": "http://127.0.0.1/a.png"}), JSON), "POST", 5),
    "reset_token": (ResetTokenValidator, "reset_token", ("/reset", json.dumps({"email": "a@example.com"}), JSON), "POST", 5),
    "file_upload": (FileUploadValidator, "file_upload", UPLOAD, "POST", 1),
    "api_security": (lambda allowed_hosts: ApiSecurityValidator(), "mass_assignment", ("/api/things/1", '{"name": "a"}', JSON), "PUT", 1),
    "sequence": (SequenceValidator, "mass_assignment", ("/api/things/1", '{"name": "a"}', JSON), "PUT", 2),
    "client_trust (value)": (ClientTrustValidator, "business_logic", ("/cart/1", '{"item": 7, "price": 20}', JSON), "PUT", 1),
    "client_trust (field)": (ClientTrustValidator, "business_logic", ("/users/1", '{"name": "a", "role": "user"}', JSON), "PUT", 3),
    "auth_sequence (fixation)": (AuthSequenceValidator, "session_fixation", LOGIN, "POST", 3),
    "auth_sequence (enum)": (AuthSequenceValidator, "username_enumeration", LOGIN, "POST", 4),
    "auth_sequence (mfa)": (AuthSequenceValidator, "mfa_bypass", LOGIN, "POST", 1),
    "auth_sequence (weak)": (AuthSequenceValidator, "weak_password", ("/register", LOGIN[1], JSON), "POST", 3),
    "auth_sequence (logout)": (AuthSequenceValidator, "logout_invalidation", LOGIN, "POST", 2),
    "challenge_echo": (lambda **kw: ChallengeEchoValidator(active_submit=True, max_submissions=2, **kw), "challenge_echo",
                       ("/captcha", "", {}), "GET", 2),
    "nosql": (NosqlValidator, "nosql", LOGIN, "POST", 2),
    "race_condition_validator": (lambda allowed_hosts: RaceConditionValidator(), "race_condition",
                                 ("/redeem", '{"code": "a"}', JSON), "POST", 12),
    "verb_tamper": (VerbTamperValidator, "verb_tamper", ("/admin", "", {}), "GET", 3),
    "verb_tamper (methods)": (lambda **kw: VerbTamperValidator(try_mutating_methods=True, **kw), "verb_tamper",
                              ("/admin", "", {}), "GET", 6),
    "rate_limit": (lambda **kw: RateLimitValidator(min_attempts=12, **kw), "rate_limit", ("/vote", '{"code": "a"}', JSON), "POST", 12),
    "toctou": (ToctouValidator, "toctou", ("/users/1", '{"name": "a"}', JSON), "PUT", 12),
    "http_request_smuggling_validator": (HttpRequestSmugglingValidator, "http_request_smuggling", ("/", "", {}), "GET", 4),
    "stored_xss": (StoredXssValidator, "stored_xss", ("/comments", '{"text": "a nice day"}', JSON), "POST", 1),
}
FORM = '<form method="post" action="/login"><input name="username"><input type="password" name="password"></form>'


def _challenge(request):
    """A challenge with fields that change on every call; no answer passes."""
    if request.method in READS:
        _challenge.calls += 1
        return httpx.Response(200, json={"answer": f"q{_challenge.calls}", "code": f"c{_challenge.calls}"})
    return httpx.Response(400, text="wrong")


_challenge.calls = 0
# What a case's capture and target look like where the common ones do not fit.
STATUS = {"verb_tamper": 403, "verb_tamper (methods)": 403}
ANSWERS = {"challenge_echo": _challenge,
           "nosql": lambda request: httpx.Response(200, html=FORM),
           "verb_tamper": lambda request: httpx.Response(403),
           "verb_tamper (methods)": lambda request: httpx.Response(403)}
CAPTURED = {"challenge_echo": [HttpExchange(
    url="http://127.0.0.1/submit", method="POST", request_body='{"answer": "x"}', request_headers=JSON,
    response_status=400, response_body="wrong")]}
# The entries a check is shipped with: the most it sends for one finding with the shipped settings.
SHIPPED = {"second_order_plant": 2, "sequence": 2, "hidden_bodies": 6, "open_redirect": 14, "ssrf": 9, "reset_token": 5,
           "auth_sequence": 8, "jndi_injection": 10, "client_trust": 10, "challenge_echo": 4, "nosql": 2,
           "race_condition_validator": 12, "verb_tamper": 9, "rate_limit": 13, "toctou": 12,
           "http_request_smuggling_validator": 20}


class CheckTests(unittest.TestCase):
    def run_check(self, name, ceiling=None, answer=None):
        build, label, (path, body, headers), method, _need = CASES[name]
        leg = build(allowed_hosts=["127.0.0.1"])
        self.writes, self.sent, answer = [], [], answer or ANSWERS.get(name)

        def handler(request):
            self.sent.append(request)
            if request.method not in READS:
                self.writes.append(request)
            if answer is not None:
                return answer(request)
            return httpx.Response(200, json={"id": 1, "name": "a", "text": "a nice day", "role": "user", "price": 20.5})
        gate = {"active_enabled": True, "allow_mutating_replay": True, "max_burst_size": 20}
        if ceiling is not None:
            gate["mutating_ceiling_by_check"] = {leg.name if hasattr(leg, "name") else leg.get_name(): ceiling}
        self.run = bind_run(self, leg, handler=handler, gate_config=gate)
        self.run.experiment_context = {"captured": CAPTURED.get(name, [])}
        finding = Finding(vulnerability_class=label, confidence=0.5, severity="high", summary="s", evidence="e",
                          suggested_test="t", basis="derived", finding_id=FINDING)
        return asyncio.run(leg.validate(finding, HttpExchange(
            url="http://127.0.0.1" + path, method=method, request_body=body, request_headers=headers,
            response_status=STATUS.get(name, 200),
            response_body='{"answer": "q0", "code": "c0"}' if name == "challenge_echo" else "{}")))

    def used(self):
        return self.run.gate.finding_writes(FINDING)

    def test_the_gate_counts_every_write_the_target_received(self):
        for name in CASES:
            with self.subTest(name):
                result = self.run_check(name, ceiling=20)
                self.assertTrue(self.writes, f"the case sends no write: {result.summary}")
                self.assertEqual(self.used(), len(self.writes))

    def test_a_check_that_needs_more_than_the_ceiling_says_so_and_sends_nothing(self):
        for name, case in CASES.items():
            need = case[-1]
            # As shipped only this check needs an entry of the user's own; xxe has a test below.
            for ceiling in {need - 1, None} if name == "deserialization_oob" else {need - 1}:
                if need - 1 < 1 or name == "xxe":
                    continue
                with self.subTest(name, ceiling=ceiling):
                    result = self.run_check(name, ceiling)
                    if name == "sequence":      # one write, without the restore that needs the second
                        self.assertEqual(len(self.writes), 1)
                        continue
                    # The reads of verb_tamper are a part of their own.
                    self.assertEqual(self.writes if "verb_tamper" in name else self.sent, [], result.summary)
                    self.assertNotIn(result.status, ("confirmed", "not_confirmed"), result.summary)
                    self.assertEqual(result.guardrail["required"], need)
                    self.assertIn(result.guardrail["code"], ("ceiling_missing", "ceiling_too_low"))
                    self.assertIn(f"mutating_ceiling_by_check.{name.split()[0]} >= {need}", result.summary)

    def test_the_shipped_ceilings(self):
        self.assertEqual(DEFAULT_MUTATING_CEILING_BY_CHECK, SHIPPED)
        self.assertLessEqual(max(SHIPPED.values()), 20)
        self.assertFalse({"deserialization_oob", "xxe"} & set(SHIPPED))

    def test_as_shipped_a_check_runs_and_no_write_is_refused(self):
        for name, case in CASES.items():
            if name == "deserialization_oob":
                continue
            with self.subTest(name):
                result = self.run_check(name)
                self.assertTrue(self.writes, result.summary)
                self.assertEqual([e.reason for e in self.run.gate.audit_log if not e.allowed], [])
                self.assertEqual(self.used(), len(self.writes))
                if name != "xxe":
                    self.assertNotIn("ceiling", (result.guardrail or {}).get("code", ""), result.summary)

    def test_an_entry_of_the_users_own_wins(self):
        for own in (3, 16):
            config = SafetyGateConfig.from_dict({"mutating_ceiling_by_check": {"open_redirect": own}})
            self.assertEqual(SafetyGate(config).mutating_headroom("f", "open_redirect")[2], own)
            self.assertEqual(SafetyGate(config).mutating_headroom("f", "ssrf")[2], 9)
        config = SafetyGateConfig.from_dict({"mutating_ceiling_by_check": {"client_trust": 10}})
        self.assertTrue(config.own_ceiling("client_trust"), "the same number as shipped is still their own")
        self.assertFalse(config.own_ceiling("ssrf"))

    def test_xxe_below_the_need_of_its_callback_part_runs_the_in_band_part_alone(self):
        for ceiling in (None, 1, 7):
            with self.subTest(ceiling=ceiling):
                result = self.run_check("xxe", ceiling)
                self.assertEqual(len(self.writes), 1)
                self.assertEqual(result.status, "inconclusive")
                self.assertIn("callback part was not tested", result.summary)
                self.assertIn("mutating_ceiling_by_check.xxe >= 8", result.summary)
                self.assertEqual(result.guardrail["required"], 8)
        self.assertEqual(self.run_check("xxe", 0).status, "skipped")
        self.assertEqual(self.sent, [])
        found = self.run_check("xxe", 1, answer=lambda request: httpx.Response(200, text="root:x:0:0:root:/root:/bin/sh"))
        self.assertEqual((found.status, len(self.writes)), ("confirmed", 1))

    def test_a_real_login_after_the_wrong_ones_is_counted(self):
        from types import SimpleNamespace

        def login(password):
            return SimpleNamespace(method="POST", url="http://127.0.0.1/login", headers=JSON, body=json.dumps({"p": password}))
        account = SimpleNamespace(method="POST", url="http://127.0.0.1/login", label="a", request=login,
                                  credential_headers=lambda *_a: {"Authorization": "Bearer t"})
        for attempts, ceiling, writes in ((12, None, 13), (12, 12, 0), (20, 20, 20)):
            with self.subTest(attempts=attempts, ceiling=ceiling):
                sent = []
                leg = RateLimitValidator(allowed_hosts=["127.0.0.1"], min_attempts=attempts)
                run = bind_run(self, leg, handler=lambda r: sent.append(r) or (
                    httpx.Response(200, json={"token": "t"}) if b"null" in r.content else httpx.Response(401, text="invalid")),
                    gate_config={"active_enabled": True, "allow_mutating_replay": True, "max_burst_size": 20,
                                 **({"mutating_ceiling_by_check": {"rate_limit": ceiling}} if ceiling else {})})
                asyncio.run(leg._failed_login_burst(account, FINDING))
                self.assertEqual((len(sent), run.gate.finding_writes(FINDING)), (writes, writes))

    def test_a_create_by_verb_tamper_is_removed_and_counted(self):
        def answer(request):
            if request.method == "POST":
                return httpx.Response(201, headers={"Location": "/admin/7"}, json={"id": 7})
            return httpx.Response(204 if request.method == "DELETE" else 404 if request.url.path == "/admin/7" else 403)
        name = "verb_tamper (methods)"
        case = (lambda **kw: VerbTamperValidator(try_mutating_methods=True, restore_routes=["DELETE /admin/{id}"], **kw),
                *CASES[name][1:])
        for ceiling, writes in ((None, 9), (8, 0)):
            with self.subTest(ceiling=ceiling), patch.dict(CASES, {name: case}):
                result = self.run_check(name, ceiling, answer=answer)
                self.assertEqual((len(self.writes), self.used()), (writes, writes), result.summary)

    def test_an_email_race_sends_the_pairs_its_ceiling_pays_for(self):
        for rounds, ceiling, writes in ((6, None, 12), (6, 5, 4), (12, 20, 20), (6, 1, 0)):
            with self.subTest(rounds=rounds, ceiling=ceiling):
                name = "race_condition_validator"
                build = lambda allowed_hosts: RaceConditionValidator(  # noqa: E731
                    target_email="t@example.com", mailbox_url="http://127.0.0.1/mail", email_race_rounds=rounds)
                case = (build, "race_condition", ("/my-account/change-email", "email=a%40example.com",
                                                  {"Content-Type": "application/x-www-form-urlencoded"}), "POST", 2)
                with patch.dict(CASES, {name: case}):
                    result = self.run_check(name, ceiling)
                self.assertEqual((len(self.writes), self.used()), (writes, writes), result.summary)
                self.assertEqual("ceiling" in (result.guardrail or {}).get("code", ""), writes < 2 * rounds)

    def test_a_write_that_was_never_sent_is_given_back(self):
        """An HTTP/2 burst the target cannot take is admitted, not sent, and sent again as single requests."""
        from harness import wire_raw
        run = bind_run(self, RaceConditionValidator(), ["127.0.0.1"], gate_config={
            "active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {"leg": 3}})
        request = wire_raw.WireRequest("POST", "http://127.0.0.1:9/a", (), b"x")
        result = asyncio.run(wire_raw.send_h2_single_packet(run, [request] * 3, capability="leg", case_ref=FINDING))
        self.assertFalse(result.executed)
        self.assertTrue(any(e.allowed for e in run.gate.audit_log), "the burst never reached the gate")
        self.assertEqual(run.gate.mutating_headroom(FINDING, "leg"), (3, 0, 3))

    def test_a_smuggling_hit_the_ceiling_cannot_repeat_stays_a_candidate(self):
        from types import SimpleNamespace
        from harness.validators.send_failures import SendFailures
        leg = HttpRequestSmugglingValidator(raw_wire=True)
        run = bind_run(self, leg, ["127.0.0.1"], gate_config={
            "active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {leg.name: 5}})
        why = asyncio.run(leg._held_against_control("http://127.0.0.1/", 200, 0, SimpleNamespace(nonce_seen=False),
                                                    SendFailures(case_ref=FINDING)))
        self.assertIn("it was not repeated", why)
        self.assertEqual(list(run.gate.audit_log), [])

    def test_with_exactly_its_need_no_write_is_refused(self):
        for name, case in CASES.items():
            with self.subTest(name):
                self.run_check(name, ceiling=case[-1])
                self.assertLessEqual(len(self.writes), case[-1])
                refused = [e.reason for e in self.run.gate.audit_log if not e.allowed]
                self.assertEqual(refused, [])

    def test_the_inputs_a_ceiling_does_not_pay_for_are_named(self):
        for name, body, ceiling, writes in (
                ("open_redirect", {"next": "/a", "redirect": "/b", "return_url": "/c"}, 11, 8),
                ("ssrf", {"url": "http://127.0.0.1/a", "image_url": "http://127.0.0.1/b", "callback": "http://127.0.0.1/c"}, 8, 6)):
            case = CASES[name]
            with self.subTest(name), patch.dict(CASES, {name: (*case[:2], (case[2][0], json.dumps(body), JSON), *case[3:])}):
                result = self.run_check(name, ceiling)
                self.assertEqual(len(self.writes), writes, result.summary)
                self.assertEqual(result.control_outcome or "partial_coverage", "partial_coverage")
                self.assertNotEqual(result.status, "confirmed")

    def test_the_needs_of_the_sign_in_checks_are_listed(self):
        listed = {name.partition("(")[2].rstrip(")"): case[-1] for name, case in CASES.items() if name.startswith("auth_")}
        self.assertEqual(listed, {k: v for k, v in WRITES_NEEDED.items() if k != "url_exposure"})

    def test_two_findings_have_two_accounts(self):
        """The sign-in check works with a copy of itself: findings side by side do not share one."""
        leg = AuthSequenceValidator(allowed_hosts=["127.0.0.1"])
        run = bind_run(self, leg, handler=lambda request: httpx.Response(401, text="no"), gate_config={
            "active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {"auth_sequence": 4}})
        exchange = HttpExchange(url="http://127.0.0.1/login", method="POST", request_body=LOGIN[1], request_headers=JSON)

        async def both():
            await asyncio.gather(*(leg.validate(Finding(
                vulnerability_class="username_enumeration", confidence=0.5, severity="low", summary="s", evidence="e",
                suggested_test="t", basis="derived", finding_id=name), exchange) for name in ("one", "two")))
        asyncio.run(both())
        self.assertEqual([run.gate.mutating_headroom(n, "auth_sequence")[1] for n in ("one", "two")], [2, 2])
        self.assertEqual(leg.case_ref, "")


class GraphTests(unittest.TestCase):
    def test_a_lead_without_an_id_counts_under_its_case(self):
        from harness.orchestrator_chain_support import _ConfirmationCache
        leg, sent = ResetTokenValidator(allowed_hosts=["127.0.0.1"]), []
        run = bind_run(self, leg, handler=lambda request: sent.append(request) or httpx.Response(200, text="sent"), gate_config={
            "active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {"reset_token": 5}})
        lead = Finding(vulnerability_class="reset_token", confidence=0.5, severity="high", summary="s", evidence="e",
                       suggested_test="t", basis="derived")
        exchange = HttpExchange(url="http://127.0.0.1/reset", method="POST", request_body="{}", request_headers=JSON)
        asyncio.run(_ConfirmationCache(run, lambda *a: "case-7").validate(leg, lead, exchange))
        self.assertEqual(run.gate.mutating_headroom("case-7", "reset_token")[:2], (0, 5))
        self.assertEqual(len(sent), 5)
        # A second dispatch of the same case, on a cache that has seen nothing: no new budget.
        again = asyncio.run(_ConfirmationCache(run, lambda *a: "case-7").validate(leg, lead, exchange))
        self.assertEqual((again.status, again.guardrail["code"]), ("skipped", "ceiling_reached"))
        self.assertEqual(run.gate.mutating_headroom("case-7", "reset_token")[:2], (0, 5))
        self.assertEqual(len(sent), 5)
        self.assertEqual(lead.finding_id, "")


# -- several checks on one finding -----------------------------------------------------------

class SharedFindingTests(unittest.TestCase):
    """A check's writes count against its own ceiling; all checks together stop at 20 for a finding."""

    def gate(self, **ceilings):
        return SafetyGate(SafetyGateConfig(active_enabled=True, allow_mutating_replay=True, max_burst_size=20,
                                           allowed_hosts=frozenset({"127.0.0.1"}), mutating_ceiling_by_check=ceilings))

    @staticmethod
    def ask(gate, check, undo=False, finding="f"):
        return gate.authorize(validator_name=check, method="POST", url="http://127.0.0.1/a", finding_id=finding, undo=undo)

    def test_each_check_has_its_own_ceiling(self):
        gate = self.gate(a=2)
        self.assertEqual([self.ask(gate, "a").allowed for _ in range(3)], [True, True, False])
        self.assertTrue(self.ask(gate, "b").allowed, "a check with a ceiling of 1 after another one wrote")
        refused = self.ask(gate, "b")
        self.assertEqual((refused.guardrail_code, refused.setting),
                         ("ceiling_reached", "validators.max_mutating_requests_per_finding"))
        self.assertEqual((gate.mutating_headroom("f", "a"), gate.mutating_headroom("f", "b")), ((0, 2, 2), (0, 1, 1)))
        self.assertEqual(gate.finding_writes("f"), 3)

    def test_together_they_stop_at_the_hard_limit(self):
        gate = self.gate(a=12, b=12)
        self.assertTrue(all(self.ask(gate, "a").allowed for _ in range(12)))
        self.assertEqual(gate.mutating_headroom("f", "b"), (8, 0, 12))
        self.assertEqual([self.ask(gate, "b").allowed for _ in range(9)], [True] * 8 + [False])
        refused = self.ask(gate, "b")
        self.assertEqual((refused.guardrail_code, refused.setting), ("finding_limit", ""))
        self.assertIn("20 writes for this finding, by all checks together", refused.reason)
        self.assertEqual(self.ask(gate, "a").guardrail_code, "finding_limit", "both are spent: no entry would help")
        burst = gate.authorize_burst(validator_name="b", method="POST", url="http://127.0.0.1/a",
                                     requested_burst_size=3, finding_id="f")
        self.assertEqual((burst.allowed, burst.guardrail_code), (False, "finding_limit"))
        self.assertTrue(self.ask(gate, "b", finding="other").allowed)
        undone = [self.ask(gate, "b", undo=True).allowed for _ in range(21)]
        self.assertEqual(undone, [True] * 20 + [False], "an undo goes out at the limit, once for each write")

    def test_a_reset_and_a_give_back_reach_both_counts(self):
        gate = self.gate(a=2)
        self.ask(gate, "a"), self.ask(gate, "b")
        gate.give_back("f", "a")
        self.assertEqual((gate.mutating_headroom("f", "a")[1], gate.finding_writes("f")), (0, 1))
        gate.reset_finding_budget("f")
        self.assertEqual((gate.mutating_headroom("f", "b")[1], gate.finding_writes("f")), (0, 0))

    def test_threads_never_pass_the_limit_together(self):
        from concurrent.futures import ThreadPoolExecutor
        gate = self.gate(a=20, b=20)
        with ThreadPoolExecutor(8) as pool:
            allowed = list(pool.map(lambda i: self.ask(gate, "ab"[i % 2]).allowed, range(200)))
        self.assertEqual((sum(allowed), gate.finding_writes("f")), (20, 20))

    def two(self, together: bool):
        """toctou and the race check on one finding: (their results, the writes the target received)."""
        legs, writes = [ToctouValidator(allowed_hosts=["127.0.0.1"]), RaceConditionValidator()], []

        def handler(request):
            if request.method not in READS:
                writes.append(request)
            return httpx.Response(200, json={"id": 1, "name": "a", "role": "user"})
        run = bind_run(self, legs[0], handler=handler, gate_config={
            "active_enabled": True, "allow_mutating_replay": True, "max_burst_size": 20})
        legs[1].run_context = run
        finding = Finding(vulnerability_class="toctou", confidence=0.5, severity="high", summary="s", evidence="e",
                          suggested_test="t", basis="derived", finding_id=FINDING)
        exchange = HttpExchange(url="http://127.0.0.1/users/1", method="PUT", request_body='{"name": "a"}',
                                request_headers=JSON, response_status=200, response_body="{}")

        async def go():
            if together:
                return await asyncio.gather(*(leg.validate(finding, exchange) for leg in legs))
            return [await leg.validate(finding, exchange) for leg in legs]
        return asyncio.run(go()), writes, run

    def test_the_second_check_says_what_held_it(self):
        (first, second), writes, run = self.two(together=False)
        self.assertEqual((first.status, len(writes)), ("not_confirmed", 12), first.summary)
        self.assertEqual((second.status, second.guardrail["code"], second.guardrail["setting"]), ("skipped", "finding_limit", ""))
        self.assertIn("20 writes for this finding, by all checks together", second.summary)
        self.assertNotIn("mutating_ceiling_by_check", second.summary)

    def test_two_checks_at_once_never_pass_the_limit_together(self):
        results, writes, run = self.two(together=True)
        self.assertLessEqual(len(writes), 20)
        self.assertEqual(run.gate.finding_writes(FINDING), len(writes))
        self.assertFalse([r.status for r in results if r.status == "confirmed"])

    def test_the_check_named_like_the_class_goes_first(self):
        from harness.validators.registry import ValidatorRegistry
        registry = ValidatorRegistry({"validators": {"active_enabled": True}})
        exchange = HttpExchange(url="http://127.0.0.1/users/1", method="PUT", request_body='{"name": "a"}',
                                request_headers=JSON, response_status=200, response_body="{}")
        for label, first in (("toctou", "toctou"), ("TOCTOU", "toctou"), ("race condition", "race_condition_validator")):
            finding = Finding(vulnerability_class=label, confidence=0.5, severity="high", summary="s", evidence="e",
                              suggested_test="t", basis="derived")
            self.assertEqual(registry.for_finding(finding, exchange)[0].name, first)


# -- the undo ------------------------------------------------------------------------------

class UndoTests(unittest.TestCase):
    def gate(self, ceiling=1, **kw):
        return SafetyGate(SafetyGateConfig(**{
            "active_enabled": True, "allow_mutating_replay": True, "allowed_hosts": frozenset({"127.0.0.1"}),
            "mutating_ceiling_by_check": {"leg": ceiling}, **kw}))

    @staticmethod
    def ask(gate, undo=False, finding="f", body=None):
        return gate.authorize(validator_name="leg", method="PUT", url="http://127.0.0.1/a", finding_id=finding,
                              undo=undo, body=body).allowed

    def test_an_undo_goes_out_at_the_ceiling_once_for_each_write(self):
        gate = self.gate(2)
        self.assertEqual([self.ask(gate) for _ in range(3)], [True, True, False])
        self.assertEqual([self.ask(gate, undo=True) for _ in range(3)], [True, True, False])
        self.assertFalse(self.ask(gate))

    def test_without_a_write_there_is_nothing_to_undo(self):
        gate = self.gate(1)
        self.assertTrue(self.ask(gate))
        self.assertFalse(self.ask(self.gate(0), undo=True))
        self.assertTrue(self.ask(gate, undo=True, finding="other"), "below the ceiling it counts as any write")
        self.assertFalse(self.ask(gate, finding="other"))

    def test_an_undo_needs_every_other_permission(self):
        for off in ({"active_enabled": False}, {"allow_mutating_replay": False}, {"allowed_hosts": frozenset({"example.com"})}):
            self.assertFalse(self.ask(self.gate(5, **off), undo=True), off)
        self.assertFalse(self.ask(self.gate(5), undo=True, body="x; DROP TABLE users"))

    def test_the_client_sends_it_through_a_run(self):
        seen = []

        class Leg:
            allowed_hosts, run_context = ["127.0.0.1"], None
        run = bind_run(self, Leg(), handler=lambda request: seen.append(request.method) or httpx.Response(200, text="ok"),
                       gate_config={"active_enabled": True, "allow_mutating_replay": True,
                                    "mutating_ceiling_by_check": {"leg": 1}})

        async def go():
            async with GatedAsyncClient(run.gate, "leg", run_context=run, case_ref="f") as client:
                await client.request("PUT", "http://127.0.0.1/a", content="new")
                with self.assertRaises(SafetyGateBlocked):
                    await client.request("PUT", "http://127.0.0.1/a", content="again")
                await client.request("PUT", "http://127.0.0.1/a", content="old", restore_ref="undo")
                with self.assertRaises(SafetyGateBlocked):
                    await client.request("PUT", "http://127.0.0.1/a", content="old", restore_ref="undo")
        asyncio.run(go())
        self.assertEqual(seen, ["PUT", "PUT"])


if __name__ == "__main__":
    unittest.main()
