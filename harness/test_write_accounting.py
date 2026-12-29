"""A write that belongs to a finding counts against that finding's write ceiling.

- Source: every client a check opens names the finding its sends belong to.
- Each check that writes: the gate's count equals the writes the target received; with the shipped
  ceiling a check that needs more says so before its first request and sends nothing.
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
from harness.safety_gate import GatedAsyncClient, SafetyGate, SafetyGateBlocked, SafetyGateConfig
from harness.test_call_proof import Listener
from harness.testing_fixtures.fake_run import bind_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.api_security_validator import ApiSecurityValidator
from harness.validators.auth_sequence_validator import WRITES_NEEDED, AuthSequenceValidator
from harness.validators.client_trust_validator import ClientTrustValidator
from harness.validators.deserialization_oob_validator import DeserializationOobValidator
from harness.validators.file_upload_validator import FileUploadValidator
from harness.validators.jndi_injection_validator import JndiInjectionValidator
from harness.validators.open_redirect_validator import OpenRedirectValidator
from harness.validators.reset_token_validator import ResetTokenValidator
from harness.validators.sequence_validator import SequenceValidator
from harness.validators.ssrf_validator import SsrfValidator
from harness.validators.stored_xss_validator import StoredXssValidator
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


class SourceTests(unittest.TestCase):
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
    "stored_xss": (StoredXssValidator, "stored_xss", ("/comments", '{"text": "a nice day"}', JSON), "POST", 1),
}


class CheckTests(unittest.TestCase):
    def run_check(self, name, ceiling=None, answer=None):
        build, label, (path, body, headers), method, _need = CASES[name]
        leg = build(allowed_hosts=["127.0.0.1"])
        self.writes, self.sent = [], []

        def handler(request):
            self.sent.append(request)
            if request.method not in READS:
                self.writes.append(request)
            if answer is not None:
                return answer(request)
            return httpx.Response(200, json={"id": 1, "name": "a", "text": "a nice day", "role": "user", "price": 20.5})
        gate = {"active_enabled": True, "allow_mutating_replay": True}
        if ceiling is not None:
            gate["mutating_ceiling_by_check"] = {leg.name if hasattr(leg, "name") else leg.get_name(): ceiling}
        self.run = bind_run(self, leg, handler=handler, gate_config=gate)
        finding = Finding(vulnerability_class=label, confidence=0.5, severity="high", summary="s", evidence="e",
                          suggested_test="t", basis="derived", finding_id=FINDING)
        return asyncio.run(leg.validate(finding, HttpExchange(
            url="http://127.0.0.1" + path, method=method, request_body=body, request_headers=headers,
            response_status=200, response_body="{}")))

    def used(self):
        return self.run.gate.mutating_headroom(FINDING, "")[1]

    def test_the_gate_counts_every_write_the_target_received(self):
        for name in CASES:
            with self.subTest(name):
                result = self.run_check(name, ceiling=20)
                self.assertTrue(self.writes, f"the case sends no write: {result.summary}")
                self.assertEqual(self.used(), len(self.writes))

    def test_a_check_that_needs_more_than_the_ceiling_says_so_and_sends_nothing(self):
        for name, case in CASES.items():
            need = case[-1]
            for ceiling in {None, need - 1}:
                if need - 1 < 1 or (ceiling is None and name == "sequence"):   # sequence ships with 2
                    continue
                with self.subTest(name, ceiling=ceiling):
                    result = self.run_check(name, ceiling)
                    if name == "sequence":      # one write, without the restore that needs the second
                        self.assertEqual(len(self.writes), 1)
                        continue
                    self.assertEqual(self.sent, [], result.summary)
                    self.assertNotIn(result.status, ("confirmed", "not_confirmed"), result.summary)
                    self.assertEqual(result.guardrail["required"], need)
                    self.assertIn(result.guardrail["code"], ("ceiling_missing", "ceiling_too_low"))
                    self.assertIn(f"mutating_ceiling_by_check.{name.split()[0]} >= {need}", result.summary)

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
        leg = ResetTokenValidator(allowed_hosts=["127.0.0.1"])
        run = bind_run(self, leg, handler=lambda request: httpx.Response(200, text="sent"), gate_config={
            "active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {"reset_token": 5}})
        lead = Finding(vulnerability_class="reset_token", confidence=0.5, severity="high", summary="s", evidence="e",
                       suggested_test="t", basis="derived")
        asyncio.run(_ConfirmationCache(run, lambda *a: "case-7").validate(leg, lead, HttpExchange(
            url="http://127.0.0.1/reset", method="POST", request_body="{}", request_headers=JSON)))
        self.assertEqual(run.gate.mutating_headroom("case-7", "reset_token")[:2], (0, 5))
        self.assertEqual(lead.finding_id, "")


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
