"""SAML signature acceptance (WSTG-ATHN-12, CWE-347) through the real dispatch
(shape_precondition_findings -> Orchestrator._validate_findings inside an entered
RunContext) against a minimal SP and IdP fixture on 127.0.0.1 owned by this test.

The fixture has no XML-signature library (none is in harness/requirements.lock):
its IdP "signs" an assertion with HMAC-SHA256 over the assertion text without its
ds:Signature element, and its SP verifies that value. The leg never computes or
checks a signature itself, so this stands in for real XML-DSig.

  vulnerable SP (verifies a signature only when one is present): the unsigned
      variant confirms through the session oracle; the altered-content variant is
      refused and reported separately; the broken control is refused; the original
      logs in. Every post carries the captured subject and no cookie (no probe cookie).
  never-verifying SP: both variants confirm.
  correct SP: no variant confirms, a held negative.
  an SP that logs in any post (the broken control too): inconclusive, never confirmed.
  no captured assertion, active_enabled off, passive-only, mutating replay off or
      no ceiling: nothing is sent and the reason is recorded.
"""
import asyncio
import base64
import hashlib
import hmac
import re
import secrets
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import tempfile
from pathlib import Path

from harness import global_throttle, store
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import _SHAPE_LEG_AGENT, shape_precondition_findings
from harness.test_default_history_caller import _config, _RecordingModel

# The leg persists its proofs through the store: give this module its own database so it
# neither writes into the developer's state.db nor depends on another module's store path.
_STORE_DIR: tempfile.TemporaryDirectory | None = None
_ORIGINAL_DB_PATH = None


def setUpModule():
    global _STORE_DIR, _ORIGINAL_DB_PATH
    _STORE_DIR = tempfile.TemporaryDirectory(prefix="saml_leg_")
    _ORIGINAL_DB_PATH = store._DB_PATH
    store._DB_PATH = Path(_STORE_DIR.name) / "state.db"


def tearDownModule():
    store._DB_PATH = _ORIGINAL_DB_PATH
    if _STORE_DIR is not None:
        _STORE_DIR.cleanup()

_ANN = "ann@example.test"
_KEY = b"fixture-idp-key"
_SIG_RE = re.compile(r"<ds:Signature\b.*?</ds:Signature>", re.S)
_ASSERTION_RE = re.compile(r"<saml:Assertion\b.*?</saml:Assertion>", re.S)
_NAMEID_RE = re.compile(r"<saml:NameID[^>]*>([^<]*)</saml:NameID>")
_CEILING = {"saml_signature": 4}


def _mac(assertion_without_sig: str) -> str:
    return hmac.new(_KEY, assertion_without_sig.encode(), hashlib.sha256).hexdigest()


def idp_response(acs: str, subject: str = _ANN, *, signed: bool = True) -> str:
    """The fixture IdP's base64 SAMLResponse for `subject`."""
    body = (f'<saml:Issuer>https://idp.fixture.test</saml:Issuer>'
            f'<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:'
            f'emailAddress">{subject}</saml:NameID></saml:Subject>'
            f'<saml:AuthnStatement AuthnInstant="2026-11-29T10:00:00Z" SessionIndex="_s-91"/>')
    unsigned = (f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a-1" '
                f'Version="2.0" IssueInstant="2026-11-29T10:00:00Z">{body}</saml:Assertion>')
    if signed:
        sig = ('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignatureValue>'
               f'{_mac(unsigned)}</ds:SignatureValue></ds:Signature>')
        assertion = unsigned.replace("<saml:Subject>", sig + "<saml:Subject>", 1)
    else:
        assertion = unsigned
    xml = ('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
           'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r-1" Version="2.0" '
           f'IssueInstant="2026-11-29T10:00:00Z" Destination="{acs}">'
           f'<saml:Issuer>https://idp.fixture.test</saml:Issuer>{assertion}</samlp:Response>')
    return base64.b64encode(xml.encode()).decode()


class _SP:
    """A minimal SP. POST /saml/acs answers 302 -> /dashboard with a cookie whatever
    happens (a status alone says nothing); only an accepted assertion makes the
    cookie's session authenticated. GET /dashboard shows the account or redirects
    to /login. `mode`: "correct", "verify_if_present", "never_verify", "open"."""

    def __init__(self, mode):
        self.mode, self.sessions, self.received = mode, {}, []
        sp = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode()
                xml = base64.b64decode(parse_qs(body).get("SAMLResponse", [""])[0]).decode()
                sp.received.append({"method": "POST", "path": urlsplit(self.path).path,
                                    "cookie": self.headers.get("Cookie"),
                                    "subjects": _NAMEID_RE.findall(xml)})
                user = sp.accept(xml)
                sid = secrets.token_hex(8)
                sp.sessions[sid] = user
                self.send_response(302)
                self.send_header("Location", "/dashboard")
                self.send_header("Set-Cookie", f"sp_session={sid}; Path=/; HttpOnly")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                path = urlsplit(self.path).path
                sp.received.append({"method": "GET", "path": path,
                                    "cookie": self.headers.get("Cookie")})
                sid = (self.headers.get("Cookie") or "").partition("sp_session=")[2].split(";")[0]
                user = sp.sessions.get(sid)
                if path == "/dashboard" and user:
                    raw = (f"<html><body>Welcome {user} <a href='/logout'>Log out</a>"
                           f"<p>Your private dashboard.</p></body></html>").encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def accept(self, xml):
        if self.mode == "open":
            return _ANN
        assertion = _ASSERTION_RE.search(xml)
        if not assertion:
            return None
        names = _NAMEID_RE.findall(assertion.group(0))
        if len(names) != 1:
            return None
        sig = re.search(r"<ds:SignatureValue>([0-9a-f]+)</ds:SignatureValue>", assertion.group(0))
        if self.mode == "never_verify" or (self.mode == "verify_if_present" and not sig):
            return names[0]
        if not sig:
            return None
        expected = _mac(_SIG_RE.sub("", assertion.group(0)))
        return names[0] if hmac.compare_digest(expected, sig.group(1)) else None

    def posts(self):
        return [r for r in self.received if r["method"] == "POST"]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _acs_exchange(origin, saml=None, *, relay="/dashboard"):
    acs = origin + "/saml/acs"
    fields = {"SAMLResponse": saml if saml is not None else idp_response(acs), "RelayState": relay}
    return HttpExchange(url=acs, method="POST",
                        request_headers={"Content-Type": "application/x-www-form-urlencoded"},
                        request_body=urlencode(fields), response_status=302,
                        response_headers={"Location": "/dashboard"}, response_body="")


class _Base(unittest.TestCase):
    def sp(self, mode):
        sp = _SP(mode)
        self.addCleanup(sp.close)
        return sp

    def orch(self, *, active=True, mutating=True, profile=None):
        cfg = _config()
        cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
        cfg["validators"].update(active_enabled=active, allow_mutating_replay=mutating)
        if profile:
            from harness.config_schema import resolve_operating_profile
            cfg = resolve_operating_profile(cfg, profile)
        orch = Orchestrator(cfg)
        model = _RecordingModel()
        orch.ollama = model
        for agent in orch.agent_manager.agents.values():
            agent.ollama = model
        global_throttle.configure(0)
        registry = orch.validator_registry
        registry.validators = {"saml_signature": registry.validators["saml_signature"]}
        return orch

    def dispatch(self, orch, exchange, *, gate=None, findings=None):
        from harness.run_context import RunContext
        findings = findings if findings is not None else [
            f for f in shape_precondition_findings(exchange)
            if f.vulnerability_class == "saml_signature_bypass"]
        gate_config = {"active_enabled": orch.validator_registry.active_enabled,
                       "allow_mutating_replay": True, "mutating_ceiling_by_check": _CEILING}
        gate_config.update(gate or {})

        async def go():
            run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=200,
                                    gate_config=gate_config)
            async with run:
                reports, _ = await orch._validate_findings(
                    exchange, [AgentReport(agent=_SHAPE_LEG_AGENT, model="rule-based",
                                           findings=findings)], run_context=run)
            await run.aclose()
            return reports

        return asyncio.run(go())

    def one(self, reports):
        self.assertEqual(len(reports), 1, reports)
        return reports[0]

    def assertRedacted(self, report, exchange):
        saml = parse_qs(exchange.request_body)["SAMLResponse"][0]
        for text in (report.summary, report.evidence):
            self.assertNotIn(_ANN, text)
            self.assertNotIn(saml[:40], text)
            self.assertNotIn("sp_session=", text)


class VulnerableSpTests(_Base):
    def test_unsigned_variant_confirms_through_the_session_oracle(self):
        sp = self.sp("verify_if_present")
        exchange = _acs_exchange(sp.origin)
        report = self.one(self.dispatch(self.orch(), exchange))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertTrue(report.confirmed)
        self.assertEqual(report.finding_class, "saml_signature_bypass")
        self.assertIn("signature_removed", report.summary)
        self.assertNotIn("content_altered", report.summary)
        self.assertIn("CWE-347", report.summary + report.evidence)
        ev = report.evidence
        self.assertIn("Original assertion: logged in", ev)              # positive control
        self.assertIn("Broken control (assertion removed): refused", ev)  # negative control
        self.assertIn("signature_removed: ACCEPTED", ev)
        self.assertIn("content_altered: refused", ev)                   # reported separately
        self.assertRedacted(report, exchange)
        posts = sp.posts()
        self.assertEqual(len(posts), 4)                    # original, broken, two variants
        # No post rides an earlier session: no post carries any cookie (the run's
        # anonymous sends keep none between calls; no probe cookie is needed).
        self.assertEqual([p["cookie"] for p in posts], [None] * 4)
        # The anonymous control read carries no cookie; every other read carries
        # exactly the one session its own post was issued.
        reads = [r["cookie"] for r in sp.received if r["method"] == "GET"]
        self.assertIn(None, reads)
        self.assertTrue(all(c is None or (c.startswith("sp_session=") and ";" not in c)
                            for c in reads), reads)
        # Never another identity: every post names the captured subject or none (broken).
        self.assertEqual([p["subjects"] for p in posts], [[_ANN], [], [_ANN], [_ANN]])

    def test_never_verifying_sp_confirms_both_variants(self):
        sp = self.sp("never_verify")
        report = self.one(self.dispatch(self.orch(), _acs_exchange(sp.origin)))
        self.assertEqual(report.status, "confirmed", report.summary)
        self.assertIn("signature_removed, content_altered", report.summary)


class CorrectSpTests(_Base):
    def test_no_variant_confirms_and_the_negative_is_held(self):
        sp = self.sp("correct")
        exchange = _acs_exchange(sp.origin)
        report = self.one(self.dispatch(self.orch(), exchange))
        self.assertEqual(report.status, "not_confirmed", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(report.control_outcome, "control_held")
        ev = report.evidence
        self.assertIn("Original assertion: logged in", ev)
        self.assertNotIn("ACCEPTED", ev)
        # A 302 with a cookie answered every variant post: the status said nothing.
        for name in ("signature_removed", "content_altered"):
            self.assertIn(f"{name}: refused (post answered HTTP 302 with a session cookie", ev)
        self.assertRedacted(report, exchange)

    def test_sp_that_logs_in_any_post_is_inconclusive_not_confirmed(self):
        sp = self.sp("open")
        report = self.one(self.dispatch(self.orch(), _acs_exchange(sp.origin)))
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertFalse(report.confirmed)
        self.assertEqual(report.control_outcome, "control_failed")
        self.assertEqual(len(sp.posts()), 2)     # original + broken; no variant sent

    def test_expired_original_is_a_failed_positive_control(self):
        # The capture names another key's signature: the correct SP refuses the
        # original itself, so nothing can be judged.
        sp = self.sp("correct")
        acs = sp.origin + "/saml/acs"
        saml = base64.b64decode(idp_response(acs)).decode()
        saml = re.sub(r"<ds:SignatureValue>[0-9a-f]+", "<ds:SignatureValue>" + "0" * 64, saml)
        exchange = _acs_exchange(sp.origin, base64.b64encode(saml.encode()).decode())
        report = self.one(self.dispatch(self.orch(), exchange))
        self.assertEqual(report.status, "inconclusive", report.summary)
        self.assertIn("positive control failed", report.summary)
        self.assertEqual(len(sp.posts()), 1)


class NothingSentTests(_Base):
    def _finding(self):
        return [Finding(vulnerability_class="saml_signature_bypass", confidence=0.4,
                        severity="high", summary="SAML", evidence="", suggested_test="",
                        basis="derived")]

    def test_no_captured_assertion_sends_nothing(self):
        sp = self.sp("verify_if_present")
        plain = HttpExchange(url=sp.origin + "/saml/acs", method="POST",
                             request_headers={"Content-Type": "application/x-www-form-urlencoded"},
                             request_body="username=ann&password=x", response_status=200,
                             response_headers={}, response_body="")
        self.assertFalse([f for f in shape_precondition_findings(plain)
                          if f.vulnerability_class == "saml_signature_bypass"])
        self.assertEqual(self.dispatch(self.orch(), plain, findings=self._finding()), [])
        from harness.validators.saml_signature_validator import saml_readiness
        self.assertEqual(saml_readiness(plain, None)[1], "not_a_saml_acs_post")
        self.assertEqual(sp.received, [])

    def test_unsigned_capture_is_unavailable_not_negative(self):
        sp = self.sp("verify_if_present")
        exchange = _acs_exchange(sp.origin, idp_response(sp.origin + "/saml/acs", signed=False))
        report = self.one(self.dispatch(self.orch(), exchange))
        self.assertEqual(report.status, "skipped", report.summary)
        self.assertIn("unsigned_capture", report.summary)
        self.assertEqual(sp.received, [])

    def test_active_enabled_off_sends_nothing(self):
        sp = self.sp("verify_if_present")
        exchange = _acs_exchange(sp.origin)
        orch = self.orch(active=False, mutating=False)
        self.assertEqual(self.dispatch(orch, exchange), [])
        self.assertEqual(sp.received, [])
        cap = self._capability(orch, exchange)
        self.assertEqual((cap["status"], cap["reason_code"]), ("disabled", "active_disabled"))

    def test_passive_only_profile_forces_it_off(self):
        sp = self.sp("verify_if_present")
        exchange = _acs_exchange(sp.origin)
        orch = self.orch(profile="passive-only")
        self.assertFalse(orch.validator_registry.active_enabled)
        self.assertEqual(self.dispatch(orch, exchange), [])
        self.assertEqual(sp.received, [])
        self.assertEqual(self._capability(orch, exchange)["reason_code"], "active_disabled")

    def test_mutating_replay_off_or_no_ceiling_sends_nothing(self):
        sp = self.sp("verify_if_present")
        exchange = _acs_exchange(sp.origin)
        for gate, code in (({"allow_mutating_replay": False}, "mutating_policy_denied"),
                           ({"mutating_ceiling_by_check": {}}, "mutating_ceiling_missing")):
            with self.subTest(code=code):
                report = self.one(self.dispatch(self.orch(), exchange, gate=gate))
                self.assertEqual(report.status, "skipped", report.summary)
                self.assertIn(code, report.summary)
        self.assertEqual(sp.received, [])

    def _capability(self, orch, exchange, gate=None):
        from harness.coverage_model import CHECKS_BY_ID
        from harness.run_context import RunContext
        run = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=dict(
            {"active_enabled": orch.validator_registry.active_enabled,
             "allow_mutating_replay": True, "mutating_ceiling_by_check": _CEILING}, **(gate or {})))
        return orch.validator_registry.capability_for_check(
            CHECKS_BY_ID["WSTG-ATHN-12"], exchange, run_context=run)


class ReadinessAndDiscoveryTests(_Base):
    def test_capability_is_ready_only_with_its_gates(self):
        exchange = _acs_exchange("http://127.0.0.1:9")
        orch = self.orch()
        cap = NothingSentTests._capability(self, orch, exchange)
        self.assertEqual((cap["status"], cap["mechanism_id"]), ("ready", "saml.signature_acceptance"))
        self.assertEqual(cap["finding_class"], "saml_signature_bypass")
        cap = NothingSentTests._capability(self, orch, exchange, {"allow_mutating_replay": False})
        self.assertEqual(cap["status"], "policy_denied")

    def test_catalog_row_applies_to_the_acs_post_only(self):
        from harness.coverage_model import CHECKS_BY_ID
        row = CHECKS_BY_ID["WSTG-ATHN-12"]
        self.assertEqual(row.confirmation, "saml_signature")
        self.assertIn("CWE-347", [r.ref for r in row.external_refs])
        self.assertIn("WSTG-ATHN-04", [r.ref for r in row.external_refs])
        acs_body = _acs_exchange("http://127.0.0.1:9").request_body
        ok, why = row.applies({"path": "/saml/acs", "methods": ("POST",),
                               "template": {"method": "POST", "query": "", "body": acs_body}})
        self.assertTrue(ok, why)
        sso = {"path": "/idp/sso", "methods": ("GET",),
               "template": {"method": "GET", "body": "",
                            "query": urlencode({"SAMLRequest": base64.b64encode(
                                b"<samlp:AuthnRequest/>").decode()})}}
        ok, why = row.applies(sso)
        self.assertFalse(ok)
        self.assertIn("sso redirect", why)
        ok, _ = row.applies({"path": "/login", "methods": ("POST",),
                             "template": {"method": "POST", "body": "username=a&password=b"}})
        self.assertFalse(ok)

    def test_metadata_document_names_its_endpoints(self):
        from harness.saml_surface import metadata_endpoints, saml_shape
        md = ('<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
              'entityID="sp"><md:SPSSODescriptor><md:AssertionConsumerService '
              'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="/saml/acs" '
              'index="0"/></md:SPSSODescriptor></md:EntityDescriptor>')
        ex = HttpExchange(url="http://127.0.0.1:9/saml/metadata", method="GET",
                          request_headers={}, request_body="", response_status=200,
                          response_headers={"Content-Type": "application/samlmetadata+xml"},
                          response_body=md)
        self.assertEqual(saml_shape(ex), "metadata")
        self.assertEqual(metadata_endpoints(ex), [{
            "role": "acs", "url": "http://127.0.0.1:9/saml/acs",
            "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", "same_origin": True}])
        # Negative control: a DOCTYPE-bearing document is refused before parsing.
        bad = ex.model_copy(update={"response_body": "<!DOCTYPE x [<!ENTITY e 'x'>]>" + md})
        self.assertEqual(metadata_endpoints(bad), [])

    def test_variants_keep_the_subject(self):
        from harness.saml_surface import assertion_facts, decode_saml_message
        from harness.validators.saml_signature_validator import build_variants
        xml = decode_saml_message(idp_response("http://127.0.0.1:9/saml/acs"))
        variants, field = build_variants(xml)
        self.assertEqual(set(variants), {"broken_control", "signature_removed", "content_altered"})
        self.assertEqual(field, "AuthnStatement SessionIndex")
        for name in ("signature_removed", "content_altered"):
            self.assertEqual(assertion_facts(variants[name])["name_id"], _ANN)
        self.assertNotIn("Signature", variants["signature_removed"])
        self.assertIn("SignatureValue", variants["content_altered"])
        self.assertIsNone(assertion_facts(variants["broken_control"]))


if __name__ == "__main__":
    unittest.main()
