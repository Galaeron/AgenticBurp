"""Browser, WebSocket and token-expiry proofs that accounting can count,
and path-only finding URLs resolved where a run collects its findings.

Caller-level: each validator confirms through Orchestrator._validate_findings inside an
entered RunContext (the real dispatch, case scope, ledger and blob store), and the
persisted proofs go through confirmed_issue_accounting with the stored artifact
resolver. Every positive has a negative control or a defect injection beside it.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
import socketserver
import threading
import unittest
from urllib.parse import unquote

from harness import store
from harness.assessment_health import confirmed_issue_accounting, is_observation_proof
from harness.browser_driver import ExecutionObservation
from harness.engagement import EngagementState, SurfaceEndpoint
from harness.models import AgentReport
from harness.orchestrator_chain_finish import collect_result_findings
from harness.run_context import _CREDENTIAL_HEADERS, RunContext, ScopePolicy, TypedRequest
from harness.test_confirmation_soundness_rve import _finding, _verdicts
from harness.test_default_history_caller import _exchange
from harness.test_proof_artifacts import _ProofCallerBase
from harness.validators.auth_sequence_validator import AuthSequenceValidator
from harness.validators.base import ValidationResult, Validator
from harness.validators.browser_xss_validator import BrowserXssValidator
from harness.validators.dom_xss_validator import DomXssValidator
from harness.validators.websocket_validator import WebsocketValidator
from harness.testing_fixtures.fake_run import bind_run

_PRODUCT = re.compile(r"alert\((\d+)\*(\d+)\)")


class _FakeBrowser:
    """A page that runs whatever script its URL carries (`executes`), or shows a
    dialog that is not the computed product (`dialog_only`). `control_runs` makes
    the benign-value load show the product too (a page that shows it anyway)."""

    def __init__(self, *, executes=True, dialog_only=False, control_runs=False):
        self.executes, self.dialog_only, self.control_runs = executes, dialog_only, control_runs
        self.visits, self.product = [], ""

    async def visit(self, url, *, wait_ms=0, headers=None, **_policy):
        self.visits.append(url)
        obs = ExecutionObservation(url=url, final_url=url, navigation_status=200, requests_sent=1)
        match = _PRODUCT.search(unquote(unquote(url)).replace("+", " "))
        if match:
            self.product = str(int(match.group(1)) * int(match.group(2)))
            if self.dialog_only:
                obs.dialogs = ["alert:1"]
            elif self.executes:
                obs.console = [self.product]
        elif self.control_runs and "benign" in url and self.product:
            obs.console = [self.product]
        return obs


class _StructuredBase(_ProofCallerBase, unittest.TestCase):
    def _proofs_of(self, run_id):
        return [p for p in store.proofs_for_run(run_id) if p["verdict"] == "confirmed"]

    def _account(self, run_id, rows):
        return confirmed_issue_accounting(rows, run_id, store.proofs_for_case,
                                          run_proofs=store.proofs_for_run(run_id),
                                          artifact_resolver=store.stored_proof_artifacts_resolve)

    def _finding_row(self, proof, url, cls):
        return {"confirmed": True, "case_id": proof["case"]["case_id"], "proof_id": proof["proof_id"],
                "url": url, "vulnerability_class": cls}


class BrowserXssProofTests(_StructuredBase):
    URL = "http://127.0.0.1:9/search?q=shoes"

    def _run(self, browser, cls="xss", validator_cls=BrowserXssValidator, key="browser_xss",
             controls=True):
        validator = validator_cls(allowed_hosts=list(self.HOSTS), driver=browser, wait_ms=0, max_visits=3,
                                  proof_controls=controls)
        return self._confirm(key, validator, _finding(cls), _exchange(self.URL))

    def test_controls_off_sends_no_extra_load_and_stays_a_candidate(self):
        # validators.structured_proof_controls off (the shipped default): the same
        # confirmation, its verdict and summary unchanged, no extra load.
        on_browser, off_browser = _FakeBrowser(), _FakeBrowser()
        _r, on_reports, _p = self._run(on_browser)
        run_id, reports, proofs = self._run(off_browser, controls=False)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self.assertEqual(reports[0].summary.split(" at ")[0], on_reports[0].summary.split(" at ")[0])
        self.assertEqual(len(off_browser.visits), len(on_browser.visits) - 2)
        self.assertFalse(any("benign" in v or v == self.URL for v in off_browser.visits))
        proof = self._stored_proof(proofs)
        self.assertIn("structured_proof_controls", proof["limitation"])
        self.assertTrue(proof["attack_artifact_id"])
        self._assert_candidate(run_id, proof, self.URL, "xss")

    def test_controls_off_never_withdraws_a_confirmation(self):
        # The page would fail the benign-value control, but no control is sent.
        run_id, reports, proofs = self._run(_FakeBrowser(control_runs=True), controls=False)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self._assert_candidate(run_id, self._stored_proof(proofs), self.URL, "xss")

    def test_the_shipped_config_keeps_controls_off(self):
        from pathlib import Path

        import yaml

        from harness.config_model import section_of
        from harness.validators.registry import ValidatorRegistry
        shipped = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        self.assertIs(shipped["validators"]["structured_proof_controls"], False)
        self.assertFalse(section_of(None, "validators").structured_proof_controls)
        cfg = dict(shipped, validators=dict(shipped["validators"], structured_proof_controls=True))
        registry = ValidatorRegistry(cfg)
        self.assertTrue(registry.validators["browser_xss"].proof_controls)
        self.assertTrue(registry.validators["dom_xss"].proof_controls)
        self.assertTrue(registry.validators["websocket"].proof_controls)
        self.assertFalse(ValidatorRegistry(shipped).validators["browser_xss"].proof_controls)

    def test_confirmed_execution_with_its_three_loads_is_a_counted_vulnerability(self):
        browser = _FakeBrowser()
        run_id, reports, proofs = self._run(browser)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        proof = self._stored_proof(proofs)
        self._assert_counted(run_id, proof, self.URL, "xss")
        # attack, then the captured URL as captured, then the benign-value control.
        self.assertEqual(browser.visits[-2], self.URL)
        self.assertIn("benign", browser.visits[-1])
        self.assertNotIn("alert", unquote(browser.visits[-1]))

    def test_no_observed_execution_is_not_a_vulnerability(self):
        # Negative control: the page shows a dialog, never the computed product.
        browser = _FakeBrowser(dialog_only=True)
        run_id, reports, _proofs = self._run(browser)
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertEqual(self._proofs_of(run_id), [])
        # No extra loads for a run that confirmed nothing.
        self.assertFalse(any("benign" in v for v in browser.visits))

    def test_control_that_shows_the_product_withdraws_the_confirmation(self):
        run_id, reports, _proofs = self._run(_FakeBrowser(control_runs=True))
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertEqual(self._proofs_of(run_id), [])

    def test_confirmation_outside_a_case_names_no_artifact(self):
        # Defect injection: the same execution, validated in a run with no case,
        # names nothing (no invented ids) and its proof would stay legacy.
        validator = BrowserXssValidator(allowed_hosts=list(self.HOSTS), driver=_FakeBrowser(),
                                        wait_ms=0, max_visits=3, proof_controls=True)
        bind_run(self, validator)       # a run, but no case is entered
        result = asyncio.run(validator.validate(_finding("xss"), _exchange(self.URL)))
        self.assertEqual(result.status, "confirmed")
        self.assertEqual((result.baseline_artifact_id, result.attack_artifact_id,
                          result.control_artifact_ids), ("", "", ()))

    def test_dom_xss_confirmation_is_a_counted_vulnerability(self):
        url = "http://127.0.0.1:9/#/search?q=shoes"
        validator = DomXssValidator(allowed_hosts=list(self.HOSTS), driver=_FakeBrowser(), wait_ms=0,
                                    max_visits=3, proof_controls=True)
        run_id, reports, proofs = self._confirm("dom_xss", validator, _finding("dom_xss"), _exchange(url))
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self._assert_counted(run_id, self._stored_proof(proofs), url, "dom_xss")


class _WsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(4096).decode("latin1", "replace")
        self.server.received.append(data)
        good_version = "Sec-WebSocket-Version: 13" in data
        upgrade = good_version or self.server.upgrade_anything
        if "attacker-controlled" in data and not self.server.ignore_origin:
            upgrade = False
        self.request.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n" if upgrade
                             else b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")


class WebsocketProofTests(_StructuredBase):
    def _server(self, *, ignore_origin=True, upgrade_anything=False):
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _WsHandler)
        server.received, server.ignore_origin, server.upgrade_anything = [], ignore_origin, upgrade_anything
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, f"http://127.0.0.1:{server.server_address[1]}/socket.io/?EIO=4&transport=websocket"

    def _run(self, url, controls=True):
        validator = WebsocketValidator(allowed_hosts=list(self.HOSTS), timeout=5.0, proof_controls=controls)
        return self._confirm("websocket_validator", validator, _finding("cswsh"), _exchange(url))

    def test_controls_off_sends_no_proof_handshake_and_stays_a_candidate(self):
        server, url = self._server()
        run_id, reports, proofs = self._run(url, controls=False)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self.assertTrue(all("attacker-controlled" in s for s in server.received), server.received)
        proof = self._stored_proof(proofs)
        self.assertIn("structured_proof_controls", proof["limitation"])
        self._assert_candidate(run_id, proof, url, "cswsh")

    def test_controls_off_never_withdraws_on_a_server_that_upgrades_anything(self):
        _server, url = self._server(upgrade_anything=True)
        _run_id, reports, _proofs = self._run(url, controls=False)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))

    def test_forged_origin_upgrade_with_its_handshakes_is_a_counted_vulnerability(self):
        server, url = self._server()
        run_id, reports, proofs = self._run(url)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self._assert_counted(run_id, self._stored_proof(proofs), url, "cswsh")
        # The forged-Origin handshake, then the two proof handshakes. (Later forged-Origin
        # re-checks of the confirmation are the dispatcher's, and send no proof handshakes.)
        sent = server.received
        self.assertEqual(sum("Version: 99" in s for s in sent), 1, sent)
        self.assertIn("attacker-controlled", sent[0])
        self.assertIn(f"Origin: http://127.0.0.1:{server.server_address[1]}", sent[1])
        self.assertIn("Sec-WebSocket-Version: 99", sent[2])

    def test_origin_check_is_not_confirmed_and_sends_no_proof_handshakes(self):
        # Negative control: the server refuses the forged Origin.
        server, url = self._server(ignore_origin=False)
        run_id, reports, _proofs = self._run(url)
        self.assertEqual([r.status for r in reports], ["not_confirmed"], _verdicts(reports))
        self.assertEqual(len(server.received), 1)
        self.assertEqual(self._proofs_of(run_id), [])

    def test_a_server_that_upgrades_a_malformed_handshake_is_not_confirmed(self):
        # Defect injection: the 101 is not a decision on Origin.
        _server, url = self._server(upgrade_anything=True)
        run_id, reports, _proofs = self._run(url)
        self.assertEqual([r.status for r in reports], ["inconclusive"], _verdicts(reports))
        self.assertEqual(self._proofs_of(run_id), [])


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _jwt(payload) -> str:
    return f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64(payload)}.c2lnbmF0dXJl"


SESSION = _jwt({"iss": "shop", "sub": "7", "data": {"id": 7}, "iat": 1})
SETUP = _jwt({"iss": "shop", "sub": "7", "purpose": "2fa-setup", "iat": 1})


class TokenExpiryProofTests(_StructuredBase):
    """One token with no exp read on ten routes is one root cause and one group."""

    def _drive(self, exchanges, *, identity_token=None):
        """auth_sequence's session_expiry leg on each exchange, in ONE run."""
        orch = self._orch(hosts=self.HOSTS)
        orch.validator_registry.validators = {
            "auth_sequence": AuthSequenceValidator(allowed_hosts=list(self.HOSTS), timeout=5.0)}

        async def go():
            async with RunContext.create(allowed_hosts=list(self.HOSTS), max_requests=50,
                                         gate_config={"active_enabled": True,
                                                      "allow_mutating_replay": True}) as run:
                if identity_token:
                    run.sessions.register("u1", "u1", {"Authorization": f"Bearer {identity_token}"},
                                          name="eval-user-1",
                                          allowed_origins=[ScopePolicy.origin_of(exchanges[0].url)])
                out = []
                for ex in exchanges:
                    creds = {k: v for k, v in ex.request_headers.items() if k.lower() in _CREDENTIAL_HEADERS}
                    if creds and not identity_token:
                        run.sessions.register("captured", "captured", creds, name="captured",
                                              allowed_origins=[ScopePolicy.origin_of(ex.url)])
                    reports, proofs = await orch._validate_findings(
                        ex, [AgentReport(agent="auth_sequence", model="fake",
                                         findings=[_finding("session_expiry")])], run_context=run)
                    out.append((reports, proofs))
                return run.run_id, out
        run_id, out = asyncio.run(go())
        for reports, _p in out:
            self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        rows = [self._finding_row(p, ex.url, "session_expiry")
                for ex, (_r, proofs) in zip(exchanges, out) for p in proofs]
        return run_id, rows

    def _routes(self, token, n, start=0):
        return [_exchange(f"http://127.0.0.1:9/api/route{i}", {"Authorization": f"Bearer {token}"})
                for i in range(start, start + n)]

    def test_one_token_on_ten_routes_is_one_root_cause(self):
        run_id, rows = self._drive(self._routes(SESSION, 10))
        self.assertEqual(len(rows), 10)
        proof = next(p for p in store.proofs_for_run(run_id) if p["proof_id"] == rows[0]["proof_id"])
        self.assertTrue(is_observation_proof(proof))
        self.assertTrue(store.stored_proof_artifacts_resolve(proof))
        counts = self._account(run_id, rows)["counts"]
        self.assertEqual(counts["vulnerability_root_causes"], 1, counts)
        self.assertEqual(counts["vulnerabilities"], 1, counts)
        self.assertEqual(counts["candidate_cases"], 0, counts)
        # No token value reached the recorded artifact.
        event = next(e for e in store.ledger_events_for(proof["case"]["case_id"])
                     if (e["data"] or {}).get("artifact_id") == proof["attack_artifact_id"])
        blob = store.get_evidence_blob(event["data"]["request_blob"]).decode()
        self.assertNotIn(SESSION.split(".")[1], blob)

    def test_two_tokens_with_different_claims_are_two_root_causes(self):
        run_id, rows = self._drive(self._routes(SESSION, 5) + self._routes(SETUP, 5, start=5))
        counts = self._account(run_id, rows)["counts"]
        self.assertEqual(counts["vulnerability_root_causes"], 2, counts)
        self.assertEqual(counts["vulnerabilities"], 2, counts)

    def test_a_token_only_a_run_identity_holds_stays_a_candidate(self):
        # Negative control: no captured exchange holds the token, so there is no
        # artifact to name; the proof stays legacy.
        bare = [_exchange(f"http://127.0.0.1:9/api/route{i}") for i in range(2)]
        run_id, rows = self._drive(bare, identity_token=SESSION)
        counts = self._account(run_id, rows)["counts"]
        self.assertEqual(counts["vulnerabilities"], 0, counts)
        self.assertEqual(counts["candidate_cases"], 2, counts)


class _OneArtifactSender(Validator):
    """Another validator naming only an attack exchange: the one-artifact shape is
    auth_sequence's decode-only check alone."""
    name = "sender"
    finding_classes = {"xss"}
    active = True

    def __init__(self, origin):
        self.origin = origin

    async def validate(self, finding, exchange):
        sent = await self.run_context.executor().execute(TypedRequest("GET", f"{self.origin}/a"),
                                                         capability=self.name)
        return ValidationResult(self.name, "confirmed", "xss", confidence=0.9, 
                                summary="sent").with_artifacts(attack=sent)


class ThreeArtifactRuleTests(_StructuredBase):
    def test_another_validator_naming_one_artifact_stays_a_candidate(self):
        from harness.test_proof_artifacts import _Target
        target = _Target(lambda *a: (200, "{}"))
        self.addCleanup(target.close)
        run_id, _reports, proofs = self._confirm("sender", _OneArtifactSender(target.origin),
                                                 _finding("xss"), _exchange(target.origin + "/x"))
        proof = self._stored_proof(proofs)
        self.assertFalse(is_observation_proof(proof))
        self._assert_candidate(run_id, proof, target.origin + "/x", "xss")


class _Sender(Validator):
    """Three real sends through the run, named baseline, attack and control."""
    name = "sender"
    finding_classes = {"security_misconfiguration"}
    active = True

    def __init__(self, origin):
        self.origin = origin

    async def validate(self, finding, exchange):
        sent = [await self.run_context.executor().execute(TypedRequest("GET", f"{self.origin}/{r}"),
                                                          capability=self.name)
                for r in ("baseline", "attack", "control")]
        return ValidationResult(self.name, "confirmed", "security_misconfiguration", confidence=0.9,
                                summary="metrics exposed").with_artifacts(
            baseline=sent[0], attack=sent[1], controls=[sent[2]])


class PathOnlyFindingUrlTests(_StructuredBase):
    """An engagement result filed a metrics finding as "/Metrics"; accounting
    built the route ":///Metrics" and a second root cause beside the full-URL one."""

    def _two_proofs(self):
        """Two confirmed cases of one run: the metrics route, captured twice."""
        from harness.test_proof_artifacts import _Target
        target = _Target(lambda *a: (200, "{}"))
        self.addCleanup(target.close)
        cls = "security_misconfiguration"
        orch = self._orch(hosts=self.HOSTS)
        orch.validator_registry.validators = {"sender": _Sender(target.origin)}

        async def go():
            async with RunContext.create(allowed_hosts=list(self.HOSTS), max_requests=50,
                                         gate_config={"active_enabled": True}) as run:
                proofs = []
                for path in ("/Metrics", "/metrics"):
                    _reports, got = await orch._validate_findings(
                        _exchange(target.origin + path),
                        [AgentReport(agent="sender", model="fake", findings=[_finding(cls)])],
                        run_context=run)
                    proofs += got
                return run.run_id, proofs
        run_id, proofs = asyncio.run(go())
        self.assertEqual(len(proofs), 2, proofs)
        for proof in proofs:
            self.assertTrue(store.stored_proof_artifacts_resolve(proof))
        return target.origin, run_id, proofs, cls

    def _result_rows(self, origin, base_url, proofs, cls, second_url):
        """The engagement result's findings as the finish stage collects them: the
        first proof's finding is filed on the endpoint with no url (path-only)."""
        state = EngagementState(host="127.0.0.1")
        ep = SurfaceEndpoint(method="GET", path="/Metrics")
        ep.findings = [{"vulnerability_class": cls, "confirmed": True,
                        "case_id": proofs[0]["case"]["case_id"], "proof_id": proofs[0]["proof_id"]}]
        state.endpoints["GET /Metrics"] = ep
        projected = [{"vulnerability_class": cls, "confirmed": True, "url": second_url,
                      "case_id": proofs[1]["case"]["case_id"], "proof_id": proofs[1]["proof_id"]}]
        return collect_result_findings(state, base_url, projected)

    def test_path_only_and_full_url_findings_for_one_route_are_one_root_cause(self):
        origin, run_id, proofs, cls = self._two_proofs()
        rows = self._result_rows(origin, origin + "/", proofs, cls, origin + "/metrics")
        self.assertEqual(rows[0]["url"], origin + "/Metrics")
        accounting = self._account(run_id, rows)
        self.assertEqual(accounting["counts"]["vulnerability_root_causes"], 1, accounting["counts"])
        self.assertFalse(any(i.get("route", "").startswith(":") for i in accounting["proof_instances"]))
        # Defect injection: without the run's origin the path stays path-only and
        # the accounting splits the route, as r13 did.
        bad = self._account(run_id, self._result_rows(origin, "", proofs, cls, origin + "/metrics"))
        self.assertEqual(bad["counts"]["vulnerability_root_causes"], 2, bad["counts"])

    def test_the_same_path_on_two_hosts_stays_two(self):
        origin, run_id, proofs, cls = self._two_proofs()
        other = origin.replace("127.0.0.1", "localhost")
        rows = self._result_rows(origin, origin, proofs, cls, other + "/Metrics")
        accounting = self._account(run_id, rows)
        self.assertEqual(accounting["counts"]["vulnerability_root_causes"], 2, accounting["counts"])


if __name__ == "__main__":
    unittest.main()
