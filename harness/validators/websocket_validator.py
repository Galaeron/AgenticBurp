"""
WebSocket Security Validator

Active validator: performs a real WebSocket handshake (raw HTTP
Upgrade request over a socket -- no external WebSocket library needed
for just the handshake) using a deliberately wrong, attacker-looking
Origin header, and checks whether the server completes the upgrade
(101 Switching Protocols) anyway. A server that authenticates
WebSocket connections purely by cookie and doesn't check Origin will
upgrade regardless of what Origin was sent -- that's a real,
independently-obtained confirmation of Cross-Site WebSocket Hijacking
exposure, not a rephrasing of what the agent already inferred from
the handshake headers alone.

This validator only handles the CSWSH/Origin-validation check.
Message-level findings (injection via message content, missing
per-message authorization) stay agent-only, since confirming those
needs a live, stateful WebSocket session this harness doesn't hold.
"""

from __future__ import annotations
import base64
import logging
import os
import socket
import ssl
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from .base import PROOF_CONTROLS_OFF, Validator, ValidationResult
from . import effects as fx
from .readiness import Refusal

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.websocket")

_SPOOFED_ORIGIN = "https://attacker-controlled-cswsh-probe.example"


def ambient_cookie(exchange) -> str | None:
    """The captured Cookie header the handshake probe replays, or None. The coverage
    drive's readiness check uses it too, so both agree on what a probe carries."""
    headers = getattr(exchange, "request_headers", None) or {}
    return headers.get("Cookie") or headers.get("cookie")


@dataclass
class WebsocketTestResult:
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    checked: bool = True
    # What was sent and answered, for the proof's artifact record (never in
    # raw_output). "" when the handshake was not sent.
    raw_request: str = ""
    response: str = ""
    upgraded: bool = False

    def to_dict(self) -> dict:
        return {
            "test": self.test_name, "passed": self.passed, "severity": self.severity,
            "detail": self.detail, "evidence": self.evidence,
            "vulnerable": self.vulnerable, "checked": self.checked,
        }


class WebsocketValidator(Validator):
    """Validator for Cross-Site WebSocket Hijacking (CSWSH) exposure."""

    name = "websocket_validator"

    @classmethod
    def readiness(cls, q):
        # Cross-site hijacking rides the cookie a browser attaches on its own;
        # a long-poll capture is not a WebSocket handshake.
        from harness.volatile_params import is_polling_transport
        if is_polling_transport(q.exchange.url or ""):
            return Refusal("unsupported", "polling_transport",
                           "the capture is a long-polling request, not a WebSocket handshake")
        if not ambient_cookie(q.exchange):
            return Refusal("unsupported", "no_ambient_credential",
                           "cross-site WebSocket hijacking needs a cookie-bearing handshake")
        q.mechanism = "websocket.cross_origin_handshake"
        return None
    finding_classes = {"websocket", "websockets", "cswsh", "cross-site websocket hijacking",
                        "cross site websocket hijacking"}
    active = True
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})
    resend_after_park = True   # VG-9: read-only (effects within reads/uses_credentials)

    def __init__(self, timeout: float = 10.0, max_redirects: int = 0,
                 run_context=None, allowed_hosts: list[str] | None = None,
                 proof_controls: bool = False):
        self.timeout = timeout
        # Validators.structured_proof_controls (default off) -- the two proof
        # handshakes sent after a forged-Origin upgrade (_proof_handshakes).
        self.proof_controls = bool(proof_controls)
        self.run_context = run_context
        # Safety item #12: opens a raw socket to the ws host -- enforce scope first.
        self.allowed_hosts = allowed_hosts or []

    def get_name(self) -> str:
        return "websocket_validator"

    def get_capability(self) -> str:
        return "websocket_cswsh_validation"

    def get_execution_plane(self) -> str:
        return "local_tool"

    def plan(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness.models import TestPlan
        from harness.categories import canonicalize
        import hashlib
        import json

        # Plan ID must incorporate the FULL exchange, not just the URL --
        # see cors_validator.py's plan() for the real, live-reproduced
        # collision this fixes (two different real requests to the same
        # URL producing the same plan_id and clobbering each other).
        exchange_hash = hashlib.sha256(
            json.dumps(exchange.model_dump(), sort_keys=True).encode()
        ).hexdigest()[:16]
        # The id is the REQUEST with cache-buster parameters dropped
        # (planner.plan_key_fingerprint: method, URL, headers, body): a polling
        # request re-sent with a new t= and drawing a new response is one CSWSH
        # check, while two requests with different headers or bodies still split.
        from harness.planner import plan_key_fingerprint
        plan_id = f"ws_test_{finding.vulnerability_class}_{plan_key_fingerprint(exchange)[:16]}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale=f"WebSocket CSWSH validation for {finding.vulnerability_class}",
            success_signals=["Confirm the server upgrades a WebSocket connection despite a spoofed Origin"],
            source_exchange_hash=exchange_hash,
        )

    async def validate(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness import scope_lock
        if not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=scope_lock.out_of_scope_reason(exchange.url, self.allowed_hosts),
                evidence="", raw_output="[]")
        try:
            ws_url = self._to_ws_url(exchange.url)
            if ws_url is None:
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary="This exchange's URL scheme isn't http(s)/ws(s) -- nothing to probe",
                    evidence="", raw_output="[]",
                )

            cookie_header = ambient_cookie(exchange)

            result = self._attempt_handshake(ws_url, cookie_header)
            tests = [result]
            artifacts = {}
            if result.vulnerable:
                withdrawn, artifacts = self._proof_handshakes(
                    ws_url, cookie_header, result, tests, finding.vulnerability_class)
                if withdrawn is not None:
                    return withdrawn

            summary = (result.detail if result.checked else
                       "Could not complete a handshake attempt (see detail) -- inconclusive")
            verdict = ValidationResult(
                validator=self.get_name(),
                status="confirmed" if result.vulnerable else ("not_confirmed" if result.checked else "error"),
                finding_class=finding.vulnerability_class,
                confidence=0.85 if result.vulnerable else (0.2 if result.checked else 0.0),
                summary=summary,
                evidence=result.evidence,
                raw_output=self._build_raw_output(tests),
            )
            if artifacts.get("limitation"):
                verdict.limitation = artifacts.pop("limitation")
            return verdict.with_artifacts(**artifacts) if artifacts else verdict
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"WebSocket validation error: {e}")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"WebSocket validation failed: {e}", evidence="", raw_output=str(e),
            )

    def _to_ws_url(self, url: str) -> str | None:
        parsed = urlparse(url)
        if parsed.scheme in ("ws", "wss"):
            return url
        if parsed.scheme == "http":
            return url.replace("http://", "ws://", 1)
        if parsed.scheme == "https":
            return url.replace("https://", "wss://", 1)
        return None

    def _proof_handshakes(self, ws_url, cookie_header, attack, tests, finding_class):
        """(Withdrawn result or None, with_artifacts kwargs) for a forged-Origin
        upgrade. Two more handshakes, sent only after that upgrade and through the
        same scope, gate and budget: the same-origin handshake (baseline) and the
        same-origin handshake with an unsupported Sec-WebSocket-Version (control),
        which a server that decides handshakes refuses. A control that upgrades
        too means the 101 is not a decision on Origin: the confirmation is
        withdrawn. Nothing is recorded or sent outside a bound run with a case.
        With validators.structured_proof_controls off (the default) nothing more is
        sent: only the forged-Origin handshake is named, and the proof stays a
        candidate."""
        from harness.tool_artifacts import case_run
        rc, case_ref = case_run(self.run_context)
        if self.run_context is None or rc is None:
            return None, {}
        if not self.proof_controls:
            attack_id = self._record_handshake(rc, case_ref, ws_url, attack, cookie_header)
            return None, {"attack": attack_id or None, "limitation": PROOF_CONTROLS_OFF}
        origin = self._http_origin(ws_url)
        baseline = self._attempt_handshake(ws_url, cookie_header, origin=origin)
        control = self._attempt_handshake(ws_url, cookie_header, origin=origin, version="99")
        tests.extend([baseline, control])
        ids = {name: self._record_handshake(rc, case_ref, ws_url, shake, cookie_header)
               for name, shake in (("attack", attack), ("baseline", baseline), ("control", control))}
        if control.upgraded:
            return ValidationResult(
                validator=self.get_name(), status="inconclusive", finding_class=finding_class,
                confidence=0.0,
                summary=("CSWSH candidate, not confirmed: the server also upgraded a handshake with an "
                         "unsupported Sec-WebSocket-Version, so its 101 is not a decision on Origin"),
                evidence=f"{attack.evidence}; control {control.evidence}",
                raw_output=self._build_raw_output(tests)), {}
        return None, {"baseline": ids["baseline"] or None, "attack": ids["attack"] or None,
                      "controls": (ids["control"],) if ids["control"] else ()}

    @staticmethod
    def _http_origin(ws_url: str) -> str:
        parsed = urlparse(ws_url)
        scheme = "https" if parsed.scheme == "wss" else "http"
        return f"{scheme}://{parsed.netloc}"

    def _record_handshake(self, rc, case_ref, ws_url, shake, cookie_header) -> str:
        from harness import security
        from harness.tool_artifacts import record_tool_exchange
        if not shake.raw_request:
            return ""
        http_url = self._http_origin(ws_url) + (urlparse(ws_url).path or "/")
        if urlparse(ws_url).query:
            http_url += "?" + urlparse(ws_url).query

        def headers(lines):
            out = {}
            for line in lines:
                name, sep, value = line.partition(":")
                if sep and name.strip():
                    out[name.strip()] = value.strip()
            return security.redact_headers(out)
        req_lines = shake.raw_request.split("\r\n")
        resp_lines = shake.response.split("\r\n\r\n", 1)[0].split("\r\n")
        return record_tool_exchange(
            rc, case_ref, tool="websocket.handshake", url=http_url,
            request={"method": "GET", "url": http_url, "request_line": req_lines[0],
                     "headers": headers(req_lines[1:])},
            response={"status_line": resp_lines[0], "headers": headers(resp_lines[1:]),
                      "upgraded": shake.upgraded},
            complete=bool(shake.checked and shake.response), known_values=(cookie_header or "",))

    def _attempt_handshake(self, ws_url: str, cookie_header: str | None, *,
                           origin: str = _SPOOFED_ORIGIN, version: str = "13") -> WebsocketTestResult:
        parsed = urlparse(ws_url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        ws_key = base64.b64encode(os.urandom(16)).decode()
        request_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            f"Sec-WebSocket-Version: {version}",
            f"Origin: {origin}",
        ]
        if cookie_header:
            request_lines.append(f"Cookie: {cookie_header}")
        request_lines.append("")
        request_lines.append("")
        raw_request = "\r\n".join(request_lines).encode()

        try:
            policy_error = self._authorize_raw_handshake(ws_url, cookie_header)
            if policy_error:
                return WebsocketTestResult(
                    "CSWSH Handshake Probe", True, "low",
                    f"Handshake blocked before transport: {policy_error}", "",
                    checked=False, vulnerable=False)
            sock = socket.create_connection((host, port), timeout=self.timeout)
            if parsed.scheme == "wss":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.sendall(raw_request)
            response = sock.recv(4096).decode(errors="replace")
            sock.close()
        except Exception as e:  # boundary: logged at debug
            log.debug(f"WebSocket handshake attempt failed for {ws_url}: {e}")
            return WebsocketTestResult(
                "CSWSH Handshake Probe", True, "low",
                f"Could not attempt handshake: {e}", "", checked=False, vulnerable=False,
            )

        status_line = response.split("\r\n", 1)[0]
        upgraded = "101" in status_line and "witching" in status_line.lower()
        sent: dict = {"raw_request": raw_request.decode(errors="replace"), "response": response,
                "upgraded": upgraded}
        if origin != _SPOOFED_ORIGIN or version != "13":
            # A proof handshake: what it drew, never a verdict of its own.
            return WebsocketTestResult(
                "CSWSH Proof Handshake", True, "info",
                f"Origin {origin}, version {version}: {status_line}",
                f"Response status line: {status_line}", checked=True, **sent)

        if upgraded:
            return WebsocketTestResult(
                "CSWSH Handshake Probe", False, "high",
                f"Server completed the WebSocket upgrade (101 Switching Protocols) despite a "
                f"handshake sent with Origin: {_SPOOFED_ORIGIN} -- if the connection was "
                f"authenticated by cookie alone, this confirms Cross-Site WebSocket Hijacking "
                f"exposure: any site the victim visits can open this same connection as them",
                f"Response status line: {status_line}", vulnerable=True, **sent,
            )
        return WebsocketTestResult(
            "CSWSH Handshake Probe", True, "low",
            f"Server did not upgrade the connection with a spoofed Origin (status line: {status_line}) "
            "-- consistent with Origin validation being enforced, though this doesn't rule out other "
            "handshake requirements (e.g. a required custom header/token) also being the reason",
            f"Response status line: {status_line}", vulnerable=False, **sent,
        )

    def _authorize_raw_handshake(self, ws_url: str, cookie_header: str | None) -> str:
        """Apply RunContext policy before the capability-specific raw socket send."""
        if self.run_context is None:   # Nothing is sent outside a run
            return "no run"
        http_url = (ws_url.replace("ws://", "http://", 1)
                    if ws_url.startswith("ws://")
                    else ws_url.replace("wss://", "https://", 1))
        ctx = self.run_context
        if ctx.cancel.cancelled:
            return "run cancelled"
        if not ctx.scope.in_scope(http_url):
            return "destination is out of scope"
        if cookie_header:
            session_ref, _ = ctx.sessions.bind_headers({"Cookie": cookie_header})
            session = ctx.sessions.get(session_ref)
            if session is None:
                return "credential-bearing handshake requires a registered session"
            if ctx.scope.origin_of(http_url) not in session.allowed_origins:
                return "session is not authorized for the requested destination"
        decision = ctx.gate.authorize(
            validator_name=self.get_name(), method="GET", url=http_url)
        if not decision.allowed:
            return decision.reason
        if not ctx.budget.reserve(1):
            return "request budget exhausted"
        return ""

    def _build_raw_output(self, tests: list[WebsocketTestResult]) -> str:
        import json
        return json.dumps([t.to_dict() for t in tests], indent=2)
