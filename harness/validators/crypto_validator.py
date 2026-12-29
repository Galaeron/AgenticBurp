"""
Cryptography / Transport Security Validator

Unlike most validators in this harness, this one CAN do something the
agent explicitly said it couldn't: open a real TLS connection and
inspect the negotiated protocol version, cipher suite, and certificate
validity. That's a genuinely independent check (a different route
entirely -- a raw socket-level TLS handshake, not another HTTP
request) rather than a rephrasing of what the agent already saw.

Checks performed:
1. TLS protocol version negotiated (flags TLS 1.0/1.1, SSLv3)
2. Certificate validity (expiry, hostname match)
3. HSTS header presence (from the original captured exchange)
4. Secure cookie attribute audit (from the original captured exchange)
"""

from __future__ import annotations
import logging
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse, urlsplit

from . import effects as fx
from .base import Validator, ValidationResult
from .readiness import Refusal
from .cookie_prefixes import broken_prefixes, exposed_to_siblings
from .probe_inputs import captured
from .send_failures import SendFailures

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.crypto")

_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


@dataclass
class CryptoTestResult:
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    checked: bool = True
    failure: str = ""
    refused: bool = False

    def to_dict(self) -> dict:
        return {
            "test": self.test_name, "passed": self.passed, "severity": self.severity,
            "detail": self.detail, "evidence": self.evidence,
            "vulnerable": self.vulnerable, "checked": self.checked,
            "failure": self.failure, "refused": self.refused,
        }


class CryptoValidator(Validator):
    """
    Validator for transport-layer and cryptographic weaknesses.

    Opens a real TLS connection to the target host (independent of
    the HTTP-level checks every other validator in this harness does)
    and separately audits HSTS/cookie attributes from the already
    -captured exchange.
    """

    name = "crypto_validator"
    unbound_checks = {"WSTG-CONF-07": "HTTP absence does not prove HTTPS HSTS policy"}

    @classmethod
    def check_precondition(cls, q):
        plain_http = q.exchange is not None and urlsplit(q.exchange.url).scheme == "http"
        if q.check_id == "WSTG-CRYP-01":
            if plain_http:
                return Refusal("unsupported", "protocol_inapplicable", "no TLS surface on this HTTP target")
            return Refusal("unsupported", "check_adapter_missing", "no TLS configuration adapter is bound")
        if q.check_id == "WSTG-CONF-07" and plain_http:
            # RFC 6797 8.1: a browser ignores Strict-Transport-Security over plain HTTP.
            return Refusal("unsupported", "protocol_inapplicable",
                           "HSTS applies to HTTPS responses; this target is plain HTTP")
        return super().check_precondition(q)
    finding_classes = {"crypto", "cryptography", "weak crypto", "weak_crypto", "tls", "ssl"}
    active = True
    effects = frozenset({fx.READS})
    resend_after_park = True   # VG-9: read-only (effects within reads/uses_credentials)

    def __init__(self, timeout: float = 10.0, max_redirects: int = 0,
                 allowed_hosts: list[str] | None = None, cookie_prefixes: bool = False):
        self.cookie_prefixes = cookie_prefixes      # validators.session_identity.cookie_prefixes
        # Safety item #12: the scope this leg checks itself. Its raw TLS socket is
        # opened by admitted_socket, under the run's whole target policy.
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.max_redirects = max_redirects

    def get_name(self) -> str:
        return "crypto_validator"

    def get_capability(self) -> str:
        return "crypto_transport_validation"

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
        plan_id = f"crypto_test_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale=f"Cryptography/transport validation for {finding.vulnerability_class}",
            success_signals=["Confirm weak TLS configuration, missing HSTS, or insecure cookie attributes"],
            source_exchange_hash=exchange_hash,
        )

    async def validate(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness import scope_lock
        if not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=scope_lock.out_of_scope_reason(exchange.url, self.allowed_hosts),
                evidence="", raw_output="")
        tests: list[CryptoTestResult] = []
        try:
            parsed = urlparse(exchange.url)
            headers_lower = {k.lower(): v for k, v in (exchange.response_headers or {}).items()}
            cookies = split_set_cookie(headers_lower.get("set-cookie", ""))
            if parsed.scheme == "https":
                tests.append(self._check_tls(exchange.url))
            else:
                tests.append(check_cleartext(parsed.scheme,
                                             request_carries_credentials(exchange.request_headers) or bool(cookies)))
            tests.append(check_hsts(parsed.scheme, headers_lower.get("strict-transport-security")))
            tests.append(check_cookies(cookies))
            lead = ""
            if self.cookie_prefixes and cookies:
                wrong = broken_prefixes(cookies, parsed.scheme)
                tests.append(CryptoTestResult(
                    "Cookie Prefix", not wrong, "low", "; ".join(wrong) or "no cookie breaks its prefix",
                    "a browser refuses these cookies" if wrong else "", vulnerable=bool(wrong)))
                seen = [urlsplit(c.url).hostname or "" for c in captured(self.run_context)]
                lead = exposed_to_siblings(cookies, parsed.hostname or "", [*seen, *self.allowed_hosts])

            checked = [t for t in tests if t.checked]
            vulnerable = any(t.vulnerable for t in checked)
            failed = [t for t in tests if t.failure]
            if failed and not vulnerable:
                sends = SendFailures(
                    attempted=len([t for t in tests if t.failure or t.test_name == "TLS Configuration"]),
                    failures=[t.failure for t in failed], refused=sum(t.refused for t in failed))
                return sends.result(self.get_name(), finding.vulnerability_class, "crypto")

            result = judge_transport(tests, finding.vulnerability_class, self.get_name())
            if lead:
                result.summary += f" Lead, not confirmed: {lead}."
            return result
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"Crypto validation error: {e}")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Crypto validation failed: {e}", evidence="", raw_output=str(e),
            )

    def _check_tls(self, url: str) -> CryptoTestResult:
        from harness import admitted_socket
        hostname, port = "", 0
        try:
            hostname, port = admitted_socket.destination(url)
            ctx = ssl.create_default_context()
            with admitted_socket.open_socket(self.run_context, url, capability=self.name,
                                             timeout=self.timeout,
                                             connect=socket.create_connection) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                    version = tls_sock.version()
                    cipher = tls_sock.cipher()
                    cert = tls_sock.getpeercert()
        except admitted_socket.SocketRefused as e:
            return CryptoTestResult("TLS Configuration", True, "low",
                                    f"TLS connection not opened: {e}", "", checked=False,
                                    failure=f"TLS {hostname}:{port}: {e}", refused=True)
        except ssl.SSLCertVerificationError as e:
            return CryptoTestResult(
                "TLS Configuration", False, "high",
                f"Certificate verification failed: {e}",
                str(e), vulnerable=True,
            )
        except Exception as e:  # boundary: logged at debug
            log.debug(f"TLS check failed for {hostname}:{port}: {e}")
            return CryptoTestResult("TLS Configuration", True, "low",
                                     f"Could not establish TLS connection to verify: {e}", "", checked=False,
                                     failure=f"TLS {hostname}:{port}: {type(e).__name__}")

        issues = []
        if version in _WEAK_PROTOCOLS:
            issues.append(f"negotiated protocol {version} is deprecated/weak")

        not_after = cert.get("notAfter") if cert else None
        if not_after:
            try:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                if expiry < datetime.now(timezone.utc):
                    issues.append(f"certificate expired on {not_after}")
            except ValueError:
                pass

        if issues:
            return CryptoTestResult(
                "TLS Configuration", False, "high",
                "; ".join(issues),
                f"Protocol: {version}, Cipher: {cipher[0] if cipher else 'unknown'}, notAfter: {not_after}",
                vulnerable=True,
            )
        return CryptoTestResult(
            "TLS Configuration", True, "low",
            f"TLS looks reasonable: protocol {version}, cipher {cipher[0] if cipher else 'unknown'}",
            f"Protocol: {version}", vulnerable=False,
        )


# The pure checks below are also the judge of the Burp plane's
# crypto_transport_validation observations (harness/plane_observations.py);
# the rules marked "ported" come from its deleted CryptoTransportLogic.

_CREDENTIAL_HEADERS = ("authorization", "cookie")


def request_carries_credentials(request_headers: dict | None) -> bool:
    """Whether a request sent an Authorization or Cookie header."""
    return any(k.lower() in _CREDENTIAL_HEADERS and str(v).strip() for k, v in (request_headers or {}).items())


def split_set_cookie(value: str | None) -> list[str]:
    """Set-Cookie values; the capture joins same-name headers with a newline."""
    return [c.strip() for c in (value or "").split("\n") if c.strip()]


def check_cleartext(scheme: str, carries_credentials: bool) -> CryptoTestResult:
    """A plain-HTTP exchange. Ported: credentials or session cookies on it make
    the exposure direct (high); without them it is medium."""
    if carries_credentials:
        return CryptoTestResult(
            "TLS Configuration", False, "high",
            "This exchange used plain HTTP, not HTTPS, and carried credentials or session cookies "
            "-- anyone on the network path can read or replay them",
            f"URL scheme: {scheme}; credentials or Set-Cookie present", vulnerable=True,
        )
    return CryptoTestResult(
        "TLS Configuration", False, "medium",
        "This exchange used plain HTTP, not HTTPS -- transport is unencrypted by definition "
        "(no credentials were observed on this exchange)",
        f"URL scheme: {scheme}", vulnerable=True,
    )


def check_hsts(scheme: str, hsts: str | None) -> CryptoTestResult:
    """HSTS on an HTTPS response. Ported: a blank header value is no policy."""
    if scheme != "https":
        return CryptoTestResult("HSTS Header", True, "low", "Not an HTTPS exchange", "", checked=False)
    if hsts is None or not hsts.strip():
        return CryptoTestResult(
            "HSTS Header", False, "medium",
            "No Strict-Transport-Security header on this HTTPS response -- a user who is ever "
            "downgraded to http:// (or clicks an old http:// link/bookmark) is not protected "
            "from SSL-stripping on that first request",
            "Strict-Transport-Security header absent" if hsts is None else "Strict-Transport-Security header empty",
            vulnerable=True,
        )
    return CryptoTestResult("HSTS Header", True, "low", f"HSTS present: {hsts}", "", vulnerable=False)


def without_value(cookie: str) -> str:
    """A Set-Cookie with its name and attributes; the value is a credential."""
    first, sep, attributes = cookie.partition(";")
    return f"{first.split('=', 1)[0].strip()}=[withheld]{sep}{attributes}"[:200]


def check_cookies(set_cookies: list[str]) -> CryptoTestResult:
    """Secure / HttpOnly / SameSite on each Set-Cookie. Ported: each cookie is
    checked on its own, so one hardened cookie no longer hides another."""
    if not set_cookies:
        return CryptoTestResult("Cookie Attributes", True, "low", "No Set-Cookie header in this exchange", "",
                                checked=False)
    gaps = []
    for cookie in set_cookies:
        low = cookie.lower()
        missing = [attr for attr, token in (("Secure", "secure"), ("HttpOnly", "httponly"),
                                            ("SameSite", "samesite")) if token not in low]
        if missing:
            gaps.append(f"{cookie.split('=', 1)[0].strip() or '(unnamed)'} is missing {', '.join(missing)}")
    if gaps:
        return CryptoTestResult(
            "Cookie Attributes", False, "medium",
            "Set-Cookie: " + "; ".join(gaps),
            "Set-Cookie: " + " | ".join(without_value(c) for c in set_cookies), vulnerable=True,
        )
    return CryptoTestResult("Cookie Attributes", True, "low", "Cookie carries Secure/HttpOnly/SameSite", "",
                            vulnerable=False)


def judge_transport(tests: list[CryptoTestResult], finding_class: str,
                    validator: str = "crypto_validator") -> ValidationResult:
    """The verdict over the transport checks that ran (pure)."""
    import json
    checked = [t for t in tests if t.checked]
    vulnerable_tests = [t for t in checked if t.vulnerable]
    if vulnerable_tests:
        summary_parts = [f"Cryptography/transport issue(s) confirmed: {len(vulnerable_tests)}"]
        summary_parts += [f"  - {t.test_name}: {t.detail}" for t in vulnerable_tests]
        evidence = " | ".join(f"{t.test_name}: {t.detail} ({t.severity})" for t in vulnerable_tests)
    else:
        summary_parts = ["No transport/crypto issue confirmed by these checks"]
        evidence = "No transport/crypto issue confirmed"
    return ValidationResult(
        validator=validator,
        status="confirmed" if vulnerable_tests else "not_confirmed",
        finding_class=finding_class,
        confidence=0.9 if vulnerable_tests else 0.2,
        summary=" ".join(summary_parts),
        evidence=evidence,
        raw_output=json.dumps([t.to_dict() for t in tests], indent=2),
    )
