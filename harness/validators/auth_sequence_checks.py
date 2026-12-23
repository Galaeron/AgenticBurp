"""AuthSequenceValidator's check selection and its decode-only token-expiry check.

Moved verbatim out of auth_sequence_validator.py. `_CheckPlanMixin` maps a finding's class to the
sub-checks to run and reads the expiry claim of the session JWTs the run already holds. Nothing
here sends: no gate, scope or client code.
"""
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from harness.models import HttpExchange
from .auth_fixation_probes import SESSION_ID_IN_URL
from .auth_sequence_support import (_find_key, _is_expiry_class, _is_logout_class, _parse_body,
                                    _PASS_KEYS, _query_identifier, _session_jwts, _USER_KEYS)
from .base import ValidationResult


class _CheckPlanMixin:
    """AuthSequenceValidator's check selection and token-expiry check (see the module docstring)."""
    if TYPE_CHECKING:   # AuthSequenceValidator's own members
        name: Any
        finding_classes: Any
        run_context: Any

    def _which_checks(self, vc: str, exchange: HttpExchange) -> list[str]:
        """Return the ordered list of sub-checks to run. For a specific class
        (e.g. "username_enumeration"), returns just that one. For a genuine
        generic label containing "authentication" (e.g. "broken_authentication",
        "Broken Authentication"), returns ALL applicable checks so we don't
        miss a confirmable finding just because the LLM used a vague label.

        Any OTHER unrecognized class returns NO checks. This matters because
        registry.ValidatorRegistry.for_finding / orchestrator_confirm.
        _validate_findings route a finding here not just by its own class but
        also, as a fallback, by substituting the bare PRODUCING-AGENT name
        ("auth") as a stand-in vulnerability_class when the finding's real
        class matches no validator directly. That fallback is reachable for
        ANY auth-family finding, including ones (e.g. cleartext_transmission)
        this validator has no check for at all. "auth" does not contain
        "authentication", so it correctly falls through to no-checks here
        instead of running an unrelated check and mislabelling its result as
        evidence for that unrelated claim -- the reproduced false-confirmation
        bug in REPORT_2026-10-15_decisive_reproducibility.md (6/30 findings
        per run carried a confirmed username-enumeration result that was
        evidence for a completely different claim)."""
        low = (vc or "").strip().lower()
        if _is_expiry_class(low):
            return ["expiry"]
        from harness.categories import canonicalize
        if canonicalize(low) == SESSION_ID_IN_URL or (
                low in self.finding_classes and ("url" in low or "exposed session" in low)):
            return ["url_exposure"]
        if "fixation" in low:
            return ["fixation"]
        if "weak" in low or "password polic" in low:
            return ["weak"]
        if "enum" in low:
            return ["enum"]
        if _is_logout_class(low):
            return ["logout"]
        if "2fa" in low or "mfa" in low or "two" in low or "multi" in low or "second factor" in low:
            return ["mfa"]
        if "authentication" not in low:
            return []
        if (exchange.method or "").upper() not in ("POST", "PUT"):
            # A read is no login: only an identifier-in-query lookup is checked.
            return ["enum"] if _query_identifier(exchange) is not None else []
        path = urlsplit(exchange.url).path.lower()
        fields, _ = _parse_body(exchange)
        checks = []
        is_register = "regist" in path or "signup" in path or "sign-up" in path
        if is_register:
            checks.append("weak")
        else:
            checks.append("fixation")
            if _find_key(fields, _USER_KEYS):
                checks.append("enum")
            # A password present + a login (not register) flow may gate a 2nd factor.
            if _find_key(fields, _PASS_KEYS):
                checks.append("mfa")
        return checks

    # --- token expiry (session_expiry, WSTG-SESS-07) ---------------------------
    def _check_token_expiry(self, exchange) -> ValidationResult:
        """Owner decision 2026-11-19: a session bearer JWT with no exp
        claim confirms as its own finding. The JWTs read are the session tokens
        the run already holds: the captured login response's token, the captured
        request's credential headers, and the run identities' credential headers.
        Nothing is sent. Evidence names where each token was found and its claim
        names, never a token or claim value."""
        fc = "session_expiry"
        found = _session_jwts(exchange, self.run_context, identities=True)
        if not found:
            return ValidationResult(
                self.name, "skipped", fc,
                summary="Token expiry not tested: the capture and the run's identities hold no "
                        "session JWT (an opaque token's lifetime is not visible). Nothing was "
                        "sent.")
        # A token the captured exchange holds first -- that exchange is the
        # proof's one artifact -- then a run identity's.
        lasting = sorted(((where, shape, source) for where, _c, never, shape, source in found if never),
                         key=lambda row: row[2] == "identity")
        rows = "; ".join(f"{where}: claims {', '.join(claims) or '(none)'}"
                         for where, claims, *_rest in found[:4])
        if lasting:
            where, shape, source = lasting[0]
            result = ValidationResult(
                self.name, "confirmed", fc, confidence=0.85,
                summary=(f"Session token never expires: {where} is a JWT with no exp claim "
                         f"(token shape {shape}: issuer and claim names, hashed)."),
                evidence=f"Decoded {len(found)} session JWT(s) the run holds ({rows}). "
                         f"{len(lasting)} of them carry no exp claim, so the server issues a "
                         f"session token that stays valid until its signing key changes. "
                         f"Decoded only; nothing was sent. Token values redacted.",
                raw_output=json.dumps({"check": "token_expiry",
                                       "tokens": [{"where": w, "claims": c, "exp": not n, "shape": s}
                                                  for w, c, n, s, _src in found]}),
                mechanism_classes=(fc,))
            if source != "identity":
                return result.with_artifacts(attack=self._captured_artifact(exchange, shape) or None)
            return result
        return ValidationResult(
            self.name, "not_confirmed", fc, confidence=0.0,
            summary=f"Session token expires: every session JWT the run holds ({len(found)}) "
                    f"carries an exp claim.",
            evidence=f"Decoded {rows}. Decoded only; nothing was sent. Token values redacted.")

    def _captured_artifact(self, exchange, shape: str) -> str:
        """The captured exchange that holds the token, recorded once under
        the case as an OBSERVATION (it was read, not sent), redacted, with this
        check's proof shape. "" outside a run with a case scope."""
        from harness import security
        from harness.tool_artifacts import case_run, record_tool_exchange
        rc, case_ref = case_run(self.run_context)
        if rc is None:
            return ""
        return record_tool_exchange(
            rc, case_ref, tool="captured.exchange", url=exchange.url,
            request={"method": exchange.method, "url": security.redact_secrets_in_url(exchange.url),
                     "headers": security.redact_headers(dict(exchange.request_headers or {})),
                     "body": security.redact_secrets_in_body(exchange.request_body)},
            response={"status": exchange.response_status,
                      "headers": security.redact_headers(dict(exchange.response_headers or {})),
                      "body": security.redact_secrets_in_body(exchange.response_body)},
            complete=True, observation=True,
            known_values=tuple((exchange.request_headers or {}).values()),
            extra={"proof_shape": "captured_observation", "check": "token_expiry",
                   "token_shape": shape})
