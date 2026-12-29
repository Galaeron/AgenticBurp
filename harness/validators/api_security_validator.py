"""
API Security Validator

Active validator covering three of the API-security agent's checks that
lend themselves to a concrete probe from a single captured exchange:

1. Mass assignment -- resend a JSON body with an extra unexpected field;
   confirmed only on a controlled change: a baseline GET shows the field absent
   or holding another value, the write is accepted (2xx), and an independent
   read-back shows the submitted value. An echo, a field already set, or no
   readable baseline is a candidate. The field is harness-invented metadata.
2. Unbounded resource consumption -- resend with a very large
   limit/count/page_size query parameter and see if the server caps it.
   Confirmed only when the answer's item list follows the requested limit:
   more than _UNBOUNDED_MIN_ITEMS items for the huge limit, and at most
   _SMALL_LIMIT for a control request asking for _SMALL_LIMIT, with no
   declared cap below the count. A large body alone is a candidate.

A probe that was refused, got no response or met the target's rate limiter
(a 429/503, FIX-429) is neither a pass nor a failure: the check is incomplete
(blocked when every probe was refused), never a sign that the endpoint is safe.

3. Excessive data exposure -- replay the captured GET as its own principal.
   Confirmed only when the answer holds an unmasked field from a fixed
   credential-secret allowlist (password or hash, TOTP/2FA secret, API key or
   token, session token, card PAN) on an object owned by an identified
   account: another account's object, or the caller's own object for a secret
   about the caller (password hash, TOTP secret). Owners come from the run's
   registered sessions and observed account identifiers, never from a merely
   different id. A second read as the caller must show the same value and an
   anonymous read is the control.
   A secret in the caller's own session token (a JWT claim) is a proof about the
   token, which every endpoint would show: it never confirms the finding under test
   (a field list, sequential ids, public data) and is filed once per run as a finding
   of its own (`own_subject`, BN-1).
   Routed by response evidence as well as by label: a finding of any class on a
   captured GET whose response holds an allowlisted field with an unmasked value
   also reaches this check (`exposure_fields`). An access-matrix answer that the
   caller may read the object type (`allowed`) stops a confirmation.

API-versioning/inventory issues stay agent-only (whether an endpoint "looks"
deprecated or internal is judgment), and this validator says so explicitly.
"""

from __future__ import annotations
import json as jsonlib
import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse, parse_qs, urlunparse

from .factory import build_validator as _build_validator
from . import effects as fx
from .base import Validator, ValidationResult
from .send_failures import write_shortfall
from .api_security_exposure import (
    _claim_hits, _claim_identity_keys, _credential_jwts, _exposure_hits, _SECRET_FIELDS, _SELF_SECRETS,
    exposure_evidence,
)
from harness import guardrails
from harness.intermediary_block import throttled
from harness.private_sends import Keeper
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.api_security")

_MASS_ASSIGNMENT_PROBE_FIELD = "harnessProbeIsAdmin"
_LIMIT_PARAM_NAMES = {"limit", "count", "page_size", "pagesize", "per_page", "perpage", "size", "max"}
# L5: an item count above this, for limit=999999, that drops to at most
# _SMALL_LIMIT when _SMALL_LIMIT is asked for, shows the page size follows the
# client's limit with no cap at or below that count. Owner-tunable.
_UNBOUNDED_MIN_ITEMS = 1000
_SMALL_LIMIT = 2
_HUGE_LIMIT = 999999
# Keys under which an answer may declare the page size it applied.
_CAP_KEYS = {"limit", "max_limit", "maxlimit", "page_size", "pagesize", "per_page", "perpage",
             "max_page_size", "maxpagesize", "cap", "max"}

@dataclass
class ApiSecurityTestResult:
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    checked: bool = True
    candidate: bool = False  # signal seen, proof missing -- never a confirmation
    # Why the probe did not complete, never a pass: "blocked" (refused before it
    # was sent), "error" (sent, no response), "readback" (an accepted write
    # whose read-back got no response).
    incomplete: str = ""
    guardrail: Any = None  # G2b: a Guardrail (or its dict) that held this probe; not in to_dict

    def to_dict(self) -> dict:
        return {
            "test": self.test_name, "passed": self.passed, "severity": self.severity,
            "detail": self.detail, "evidence": self.evidence,
            "vulnerable": self.vulnerable, "checked": self.checked, "candidate": self.candidate,
            "incomplete": self.incomplete,
        }


# What a vulnerable probe proves.
_PROVES = {"Mass Assignment Probe": "mass_assignment", "Unbounded Limit Probe": "unbounded resource consumption"}


def _proved_by(tests: list[ApiSecurityTestResult]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(_PROVES[t.test_name] for t in tests))


def _incomplete(test_name: str, kind: str, detail: str, guardrail=None) -> ApiSecurityTestResult:
    return ApiSecurityTestResult(test_name, False, "low", detail, "", checked=False, incomplete=kind,
                                 guardrail=guardrail)


def field_values(value: Any, field: str, _depth: int = 0) -> list:
    """Every value `field` holds in parsed JSON (nested too); plane_observations uses it."""
    if _depth > 8:
        return []
    out = []
    if isinstance(value, dict):
        if field in value:
            out.append(value[field])
        value = list(value.values())
    if isinstance(value, list):
        for v in value:
            out += field_values(v, field, _depth + 1)
    return out


def _probe_values(value: Any) -> list:
    return field_values(value, _MASS_ASSIGNMENT_PROBE_FIELD)


def _holds(values: list, submitted: bool) -> bool:
    # Identity, not equality: JSON 1 or 0 is not the boolean that was sent.
    return any(v is submitted for v in values)


def _lists(text: str) -> dict:
    """{path: length} of every list in a JSON answer, at the top level or under
    up to two levels of wrapper objects; {} when the answer is not JSON."""
    try:
        data = jsonlib.loads(text)
    except (ValueError, TypeError):
        return {}
    out: dict = {}

    def walk(value, path):
        if isinstance(value, list):
            out[path] = len(value)
        elif isinstance(value, dict) and len(path) < 2:
            for k, v in value.items():
                walk(v, path + (str(k),))
    walk(data, ())
    return out


def _declared_cap(text: str, requested: int) -> int | None:
    """The smallest page size the answer declares (a cap key at the top level or
    one level down) below the requested limit, else None."""
    try:
        data = jsonlib.loads(text)
    except (ValueError, TypeError):
        return None
    found = []
    for obj in [data] + (list(data.values()) if isinstance(data, dict) else []):
        if isinstance(obj, dict):
            found += [v for k, v in obj.items() if str(k).lower() in _CAP_KEYS
                      and isinstance(v, int) and not isinstance(v, bool) and v < requested]
    return min(found) if found else None


def _limit_url(parsed, qs: dict, limit_param: str, value: int) -> str:
    new_qs = dict(qs)
    new_qs[limit_param] = [str(value)]
    flat_qs = "&".join(f"{k}={v[0]}" for k, v in new_qs.items())
    return urlunparse(parsed._replace(query=flat_qs))


@dataclass
class _ExposureRun:
    """One exposure check: the captured GET, its caller and the headers it is replayed with."""
    finding: Any
    exchange: Any
    run: Any
    cross: Any
    identities: list
    source: dict | None
    caller: Any
    anonymous: bool
    headers: dict
    anon_headers: dict
    principal_for: Any


def _exposure_token_hits(er: _ExposureRun, baseline) -> list:
    """Credential material inside the caller's own session token (a JWT whose
    payload carries its password hash or second-factor seed), counted only
    when the server accepted that token on this replay: it issued it."""
    if not 200 <= (baseline.status or 0) < 300:
        return []
    return [(path, er.caller.id, f"session token ({name})", kind)
            for name, claims in _credential_jwts(er.headers)
            for path, kind in _claim_hits(name, claims)]


@dataclass
class _MassAssignment:
    """One mass-assignment probe: the write it sends and what its reads saw."""
    exchange: Any
    url: str
    headers: dict
    body: dict
    baseline_note: str = ""
    before: list | None = None
    submitted: bool = True
    response: Any = None
    after: Any = None
    after_note: str = ""
    loc_state: Any = None
    loc_url: str = ""
    unread: str = ""  # L4: an accepted write's read-back that got no response


def _ma_before_desc(before: list | None, baseline_note: str) -> str:
    if before is None:
        return f"could not be read {baseline_note}"
    if not before:
        return "absent"
    return "holding " + ", ".join(jsonlib.dumps(v) for v in before)


def _ma_confirmed(url: str, before_desc: str, value: str, status: int) -> ApiSecurityTestResult:
    field = _MASS_ASSIGNMENT_PROBE_FIELD
    return ApiSecurityTestResult(
        "Mass Assignment Probe", False, "medium",
        f"An unexpected field ({field}), {before_desc} in a baseline read of {url}, was sent as "
        f"{value} in an accepted write (status {status}), and an independent read-back of {url} "
        f"shows the submitted value -- the endpoint binds request-body fields it does not expect "
        f"into the stored object, without an allowlist of settable fields. {field} is "
        f"harness-invented metadata: this shows that unknown fields are stored, not that a "
        f"protected property (role, isAdmin, etc.) can be changed; test those explicitly before "
        f"claiming privilege escalation",
        f"Baseline GET {url} -> {field} {before_desc}; write status {status} with {field}={value}; "
        f"read-back GET {url} -> {field}={value}",
        vulnerable=True,
    )


class ApiSecurityValidator(Validator):
    """Validator for mass assignment and unbounded resource-consumption issues."""

    name = "api_security_validator"
    finding_classes = {"api_security", "api security", "mass assignment", "mass_assignment",
                        "excessive data exposure", "unbounded resource consumption"}
    results_name_mechanism = True
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, timeout: float = 10.0, max_redirects: int = 0):
        self.run_context = None
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

    def get_name(self) -> str:
        return "api_security_validator"

    def get_capability(self) -> str:
        return "api_security_validation"

    def get_execution_plane(self) -> str:
        return "local_tool"

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        """By label, or -- whatever the label -- by an allowlisted unmasked secret
        field in the captured GET's response or the finding's evidence body."""
        return super().applies(finding, exchange) or bool(exposure_evidence(finding, exchange))

    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        """The label half of applies(). A finding routed here by response
        evidence alone is bound only by the exposure result's own mechanism
        (data exposure; access control when another account's object leaked)."""
        return Validator.applies(self, finding, exchange)

    def _routed_by_evidence(self, finding, exchange) -> bool:
        return (not super().applies(finding, exchange)
                and bool(exposure_evidence(finding, exchange)))

    def plan(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness.models import TestPlan
        from harness.categories import canonicalize
        import hashlib

        # Plan ID must incorporate the FULL exchange, not just the URL --
        # see cors_validator.py's plan() for the real, live-reproduced
        # collision this fixes (two different real requests to the same
        # URL producing the same plan_id and clobbering each other).
        exchange_hash = hashlib.sha256(
            jsonlib.dumps(exchange.model_dump(), sort_keys=True).encode()
        ).hexdigest()[:16]
        plan_id = f"api_sec_test_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale=f"API security validation for {finding.vulnerability_class}",
            success_signals=["Confirm mass assignment or unbounded resource consumption"],
            source_exchange_hash=exchange_hash,
        )

    async def _mass_assignment_from_read(self, finding: Finding, exchange: HttpExchange):
        """An update with no captured body (or only the crawler's guess)
        is probed by the sequence leg with a body built from the object's own read
        (settable fields only, snapshot restored and verified)."""
        seq = _build_validator("sequence", run_context=self.run_context,
                              allowed_hosts=list(getattr(self, "allowed_hosts", None) or []),
                              timeout=getattr(self, "timeout", 10.0))
        res = await seq.validate_from_read(exchange)
        res.validator = self.get_name()
        res.finding_class = finding.vulnerability_class
        if res.confirmed:
            res.mechanism_classes = ("mass_assignment",)
        return res

    async def validate(self, finding: Finding, exchange: HttpExchange) -> Any:
        tests: list[ApiSecurityTestResult] = []
        fc = finding.vulnerability_class.lower().replace("_", " ")

        if "excessive data exposure" in fc or self._routed_by_evidence(finding, exchange):
            return await self._probe_exposure(finding, exchange)

        if "versioning" in fc or "inventory" in fc:
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary="Whether an endpoint looks deprecated or internal is judgment -- not "
                        "mechanically confirmable by resending a request. Needs manual review.",
                evidence="", raw_output="[]")

        from harness.models import request_body_is_placeholder
        from .sequence_validator import needs_read_body
        if needs_read_body(exchange):
            return await self._mass_assignment_from_read(finding, exchange)

        try:
            if (exchange.method.upper() in ("POST", "PUT", "PATCH") and exchange.request_body
                    and not request_body_is_placeholder(exchange)):
                # A harness-guessed placeholder body is never sent as the
                # write: it holds none of the endpoint's real fields.
                result = await self._probe_mass_assignment(exchange, finding)
                if result is not None:
                    tests.append(result)

            limit_result = await self._probe_unbounded_limit(exchange)
            if limit_result is not None:
                tests.append(limit_result)

            if not tests:
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0,
                    summary="Neither mass-assignment (needs a JSON POST/PUT/PATCH body) nor "
                            "unbounded-limit (needs a limit/count/page_size-style parameter) "
                            "checks applied to this exchange",
                    evidence="", raw_output="[]")

            vulnerable_tests = [t for t in tests if t.vulnerable]
            candidate_tests = [t for t in tests if t.candidate and not t.vulnerable]
            incomplete_tests = [t for t in tests if t.incomplete]
            vulnerable = bool(vulnerable_tests)
            summary_parts = []
            if vulnerable_tests:
                summary_parts.append(f"API security issue(s) confirmed: {len(vulnerable_tests)}")
                for t in vulnerable_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            elif candidate_tests:
                summary_parts.append("Candidate only, not confirmed:")
                for t in candidate_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            elif incomplete_tests:
                # L4: a probe that was refused, got no response or could not be
                # made safely did not pass.
                summary_parts.append(f"API security check incomplete: {len(incomplete_tests)} of "
                                     f"{len(tests)} probe(s) did not complete; not a negative result:")
                for t in incomplete_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            else:
                summary_parts.append("No mass assignment or unbounded resource consumption confirmed")
                # A create handed to write_integrity says what its read-back showed.
                for t in tests:
                    if t.detail.startswith("Create replayed by write_integrity"):
                        summary_parts.append(f"  - {t.test_name}: {t.detail}")

            if vulnerable:
                status, confidence = "confirmed", 0.75
            elif candidate_tests:
                status, confidence = "inconclusive", 0.4
            elif incomplete_tests:
                status = ("blocked" if all(t.incomplete == "blocked" for t in tests)
                          else "inconclusive")
                confidence = 0.0
            else:
                status, confidence = "not_confirmed", 0.2
            held = next((g for g in (guardrails.Guardrail.from_dict(t.guardrail) for t in tests) if g), None)
            if held and (vulnerable or candidate_tests):   # a partial run names the held probe
                summary_parts.append(f"(a probe a guardrail ({held.code}) held was not tested)")
            return ValidationResult(
                validator=self.get_name(),
                status=status,
                finding_class=finding.vulnerability_class, confidence=confidence,
                summary=" ".join(summary_parts),
                evidence=self._build_evidence(tests),
                raw_output=self._build_raw_output(tests),
                guardrail=held.to_dict() if held else None,
                mechanism_classes=_proved_by(vulnerable_tests),
            )
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"API security validation error: {e}")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"API security validation failed: {e}", evidence="", raw_output=str(e),
            )

    async def _probe_exposure(self, finding, exchange):
        """Sensitive-field exposure: replay the captured GET as its own principal and
        confirm only an unmasked credential secret (_SECRET_FIELDS) on an object of
        an identified account -- another account's object, or the caller's own
        object for a secret about the caller itself (_SELF_SECRETS). Two replays as
        the caller (baseline, attack) must show the same value, so a per-response
        nonce is never a stored secret; an anonymous replay is the control."""
        er = self._exposure_run(finding, exchange)
        if isinstance(er, ValidationResult):
            return er
        baseline = await self._exposure_send(er, True)
        if not baseline.ok or throttled(baseline.status):
            return self._exposure_unsent(er, baseline, "baseline")
        accounts = self._exposure_accounts(er.identities, er.run, er.principal_for)
        hits = _exposure_hits(baseline, accounts, er.caller.id, er.anonymous)
        token_hits = _exposure_token_hits(er, baseline)
        if not hits and not token_hits:
            return self._exposure_result(finding, "not_confirmed",
                                         "No unmasked credential secret on an object of an "
                                         "identified account, and none in the claims of the "
                                         "caller's session token").with_artifacts(baseline=baseline)
        attack = await self._exposure_send(er, True)
        if not attack.ok or throttled(attack.status):
            return self._exposure_unsent(er, attack, "repeat")
        repeat = {h[:2]: h for h in _exposure_hits(attack, accounts, er.caller.id, er.anonymous)}
        stable = [h for h in hits if repeat.get(h[:2]) == h]
        if not 200 <= (attack.status or 0) < 300:
            token_hits = []
        if not stable and not token_hits:
            return self._exposure_result(finding, "not_confirmed",
                                         "The credential-like value changed between two reads "
                                         "as the same principal (a per-response value, not a "
                                         "stored secret)").with_artifacts(baseline=baseline, attack=attack)
        stable, declared = self._exposure_declared(er, stable)
        if declared is not None:
            return declared.with_artifacts(baseline=baseline, attack=attack)
        controls, anon_leaks, unsent = await self._exposure_control(er, accounts, stable)
        if unsent is not None:
            return unsent
        return self._exposure_confirmed(er, stable, token_hits, anon_leaks, baseline.status
                                        ).with_artifacts(baseline=baseline, attack=attack, controls=controls)

    def _exposure_result(self, finding, status, summary, evidence="", limitation="", other_account=False,
                         guardrail=None):
        """The exposure check's ValidationResult. What an exposure proof proves: a data
        exposure, plus an object-level access-control break when the secret is
        another account's."""
        proves = ("excessive data exposure", "info_disclosure") + (
            ("idor",) if other_account else ())
        return ValidationResult(self.get_name(), status, finding.vulnerability_class,
                                confidence=0.9 if status == "confirmed" else 0.0,
                                summary=summary, evidence=evidence, limitation=limitation, guardrail=guardrail,
                                mechanism_classes=proves if status == "confirmed" else ())

    def _exposure_run(self, finding, exchange):
        """The exposure check's caller and replay headers, or the skipped result when
        the capture is not a GET, has no run, or its principal is not identified."""
        from harness.security import is_identity_credential_header
        from .cross_identity_validator import _auth_signature, _principal_for, _source_identity

        if (exchange.method or "GET").upper() != "GET":
            return self._exposure_result(finding, "skipped",
                                         "Sensitive-field exposure is checked on a captured GET only")
        run = self.run_context
        if run is None:
            return self._exposure_result(finding, "skipped",
                                         "Sensitive-field exposure needs a run with registered sessions")
        cross = _build_validator("cross_identity", run_context=run, allowed_hosts=[])
        identities = cross._run_identities(urlparse(exchange.url).hostname or "")
        signature = _auth_signature(exchange.request_headers)
        source = _source_identity(identities, signature)
        token_bound = False
        if source is None and signature:
            # Credentials not byte-equal to a session's (server cookies added,
            # or a token from before a refresh) but carrying a token the run issued
            # to exactly one identity: the capture is that identity's request.
            from harness import run_tokens
            source = run_tokens.issued_identity(identities, exchange.request_headers,
                                                getattr(run, "sessions", None))
            token_bound = source is not None
        # A capture with no credentials at all is
        # an anonymous caller's read. It proves a data exposure only: no owner is
        # compared (BOLA/BFLA stays authz.owners-bound) and no missing-auth claim
        # is made (that stays authz.protected_paths-bound).
        anonymous = source is None and not signature
        if source is None and not anonymous:
            return self._exposure_result(finding, "skipped",
                                         "The captured GET's principal is not a registered session "
                                         "(its credentials carry no token this run issued)")
        if anonymous:
            import harness.principals as _pr
            caller = _pr.Principal.anonymous()
        else:
            caller = _principal_for(source)
            if caller.provisional or caller.is_anonymous:
                return self._exposure_result(finding, "skipped",
                                             "An identified account is required for exposure proof")

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in {"host", "content-length"}}
        if token_bound:
            # Replay as the identity's current session: its own credentials, never
            # the capture's (an earlier token, or cookies the server set).
            headers = {k: v for k, v in headers.items() if not is_identity_credential_header(k)}
            headers.update(source.get("headers") or {})
        anon_headers = {k: v for k, v in headers.items() if not is_identity_credential_header(k)}
        return _ExposureRun(finding, exchange, run, cross, identities, source, caller, anonymous,
                            headers, anon_headers, _principal_for)

    async def _exposure_send(self, er: _ExposureRun, as_caller: bool):
        """One replay of the captured GET, as the caller or anonymously."""
        from harness.run_context import TypedRequest
        return await er.run.executor().execute(
            TypedRequest("GET", er.exchange.url, headers=er.headers if as_caller else er.anon_headers),
            capability=self.get_name(),
            session_ref=(er.source.get("session_ref") if as_caller and er.source is not None
                         else er.cross._anonymous_session_ref()))

    def _exposure_unsent(self, er: _ExposureRun, out, role):
        """A replay that was refused, errored or met the rate limiter: the check is incomplete."""
        why = throttled(out.status) if out.ok else out.error or out.outcome
        status = "error" if out.outcome == "error" else "inconclusive" if out.ok else "blocked"
        return self._exposure_result(er.finding, status,
                                     f"Exposure {role} replay was not answered ({why}); the check is "
                                     "incomplete, not a pass", limitation=why,
                                     guardrail=guardrails.from_outcome(out))

    def _exposure_declared(self, er: _ExposureRun, stable):
        """(stable, None), keeping only the caller's own hits when the access matrix
        declares the read allowed; (stable, not_confirmed result) when none remain."""
        allowed = self._declared_visible(er.exchange, er.caller)
        if allowed is None:
            return stable, None
        caller = er.caller
        declared = [h for h in stable if h[1] != caller.id]
        stable = [h for h in stable if h[1] == caller.id]
        if stable:
            return stable, None
        return stable, self._exposure_result(
            er.finding, "not_confirmed",
            f"The access matrix declares that {caller.id} "
            f"(role {allowed['role']}) may {allowed['action']} "
            f"{allowed['object_type']} objects (operator "
            f"{allowed['operator']}); {len(declared)} other-account "
            "credential field(s) are not an exposure under that "
            "expectation")

    async def _exposure_control(self, er: _ExposureRun, accounts, stable):
        """(controls, (path, owner) keys an anonymous read also shows, unsent result or None)."""
        if er.anonymous:
            # The caller IS the anonymous read: its two reads are the evidence.
            return [], {h[:2] for h in stable}, None
        control = await self._exposure_send(er, False)
        if not control.ok:
            return [], set(), self._exposure_unsent(er, control, "anonymous control")
        return [control], {h[:2] for h in _exposure_hits(control, accounts, er.caller.id)}, None

    def _exposure_confirmed(self, er: _ExposureRun, stable, token_hits, anon_leaks, baseline_status):
        """The confirmed result: one evidence entry per stable field and token claim."""
        caller, anonymous = er.caller, er.anonymous
        evidence = " | ".join(
            [f"field={path}; object={obj}; owner={owner}; reader={caller.id}; "
             f"{'own credential secret' if owner == caller.id else 'another account'}; "
             + ("read with no credentials, twice; " if anonymous else
                f"anonymous read {'also shows it' if (path, owner) in anon_leaks else 'does not'}; ")
             + "value=[withheld]"
             for path, owner, obj, _digest in stable]
            + [f"claim={path}; {kind} in the caller's {where}, which the server accepted on "
               f"this GET (HTTP {baseline_status}, twice); a JWT payload is readable by anyone "
               f"holding the token; anonymous read carries no token; value=[withheld]"
               for path, _owner, where, kind in token_hits])
        parts = ([f"returns {len(stable)} unmasked credential field(s)"] if stable else []) + (
            [f"accepts a session token whose payload carries {len(token_hits)} credential "
             f"secret(s) ({', '.join(sorted({k for *_x, k in token_hits}))})"] if token_hits else [])
        if not stable:
            # Same wording on every endpoint up to "(probed once per origin": one finding a run.
            result = self._exposure_result(
                er.finding, "confirmed", f"Credential-secret exposure confirmed: the API {parts[0]}, as "
                f"{caller.id} (probed once per origin; shown on GET {er.exchange.url})", evidence)
            result.own_subject = True
            return result
        result = self._exposure_result(er.finding, "confirmed",
                                       f"Credential-secret exposure confirmed: GET {er.exchange.url} as "
                                       f"{caller.id} " + " and ".join(parts),
                                       evidence, other_account=not anonymous and any(
                                           owner != caller.id for _p, owner, *_r in stable))
        # q42: a sensitive field class exposed (the "unmasked credential field" fact)
        result.impact_facts = {"field_classes": ["credential"]}
        return result

    @staticmethod
    def _declared_visible(exchange, caller) -> dict | None:
        """The operator's access-matrix answer `allowed` for the caller (by role,
        account id or `*`) reading this route's object type, else None. A
        proposed, `unknown` or restrictive answer is never returned, so only an
        explicit operator answer can stop a confirmation."""
        from harness import access_matrix
        from harness.engagement import normalize_path
        try:
            shape = access_matrix.object_and_action("GET", normalize_path(exchange.url))
            if shape is None:
                return None
            found = access_matrix.expectation_for(
                None, urlparse(exchange.url).netloc, getattr(caller, "role", "") or "",
                shape[0], shape[1], principal_id=str(caller.id))
        except Exception:  # boundary: logged at debug
            log.debug("access-matrix lookup failed", exc_info=True)
            return None
        return found if found and found.get("answer") == "allowed" else None

    @staticmethod
    def _exposure_accounts(identities, run, principal_for) -> dict:
        """principal id -> the account keys that name it: its own id plus the
        account identifiers this run observed it holding (self_ownership). A
        differing id alone never names an owner."""
        accounts = {}
        ownership = getattr(run, "self_ownership", None)
        for ident in identities:
            principal = principal_for(ident)
            if principal.provisional or principal.is_anonymous:
                continue
            keys = {str(principal.id)}
            if ownership is not None:
                keys.update(ownership._account(principal))
            # The account a session's own token names (its email and user id claims).
            for _name, claims in _credential_jwts(ident.get("headers") or {}):
                keys.update(_claim_identity_keys(claims))
            accounts.setdefault(principal.id, set()).update(keys)
        return accounts

    @staticmethod
    def _captured_create(exchange: HttpExchange) -> bool:
        """A POST to a collection that the capture shows created an object (201
        Created, or a Location header, or any 2xx to a sign-up): replaying it creates
        another one, or collides with the captured account."""
        from .write_integrity_support import _is_create, is_signup
        if not _is_create(exchange):
            return False
        if 200 <= (exchange.response_status or 0) < 300 and is_signup(exchange):
            return True
        headers = {str(k).lower() for k in (exchange.response_headers or {})}
        return exchange.response_status == 201 or "location" in headers

    async def _probe_create_mass_assignment(self, exchange: HttpExchange, finding) -> ApiSecurityTestResult:
        """Mass assignment at create, run by write_integrity's create engine on the
        same run: a uniquified plain create as the positive control, the same
        create with the canonical privileged fields (role/isAdmin/...), each read
        back and deleted again under its restore rule. A create this harness
        cannot undo is not sent here."""
        from .write_integrity_validator import MASS_ASSIGNMENT_CREATE, WriteIntegrityValidator
        name = "Mass Assignment Probe"
        run = self.run_context
        if run is None:
            return _incomplete(name, "blocked", "A replayed create needs a run (sessions, change "
                                                "log, restore); nothing was written")
        leg = _build_validator("write_integrity", run_context=run,
                              allowed_hosts=[urlparse(exchange.url).hostname or ""],
                              allow_writes=bool(run.gate.config.allow_mutating_replay))
        probe = (finding.model_copy(update={"vulnerability_class": MASS_ASSIGNMENT_CREATE})
                 if finding is not None and hasattr(finding, "model_copy") else None)
        if probe is None:
            from harness.models import Finding
            probe = Finding(vulnerability_class=MASS_ASSIGNMENT_CREATE, severity="medium",
                            confidence=0.5, summary="mass assignment at create",
                            evidence="", suggested_test="", basis="derived")
        got = await leg.validate(probe, exchange)
        detail = f"Create replayed by write_integrity mass_assignment_create: {got.summary}"
        evidence = got.evidence or ""
        if got.status == "confirmed":
            return ApiSecurityTestResult(name, False, "high", detail, evidence, vulnerable=True)
        if got.status == "supported":
            return ApiSecurityTestResult(name, True, "medium", detail, evidence, candidate=True)
        if got.status == "not_confirmed":
            return ApiSecurityTestResult(name, True, "low", detail, evidence)
        kind = "blocked" if got.status in ("skipped", "blocked") else "error"
        return ApiSecurityTestResult(name, False, "low", detail, evidence, checked=False, incomplete=kind,
                                     guardrail=got.guardrail)

    async def _probe_mass_assignment(self, exchange: HttpExchange, finding=None) -> ApiSecurityTestResult | None:
        try:
            body = jsonlib.loads(exchange.request_body)
        except (jsonlib.JSONDecodeError, TypeError):
            return None
        if not isinstance(body, dict):
            return None
        if self._captured_create(exchange):
            # Replaying a create verbatim collides with the captured object (a
            # unique email/username) and leaves an object nobody deletes.
            return await self._probe_create_mass_assignment(exchange, finding)

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}
        headers["User-Agent"] = self.user_agent
        headers.setdefault("Content-Type", "application/json")
        case_ref = (getattr(finding, "finding_id", "") or "") if finding is not None else ""
        short = write_shortfall(self.run_context, self.get_name(), case_ref, exchange.method or "POST", 1,
                                "the mass-assignment write")
        if short is not None:
            return _incomplete("Mass Assignment Probe", "blocked", short[0], short[1])
        ma = _MassAssignment(exchange, exchange.url, headers, body)
        try:
            async with GatedAsyncClient(
                self.run_context.gate, self.get_name(), run_context=self.run_context, case_ref=case_ref,
                timeout=self.timeout, follow_redirects=False, max_redirects=self.max_redirects,
            ) as client:
                await self._ma_write(client, ma)
        except SafetyGateBlocked as e:
            return _incomplete("Mass Assignment Probe", "blocked",
                               f"Write not sent: refused by the safety gate ({e.decision.reason})",
                               guardrails.from_authorization(e.decision))
        except Exception as e:  # boundary: error outcome recorded
            log.debug(f"Mass assignment probe failed: {e}")
            return _incomplete("Mass Assignment Probe", "error",
                               f"Write got no response: {type(e).__name__}: {e}")
        return self._ma_verdict(ma)

    async def _ma_write(self, client, ma: _MassAssignment) -> None:
        """Baseline read, the probed write, and the read-backs of an accepted write."""
        from harness import global_throttle
        exchange, url = ma.exchange, ma.url
        # E1: a field that already reads true before a write that changes
        # nothing is not mass assignment. Read the object first, and send
        # a value it does not already hold (false when an earlier probe
        # left it true), so the read-back can show a controlled change.
        baseline, ma.baseline_note, _ = await self._read_state(client, exchange, url)
        ma.before = None if baseline is None else _probe_values(baseline)
        ma.submitted = not (ma.before is not None and _holds(ma.before, True))
        probed_body = dict(ma.body)
        probed_body[_MASS_ASSIGNMENT_PROBE_FIELD] = ma.submitted
        await global_throttle.acquire(self.run_context)
        ma.response = response = await client.request(
            exchange.method, url,
            headers=ma.headers, content=jsonlib.dumps(probed_body),
        )
        # An echo is not persistence (a 400 that names the field to
        # reject it echoes it too). Only an accepted write is re-read,
        # with an independent GET of the object that was baselined.
        if not 200 <= response.status_code < 300:
            return
        ma.after, ma.after_note, answered = await self._read_state(client, exchange, url)
        if not answered:
            ma.unread = ma.after_note
        ma.loc_url = self._created_location(exchange, response)
        if ma.loc_url and not (ma.after is not None and _holds(_probe_values(ma.after), ma.submitted)):
            ma.loc_state, loc_note, answered = await self._read_state(client, exchange, ma.loc_url)
            if not answered:
                ma.unread = (ma.unread + " " + loc_note).strip()

    def _ma_verdict(self, ma: _MassAssignment) -> ApiSecurityTestResult:
        """The mass-assignment result from the baseline, the write and its read-backs."""
        try:
            resp_json = ma.response.json()
        except Exception:  # boundary: non-JSON write response: no field comparison
            resp_json = None

        url, before, after_note, loc_url = ma.url, ma.before, ma.after_note, Keeper().url(ma.loc_url)
        field, value = _MASS_ASSIGNMENT_PROBE_FIELD, jsonlib.dumps(ma.submitted)
        status = ma.response.status_code
        stored = ma.after is not None and _holds(_probe_values(ma.after), ma.submitted)
        before_desc = _ma_before_desc(before, ma.baseline_note)
        if stored and before is not None and not _holds(before, ma.submitted):
            return _ma_confirmed(url, before_desc, value, status)
        if stored:
            return self._ma_candidate(
                f"The read-back of {url} shows the submitted {field}={value} after an accepted write "
                f"(status {status}), but the baseline {before_desc}, so no controlled change was shown "
                f"(the value may predate the write).",
                f"Baseline {before_desc}; read-back GET {url} -> {field}={value}")
        if ma.loc_state is not None and _holds(_probe_values(ma.loc_state), ma.submitted):
            return self._ma_candidate(
                f"The write (status {status}) pointed at {loc_url}, which carries the submitted "
                f"{field}={value}, but that object had no baseline before the write, so no controlled "
                f"change was shown.",
                f"Write status {status}; read-back GET {loc_url} -> {field}={value} (no baseline)")
        if _probe_values(resp_json):
            return self._ma_candidate(
                f"The response echoed the unexpected field ({field}) with status {status}, but no "
                f"independent read-back showed the submitted value stored "
                f"{after_note or '(the write was not accepted, so nothing was re-read)'} -- an echo "
                f"alone is not mass assignment (a validation error naming the field echoes it too).",
                f"Status {status}, response contains {field}")
        if before:
            return self._ma_candidate(
                f"{field} was already {before_desc} before the write, and the accepted write of {value} "
                f"(status {status}) did not change it {after_note} -- an earlier probe may have stored "
                f"it, but this attempt did not show the field being bound.",
                f"Baseline GET {url} -> {field} {before_desc}; write status {status} with {field}={value}")
        if ma.unread:
            return _incomplete("Mass Assignment Probe", "readback",
                               f"The write was accepted (status {status}) but its read-back got no "
                               f"response {ma.unread}, so whether {field} was stored is unknown")
        if throttled(status):
            return _incomplete("Mass Assignment Probe", "throttled", f"The write: {throttled(status)}")
        return ApiSecurityTestResult(
            "Mass Assignment Probe", True, "low",
            f"Unexpected field not reflected back (status {status}) and not seen "
            f"persisted {after_note or '(the write was not accepted)'} -- "
            "no evidence of unrestricted mass assignment from this probe",
            f"Status: {status}", vulnerable=False,
        )

    @staticmethod
    def _ma_candidate(detail: str, evidence: str) -> ApiSecurityTestResult:
        return ApiSecurityTestResult(
            "Mass Assignment Probe", True, "medium",
            f"{detail} Candidate only; confirm by re-reading the object.", evidence,
            vulnerable=False, candidate=True,
        )

    @staticmethod
    def _created_location(exchange: HttpExchange, response) -> str:
        """The write's same-origin Location when it names another object."""
        location = response.headers.get("location") or ""
        if not location:
            return ""
        target = urljoin(exchange.url, location)
        a, b = urlparse(exchange.url), urlparse(target)
        return target if (a.scheme, a.netloc) == (b.scheme, b.netloc) and target != exchange.url else ""

    async def _read_state(self, client, exchange: HttpExchange, url: str) -> tuple[Any, str, bool]:
        """GET url with the captured credentials. Returns (state, note, answered):
        state is the parsed JSON of a 2xx answer, else None with a note saying
        why; answered is False when the GET was refused or got no response."""
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "content-type", "host")}
        headers["User-Agent"] = self.user_agent
        try:
            from harness import global_throttle
            await global_throttle.acquire(self.run_context)
            got = await client.request("GET", url, headers=headers)
        except SafetyGateBlocked as e:
            return None, f"(GET blocked by safety gate: {e.decision.reason})", False
        except Exception as e:  # boundary: logged at debug
            log.debug(f"Mass assignment state read failed: {e}")
            return None, f"(GET {url} failed: {type(e).__name__}: {e})", False
        if not 200 <= got.status_code < 300:   # FIX-429: a rate limiter's answer is no answer
            return None, f"(GET {url} -> status {got.status_code})", not throttled(got.status_code)
        try:
            return got.json(), "", True
        except Exception:  # boundary: returns a 'no JSON' note; incomplete, not negative
            return None, f"(GET {url} returned no JSON)", True

    async def _probe_unbounded_limit(self, exchange: HttpExchange) -> ApiSecurityTestResult | None:
        parsed = urlparse(exchange.url)
        qs = parse_qs(parsed.query)
        limit_param = next((p for p in qs if p.lower() in _LIMIT_PARAM_NAMES), None)
        if limit_param is None:
            return None

        probe_url = _limit_url(parsed, qs, limit_param, _HUGE_LIMIT)
        small = small_note = None
        try:
            # The gated client, like the mass-assignment probe, so inside an
            # entered run this probe spends that run (budget, scope, cancellation, TLS).
            async with GatedAsyncClient(
                self.run_context.gate, self.get_name(), run_context=self.run_context,
                timeout=self.timeout, follow_redirects=False, max_redirects=self.max_redirects,
            ) as client:
                from harness import global_throttle
                await global_throttle.acquire(self.run_context)
                response = await client.request(
                    "GET", probe_url,  # pagination is inherently a read operation; never replay the captured method
                    headers={"User-Agent": self.user_agent},
                )
                large = _lists(response.text or "") if response.status_code == 200 else {}
                many = {p: n for p, n in large.items() if n > _UNBOUNDED_MIN_ITEMS}
                if many:
                    # L5: the control. A list that follows the client's limit
                    # shrinks to at most _SMALL_LIMIT items when that is asked for.
                    try:
                        await global_throttle.acquire(self.run_context)
                        small = await client.request(
                            "GET", _limit_url(parsed, qs, limit_param, _SMALL_LIMIT),
                            headers={"User-Agent": self.user_agent})
                    except SafetyGateBlocked as e:
                        small_note = f"refused by the safety gate ({e.decision.reason})"
                    except Exception as e:  # boundary: the note is reported with the probe
                        small_note = f"{type(e).__name__}: {e}"
        except SafetyGateBlocked as e:
            return _incomplete("Unbounded Limit Probe", "blocked",
                               f"{limit_param}={_HUGE_LIMIT} not sent: refused by the safety gate "
                               f"({e.decision.reason})", guardrails.from_authorization(e.decision))
        except Exception as e:  # boundary: error outcome recorded
            log.debug(f"Unbounded limit probe failed: {e}")
            return _incomplete("Unbounded Limit Probe", "error",
                               f"{limit_param}={_HUGE_LIMIT} got no response: {type(e).__name__}: {e}")

        body_len = len(response.text or "")
        if many:
            if small is not None:
                small_lists = _lists(small.text or "") if small.status_code == 200 else {}
                cap = _declared_cap(response.text or "", _HUGE_LIMIT) or 0
                for path, n in many.items():
                    if 0 < small_lists.get(path, 0) <= _SMALL_LIMIT and n > cap:
                        where = ".".join(path) or "the top-level list"
                        return ApiSecurityTestResult(
                            "Unbounded Limit Probe", False, "medium",
                            f"Requesting {limit_param}={_HUGE_LIMIT} returned {n} items in {where}, and "
                            f"requesting {limit_param}={_SMALL_LIMIT} returned {small_lists[path]} -- the "
                            f"page size follows the client's limit with no server-side cap at or below "
                            f"{n} items",
                            f"{limit_param}={_HUGE_LIMIT} -> {response.status_code}, {n} items "
                            f"({body_len} bytes); {limit_param}={_SMALL_LIMIT} -> {small.status_code}, "
                            f"{small_lists[path]} items", vulnerable=True,
                        )
                small_note = (f"{limit_param}={_SMALL_LIMIT} -> status {small.status_code}, "
                              f"list sizes {sorted(small_lists.values()) or 'none'}")
            n = max(many.values())
            return ApiSecurityTestResult(
                "Unbounded Limit Probe", True, "medium",
                f"Requesting {limit_param}={_HUGE_LIMIT} returned a list of {n} items, but the control "
                f"did not show the count following the requested limit ({small_note}) -- the size may "
                f"come from a fixed collection or a cap above {n}. Candidate only.",
                f"{limit_param}={_HUGE_LIMIT} -> {response.status_code}, {n} items, {body_len} bytes",
                vulnerable=False, candidate=True,
            )
        # A very large body to a request for 999999 items is suggestive, not
        # proof: the bytes may come from large items under a cap, or from
        # content that does not follow the limit at all.
        if response.status_code == 200 and body_len > 500_000:
            return ApiSecurityTestResult(
                "Unbounded Limit Probe", True, "medium",
                f"Requesting {limit_param}={_HUGE_LIMIT} returned a {body_len}-byte response, but no "
                f"item list longer than {_UNBOUNDED_MIN_ITEMS} -- the size alone does not show the "
                "server honouring the limit (large items under a cap answer the same way). "
                "Candidate only.",
                f"{limit_param}={_HUGE_LIMIT} -> {response.status_code}, {body_len} bytes",
                vulnerable=False, candidate=True,
            )
        if limited := throttled(response.status_code):
            return _incomplete("Unbounded Limit Probe", "throttled", f"{limit_param}={_HUGE_LIMIT}: {limited}")
        return ApiSecurityTestResult(
            "Unbounded Limit Probe", True, "low",
            f"{limit_param}={_HUGE_LIMIT} returned {body_len} bytes (status {response.status_code}) -- "
            "no evidence of unbounded response size from this probe",
            f"Status: {response.status_code}, size: {body_len}", vulnerable=False,
        )

    def _build_evidence(self, tests: list[ApiSecurityTestResult]) -> str:
        vulnerable = [t for t in tests if t.vulnerable]
        if not vulnerable:
            candidates = [t for t in tests if t.candidate]
            if candidates:
                return "No API security issue confirmed; candidate: " + " | ".join(
                    f"{t.test_name}: {t.evidence}" for t in candidates)
            incomplete = [t for t in tests if t.incomplete]
            if incomplete:
                return "No API security issue confirmed; not completed: " + " | ".join(
                    f"{t.test_name}: {t.detail}" for t in incomplete)
            return "No API security issue confirmed"
        return " | ".join(f"{t.test_name}: {t.evidence} -- {t.detail} ({t.severity})" for t in vulnerable)

    def _build_raw_output(self, tests: list[ApiSecurityTestResult]) -> str:
        return jsonlib.dumps([t.to_dict() for t in tests], indent=2)
