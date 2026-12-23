"""
Safety Gate -- the harness's single, mandatory checkpoint for any active
test that sends a mutating (state-changing) HTTP method or amplifies a
request via repetition/concurrency.

Why this exists (read before touching finding_classes or validators/):
--------------------------------------------------------------------
An earlier version of this harness had 13 validators that blindly
reused the CAPTURED exchange's HTTP method when sending a live probe,
regardless of what technique they were actually testing. A cache-
poisoning check, a CORS check, an OAuth redirect_uri check -- none of
these need to replay a POST/PUT/DELETE to work; they were only doing
it because "reuse the original method" was the path of least resistance
when each validator was written independently. If the originally
captured exchange was itself a mutating request (a real "delete
account," "transfer funds," "redeem coupon" action), those validators
would have silently replayed it live against the target while testing
something completely unrelated.

The fix applied alongside this file: every validator whose technique
doesn't inherently require a mutating method now hardcodes a safe one
(GET, or a fixed method appropriate to its technique) -- removing the
capability entirely is a stronger guarantee than gating it, since code
that cannot send a DELETE cannot accidentally send one regardless of
config, bugs, or later edits.

This module exists for the two remaining techniques where mutating
replay is the ACTUAL POINT of the test and can't be designed away:
- API security's mass-assignment probe (must POST/PUT/PATCH to test
  request-body binding)
- The race-condition validator's concurrent burst (must fire the real
  mutating operation multiple times to observe a check-then-act race)

Everything that passes through here is logged, fails closed on
ambiguity, and is bounded by hard ceilings baked into this file that
CANNOT be raised by config -- only the operator's config can make
things MORE restrictive than these ceilings, never less.
"""

from __future__ import annotations
import collections
import contextvars
import logging
import re
import threading
import time
import urllib.parse
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
from harness.target_request_policy import TargetRequestPolicy

log = logging.getLogger("harness.safety_gate")

# Nominally safe HTTP methods; method classification is not a side-effect claim.
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

# Methods this gate treats as mutating and therefore gated.
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Hard ceilings. These are Python module-level constants, not config
# values -- there is deliberately no config key that can raise them.
# A misconfigured or malicious config.yaml can only lower the
# effective limit (via SafetyGateConfig fields below), never exceed
# these numbers, because the gate takes the min() of the two at
# authorization time (see SafetyGate.authorize_burst).
HARD_MAX_BURST_SIZE = 20
HARD_MAX_MUTATING_REQUESTS_PER_FINDING = 20

# Owner-approved per-check write allowances (2026-10-17). A check listed here
# inherently needs this many mutating sends for ONE case, and uses it instead of
# max_mutating_requests_per_finding; still capped by the hard ceiling above and
# still requiring active_enabled + allow_mutating_replay. The second-order SQLi
# differential plants a TRUE and a FALSE marker under one case reference; with a
# ceiling of 1 its second plant was always refused, so it could never confirm.
# Operators can lower an entry (e.g. back to 1) via validators.mutating_ceiling_by_check.
DEFAULT_MUTATING_CEILING_BY_CHECK = {"second_order_plant": 2}

# graphql-authz-20261201: the ONE capability whose POST may be read as a read, and only
# with validators.graphql_authz.query_as_read: true (off by default, an open owner
# decision). See SafetyGate._graphql_query_read; every other POST stays MUTATING.
GRAPHQL_QUERY_READ_CAPABILITIES = frozenset({"graphql_authz"})

# Patterns the harness must never itself send in a body/URL it
# constructs, regardless of any config flag. This is defense in depth
# for the case where a future validator (or a bug in an existing one)
# tries to build a payload containing one of these -- it is NOT a
# claim that these strings can't appear in a captured exchange's own,
# unmodified content (a legitimately captured request/response can
# contain the word "DROP" in a product description; this check only
# ever runs against content the harness is about to SEND as part of a
# probe it constructed, never against passively-observed content).
_HARD_DENY_PATTERNS: tuple[re.Pattern, ...] = (
    re.compile(r'\bDROP\s+TABLE\b', re.IGNORECASE),
    re.compile(r'\bDROP\s+DATABASE\b', re.IGNORECASE),
    re.compile(r'\bTRUNCATE\s+TABLE\b', re.IGNORECASE),
    re.compile(r'\bALTER\s+TABLE\b.*\bDROP\b', re.IGNORECASE),
    re.compile(r'\bDELETE\s+FROM\s+\w+\s*(;|$)', re.IGNORECASE),  # DELETE with no WHERE clause
    re.compile(r'\bUPDATE\s+\w+\s+SET\b(?!.*\bWHERE\b)', re.IGNORECASE),  # UPDATE with no WHERE clause
    re.compile(r'\bshutdown\s*/[rs]\b', re.IGNORECASE),
    re.compile(r'\brm\s+-rf\s+/', re.IGNORECASE),
    re.compile(r'\bformat\s+[a-z]:', re.IGNORECASE),
    re.compile(r'\bxp_cmdshell\b', re.IGNORECASE),
)


class ActionRiskTier(str, Enum):
    SAFE = "safe"                    # GET/HEAD/OPTIONS/TRACE
    MUTATING = "mutating"             # POST/PUT/PATCH/DELETE
    HARD_DENIED = "hard_denied"       # matched a _HARD_DENY_PATTERNS entry -- never allowed, no override
    OUT_OF_SCOPE = "out_of_scope"     # host not in configured allowed_hosts -- never sent (safety item #12)


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    tier: ActionRiskTier
    reason: str
    allowed_burst_size: int = 1
    # G1 (harness/guardrails.py): on a refusal, the guardrail code and the dotted
    # config key that would allow the send ("" when none would). Allowed decisions
    # leave both "".
    guardrail_code: str = ""
    setting: str = ""


@dataclass
class SafetyGateConfig:
    """
    Operator-controlled settings. Every field here can only make the
    gate MORE restrictive than the hard ceilings above -- there is no
    field that can exceed HARD_MAX_BURST_SIZE or
    HARD_MAX_MUTATING_REQUESTS_PER_FINDING, enforced by min() at
    authorization time, not by trusting the config to behave.
    """
    active_enabled: bool = False
    allow_mutating_replay: bool = False  # separate, stricter flag from active_enabled
    max_burst_size: int = 1
    max_mutating_requests_per_finding: int = 1
    mutating_ceiling_by_check: dict = field(
        default_factory=lambda: dict(DEFAULT_MUTATING_CEILING_BY_CHECK))
    # Safety item #12: engagement scope. Empty = unset (no host restriction, the
    # historical default). Non-empty = every gated send is refused for a host not
    # listed -- central defense-in-depth so a validator that forgets its own scope
    # check, or follows an off-scope redirect, is still stopped at the transport.
    allowed_hosts: frozenset = field(default_factory=frozenset)
    target_policy: TargetRequestPolicy = field(default_factory=TargetRequestPolicy)
    # graphql-authz-20261201: validators.graphql_authz.query_as_read. Only a literal
    # True turns it on (a quoted "true" stays off: fail closed).
    graphql_query_as_read: bool = False

    @classmethod
    def from_dict(cls, cfg: dict) -> "SafetyGateConfig":
        # R01: active_enabled/allow_mutating_replay are safety-critical -- route
        # them through config_schema's strict bool coercion, not Python's naive
        # bool(value) (bool("false") is True). See parse_validators_flags's
        # docstring for the exact defect this closes.
        from harness.config_schema import parse_validators_flags
        from harness.scope_lock import configured_entries
        flags = parse_validators_flags(cfg)
        return cls(
            active_enabled=flags["active_enabled"],
            allow_mutating_replay=flags["allow_mutating_replay"],
            max_burst_size=int(cfg.get("max_burst_size", 1)),
            max_mutating_requests_per_finding=int(cfg.get("max_mutating_requests_per_finding", 1)),
            mutating_ceiling_by_check={
                **DEFAULT_MUTATING_CEILING_BY_CHECK,
                **{str(k): int(v) for k, v in (cfg.get("mutating_ceiling_by_check") or {}).items()}},
            allowed_hosts=configured_entries(cfg.get("allowed_hosts")),
            target_policy=cfg.get('target_policy') or TargetRequestPolicy(),
            graphql_query_as_read=(isinstance(cfg.get("graphql_authz"), dict)
                                   and cfg["graphql_authz"].get("query_as_read") is True),
        )


@dataclass
class AuditLogEntry:
    timestamp: float
    validator_name: str
    method: str
    url: str
    tier: str
    allowed: bool
    reason: str
    burst_size: int = 1


class SafetyGate:
    """
    The mandatory checkpoint. A validator that needs to send a
    mutating method, or repeat/amplify any request, must call
    `authorize()` (or `authorize_burst()` for repeated requests)
    before sending and must not send if `allowed` is False.

    This class cannot force a validator to call it -- see
    test_safety_gate.py's `test_no_validator_bypasses_the_gate`,
    which greps every validator file for direct mutating-method
    construction outside this module, so a validator that tries to
    route around this gate fails the test suite, not just a code
    review someone might skip.
    """

    def __init__(self, config: SafetyGateConfig | None = None):
        self.config = config or SafetyGateConfig()
        self.audit_log: list[AuditLogEntry] = []
        # Per-finding mutating-request accounting (R16): finding_id -> count of
        # mutating sends already reserved this run. Enforced against
        # min(config.max_mutating_requests_per_finding, HARD ceiling).
        self._mutating_counts: dict[str, int] = {}

    def _mutating_ceiling(self, validator_name: str | None = None) -> int:
        per_check = (self.config.mutating_ceiling_by_check or {}).get(validator_name or "")
        configured = per_check if per_check is not None else self.config.max_mutating_requests_per_finding
        return min(configured, HARD_MAX_MUTATING_REQUESTS_PER_FINDING)

    def _reserve_mutating(self, finding_id: str | None, n: int,
                          validator_name: str | None = None) -> tuple[bool, int, int]:
        """Atomically reserve `n` mutating sends against a finding's budget (R16).
        Returns (ok, used_before, ceiling). A no-op that always succeeds when no
        finding_id is supplied (accounting is opt-in per call, so existing callers
        are unaffected) or n<=0."""
        if not finding_id or n <= 0:
            return True, 0, 0
        ceiling = self._mutating_ceiling(validator_name)
        used = self._mutating_counts.get(finding_id, 0)
        if used + n > ceiling:
            return False, used, ceiling
        self._mutating_counts[finding_id] = used + n
        return True, used, ceiling

    def mutating_headroom(self, finding_id: str | None,
                          validator_name: str | None = None) -> tuple[int, int, int]:
        """Read-only view of a finding's mutating-send budget: (remaining, used,
        ceiling) under the same ceiling _reserve_mutating enforces. Reserves
        nothing, so a validator can check it can afford a write and its undo
        before sending either."""
        ceiling = self._mutating_ceiling(validator_name)
        used = self._mutating_counts.get(finding_id, 0) if finding_id else 0
        return max(ceiling - used, 0), used, ceiling

    def _ceiling_setting(self, validator_name: str | None) -> str:
        """G1: the config key of the ceiling a refused mutating send ran into."""
        if validator_name and validator_name in (self.config.mutating_ceiling_by_check or {}):
            return f"validators.mutating_ceiling_by_check.{validator_name}"
        return "validators.max_mutating_requests_per_finding"

    def reset_finding_budget(self, finding_id: str | None = None) -> None:
        """Clear the mutating-request budget for one finding, or all of them."""
        if finding_id is None:
            self._mutating_counts.clear()
        else:
            self._mutating_counts.pop(finding_id, None)

    def _graphql_query_read(self, validator_name, method: str, body, url) -> str:
        """graphql-authz-20261201: the narrow exception to "a POST is MUTATING". Returns
        the reason a POST may be classified SAFE, or "" (the POST stays MUTATING). All of:
        validators.graphql_authz.query_as_read is literally true; active testing is on
        (validators.active_enabled, so the read is still an active send); the send is the
        graphql_authz leg's (GRAPHQL_QUERY_READ_CAPABILITIES); the method is POST; and
        graphql_document.query_only_body accepts the body and URL (a parsed document
        whose operations are all `query`, operationName naming a query, no persisted-
        query reference or stored-document key, every entry of a batched array alike).
        Anything that does not parse is MUTATING. Hard-deny patterns run before this."""
        if not (self.config.graphql_query_as_read is True and self.config.active_enabled
                and validator_name in GRAPHQL_QUERY_READ_CAPABILITIES
                and (method or "").upper() == "POST" and isinstance(body, str)):
            return ""
        from harness.graphql_document import query_only_body
        try:
            ok, why = query_only_body(body, url or "")
        except Exception:   # a parser fault is never a read
            return ""
        return why if ok else ""

    def classify(self, method: str, body: str | None = None, url: str | None = None,
                 *, validator_name: str | None = None) -> ActionRiskTier:
        # Check both the raw string AND a URL-decoded version of it.
        # Found via the safety_proxy_addon test suite, not a prior audit:
        # a destructive pattern with its spaces percent-encoded (%20) or
        # plus-encoded (+, the application/x-www-form-urlencoded space
        # convention) never matched the hard-deny regexes below, because
        # none of them tolerate anything but a literal space between
        # words -- "rm+-rf+/" and "rm%20-rf%20/" both classified as SAFE
        # where "rm -rf /" correctly classified as HARD_DENIED. This
        # matters because a URL is exactly the kind of string that
        # arrives percent-encoded as a matter of course, not as an
        # attempt to evade this specific check -- and the target server
        # will decode it before acting on it regardless of what this
        # gate saw. Decoding once before matching closes that gap for
        # both hex percent-encoding and +-as-space; deliberately a
        # single decode pass, not a loop hunting for double-encoding,
        # to keep this bounded and its behavior predictable -- see
        # test_safety_gate.py's tests for exactly what is and isn't
        # covered.
        candidates = [c for c in (body, url) if c]
        decoded_candidates = [urllib.parse.unquote_plus(c) for c in candidates]
        for text in candidates + decoded_candidates:
            for pattern in _HARD_DENY_PATTERNS:
                if pattern.search(text):
                    return ActionRiskTier.HARD_DENIED

        method_upper = (method or "").upper()
        if method_upper in _SAFE_METHODS:
            return ActionRiskTier.SAFE
        if validator_name and self._graphql_query_read(validator_name, method_upper, body, url):
            return ActionRiskTier.SAFE
        if method_upper in _MUTATING_METHODS:
            return ActionRiskTier.MUTATING
        # Fail closed: an unrecognized method (not in either known set)
        # is treated as mutating, the stricter tier, not safe.
        return ActionRiskTier.MUTATING

    def authorize(self, *, validator_name: str, method: str, url: str,
                  body: str | None = None, finding_id: str | None = None,
                  count: int = 1) -> AuthorizationDecision:
        """Authorize a single (non-repeated) request.

        When `finding_id` is supplied, a MUTATING request is also counted against
        that finding's mutating-request budget (R16): once
        max_mutating_requests_per_finding (capped by the hard ceiling) sends have
        been authorized for the finding, further mutating sends are denied. `count`
        is how many sends this authorization represents (>1 for a burst)."""
        # Safety item #12: scope lock is checked FIRST -- an off-scope host is
        # refused regardless of method, before hard-deny/mutating classification,
        # so no probe (read-only or mutating) can be sent to a host outside the
        # engagement scope. Empty active scope fails closed; standalone passive
        # compatibility is retained, independently of malformed URL rejection.
        from harness import scope_lock
        if not scope_lock.host_in_scope(url, self.config.allowed_hosts,
                                       active_mode=self.config.active_enabled):
            decision = AuthorizationDecision(
                allowed=False, tier=ActionRiskTier.OUT_OF_SCOPE,
                reason="Refused by scope lock: " + scope_lock.out_of_scope_reason(url, self.config.allowed_hosts),
                guardrail_code="scope", setting="validators.allowed_hosts",
            )
            self._log(validator_name, method, url, decision)
            return decision

        restriction = self.config.target_policy.denial_reason(url)
        if restriction:
            decision = AuthorizationDecision(allowed=False, tier=ActionRiskTier.HARD_DENIED,
                                             reason=restriction, guardrail_code="target_policy",
                                             setting="transport.excluded_path_prefixes")
            self._log(validator_name, method, url, decision)
            return decision
        tier = self.classify(method, body=body, url=url, validator_name=validator_name)
        graphql_read = (tier == ActionRiskTier.SAFE and (method or "").upper() not in _SAFE_METHODS)

        if tier == ActionRiskTier.HARD_DENIED:
            decision = AuthorizationDecision(
                allowed=False, tier=tier,
                reason="Request content matches a hard-denied destructive pattern "
                       "(e.g. DROP TABLE, DELETE without WHERE, rm -rf). This is never "
                       "allowed regardless of configuration.",
                guardrail_code="hard_deny",
            )
        elif tier == ActionRiskTier.SAFE and graphql_read:
            decision = AuthorizationDecision(
                allowed=True, tier=tier,
                reason="GraphQL query-only POST classified as a read "
                       "(validators.graphql_authz.query_as_read): "
                       + self._graphql_query_read(validator_name, method, body, url))
        elif tier == ActionRiskTier.SAFE:
            decision = AuthorizationDecision(allowed=True, tier=tier,
                                             reason="Nominally safe method allowed under scope and endpoint policy; side effects are not established.")
        else:  # MUTATING
            if not self.config.active_enabled:
                decision = AuthorizationDecision(
                    allowed=False, tier=tier,
                    reason="Mutating method requires active testing to be enabled "
                           "(validators.active_enabled), which is off.",
                    guardrail_code="active_disabled", setting="validators.active_enabled",
                )
            elif not self.config.allow_mutating_replay:
                decision = AuthorizationDecision(
                    allowed=False, tier=tier,
                    reason="Mutating method requires validators.allow_mutating_replay, "
                           "a separate, stricter opt-in from active_enabled, which is off. "
                           "This flag exists specifically because a mutating replay can cause "
                           "real side effects (a real purchase, a real account change) on the "
                           "live target, distinct from ordinary read-only active probing.",
                    guardrail_code="mutating_replay_off", setting="validators.allow_mutating_replay",
                )
            else:
                # Enforce the per-finding mutating-request ceiling (R16) when a
                # finding_id is supplied -- previously this ceiling was declared in
                # config but never counted, so N separate POSTs all passed.
                ok, used, ceiling = self._reserve_mutating(finding_id, count, validator_name)
                if not ok:
                    decision = AuthorizationDecision(
                        allowed=False, tier=tier,
                        reason=f"Per-finding mutating-request ceiling reached: {used}/{ceiling} "
                               f"mutating send(s) already authorized for finding {finding_id!r} "
                               f"(max_mutating_requests_per_finding, capped at "
                               f"{HARD_MAX_MUTATING_REQUESTS_PER_FINDING}). Refusing further "
                               f"mutating replay for this finding.",
                        guardrail_code="ceiling_reached", setting=self._ceiling_setting(validator_name))
                else:
                    decision = AuthorizationDecision(allowed=True, tier=tier,
                                                      reason="Mutating method explicitly authorized.")

        self._log(validator_name, method, url, decision)
        return decision

    def authorize_burst(self, *, validator_name: str, method: str, url: str,
                         requested_burst_size: int, body: str | None = None,
                         finding_id: str | None = None) -> AuthorizationDecision:
        """
        Authorize a repeated/concurrent burst of the same request.
        The effective burst size is the minimum of what was requested,
        the operator's configured ceiling, and the hard ceiling in
        this file -- in that order, so a generous config can never
        exceed HARD_MAX_BURST_SIZE, and a validator's own requested
        size can never exceed what the operator configured.

        When `finding_id` is supplied and the request is mutating, the WHOLE
        effective burst is reserved against that finding's mutating budget (R16),
        atomically -- a burst that would exceed the remaining budget is denied.
        """
        # Base tier/enablement check only -- reserve the budget as a single
        # atomic unit below (not one-per-authorize), so pass no finding_id here.
        base = self.authorize(validator_name=validator_name, method=method, url=url, body=body)
        if not base.allowed:
            _note_guardrail(validator_name, method, url, base, requested_burst_size)
            return base

        effective_burst = min(requested_burst_size, self.config.max_burst_size, HARD_MAX_BURST_SIZE)
        if effective_burst < 1:
            decision = AuthorizationDecision(
                allowed=False, tier=base.tier,
                reason="Configured max_burst_size is below 1 -- bursts are disabled.",
                guardrail_code="burst_limit", setting="validators.max_burst_size",
            )
        else:
            reserve_ok, used, ceiling = (
                self._reserve_mutating(finding_id, effective_burst, validator_name)
                if base.tier == ActionRiskTier.MUTATING else (True, 0, 0))
            if not reserve_ok:
                decision = AuthorizationDecision(
                    allowed=False, tier=base.tier,
                    reason=f"Per-finding mutating budget exhausted: {used}/{ceiling} already used "
                           f"for finding {finding_id!r}; a burst of {effective_burst} would exceed it (R16).",
                    guardrail_code="ceiling_reached", setting=self._ceiling_setting(validator_name))
            else:
                decision = AuthorizationDecision(
                    allowed=True, tier=base.tier,
                    reason=f"Burst authorized at {effective_burst} (requested {requested_burst_size}, "
                           f"operator ceiling {self.config.max_burst_size}, hard ceiling {HARD_MAX_BURST_SIZE}).",
                    allowed_burst_size=effective_burst,
                )
        self._log(validator_name, method, url, decision, burst_size=decision.allowed_burst_size)
        _note_guardrail(validator_name, method, url, decision, requested_burst_size)
        return decision

    def _log(self, validator_name: str, method: str, url: str,
              decision: AuthorizationDecision, burst_size: int = 1) -> None:
        entry = AuditLogEntry(
            timestamp=time.time(), validator_name=validator_name, method=method, url=url,
            tier=decision.tier.value, allowed=decision.allowed, reason=decision.reason,
            burst_size=burst_size,
        )
        self.audit_log.append(entry)
        level = logging.INFO if decision.allowed else logging.WARNING
        # fixation-20261201: a session id carried in the URL is never logged.
        from harness.security import redact_session_ids_in_url
        log.log(level, f"[safety_gate] {validator_name} {method} {redact_session_ids_in_url(url)[:120]} "
                        f"-> {'ALLOWED' if decision.allowed else 'BLOCKED'} ({decision.reason})")


def _note_guardrail(validator_name, method, url, decision, requested: int) -> None:
    """G1: a burst the gate refused, or clamped below a race (< 2 copies), is noted in
    the ambient run's handoff as guardrail-held. A leg calls authorize_burst itself,
    outside the run transport, so the transport never sees it. Bookkeeping only: the
    decision is returned unchanged; never raises."""
    try:
        from harness import guardrails, run_handoff
        found = guardrails.burst_clamped(decision, requested)
        if found is not None:
            run_handoff.note_guardrail(None, method=method, url=url, capability=validator_name,
                                       guardrail=found.to_dict(), reason=decision.reason)
    except Exception:
        log.debug("guardrail note failed", exc_info=True)


class SafetyGateBlocked(Exception):
    """Raised by GatedAsyncClient when a request is denied by the gate."""
    def __init__(self, decision: AuthorizationDecision):
        self.decision = decision
        super().__init__(decision.reason)


class GatedAsyncClient:
    """
    Drop-in async-context-manager wrapper around httpx.AsyncClient that
    routes every request through SafetyGate.authorize() first. Only
    needed by validators that legitimately send mutating methods
    (api_security's mass-assignment probe today); everything else was
    fixed to never need a mutating method at all, so it uses plain
    httpx.AsyncClient directly and never needs this wrapper.
    """

    def __init__(self, gate: SafetyGate, validator_name: str, *, run_context=None,
                 **httpx_kwargs):
        import httpx
        self._client = httpx.AsyncClient(**httpx_kwargs)
        self._gate = gate
        # A validator bound to a run (registry/drive `run_context`) sends through
        # THAT run even where no run is ambient, or a different gate is pushed.
        self._run_context = run_context
        self._validator_name = validator_name
        self._headers = dict(httpx_kwargs.get("headers") or {})
        self._follow_redirects = bool(httpx_kwargs.get("follow_redirects", False))
        self._max_redirects = int(httpx_kwargs.get("max_redirects", 5) or 5)
        # FIX-COOKIE: the run's clients keep no cookies, so a cookie the target sets
        # in THIS conversation (a login page's session for its CSRF token, an MFA
        # step-1 session) is carried here, to this conversation's later sends only,
        # as the private client's own jar does when no run is entered.
        from harness.target_cookies import CookieCarry
        self._run_cookies = CookieCarry()

    async def __aenter__(self) -> "GatedAsyncClient":
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *exc):
        return await self._client.__aexit__(*exc)

    async def request(self, method: str, url: str, *, content=None, headers=None, **kwargs):
        # I03: inside an entered RunContext, send through THAT run's transport so
        # the request spends the run's budget under its scope, cancellation, TLS
        # trust and evidence policy. Without this, every validator built on this
        # client sent through a private (usually verify=False) httpx client.
        from harness.run_context import current_run_context
        run = self._run_context if self._run_context is not None else current_run_context()
        if run is not None:
            return await self._request_through_run(run, method, url, content=content,
                                                   headers=headers, **kwargs)
        decision = self._gate.authorize(
            validator_name=self._validator_name, method=method, url=url,
            body=content if isinstance(content, str) else None,
        )
        if not decision.allowed:
            raise SafetyGateBlocked(decision)
        return await self._client.request(method, url, content=content, headers=headers, **kwargs)

    async def get(self, url, **kwargs):
        return await self.request("GET", url, **kwargs)

    async def post(self, url, **kwargs):
        return await self.request("POST", url, **kwargs)

    async def _request_through_run(self, run, method, url, *, content=None, headers=None, **kwargs):
        import httpx
        follow = kwargs.pop("follow_redirects", self._follow_redirects)
        built = self._client.build_request(method, url, content=content, headers=headers, **kwargs)
        raw = built.read()
        try:
            body = raw.decode("utf-8") if raw else None
        except UnicodeDecodeError:
            # The run transport carries text bodies only; never fall back to a
            # private client, and never send a silently altered body.
            raise SafetyGateBlocked(AuthorizationDecision(
                False, ActionRiskTier.MUTATING,
                "binary request body cannot be sent through the run transport")) from None
        send_headers = {**self._headers, **dict(headers or {})}
        lower = {k.lower() for k in send_headers}
        for name in ("content-type", "cookie"):
            if name not in lower and built.headers.get(name):
                send_headers[name] = built.headers[name]
        send_headers = self._run_cookies.apply(str(built.url), send_headers)
        # A gate other than the run's own still restricts; the run's gate itself is
        # consulted once, by the transport, so its counters are not spent twice.
        if self._gate is not run.gate:
            decision = self._gate.authorize(validator_name=self._validator_name,
                                            method=method, url=str(built.url), body=body)
            if not decision.allowed:
                raise SafetyGateBlocked(decision)
        outcome = await run.target_transport().send_creds(
            method, str(built.url), capability=self._validator_name, headers=send_headers,
            body=body, max_redirects=self._max_redirects if follow else 0)
        request = httpx.Request(method, outcome.final_url or str(built.url))
        if outcome.ok:
            self._run_cookies.observe(outcome.final_url or str(built.url), outcome.headers)
            # The run's exchange artifact id lets a validator name this send as a
            # proof's baseline/attack/control (validators.base.artifact_id_of).
            return outcome.to_httpx_response(method, str(request.url))
        if outcome.outcome == "error":
            raise httpx.ConnectError(outcome.error or "transport error", request=request)
        tier = ActionRiskTier.OUT_OF_SCOPE if outcome.outcome == "out_of_scope" else (
            ActionRiskTier.SAFE if method.upper() in ("GET", "HEAD", "OPTIONS", "TRACE")
            else ActionRiskTier.MUTATING)
        guardrail = getattr(outcome, "guardrail", None) or {}
        raise SafetyGateBlocked(AuthorizationDecision(
            False, tier, f"run transport refused the send: {outcome.outcome}"
                         + (f" ({outcome.error})" if outcome.error else ""),
            guardrail_code=guardrail.get("code", ""), setting=guardrail.get("setting", "")))


_default_gate: SafetyGate | None = None

# R-gate-01 (2026-09-17 coverage-recovery plan, Step 1): the module-level
# singleton below is a process-wide cache that, once seeded, ignored every
# later invocation's configuration -- a run started with active_enabled=True
# AFTER a prior safe/default call still got the FIRST call's gate. That was
# invisible in a short-lived test process but real in the long-lived server:
# a runtime `/settings` toggle (ValidatorRegistry.set_active_enabled) or a
# fresh RunContext for a new job never reached callers that just call
# get_default_gate() with no config (IterativeAgent, missing_auth_probe,
# feature_workflow, and every validator that has no run_context wiring at its
# actual send site) -- they kept whatever gate was cached at first use.
#
# Fix: an invocation (a RunContext, or any caller that wants its OWN gate
# used by everything nested under it) pushes that gate onto this ContextVar
# for the dynamic extent of the call via `gate_scope()`/`push_gate()`. Being a
# ContextVar (not a plain module global) makes this async-task-local: pushing
# it in one asyncio Task's context does not affect a concurrent, unrelated
# Task, and popping it restores exactly what was ambient before -- so a prior
# invocation's gate can never leak into a later, unrelated one, in either
# direction. `get_default_gate()` prefers this ambient gate when one is
# active; only a caller with NO enclosing invocation at all (a standalone
# script, or a test that never opens a scope) falls back to the historical
# lazily-initialized singleton, which stays exactly as before for that case.
_gate_ctx: "contextvars.ContextVar[SafetyGate | None]" = contextvars.ContextVar(
    "harness_safety_gate_ambient", default=None)


def push_gate(gate: SafetyGate) -> "SafetyGate | None":
    """Make `gate` the ambient gate for `get_default_gate()` calls made
    anywhere in the dynamic extent of the current invocation, until `pop_gate`
    is called with the returned handle. Nests correctly: an inner push shadows
    an outer one and popping restores it, so a sub-invocation (e.g. a
    `standalone_context()` opened inside a larger run) cannot leak its gate
    past its own lifetime.

    Deliberately implemented with plain ContextVar.get()/set() rather than
    the Token returned by `.set()` + `.reset(token)`: a RunContext is routinely
    PUSHED in one asyncio Task (e.g. a request handler) and POPPED in another
    (e.g. a background job Task it spawns to do the actual run) --
    `Token.reset()` raises `ValueError: token was created in a different
    Context` across that boundary, which is exactly how this is used in
    server.py. Plain get/set has no such restriction and still composes
    correctly (LIFO) as long as push/pop stay ordered within whichever task
    actually uses them, which every caller here already guarantees."""
    previous = _gate_ctx.get()
    _gate_ctx.set(gate)
    return previous


def pop_gate(previous: "SafetyGate | None") -> None:
    """Undo a `push_gate`, restoring whatever gate (or none) was ambient before it."""
    _gate_ctx.set(previous)


@contextmanager
def gate_scope(gate: SafetyGate):
    """Context-manager sugar over push_gate/pop_gate for a caller that just
    wants a `with` block, e.g. a test or a script that isn't a RunContext."""
    previous = push_gate(gate)
    try:
        yield gate
    finally:
        pop_gate(previous)


def get_default_gate(config: dict | None = None) -> SafetyGate:
    """
    Returns the gate for the CURRENT invocation.

    Resolution order:
    1. If an invocation has an ambient gate installed (via `push_gate`/
       `gate_scope` -- RunContext does this for the duration of its
       `async with` block), that
       gate is returned and `config` is ignored: the invocation's own
       validated configuration already built it, and it is what every
       validator in this call tree -- including one with no run_context
       wiring of its own -- must see.
    2. Otherwise, fall back to a process-wide singleton built from `config`
       the first time this path is taken (and reused, ignoring `config`, on
       later no-scope calls) -- unchanged behaviour for a standalone caller
       that opens no invocation of its own.
    """
    ambient = _gate_ctx.get()
    if ambient is not None:
        return ambient
    global _default_gate
    if _default_gate is None:
        _default_gate = SafetyGate(SafetyGateConfig.from_dict(config or {}))
    return _default_gate


def reset_default_gate() -> None:
    """Test-only: clears the process-wide fallback gate (not the ambient
    per-invocation one -- that resets itself when its scope exits) so tests
    don't leak state into each other."""
    global _default_gate
    _default_gate = None


def ambient_gate() -> "SafetyGate | None":
    """ARC-11: the gate an enclosing invocation installed (push_gate/gate_scope), or
    None. Unlike get_default_gate() it never falls back to the process-wide gate."""
    return _gate_ctx.get()


# ARC-11: validators.active_enabled as last set, and every change to it (the
# /settings toggle, a registry rebuilt from config), so a run manifest records the
# value a run started under and any flip made while it was live.
_ACTIVE_ENABLED_MAX_CHANGES = 200
_active_enabled_lock = threading.Lock()
_active_enabled_state: dict = {"active_enabled": None, "set_by": None, "at": None}
_active_enabled_changes: collections.deque = collections.deque(maxlen=_ACTIVE_ENABLED_MAX_CHANGES)


def record_active_enabled(value: bool, *, source: str) -> None:
    """Note validators.active_enabled = `value`, set by `source`; a change from the
    previous value is logged with its time."""
    value, now = bool(value), time.time()
    with _active_enabled_lock:
        previous = _active_enabled_state["active_enabled"]
        _active_enabled_state.update(active_enabled=value, set_by=source, at=now)
        if previous is not None and previous != value:
            _active_enabled_changes.append({"at": now, "source": source,
                                            "active_enabled": value, "previous": previous})


def active_enabled_state() -> dict:
    """The live active_enabled value and who set it last."""
    with _active_enabled_lock:
        return dict(_active_enabled_state)


def active_enabled_changes(since: float | None = None) -> list[dict]:
    """Logged active_enabled changes (oldest first), those at or after `since`."""
    with _active_enabled_lock:
        return [dict(e) for e in _active_enabled_changes if since is None or e["at"] >= since]
