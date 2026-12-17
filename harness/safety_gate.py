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


# Gate-config keys that are the run's scope, not `validators:` settings.
_RUN_SCOPE_KEYS = frozenset({"allowed_hosts", "target_policy"})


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

    @classmethod
    def from_dict(cls, cfg: dict) -> "SafetyGateConfig":
        """A gate policy from a `validators:` section dict plus the run's scope:
        `allowed_hosts` and `target_policy` are taken out, the rest is the
        section (see from_settings), type-checked without the config file's
        cross-field rules (a live gate may have active_enabled off and
        allow_mutating_replay on)."""
        from harness import config_model
        section = {k: v for k, v in (cfg or {}).items() if k not in _RUN_SCOPE_KEYS}
        return cls.from_settings(config_model.section_types_only("validators", section),
                                 allowed_hosts=(cfg or {}).get("allowed_hosts"),
                                 target_policy=(cfg or {}).get("target_policy"))

    @classmethod
    def from_settings(cls, validators, *, allowed_hosts=None,
                      target_policy: TargetRequestPolicy | None = None) -> "SafetyGateConfig":
        """A gate policy from the typed `validators` section (config.yaml's
        values for what a dict leaves out). The section is parsed strictly, so the
        safety-critical flags are real booleans: a quoted "false" for
        active_enabled or allow_mutating_replay raises ConfigError instead of
        reading as enabled, and so does a misspelt or wrong-typed key."""
        from harness.scope_lock import configured_entries
        per_finding = validators.max_mutating_requests_per_finding
        return cls(
            active_enabled=validators.active_enabled,
            allow_mutating_replay=validators.allow_mutating_replay,
            max_burst_size=validators.max_burst_size,
            max_mutating_requests_per_finding=1 if per_finding is None else per_finding,
            mutating_ceiling_by_check={
                **DEFAULT_MUTATING_CEILING_BY_CHECK,
                **{str(k): v for k, v in (validators.mutating_ceiling_by_check or {}).items()}},
            allowed_hosts=configured_entries(allowed_hosts),
            target_policy=target_policy or TargetRequestPolicy(),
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

    def reset_finding_budget(self, finding_id: str | None = None) -> None:
        """Clear the mutating-request budget for one finding, or all of them."""
        if finding_id is None:
            self._mutating_counts.clear()
        else:
            self._mutating_counts.pop(finding_id, None)

    def classify(self, method: str, body: str | None = None, url: str | None = None) -> ActionRiskTier:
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
            )
            self._log(validator_name, method, url, decision)
            return decision

        restriction = self.config.target_policy.denial_reason(url)
        if restriction:
            decision = AuthorizationDecision(allowed=False, tier=ActionRiskTier.HARD_DENIED,
                                             reason=restriction)
            self._log(validator_name, method, url, decision)
            return decision
        tier = self.classify(method, body=body, url=url)

        if tier == ActionRiskTier.HARD_DENIED:
            decision = AuthorizationDecision(
                allowed=False, tier=tier,
                reason="Request content matches a hard-denied destructive pattern "
                       "(e.g. DROP TABLE, DELETE without WHERE, rm -rf). This is never "
                       "allowed regardless of configuration.",
            )
        elif tier == ActionRiskTier.SAFE:
            decision = AuthorizationDecision(allowed=True, tier=tier,
                                             reason="Nominally safe method allowed under scope and endpoint policy; side effects are not established.")
        else:  # MUTATING
            if not self.config.active_enabled:
                decision = AuthorizationDecision(
                    allowed=False, tier=tier,
                    reason="Mutating method requires active testing to be enabled "
                           "(validators.active_enabled), which is off.",
                )
            elif not self.config.allow_mutating_replay:
                decision = AuthorizationDecision(
                    allowed=False, tier=tier,
                    reason="Mutating method requires validators.allow_mutating_replay, "
                           "a separate, stricter opt-in from active_enabled, which is off. "
                           "This flag exists specifically because a mutating replay can cause "
                           "real side effects (a real purchase, a real account change) on the "
                           "live target, distinct from ordinary read-only active probing.",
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
                               f"mutating replay for this finding.")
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
            return base

        effective_burst = min(requested_burst_size, self.config.max_burst_size, HARD_MAX_BURST_SIZE)
        if effective_burst < 1:
            decision = AuthorizationDecision(
                allowed=False, tier=base.tier,
                reason="Configured max_burst_size is below 1 -- bursts are disabled.",
            )
        else:
            reserve_ok, used, ceiling = (
                self._reserve_mutating(finding_id, effective_burst, validator_name)
                if base.tier == ActionRiskTier.MUTATING else (True, 0, 0))
            if not reserve_ok:
                decision = AuthorizationDecision(
                    allowed=False, tier=base.tier,
                    reason=f"Per-finding mutating budget exhausted: {used}/{ceiling} already used "
                           f"for finding {finding_id!r}; a burst of {effective_burst} would exceed it (R16).")
            else:
                decision = AuthorizationDecision(
                    allowed=True, tier=base.tier,
                    reason=f"Burst authorized at {effective_burst} (requested {requested_burst_size}, "
                           f"operator ceiling {self.config.max_burst_size}, hard ceiling {HARD_MAX_BURST_SIZE}).",
                    allowed_burst_size=effective_burst,
                )
        self._log(validator_name, method, url, decision, burst_size=decision.allowed_burst_size)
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
        log.log(level, f"[safety_gate] {validator_name} {method} {url[:120]} "
                        f"-> {'ALLOWED' if decision.allowed else 'BLOCKED'} ({decision.reason})")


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

    # The per-client cookie jar of sends through a run (see _request_through_run).
    keeps_cookies = True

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

    async def __aenter__(self) -> "GatedAsyncClient":
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *exc):
        return await self._client.__aexit__(*exc)

    async def request(self, method: str, url: str, *, content=None, headers=None,
                      restore_ref: str = "", **kwargs):
        # I03: inside an entered RunContext, send through THAT run's transport so
        # the request spends the run's budget under its scope, cancellation, TLS
        # trust and evidence policy. Without this, every validator built on this
        # client sent through a private (usually verify=False) httpx client.
        from harness.run_context import current_run_context
        run = self._run_context if self._run_context is not None else current_run_context()
        if run is not None:
            return await self._request_through_run(run, method, url, content=content,
                                                   headers=headers, restore_ref=restore_ref, **kwargs)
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

    async def _request_through_run(self, run, method, url, *, content=None, headers=None,
                                   restore_ref: str = "", **kwargs):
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
        # A gate other than the run's own still restricts; the run's gate itself is
        # consulted once, by the transport, so its counters are not spent twice.
        if self._gate is not run.gate:
            decision = self._gate.authorize(validator_name=self._validator_name,
                                            method=method, url=str(built.url), body=body)
            if not decision.allowed:
                raise SafetyGateBlocked(decision)
        outcome = await run.target_transport().send_creds(
            method, str(built.url), capability=self._validator_name, headers=send_headers,
            body=body, max_redirects=self._max_redirects if follow else 0,
            restore_ref=restore_ref)
        request = httpx.Request(method, outcome.final_url or str(built.url))
        if outcome.ok:
            # The run's exchange artifact id lets a validator name this send as a
            # proof's baseline/attack/control (validators.base.artifact_id_of).
            response = outcome.to_httpx_response(method, str(request.url))
            if self.keeps_cookies:
                # Refactor item 4: a plain httpx client keeps the cookies its answers
                # set; so does this one through the run, or a login / session-fixation
                # / logout flow loses its session between steps. build_request (above)
                # sends them back from the same jar unless the caller set a Cookie.
                self._client.cookies.extract_cookies(response)
            return response
        if outcome.outcome == "error":
            raise _transport_error(outcome, request)
        tier = ActionRiskTier.OUT_OF_SCOPE if outcome.outcome == "out_of_scope" else (
            ActionRiskTier.SAFE if method.upper() in ("GET", "HEAD", "OPTIONS", "TRACE")
            else ActionRiskTier.MUTATING)
        raise SafetyGateBlocked(AuthorizationDecision(
            False, tier, f"run transport refused the send: {outcome.outcome}"
                         + (f" ({outcome.error})" if outcome.error else "")))


def _transport_error(outcome, request):
    """The httpx error the run's transport recorded (its artifact's
    "error:<ExceptionName>"), re-raised as that class so a caller can still tell
    a beacon that never connected (ConnectError) from one whose response timed
    out after delivery (ReadTimeout); ConnectError when the class is unknown."""
    import httpx
    recorded = getattr(getattr(outcome, "artifact", None), "transport_outcome", "") or ""
    name = recorded.split(":", 1)[1] if recorded.startswith("error:") else ""
    cls = getattr(httpx, name, None) if name else None
    if not (isinstance(cls, type) and issubclass(cls, httpx.TransportError)):
        cls = httpx.ConnectError
    return cls(outcome.error or "transport error", request=request)


_default_gate: SafetyGate | None = None

# R-gate-01 (2026-09-17 coverage-recovery plan, Step 1): the module-level
# singleton above was a process-wide cache that, once seeded, ignored every
# later invocation's configuration, so callers of a bare get_default_gate()
# (IterativeAgent, missing_auth_probe, feature_workflow, validators without run
# wiring at their send site) kept the gate cached at first use.
#
# The invocation's gate is its run's: RunContext.publish() (and the coverage
# driver's child run) makes the run the enclosing one (run_context.
# current_run_context) and marks its gate published, and get_default_gate()/
# ambient_gate() read `.gate` from it. Item 4 (G part 8) removed the separate `_gate_ctx` ContextVar that mirrored
# it: every push went with publishing a run, so the gate cannot differ from the
# published run's. Only a caller with no enclosing run falls back to the
# process-wide singleton.


def _published_gate() -> "SafetyGate | None":
    """The gate of the published run enclosing this call (current_run_context;
    RunContext.publish() marks it), or None."""
    from harness.run_context import current_run_context
    run = current_run_context()
    return getattr(run, "gate", None) if getattr(run, "_gate_published", False) else None


@contextmanager
def gate_scope(gate: SafetyGate):
    """Test seam: `gate` is the process-wide fallback gate for the block (what a
    caller with no enclosing run gets), restored afterwards. Not task-local, so
    the harness itself never uses it: an invocation's gate is its run's."""
    global _default_gate
    previous = _default_gate
    _default_gate = gate
    try:
        yield gate
    finally:
        _default_gate = previous


def get_default_gate(config: dict | None = None) -> SafetyGate:
    """
    Returns the gate for the CURRENT invocation.

    Resolution order:
    1. If a run encloses this call (RunContext.publish(), done by its `async
       with` block), that run's gate is returned and `config` is ignored: the
       invocation's own validated configuration already built it, and it is
       what every validator in this call tree -- including one with no
       run_context wiring of its own -- must see.
    2. Otherwise, fall back to a process-wide singleton built from `config`
       the first time this path is taken (and reused, ignoring `config`, on
       later no-scope calls) -- unchanged behaviour for a standalone caller
       that opens no invocation of its own.
    """
    ambient = _published_gate()
    if ambient is not None:
        return ambient
    global _default_gate
    if _default_gate is None:
        _default_gate = SafetyGate(SafetyGateConfig.from_dict(config or {}))
    return _default_gate


def reset_default_gate() -> None:
    """Test-only: clears the process-wide fallback gate (not a run's own gate)
    so tests don't leak state into each other."""
    global _default_gate
    _default_gate = None


def ambient_gate() -> "SafetyGate | None":
    """ARC-11: the gate of the run enclosing this call, or None. Unlike
    get_default_gate() it never falls back to the process-wide gate."""
    return _published_gate()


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
