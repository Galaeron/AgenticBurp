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
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
from harness import answer_limits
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
# `sequence` (2026-12-24) writes a privilege field and then writes the object back.
# `hidden_bodies` (engagement.hidden_inputs.bodies, off) sends at most 6 writes to learn one
# route's body, the write that puts an object back included.
# The second group (2026-12-29) is the most each check sends for one finding with the settings of
# config.yaml, so that counting its writes does not take a check away. A check never sends more
# because its entry is higher. docs/WRITE_CHECKS.md says what each number is made of;
# test_write_accounting pins them. `deserialization_oob` and the callback part of `xxe` are
# left out on purpose: they need an entry of the operator's own.
# An operator's entry in validators.mutating_ceiling_by_check always wins, also a lower one.
DEFAULT_MUTATING_CEILING_BY_CHECK = {
    "second_order_plant": 2, "sequence": 2, "hidden_bodies": 6,
    "open_redirect": 14, "ssrf": 9, "reset_token": 5, "auth_sequence": 8, "jndi_injection": 10,
    "client_trust": 10, "challenge_echo": 4, "nosql": 2, "race_condition_validator": 12,
    "verb_tamper": 9, "rate_limit": 13, "toctou": 12, "http_request_smuggling_validator": 20}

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
    # The checks the operator named in that table; None where the gate was not built from settings.
    own_ceilings: frozenset | None = None
    # Safety item #12: engagement scope. Empty = unset (no host restriction, the
    # historical default). Non-empty = every gated send is refused for a host not
    # listed -- central defense-in-depth so a validator that forgets its own scope
    # check, or follows an off-scope redirect, is still stopped at the transport.
    allowed_hosts: frozenset = field(default_factory=frozenset)
    target_policy: TargetRequestPolicy = field(default_factory=TargetRequestPolicy)
    # graphql-authz-20261201: validators.graphql_authz.query_as_read. Only a literal
    # True turns it on (a quoted "true" stays off: fail closed).
    graphql_query_as_read: bool = False

    def own_ceiling(self, name: str) -> bool:
        """Whether the ceiling of `name` is the operator's own entry, not the shipped one."""
        if self.own_ceilings is not None:
            return name in self.own_ceilings
        table = self.mutating_ceiling_by_check or {}
        return name in table and table[name] != DEFAULT_MUTATING_CEILING_BY_CHECK.get(name)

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
        from harness import config_model
        from harness.scope_lock import configured_entries
        per_finding = validators.max_mutating_requests_per_finding
        own = {str(k): v for k, v in (validators.mutating_ceiling_by_check or {}).items()}
        return cls(
            active_enabled=validators.active_enabled,
            allow_mutating_replay=validators.allow_mutating_replay,
            max_burst_size=validators.max_burst_size,
            max_mutating_requests_per_finding=1 if per_finding is None else per_finding,
            mutating_ceiling_by_check={**DEFAULT_MUTATING_CEILING_BY_CHECK, **own},
            own_ceilings=frozenset(own),
            allowed_hosts=configured_entries(allowed_hosts),
            target_policy=target_policy or TargetRequestPolicy(),
            graphql_query_as_read=(
                getattr(config_model.validator_section(validators, "graphql_authz"),
                        "query_as_read", None) is True),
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
        # Per-finding mutating-request accounting: finding_id -> count of
        # mutating sends already reserved this run. Enforced against
        # min(config.max_mutating_requests_per_finding, HARD ceiling).
        self._mutating_counts: dict[str, int] = {}
        # (finding_id, check) -> the part of them one check sent, held against its own ceiling.
        self._check_counts: dict[tuple[str, str], int] = {}
        self._count_lock = threading.Lock()     # a tool's proxy counts from a thread of its own
        # finding_id -> undoing sends allowed past the ceiling (see _reserve_mutating).
        self._undo_counts: dict[str, int] = {}
        # Called with a burst this gate held back (see _note_burst); set by the run.
        self.burst_held: Callable[..., None] | None = None

    def _mutating_ceiling(self, validator_name: str | None = None) -> int:
        per_check = (self.config.mutating_ceiling_by_check or {}).get(validator_name or "")
        configured = per_check if per_check is not None else self.config.max_mutating_requests_per_finding
        return min(configured, HARD_MAX_MUTATING_REQUESTS_PER_FINDING)

    def _reserve_mutating(self, finding_id: str | None, n: int, validator_name: str | None = None,
                          *, undo: bool = False) -> tuple[bool, int, int]:
        """Atomically reserve `n` mutating sends: against the ceiling of the check for this finding,
        and against HARD_MAX_MUTATING_REQUESTS_PER_FINDING for all checks on it together.
        Returns (ok, what the check used before, its ceiling). A no-op that always succeeds when no
        finding_id is supplied (accounting is opt-in per call, so existing callers
        are unaffected) or n<=0. A send that undoes an earlier one (`undo`) counts like
        any other while there is room; at either limit it still goes out, at most once for
        each write the finding made, so that a check never leaves a change for want of it."""
        if not finding_id or n <= 0:
            return True, 0, 0
        ceiling, check = self._mutating_ceiling(validator_name), (finding_id, validator_name or "")
        with self._count_lock:
            used, total = self._check_counts.get(check, 0), self._mutating_counts.get(finding_id, 0)
            if used + n > ceiling or total + n > HARD_MAX_MUTATING_REQUESTS_PER_FINDING:
                undone = self._undo_counts.get(finding_id, 0)
                if undo and undone + n <= total:
                    self._undo_counts[finding_id] = undone + n
                    return True, used, ceiling
                return False, used, ceiling
            self._check_counts[check], self._mutating_counts[finding_id] = used + n, total + n
        return True, used, ceiling

    def give_back(self, finding_id: str | None, validator_name: str | None = None, n: int = 1) -> None:
        """Take back `n` reserved writes that were never sent (no connection, no HTTP/2)."""
        if finding_id and n > 0:
            check = (finding_id, validator_name or "")
            with self._count_lock:
                self._check_counts[check] = max(self._check_counts.get(check, 0) - n, 0)
                self._mutating_counts[finding_id] = max(self._mutating_counts.get(finding_id, 0) - n, 0)

    def finding_writes(self, finding_id: str | None) -> int:
        """The writes counted for a finding, by all checks together."""
        return self._mutating_counts.get(finding_id, 0) if finding_id else 0

    def finding_limit(self, finding_id: str | None, validator_name: str | None = None, need: int = 1) -> str:
        """Why `need` more writes do not fit the finding, when what holds them is the limit of all
        checks together and not the check's own ceiling (the smaller rest decides); else ""."""
        total = self.finding_writes(finding_id)
        if not total:
            return ""
        own = self._mutating_ceiling(validator_name) - self._check_counts.get((finding_id or "", validator_name or ""), 0)
        rest = HARD_MAX_MUTATING_REQUESTS_PER_FINDING - total
        if rest >= need or rest > own:
            return ""
        return (f"{HARD_MAX_MUTATING_REQUESTS_PER_FINDING} writes for this finding, by all checks together, is the most "
                f"the gate allows and {total} were sent")

    def mutating_headroom(self, finding_id: str | None,
                          validator_name: str | None = None) -> tuple[int, int, int]:
        """Read-only view of a check's mutating-send budget for a finding: (remaining, used by
        this check, its ceiling) under the limits _reserve_mutating enforces: what remains is the
        smaller of the rest of its ceiling and the rest of the finding's hard limit. Reserves
        nothing, so a validator can check it can afford a write and its undo
        before sending either."""
        ceiling = self._mutating_ceiling(validator_name)
        used = self._check_counts.get((finding_id, validator_name or ""), 0) if finding_id else 0
        rest = HARD_MAX_MUTATING_REQUESTS_PER_FINDING - self.finding_writes(finding_id)
        return max(min(ceiling - used, rest), 0), used, ceiling

    def _ceiling_setting(self, validator_name: str | None) -> str:
        """G1: the config key of the ceiling a refused mutating send ran into."""
        if validator_name and validator_name in (self.config.mutating_ceiling_by_check or {}):
            return f"validators.mutating_ceiling_by_check.{validator_name}"
        return "validators.max_mutating_requests_per_finding"

    def reset_finding_budget(self, finding_id: str | None = None) -> None:
        """Clear the mutating-request budget for one finding, or all of them."""
        if finding_id is None:
            self._mutating_counts.clear()
            self._check_counts.clear()
            self._undo_counts.clear()
        else:
            self._mutating_counts.pop(finding_id, None)
            for check in [c for c in self._check_counts if c[0] == finding_id]:
                del self._check_counts[check]
            self._undo_counts.pop(finding_id, None)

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
        except Exception:  # boundary: a parser fault is never a read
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
                  count: int = 1, undo: bool = False) -> AuthorizationDecision:
        """Authorize a single (non-repeated) request.

        When `finding_id` is supplied, a MUTATING request is also counted against
        that finding's mutating-request budget: once
        max_mutating_requests_per_finding (capped by the hard ceiling) sends have
        been authorized for the finding, further mutating sends are denied. `count`
        is how many sends this authorization represents (>1 for a burst). `undo`: the
        request puts back what an earlier one of the finding changed (_reserve_mutating)."""
        # Safety item #12: scope lock is checked FIRST -- an off-scope host is
        # refused regardless of method, before hard-deny/mutating classification,
        # so no probe (read-only or mutating) can be sent to a host outside the
        # engagement scope. Empty active scope fails closed; standalone passive
        # compatibility is retained, independently of malformed URL rejection.
        from harness import masked_values, scope_lock, socket_messages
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
        masked = masked_values.refusal(url, body) or (
            "the address stands for a WebSocket message, which only the run's transport sends" if socket_messages.is_message(url) else "")
        if restriction or masked:
            code, setting = (("target_policy", "transport.excluded_path_prefixes") if restriction
                             else ("policy_other", ""))
            decision = AuthorizationDecision(allowed=False, tier=ActionRiskTier.HARD_DENIED,
                                             reason=restriction or masked, guardrail_code=code, setting=setting)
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
            terms = self.config.target_policy.terms
            terms_reason = terms.mutating_denial(url) if terms is not None else ""
            if terms_reason:
                decision = AuthorizationDecision(allowed=False, tier=tier, reason=terms_reason)
            elif not self.config.active_enabled:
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
                # Enforce the per-finding mutating-request ceiling when a
                # finding_id is supplied -- previously this ceiling was declared in
                # config but never counted, so N separate POSTs all passed.
                ok, used, ceiling = self._reserve_mutating(finding_id, count, validator_name,
                                                           **({"undo": True} if undo else {}))
                if not ok:
                    decision = self._write_refusal(
                        tier, finding_id, validator_name, count,
                        f"Per-finding mutating-request ceiling reached: {used}/{ceiling} "
                               f"mutating send(s) already authorized for finding {finding_id!r} "
                               f"(max_mutating_requests_per_finding, capped at "
                               f"{HARD_MAX_MUTATING_REQUESTS_PER_FINDING}). Refusing further "
                               f"mutating replay for this finding.")
                else:
                    decision = AuthorizationDecision(allowed=True, tier=tier,
                                                      reason="Mutating method explicitly authorized.")

        self._log(validator_name, method, url, decision)
        return decision

    def _write_refusal(self, tier: ActionRiskTier, finding_id: str | None, validator_name: str, n: int,
                       reason: str) -> AuthorizationDecision:
        """`n` writes do not fit: the finding's hard limit, which no setting raises, or (`reason`) the check's ceiling."""
        if limit := self.finding_limit(finding_id, validator_name, n):
            return AuthorizationDecision(allowed=False, tier=tier, guardrail_code="finding_limit",
                                         reason=f"Per-finding mutating-request limit reached: {limit}.")
        return AuthorizationDecision(allowed=False, tier=tier, reason=reason, guardrail_code="ceiling_reached",
                                     setting=self._ceiling_setting(validator_name))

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
        effective burst is reserved against that finding's mutating budget,
        atomically -- a burst that would exceed the remaining budget is denied.
        """
        # Base tier/enablement check only -- reserve the budget as a single
        # atomic unit below (not one-per-authorize), so pass no finding_id here.
        base = self.authorize(validator_name=validator_name, method=method, url=url, body=body)
        if not base.allowed:
            self._note_burst(validator_name, method, url, base, requested_burst_size)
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
                decision = self._write_refusal(
                    base.tier, finding_id, validator_name, effective_burst,
                    f"Per-finding mutating budget exhausted: {used}/{ceiling} already used "
                           f"for finding {finding_id!r}; a burst of {effective_burst} would exceed it.")
            else:
                decision = AuthorizationDecision(
                    allowed=True, tier=base.tier,
                    reason=f"Burst authorized at {effective_burst} (requested {requested_burst_size}, "
                           f"operator ceiling {self.config.max_burst_size}, hard ceiling {HARD_MAX_BURST_SIZE}).",
                    allowed_burst_size=effective_burst,
                )
        self._log(validator_name, method, url, decision, burst_size=decision.allowed_burst_size)
        self._note_burst(validator_name, method, url, decision, requested_burst_size)
        return decision

    def _note_burst(self, validator_name, method, url, decision, requested: int) -> None:
        """A burst refused, or clamped below a race (< 2 copies), is noted as held by a
        guardrail in the handoff of the run that owns this gate (`burst_held`, set by the
        run). A leg calls authorize_burst itself, outside the run transport, so the
        transport never sees it. The decision is unchanged; never raises."""
        if self.burst_held is None:
            return
        try:
            from harness import guardrails
            found = guardrails.burst_clamped(decision, requested)
            if found is not None:
                self.burst_held(method=method, url=url, capability=validator_name,
                                guardrail=found.to_dict(), reason=decision.reason)
        except Exception:  # boundary: bookkeeping; never decides an authorization
            log.debug("guardrail note failed", exc_info=True)

    def _log(self, validator_name: str, method: str, url: str,
              decision: AuthorizationDecision, burst_size: int = 1) -> None:
        from harness import private_sends
        url = private_sends.shown_url(url)
        entry = AuditLogEntry(
            timestamp=time.time(), validator_name=validator_name, method=method, url=url,
            tier=decision.tier.value, allowed=decision.allowed, reason=decision.reason,
            burst_size=burst_size,
        )
        self.audit_log.append(entry)
        level = logging.INFO if decision.allowed else logging.WARNING
        # A session id carried in the URL is never logged.
        from harness.security import redact_session_ids_in_url
        log.log(level, f"[safety_gate] {validator_name} {method} {redact_session_ids_in_url(url)[:120]} "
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
                 case_ref: str = "", **httpx_kwargs):
        # `case_ref`: the finding this client's sends belong to, unless a send names its own.
        import httpx
        self._case_ref = case_ref
        self._client = httpx.AsyncClient(**httpx_kwargs)
        answer_limits.limit_client(self._client)
        self._gate = gate
        # A client built with a run (the validator's bound run) sends through THAT run;
        # one built without a run authorizes on `gate` and sends on its own client.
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
                      restore_ref: str = "", case_ref: str = "", **kwargs):
        # `case_ref`, the finding this send belongs to, charges a mutating send to that
        # finding's write ceiling. It can only add a refusal.
        # With a run, the request spends that run's budget under its scope,
        # cancellation, TLS trust and evidence policy.
        run, case_ref = self._run_context, case_ref or self._case_ref
        if run is not None:
            return await self._request_through_run(run, method, url, content=content,
                                                   headers=headers, restore_ref=restore_ref,
                                                   case_ref=case_ref, **kwargs)
        headers = _with_outside_run_marker(method, headers)
        decision = self._gate.authorize(
            validator_name=self._validator_name, method=method, url=url,
            body=content if isinstance(content, str) else None, finding_id=case_ref or None,
            undo=bool(restore_ref))
        if not decision.allowed:
            raise SafetyGateBlocked(decision)
        return await self._client.request(method, url, content=content, headers=headers, **kwargs)

    async def get(self, url, **kwargs):
        return await self.request("GET", url, **kwargs)

    async def post(self, url, **kwargs):
        return await self.request("POST", url, **kwargs)

    async def _request_through_run(self, run, method, url, *, content=None, headers=None,
                                   restore_ref: str = "", case_ref: str = "", **kwargs):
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
                                            method=method, url=str(built.url), body=body,
                                            finding_id=case_ref or None, undo=bool(restore_ref))
            if not decision.allowed:
                raise SafetyGateBlocked(decision)
        outcome = await run.target_transport().send_creds(
            method, str(built.url), capability=self._validator_name, headers=send_headers,
            body=body, max_redirects=self._max_redirects if follow else 0,
            restore_ref=restore_ref, case_ref=case_ref)
        request = httpx.Request(method, outcome.final_url or str(built.url))
        if outcome.ok:
            # The run's exchange artifact id lets a validator name this send as a
            # proof's baseline/attack/control (validators.base.artifact_id_of).
            response = outcome.to_httpx_response(method, str(request.url))
            if self.keeps_cookies:
                # A plain httpx client keeps the cookies its answers
                # set; so does this one through the run, or a login / session-fixation
                # / logout flow loses its session between steps. build_request (above)
                # sends them back from the same jar unless the caller set a Cookie.
                self._client.cookies.extract_cookies(response)
            return response
        if outcome.outcome == "error":
            raise _transport_error(outcome, request)
        tier = (ActionRiskTier.OUT_OF_SCOPE if outcome.outcome == "out_of_scope"
                else _method_tier(method))
        guardrail = getattr(outcome, "guardrail", None) or {}
        raise SafetyGateBlocked(AuthorizationDecision(
            False, tier, f"run transport refused the send: {outcome.outcome}"
                         + (f" ({outcome.error})" if outcome.error else ""),
            guardrail_code=guardrail.get("code", ""), setting=guardrail.get("setting", "")))


def _method_tier(method: str) -> ActionRiskTier:
    return (ActionRiskTier.SAFE if method.upper() in ("GET", "HEAD", "OPTIONS", "TRACE")
            else ActionRiskTier.MUTATING)


def _with_outside_run_marker(method: str, headers):
    """`headers` with the traffic marker a send made without a run carries
    (traffic_marker.outside_run, replacing any copy under another spelling);
    unchanged when the marker is off. An unusable marker blocks the send
    (SafetyGateBlocked): it is never sent unmarked."""
    from harness import traffic_marker
    try:
        marker = traffic_marker.outside_run()
    except traffic_marker.TrafficMarkerRefused as exc:
        raise SafetyGateBlocked(AuthorizationDecision(
            False, _method_tier(method), f"traffic marker unusable: {exc}")) from None
    return marker.apply(dict(headers or {})) if marker.enabled else headers


def _transport_error(outcome, request):
    """The httpx error the run's transport recorded (its artifact's
    "error:<ExceptionName>"), re-raised as that class so a caller can still tell
    a beacon that never connected (ConnectError) from one whose response timed
    out after delivery (ReadTimeout); ConnectError when the class is unknown."""
    import httpx
    recorded = getattr(getattr(outcome, "artifact", None), "transport_outcome", "") or ""
    name = recorded.split(":", 1)[1] if recorded.startswith("error:") else ""
    cls = (getattr(httpx, name, None) or getattr(answer_limits, name, None)) if name else None
    if not (isinstance(cls, type) and issubclass(cls, httpx.TransportError)):
        cls = httpx.ConnectError
    return cls(outcome.error or "transport error", request=request)


_default_gate: SafetyGate | None = None

# The process-wide fallback gate is for a caller with no run of its own. A caller
# that has a run reads that run's gate (`run_gate`); no run is found implicitly.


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


def get_default_gate(config: "SafetyGateConfig | dict | None" = None) -> SafetyGate:
    """The process-wide fallback gate, for a caller with no run of its own: built
    from `config` (a SafetyGateConfig, or a validators-section dict as from_dict
    takes it) the first time and reused, ignoring `config`, afterwards. A caller
    with a run reads the run's gate instead (`run_gate`)."""
    global _default_gate
    if _default_gate is None:
        _default_gate = SafetyGate(config if isinstance(config, SafetyGateConfig)
                                   else SafetyGateConfig.from_dict(config or {}))
    return _default_gate


def run_gate(run_context, config: dict | None = None) -> SafetyGate:
    """`run_context`'s gate, or the process-wide fallback gate when there is no run."""
    gate = getattr(run_context, "gate", None)
    return gate if gate is not None else get_default_gate(config)


def reset_default_gate() -> None:
    """Test-only: clears the process-wide fallback gate (not a run's own gate)
    so tests don't leak state into each other."""
    global _default_gate
    _default_gate = None


# validators.active_enabled as last set, and every change to it (the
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
