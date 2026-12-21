"""
run_context.py -- run-scoped policy executor + scoped transport (Astra T03; #3/R15/R17).

Three defects this closes, together:

  - **#3 (run isolation):** authorization and evidence state were process-global (a
    single default SafetyGate, hostname-indexed transient headers). Two runs could
    contaminate each other. A `RunContext` bundles the per-run state -- its OWN gate,
    scope, budget, cancellation, and session manager -- so nothing authoritative is
    shared between runs (shared *resource* limits like the global throttle may stay
    global; authorization/evidence may not).

  - **R17 (fragmented scope/transport):** the gate had no host policy, its wrapper
    authorized only the FIRST request (httpx followed redirects internally, so a
    redirect hop bypassed scope and credential rules), and bytes/multipart bodies
    skipped inspection. `ScopedGatedClient` runs with `follow_redirects=False` and a
    MANUAL redirect loop, so scope is enforced before every hop, off-scope redirects
    are blocked before the destination is ever contacted, and credentials are not
    forwarded across an origin boundary.

  - **R15 (settings not authoritative):** one `TargetTransport` (the class formerly
    named `Executor`; that name is kept as an alias) routes every migrated send
    through the SAME gate decision, scope check, and budget -- scripts, API, and the
    graph all get identical allowed actions instead of each constructing validators
    and clients their own way. As of W-16 the orchestrator's second-order /
    discovery-confirm reads and the iterative agent are on it too, and callers with
    no run of their own reach it via `standalone_context()` / `transport_for()`.

Backward compatible: nothing here runs unless a caller builds a RunContext and uses
its executor. Browser/container adapters are T08, not claimed here. Cookie jars are
per session, never shared across principals.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import socket
import threading
import time
import uuid
from copy import deepcopy
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, cast
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpcore
import httpx

from harness import evidence
from harness import global_throttle
from harness import scope_lock
from harness.server_errors import ServerErrorLedger
from harness.run_observations import RunObservations
from harness.safety_gate import SafetyGate, SafetyGateConfig
from harness.security import is_credential_header, is_identity_credential_header
from harness.tls_policy import TLSPolicy
from harness.target_request_policy import TargetRequestPolicy

if TYPE_CHECKING:
    from harness.config_settings import TransportSettings, ValidatorsSettings

# ARC-9: parts of this module live in sibling modules; every name stays importable
# from here. The siblings read this module's names at call time (patches reach them).
from harness.run_context_sessions import (  # noqa: E402
    HealthProbe, ManagedSession, SessionManager, _RouteState, TransportHealth,
)
from harness.run_context_requests import (  # noqa: E402
    TypedRequest, ExecutionOutcome, CaseRun, bind_case, case_ref_of, _NEXT_COOKIE,
    split_set_cookie, _CASE_BOUND, _case_bound_class,
)
from harness.run_context_destination import (  # noqa: E402
    DestinationBlocked, _default_resolver, _is_ip_literal, special_purpose_reason, AddressPins,
    _PinnedBackend, _pinned_backend, _cookieless_jar, _target_client, _address_pins_from_config,
    _CancelSafeBackend, _CancelSafeStream, _CancelSafeTransport,
)

# Redirect status codes and the ones that rewrite the method to GET.
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_REDIRECT_TO_GET = frozenset({301, 302, 303})
# Request headers that carry credentials and must NOT cross an origin boundary are
# decided by security.is_credential_header (H1). This three-name set is the old,
# narrower rule, kept only as a deprecated alias for tests that import it; nothing in
# this module consults it.
_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
# ARC-6: request headers the HTTP client derives from the request itself. Host comes
# from the URL; the hop-by-hop set (RFC 9110 7.6.1, plus every Proxy-* name) and the
# framing pair are computed for the bytes actually sent. A caller-supplied copy is
# dropped here (a replayed exchange's `Connection: keep-alive` loses nothing) and
# refused outright when a model proposes one (iterative_agent). Names match
# case-insensitively after surrounding whitespace is stripped.
_HOP_BY_HOP_HEADERS = frozenset({"connection", "keep-alive", "te", "trailer", "trailers",
                                 "upgrade"})
_FRAMING_HEADERS = frozenset({"content-length", "transfer-encoding"})
TRANSPORT_CONTROLLED_HEADERS = frozenset({"host"}) | _HOP_BY_HOP_HEADERS | _FRAMING_HEADERS


def is_transport_controlled_header(name) -> bool:
    """True for a header name only the transport may set (ARC-6)."""
    n = str(name or "").strip().lower()
    return n in TRANSPORT_CONTROLLED_HEADERS or n.startswith("proxy-")


def _drop_transport_controlled(headers: dict, *, allow_framing: bool) -> dict:
    """`headers` without the transport-controlled names. `allow_framing` (one call's
    explicit opt-in, see TargetTransport.send) keeps the framing and connection
    headers a desync probe must send as written; Host and Proxy-* go regardless."""
    kept = {}
    for k, v in headers.items():
        n = str(k or "").strip().lower()
        if allow_framing and n in (_HOP_BY_HOP_HEADERS | _FRAMING_HEADERS):
            kept[k] = v
        elif not is_transport_controlled_header(n):
            kept[k] = v
    return kept
# Interval clock for session rechecks and route-circuit cooldowns (a name, so tests
# can advance it without sleeping).
_clock = time.monotonic
# E5a: a session that already answered a health probe is not probed again for this long.
_SESSION_RECHECK_SECONDS = 30.0
_HEALTH_CAPABILITY = "session_health"


def _response_size(resp) -> int:
    """Body bytes of a response; a stub client's response may carry only `.text`."""
    content = getattr(resp, "content", None)
    return len(content if content is not None else str(getattr(resp, "text", "")).encode("utf-8"))


def _case_attribution(ctx, case_ref: str):
    """The LedgerAttribution registered on the run for `case_ref`, or None (a send
    outside an analysis' validation, or a run object without the map)."""
    return (getattr(ctx, "case_attribution", None) or {}).get(case_ref) if case_ref else None


def _session_expired_message(session) -> str:
    return (f"session {session.name} is expired: its credentials were rejected by the health "
            "probe; refresh or re-authenticate this identity to resume its tests")


# ---------------------------------------------------------------------------
# Scope policy -- the single origin/host authority (R17)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScopePolicy:
    """Which origins a run may contact. FAIL CLOSED: an empty allow-list permits
    nothing, so a misconfigured scope never silently allows the whole internet.

    P1-9 CONTRACT (read before relying on this for DNS-rebinding protection):
    `in_scope` is a HOSTNAME-STRING membership check against `allowed_hosts`. It
    does NOT resolve the hostname and does NOT pin the address httpx ultimately
    connects to -- DNS resolution happens later, inside httpx's own connect path,
    entirely outside this check. Consequently: (1) an unlisted hostname is always
    refused, regardless of what it resolves to -- that is real and tested; but
    (2) an ALREADY-ALLOWED hostname whose resolution changes between the scope
    check and the actual connect (classic DNS rebinding) is NOT caught here --
    the hostname string is still in `allowed_hosts`, so `in_scope` still returns
    True, and the request proceeds to whatever address it resolves to at connect
    time. This policy authorizes hostnames, not resolved addresses; it is not an
    address-level rebinding defense. See harness/test_dns_resolution_boundary.py
    for the characterization tests. I05-B: the address defense lives at the
    connect instead -- every client a run builds pins each name to its first
    answer for the whole run and refuses special-purpose addresses (AddressPins)."""
    allowed_hosts: frozenset = frozenset()
    allowed_schemes: frozenset = frozenset({"http", "https"})

    @staticmethod
    def origin_of(url: str) -> str:
        parsed = scope_lock.parse_scope_url(url)
        return parsed.origin if parsed else ""

    @staticmethod
    def host_of(url: str) -> str:
        return scope_lock.host_of(url)

    def in_scope(self, url: str) -> bool:
        return scope_lock.scope_matches(url, self.allowed_hosts,
                                        allowed_schemes=self.allowed_schemes)

    def same_origin(self, a: str, b: str) -> bool:
        origin = self.origin_of(a)
        return bool(origin) and origin == self.origin_of(b)


@dataclass(frozen=True)
class HostAllowScope(ScopePolicy):
    """Discovery compatibility adapter using the shared strict intersection.

    Bare hosts match exactly. Wildcard/CIDR/scheme/port forms grant no authority,
    preserving strict ScopePolicy/gate denials across every adapter. Empty passive
    admission remains compatible; active admission is closed. See SCOPE_POLICY.md.

    `hosts` is the ORIGINAL list (kept as a tuple so the dataclass stays hashable);
    the base `allowed_hosts` frozenset is left empty and unused by this subclass.
    """
    hosts: tuple = ()
    active_mode: bool = False

    def in_scope(self, url: str) -> bool:
        return scope_lock.scope_matches(url, self.hosts,
                                        allow_unset=not self.active_mode,
                                        allowed_schemes=self.allowed_schemes)


# ---------------------------------------------------------------------------
# Budget + cancellation -- atomic, per run
# ---------------------------------------------------------------------------

class RequestBudget:
    """A per-run ceiling on real network sends. `reserve` is atomic and reserves
    BEFORE the send; a denied reservation does NOT count as an executed request."""

    def __init__(self, max_requests: int | None = None):
        self._max = max_requests
        self._used = 0
        self._denied = 0
        self._by_label: dict[str, int] = {}
        self._lock = threading.Lock()

    def reserve(self, n: int = 1, label: str = "") -> bool:
        """`label` names who spent the reservation (the transport passes the
        capability), so the count can be attributed afterwards; callers that do
        not know theirs leave it blank and are counted as "unlabelled"."""
        with self._lock:
            if self._max is not None and self._used + n > self._max:
                self._denied += n
                return False
            self._used += n
            key = label or "unlabelled"
            self._by_label[key] = self._by_label.get(key, 0) + n
            return True

    @property
    def used(self) -> int:
        return self._used

    @property
    def by_label(self) -> dict:
        """Reservations granted so far, per label (sums to `used`)."""
        with self._lock:
            return dict(self._by_label)

    @property
    def remaining(self) -> int | None:
        return None if self._max is None else max(0, self._max - self._used)

    def state(self) -> dict:
        """ARC-3: the ceiling's outcome for the run manifest. `exhausted` once a
        reservation was refused (or the ceiling is fully spent): the run stopped,
        or lost sends, on `budget_exhausted`."""
        with self._lock:
            used, denied = self._used, self._denied
        exhausted = self._max is not None and (used >= self._max or denied > 0)
        return {"max_requests": self._max, "used": used, "remaining": self.remaining,
                "denied": denied, "exhausted": exhausted}


# Why a run was stopped: CancelToken.cancel(reason=...) records one of these (or
# another short name) and the run's events and manifest carry it.
CANCEL_OPERATOR = "operator_cancel"
CANCEL_DEADLINE = "deadline"
CANCEL_BUDGET = "budget"
CANCEL_ESTOP = "e_stop"
CANCEL_SHUTDOWN = "shutdown"
CANCEL_ERROR = "error"
CANCEL_UNSPECIFIED = "unspecified"


class CancelToken:
    """A cooperative cancellation flag. Thread-safe so a sync caller can cancel a
    run whose executor is awaiting.

    `cancel(reason=...)` records why; the first cause holds (a later cancel of a
    cancelled run changes nothing). A token bound to a run (`bind`) emits one
    `run.cancelled` event naming the cause into the run's health events."""

    def __init__(self):
        self._e = threading.Event()
        self._lock = threading.Lock()
        self._reason: str | None = None
        self._at: float | None = None
        self._on_cancel = None

    def bind(self, on_cancel) -> None:
        """`on_cancel(reason, at)` is called once, by the first cancel."""
        self._on_cancel = on_cancel

    def cancel(self, reason: str = CANCEL_UNSPECIFIED) -> None:
        with self._lock:
            if self._reason is not None:
                return
            self._reason = str(reason or CANCEL_UNSPECIFIED)
            self._at = time.time()
            self._e.set()
            hook, cause, at = self._on_cancel, self._reason, self._at
        if hook is not None:
            try:
                hook(cause, at)
            except Exception:  # boundary: recording the cause never blocks the stop
                logging.getLogger(__name__).debug("cancel hook failed", exc_info=True)

    @property
    def cancelled(self) -> bool:
        return self._e.is_set()

    @property
    def reason(self) -> str | None:
        """The named cause of the cancel, None while the run is not cancelled."""
        return self._reason

    def state(self) -> dict:
        """{cancelled, reason, at}: plain data for the run's result and manifest."""
        return {"cancelled": self.cancelled, "reason": self._reason, "at": self._at}


# ---------------------------------------------------------------------------
# Executor -- the single policy-bearing send path (R15/R17)
# ---------------------------------------------------------------------------

class TargetTransport:
    """The single policy-bearing send path for target-directed traffic (R15/R17,
    W-16). Every target send -- scripts, API, the graph loop, discovery, the
    confirmation legs, and (W-16) the orchestrator's second-order/discovery-confirm
    reads and the iterative agent -- goes through `execute()`/`send()` so scope, the
    safety gate, the request budget, credential-forwarding, manual redirects, and
    evidence capture are applied in ONE place. Constructed from a RunContext;
    `RunContext.target_transport()` (alias `.executor()`) is the usual entry, and
    `standalone_context()` builds a minimal RunContext for callers that have no run
    of their own so they can still take this one path instead of a raw client.
    """

    def __init__(self, ctx: "RunContext"):
        self.ctx = ctx

    async def send(self, method: str, url: str, *, capability: str,
                   session_ref: str | None = None, headers: dict | None = None,
                   body: str | None = None, case_ref: str = "",
                   max_redirects: int = 5,
                   allow_cancelled_cleanup: bool = False,
                   allow_framing_headers: bool = False,
                   restore_ref: str = "") -> "ExecutionOutcome":
        """Convenience wrapper over execute() for a single (method, url) send, so a
        raw `httpx` call site can migrate to the transport in one line. Pass
        max_redirects=0 to match a raw client's follow_redirects=False.
        `allow_framing_headers` is execute()'s per-call opt-in (ARC-6)."""
        return await self.execute(
            TypedRequest(method=(method or "GET").upper(), url=url,
                         headers=dict(headers or {}), body=body, restore_ref=restore_ref),
            capability=capability, session_ref=session_ref, case_ref=case_ref,
            max_redirects=max_redirects, allow_cancelled_cleanup=allow_cancelled_cleanup,
            allow_framing_headers=allow_framing_headers)

    async def send_creds(self, method: str, url: str, *, capability: str,
                         headers: dict | None = None, body: str | None = None,
                         case_ref: str = "", max_redirects: int = 0,
                         restore_ref: str = "") -> "ExecutionOutcome":
        """Send while forwarding any credential headers (Authorization/Cookie/...).

        The transport fails closed on a credential-bearing send with no session
        reference. This resolves the supplied credentials to an already-registered
        session (SessionManager.bind_headers); if none owns them, it registers an
        EPHEMERAL session scoped to the URL's origin. Net behaviour matches a raw
        client that simply sent the credentials to `url` -- but now the send still
        takes the one policy path (scope + gate + budget + evidence). Defaults to
        max_redirects=0 to match a raw client's follow_redirects=False.
        """
        hdrs = dict(headers or {})
        cred = {k: v for k, v in hdrs.items() if is_identity_credential_header(k)}
        session_ref = None
        if cred:
            session_ref, non_cred = self.ctx.sessions.bind_headers(hdrs)
            if session_ref is None:
                sid = f"w16-ephemeral-{uuid.uuid4().hex[:8]}"
                self.ctx.sessions.register(sid, sid, headers=cred, allowed_origins=[url],
                                           ephemeral=True)
                session_ref = sid
                non_cred = {k: v for k, v in hdrs.items()
                            if not is_identity_credential_header(k)}
            hdrs = non_cred
        return await self.send(method, url, capability=capability, session_ref=session_ref,
                               headers=hdrs, body=body, case_ref=case_ref,
                               max_redirects=max_redirects, restore_ref=restore_ref)

    def _artifact(self, url: str, outcome: str, session_ref: str | None,
                  status: int | None = None, case_ref: str = "", *,
                  finding_ref: str = "", method: str | None = None, req_headers: dict | None = None,
                  req_body: str | None = None, resp_headers: dict | None = None,
                  resp_body: str | None = None, capability: str = "",
                  elapsed_ms: float | None = None,
                  size_bytes: int | None = None) -> "evidence.ExchangeArtifact":
        artifact = evidence.ExchangeArtifact.make(
            request_ref=url, response_ref="" if status is None else f"HTTP {status}",
            actual_destination=ScopePolicy.origin_of(url), transport_outcome=outcome,
            session_ref=session_ref or "")
        # P0-1: AUTHORIZATION_DECISION for every non-executed outcome (scope/gate/
        # budget/session denials -- nothing was sent) and EXECUTION for every
        # outcome that actually reached the network (real send or a transport
        # error), attached at the exact point the artifact is already built.
        # Read-only bookkeeping keyed on the caller-supplied case_ref (empty for
        # sends not tied to a finding, e.g. discovery/scripts -- those emit
        # nothing, same as evidence_ledger.emit's own no-op-on-empty-ref guard).
        # Never raises: a ledger/store hiccup here must never surface as a
        # transport failure.
        if case_ref:
            try:
                from harness import evidence_ledger
                prov = evidence_ledger.Provenance.capture(config=self.ctx.config)
                executed = outcome == "ok" or outcome.startswith("error:") or outcome == "redirect_limit"
                data = {"request": artifact.request_ref, "response": artifact.response_ref,
                        "outcome": outcome, "artifact_id": artifact.artifact_id,
                        "destination": artifact.actual_destination}
                data['tls_trust'] = {**self.ctx.tls_policy.provenance(url),
                                     'client_profile_applied': executed and not outcome.startswith('error:resolve:')}
                # FR-2 (F03): a REAL, content-addressed, hash-verified evidence
                # blob -- not just the human-readable "request"/"response"
                # strings above -- so the P0-6 resolver can tell "we have a URL
                # and a status code" from "a tester can actually replay this".
                # `method` is only ever passed by the successful-send call site
                # in execute(); every non-executed outcome (scope/gate/budget/
                # session denial) and every transport error/cancel path never
                # supplies it, so those correctly store no blob and stay
                # unresolvable. MANDATORY redaction (safety requirement): the
                # request URL and BOTH request/response headers/bodies are run
                # through the existing harness.security redactors before
                # anything is hashed or written -- this is a NEW persistence
                # sink for bodies/headers that today are never durably stored
                # at all, so it must never leak a secret. A blob-store failure
                # here is swallowed and recorded as a degraded marker; it must
                # never turn a good send into a transport failure.
                if method is not None:
                    # R01: the EXECUTION event's own `data` dict must carry
                    # `method` too, not just the redacted request blob's
                    # `req_record["method"]` below -- otherwise reproduction_
                    # recipe's `e.data.get("method")` is always None even for
                    # a real send, since a recipe reads the event data, not
                    # the blob contents.
                    data["method"] = method
                    # E5a: who sent it, how long the target took, how much it returned.
                    if capability:
                        data["capability"] = capability
                    if elapsed_ms is not None:
                        data["elapsed_ms"] = round(elapsed_ms, 1)
                    if size_bytes is not None:
                        data["bytes"] = size_bytes
                    try:
                        from harness import security, store
                        req_record = {
                            "method": method,
                            "url": security.redact_secrets_in_url(url),
                            "headers": security.redact_headers(req_headers or {}),
                            "body": (security.redact_secrets_in_body(req_body)
                                     if req_body is not None else None),
                        }
                        resp_record = {
                            "status": status,
                            "headers": security.redact_headers(resp_headers or {}),
                            "body": (security.redact_secrets_in_body(resp_body)
                                     if resp_body is not None else None),
                        }
                        req_bytes = json.dumps(req_record, sort_keys=True).encode("utf-8")
                        resp_bytes = json.dumps(resp_record, sort_keys=True).encode("utf-8")
                        data["request_blob"] = store.put_evidence_blob(req_bytes)
                        data["response_blob"] = store.put_evidence_blob(resp_bytes)
                    except Exception:  # boundary: evidence marked degraded (evidence_blob_degraded)
                        # Durable blob write failed: never break the send (this
                        # is a best-effort evidence enrichment). Mark the
                        # EXECUTION event degraded so evidence health -- never
                        # the send outcome itself -- reflects that reproducible
                        # evidence was expected but not durably stored.
                        data["evidence_blob_degraded"] = True
                evidence_ledger.emit(
                    evidence_ledger.EventType.EXECUTION if executed
                    else evidence_ledger.EventType.AUTHORIZATION_DECISION,
                    finding_ref or case_ref, f"{outcome}: {url}"[:500], data=data,
                    provenance=prov, case_ref=case_ref, run_id=self.ctx.run_id,
                    attribution=_case_attribution(self.ctx, case_ref))
            except Exception:  # boundary: evidence-ledger bookkeeping; never changes the send
                pass
        return artifact

    async def execute(self, request: TypedRequest, *, capability: str,
                      session_ref: str | None = None, case_ref: str = "",
                      max_redirects: int = 5,
                      allow_cancelled_cleanup: bool = False,
                      allow_framing_headers: bool = False) -> ExecutionOutcome:
        """Send one request through scope + gate + budget, following redirects
        MANUALLY so every hop is re-checked. Captures an artifact on every path,
        including blocks and errors. HU-5: every outcome is then offered to the
        run's change log and handoff (bookkeeping only; it sends nothing).

        ARC-6: Host, hop-by-hop, Proxy-* and framing headers are dropped from what
        is sent. `allow_framing_headers=True` is a per-call opt-in, for a validator
        that must write Content-Length / Transfer-Encoding / Connection itself (the
        request-smuggling probe); it never admits Host or Proxy-*. send_creds() --
        the model-driven agent's path -- does not take it."""
        outcome = await self._execute(request, capability=capability, session_ref=session_ref,
                                      case_ref=case_ref, max_redirects=max_redirects,
                                      allow_cancelled_cleanup=allow_cancelled_cleanup,
                                      allow_framing_headers=allow_framing_headers)
        self.observe(request, outcome, capability=capability, case_ref=case_ref)
        return outcome

    def observe(self, request: TypedRequest, outcome: ExecutionOutcome, *, capability: str,
                case_ref: str = "") -> None:
        """Offer one send's outcome to the run's change log and handoff (also
        used by wire_raw's sends). Bookkeeping only; never raises."""
        from harness import run_handoff
        run_handoff.observe_execution(self.ctx, request, outcome, capability=capability,
                                      case_ref=case_ref_of(self.ctx) or case_ref)

    async def _execute(self, request: TypedRequest, *, capability: str,
                       session_ref: str | None = None, case_ref: str = "",
                       max_redirects: int = 5,
                       allow_cancelled_cleanup: bool = False,
                       allow_framing_headers: bool = False) -> ExecutionOutcome:
        ctx = self.ctx
        # R16 accounting and the record's finding_ref: the caller's own case_ref,
        # never the view's. The record's case: the dispatch's CaseRun view, if any.
        mutation_key = case_ref
        case_ref = case_ref_of(ctx) or case_ref
        finding_ref = mutation_key or case_ref
        session = ctx.sessions.get(session_ref)
        if session_ref and session is None:
            return ExecutionOutcome(
                outcome="unknown_session", final_url=request.url,
                error=f"unknown session reference: {session_ref}",
                artifact=self._artifact(request.url, "unknown_session", session_ref, case_ref=case_ref, finding_ref=finding_ref))
        if not session_ref and any(is_identity_credential_header(k) for k in (request.headers or {})):
            return ExecutionOutcome(
                outcome="blocked", final_url=request.url,
                error="credential-bearing request requires an explicit session reference",
                artifact=self._artifact(request.url, "credentials_require_session", None, case_ref=case_ref, finding_ref=finding_ref))
        origin0 = ScopePolicy.origin_of(request.url)
        if session and origin0 not in session.allowed_origins:
            return ExecutionOutcome(
                outcome="blocked", final_url=request.url,
                error="session is not authorized for the requested destination",
                artifact=self._artifact(request.url, "credential_destination_blocked", session_ref, case_ref=case_ref, finding_ref=finding_ref))
        if session and session.health in ("expired", "stale"):
            # E5a: the health probe rejected this identity's credentials; nothing is sent.
            # A stale session (session_freshness) is refused the same way, so its
            # denials are never read as the target's access control.
            return ExecutionOutcome(
                outcome="session_expired", final_url=request.url,
                error=_session_expired_message(session),
                artifact=self._artifact(request.url, "session_expired", session_ref, case_ref=case_ref, finding_ref=finding_ref))
        transport_cfg = ctx.transport_settings()
        method = (request.method or "GET").upper()
        url = request.url
        headers = dict(request.headers or {})
        body = request.body

        # P0-1: PLANNED_ACTION -- the "what we intend to send" half of a finding's
        # audit trail, recorded once per execute() call before any scope/gate/
        # budget decision. Read-only (case_ref-gated no-op otherwise); never
        # affects what is actually sent below.
        if case_ref:
            try:
                from harness import evidence_ledger
                evidence_ledger.emit(
                    evidence_ledger.EventType.PLANNED_ACTION, finding_ref,
                    f"{method} {url}"[:500], data={"request": f"{method} {url}", "capability": capability},
                    provenance=evidence_ledger.Provenance.capture(config=ctx.config), case_ref=case_ref,
                    run_id=ctx.run_id, attribution=_case_attribution(ctx, case_ref))
            except Exception:  # boundary: evidence-ledger bookkeeping; never changes the send
                pass

        for _hop in range(max_redirects + 1):
            if ctx.cancel.cancelled and not allow_cancelled_cleanup:
                return ExecutionOutcome(outcome="cancelled", final_url=url,
                                        artifact=self._artifact(url, "cancelled", session_ref, case_ref=case_ref, finding_ref=finding_ref))
            # 1. Scope -- BEFORE any send, so an off-scope (redirect) target is never contacted.
            if not ctx.scope.in_scope(url):
                return ExecutionOutcome(outcome="out_of_scope", final_url=url,
                                        artifact=self._artifact(url, "out_of_scope", session_ref, case_ref=case_ref, finding_ref=finding_ref))
            reason = ctx.target_policy.denial_reason(url)
            if reason:
                return ExecutionOutcome(outcome="blocked", final_url=url, error=reason,
                                        artifact=self._artifact(url, "blocked", session_ref, case_ref=case_ref, finding_ref=finding_ref))
            # 1b. E5a route circuit -- a route that has only ever answered 5xx is not
            #     probed further (after the gate-free checks above so an unsent request
            #     spends neither gate nor budget). One send per cooldown is let through.
            route_key = TransportHealth.route_key_for(method, url, session)
            if ctx.health.route_blocked(route_key,
                                        float(transport_cfg.route_circuit_cooldown_seconds)):
                return ExecutionOutcome(
                    outcome="route_unavailable", final_url=url,
                    error=f"route {route_key[0]} {route_key[2]} answered 5xx to every request; "
                          "paused until its cooldown ends",
                    artifact=self._artifact(url, "route_unavailable", session_ref, case_ref=case_ref, finding_ref=finding_ref))
            # 2. Gate -- reuse the SafetyGate decision (no contradictory rules). GET is
            #    not treated as universally harmless: scope + budget still bind it, and a
            #    mutating method is gated exactly as the validators' sends are.
            decision = ctx.gate.authorize(validator_name=capability, method=method, url=url,
                                          body=body if isinstance(body, str) else None,
                                          finding_id=mutation_key or None)
            if not decision.allowed:
                return ExecutionOutcome(outcome="blocked", final_url=url, error=decision.reason,
                                        artifact=self._artifact(url, "blocked", session_ref, case_ref=case_ref, finding_ref=finding_ref))
            # 2b. ARC-3 pace -- one slot from this ORIGIN's process-wide bucket
            #     (global_throttle), shared by every run and concurrent job, so the
            #     configured rate binds the target however many callers send. Each
            #     redirect hop is paced. A spent budget is refused at once, unpaced.
            #     A pacing-exempt run (the leg self-test's loopback fixture) is not.
            if getattr(ctx.budget, "remaining", None) != 0 and not global_throttle.pacing_exempt(ctx):
                await global_throttle.acquire_origin(ScopePolicy.origin_of(url),
                                                     capability=capability)
                if ctx.cancel.cancelled and not allow_cancelled_cleanup:
                    return ExecutionOutcome(outcome="cancelled", final_url=url,
                                            artifact=self._artifact(url, "cancelled", session_ref, case_ref=case_ref, finding_ref=finding_ref))
            # 3. Budget -- reserve atomically before sending; a denial does not count as executed.
            # Only RequestBudget (and the driver child budget forwarding to it) takes a label.
            if not (ctx.budget.reserve(1, label=capability) if hasattr(ctx.budget, "by_label")
                    else ctx.budget.reserve(1)):
                return ExecutionOutcome(outcome="budget_exhausted", final_url=url,
                                        artifact=self._artifact(url, "budget_exhausted", session_ref, case_ref=case_ref, finding_ref=finding_ref))
            # 3b. I05-B: the CONNECT target is pinned by the run's clients themselves
            #     (AddressPins, at the socket): one address per name for the whole
            #     run, special-purpose addresses refused. Scope, gate and credential
            #     forwarding keep keying on the name.
            # 4. Credential-forwarding rule: attach the session's auth headers ONLY
            #    when this hop is the session's own origin. Cross-origin -> no creds.
            credential_destination = bool(
                session and ScopePolicy.origin_of(url) in session.allowed_origins)
            # Without a session only identity credentials are withheld (and those
            # were refused above); a CSRF/idempotency header goes out as before H1.
            # A session's hop off its own origin drops every credential header.
            withheld = is_identity_credential_header if session is None else is_credential_header
            send_headers = {k: v for k, v in headers.items()
                            if credential_destination or not withheld(k)}
            if session and credential_destination:
                for k, v in session.headers.items():
                    send_headers.setdefault(k, v)
            send_headers = _drop_transport_controlled(send_headers,
                                                      allow_framing=allow_framing_headers)
            use_http2 = transport_cfg.http2 is True
            client = (session.client(ctx.timeout, http2=use_http2,
                                     trust_policy=ctx.tls_policy, destination=url,
                                     address_pins=ctx.address_pins)
                      if session and credential_destination else ctx.default_client(destination=url))
            request_kwargs: dict = {"headers": send_headers or None,
                                    "content": body if isinstance(body, str) else None}
            started = time.perf_counter()
            try:
                resp = await client.request(method, url, **request_kwargs)
            except DestinationBlocked as e:   # refused at connect: nothing was sent
                return ExecutionOutcome(outcome="blocked", final_url=url, error=str(e),
                                        artifact=self._artifact(url, "destination_blocked", session_ref,
                                                                case_ref=case_ref, finding_ref=finding_ref))
            except Exception as e:  # boundary: transport error -> honest error artifact, never a crash
                return ExecutionOutcome(outcome="error", final_url=url, error=str(e),
                                        artifact=self._artifact(url, f"error:{type(e).__name__}", session_ref, case_ref=case_ref, finding_ref=finding_ref))

            elapsed_ms = (time.perf_counter() - started) * 1000.0
            for counter in getattr(ctx, "send_counters", ()):
                counter[0] += 1
            ctx.health.route_observed(route_key, resp.status_code,
                                      transport_cfg.route_5xx_threshold)
            if capability != _HEALTH_CAPABILITY and ctx.server_errors is not None:
                # Passive: a 5xx body is scanned for the follow-up; never raises.
                ctx.server_errors.observe(
                    method=method, url=url, status=resp.status_code, capability=capability,
                    body_fn=lambda: getattr(resp, "text", ""), request_body=body,
                    content_type=next((v for k, v in send_headers.items()
                                       if (k or "").lower() == "content-type"), ""))
            if session and credential_destination and capability != _HEALTH_CAPABILITY:
                await self._session_feedback(session, resp.status_code, url)
                await self._freshness_feedback(session, method, url, resp.status_code)
            if ctx.route_feed is not None:
                # route_feed: a route this run first saw now, in any response, goes
                # back to the engagement's worklist (engagement.recrawl; off by default).
                try:
                    ctx.route_feed.observe_response(
                        capability=capability, method=method, url=url,
                        status=resp.status_code, request_headers=send_headers,
                        request_body=body, response_headers=dict(resp.headers),
                        response_body=lambda: getattr(resp, "text", ""),
                        session=session if session and credential_destination else None)
                except Exception:  # boundary: feedback is additive; never fail the send
                    pass

            observations = getattr(ctx, "observations", None)
            if observations is not None and capability != _HEALTH_CAPABILITY:
                # Passive, before any redirect is followed: an off-scope follow is
                # refused, so this hop is the only place its Location is seen.
                try:
                    observations.observe(method=method, url=url, status=resp.status_code,
                                         headers=dict(resp.headers),
                                         body_fn=lambda: getattr(resp, "text", ""))
                except Exception:  # boundary: passive observation; never fail the send
                    pass
            if resp.status_code in _REDIRECT_CODES and resp.headers.get("location") and _hop < max_redirects:
                nxt = urljoin(url, resp.headers["location"])
                if not ctx.scope.same_origin(url, nxt):
                    body = None
                if resp.status_code in _REDIRECT_TO_GET:
                    method, body = "GET", None
                headers = {}          # drop one-shot headers; creds re-decided by same-origin next hop
                url = nxt
                continue
            if ctx.self_ownership is not None:
                ctx.self_ownership.observe(
                    source="transport", method=method, url=url, status=resp.status_code,
                    principal_id=session.principal_id if session and credential_destination else "",
                    response_body=resp.text,
                    request_body=body if isinstance(body, str) else None)
            return ExecutionOutcome(outcome="ok", status=resp.status_code, body=resp.text,
                                    headers=dict(resp.headers), final_url=url,
                                    artifact=self._artifact(
                                        url, "ok", session_ref, status=resp.status_code, case_ref=case_ref, finding_ref=finding_ref,
                                        method=method, req_headers=send_headers,
                                        req_body=body if isinstance(body, str) else None,
                                        resp_headers=dict(resp.headers), resp_body=resp.text,
                                        capability=capability, elapsed_ms=elapsed_ms,
                                        size_bytes=_response_size(resp)))
        # Redirect budget exhausted -> return the last hop as ok-ish (no further follow).
        return ExecutionOutcome(outcome="ok", status=None, final_url=url,
                                artifact=self._artifact(url, "redirect_limit", session_ref, case_ref=case_ref, finding_ref=finding_ref))

    # -- E5a: session health ----------------------------------------------------

    async def _session_feedback(self, session: ManagedSession, status: int, url: str) -> None:
        """What a send that carried `session`'s credentials says about the session."""
        if status < 400:
            session.last_ok_at = time.time()
            if session.health in ("unverified", "suspect"):
                session.health = "healthy"
            return
        if status == 401:
            session.auth_failures += 1
            await self._recheck_session(session, url)

    async def _freshness_feedback(self, session: ManagedSession, method: str, url: str,
                                  status: int) -> None:
        """session_freshness: a sustained 401/403 rate on routes this session was
        served before makes it stale -> refresh it, else stop using it."""
        monitor = self.ctx.freshness()
        if monitor is None or session.health in ("expired", "stale"):
            return
        if monitor.observe(session, method, url, status):
            async with session.health_lock():
                await self._session_stale(session, monitor)

    async def _session_stale(self, session: ManagedSession, monitor) -> None:
        if session.health in ("expired", "stale"):
            return
        evidence = monitor.evidence(session)
        limit = self.ctx.transport_settings().max_session_refreshes
        if session._refresh_fn is not None and session._refreshes < limit:
            session._refreshes += 1
            try:
                fresh = await session._refresh_fn()
            except Exception:  # boundary: a failed refresh is recorded below as a session event (ok=False)
                fresh = None
            ok = isinstance(fresh, dict) and bool(fresh)
            if ok:
                self.ctx.sessions.replace_headers(session.session_id, fresh)
            monitor.reset_window(session)
            self._session_event(
                monitor, "session_refresh", session,
                f"session {session.name} looked stale ({evidence['denials']} denials on "
                f"{evidence['denied_routes']} route(s) it was served before); refresh "
                + ("succeeded" if ok else "failed"),
                ok=ok, attempt=session._refreshes, **evidence)
            if ok or session._refreshes < limit:
                return
        session.health = "stale"
        self._session_event(
            monitor, "session_stale", session,
            f"session {session.name} is stale: {evidence['denials']} denials on "
            f"{evidence['denied_routes']} route(s) it was served before, and no refresh "
            "restored it; its sends are refused so denials are not read as access control",
            **evidence)

    def _session_event(self, monitor, kind: str, session: ManagedSession, message: str,
                       **detail) -> None:
        """Item 19: one `session.<kind>` event on the one stream (harness.events)
        instead of two separate writes; its sink fills both readers' views, the
        freshness log (report session_events) and the transport health events."""
        from harness import events

        def sink(_ev):
            monitor.record(kind, session, **detail)
            self.ctx.health.record_event(kind, message, session=session.name,
                                         session_id=session.session_id, **detail)
        events.emit("run_context", f"session.{kind}",
                    {"session": session.name, "session_id": session.session_id, **detail},
                    run_id=self.ctx.run_id, sink=sink)

    def _probe_for(self, session: ManagedSession, url: str) -> "HealthProbe | None":
        """The session's registered probe, else the one `transport.session_probe.path`
        names on the origin the 401 came from; None means nothing can be checked."""
        if session._probe is not None:
            return session._probe
        cfg = self.ctx.transport_settings().session_probe
        path = cfg.path if cfg is not None else None
        origin = ScopePolicy.origin_of(url)
        if cfg is None or not path or not origin:
            return None
        expect = (200,) if cfg.expect_status is None else cfg.expect_status
        return HealthProbe((cfg.method or "GET").upper(), origin + path,
                           (expect,) if isinstance(expect, int) else tuple(expect))

    async def _recheck_session(self, session: ManagedSession, url: str) -> None:
        """A 401 on a send with `session`'s credentials: ask the probe whether the
        session or only that route refuses it. No probe -> the session is only marked
        suspect and nothing extra is sent."""
        probe = self._probe_for(session, url)
        if probe is None:
            if session.health != "expired":
                session.health = "suspect"
            return
        async with session.health_lock():
            now = _clock()
            if session.health == "expired" or (
                    session._checked_at is not None
                    and now - session._checked_at < _SESSION_RECHECK_SECONDS):
                return
            session._checked_at = now
            verdict = await self._run_health_probe(session, probe)
            if verdict == "ok":              # the 401 was route-specific
                session.health = "healthy"
                session.last_ok_at = time.time()
                return
            if verdict == "inconclusive":    # the probe never got an answer: do not expire on a guess
                session.health = "suspect"
                return
            limit = self.ctx.transport_settings().max_session_refreshes
            if session._refresh_fn is not None and session._refreshes < limit:
                session._refreshes += 1
                try:
                    fresh = await session._refresh_fn()
                except Exception:  # boundary: a failed refresh leaves the session suspect, re-checked on the next 401
                    fresh = None
                if isinstance(fresh, dict) and fresh:
                    self.ctx.sessions.replace_headers(session.session_id, fresh)
                    session._checked_at = _clock()
                    return
                if session._refreshes < limit:   # a failed attempt: re-check on the next 401
                    session.health, session._checked_at = "suspect", None
                    return
            session.health = "expired"
            if not session._expiry_reported:
                session._expiry_reported = True
                self.ctx.health.record_event(
                    "session_expired",
                    f"session {session.name} expired: its credentials were rejected by the "
                    "health probe; refresh or re-authenticate this identity to resume its tests",
                    session=session.name, session_id=session.session_id)

    async def _run_health_probe(self, session: ManagedSession, probe: "HealthProbe") -> str:
        """Send the probe once through `session`: "ok", "rejected" (the target answered
        with a status the probe does not expect) or "inconclusive" (unsent, a transport
        error, or a 5xx -- the target's trouble, not proof the credentials are bad)."""
        # A health check belongs to no case (its sends still count for the dispatch).
        out = await TargetTransport(CaseRun(self.ctx, "")).execute(
            TypedRequest(probe.method, probe.url), capability=_HEALTH_CAPABILITY,
            session_ref=session.session_id, max_redirects=0)
        if not out.ok or out.status is None or out.status >= 500:
            return "inconclusive"
        return "ok" if out.status in probe.expect_status else "rejected"


# Back-compat alias: TargetTransport was named Executor through Astra T03-T08. The
# 37 `.executor()` call sites and the existing `Executor(...)` references keep working.
Executor = TargetTransport


def standalone_context(allowed_hosts, *, config: dict | None = None, gate=None,
                       active_mode: bool = True, timeout: float = 15.0,
                       max_requests: int | None = None) -> "RunContext":
    """A minimal RunContext for a caller that has no run of its own but still wants
    the ONE TargetTransport path instead of a raw httpx client (W-16 full closure).

    Its scope is a HostAllowScope, so a send previously guarded by
    `scope_discovery.is_host_allowed(url, allowed_hosts)` uses the same strict
    exact-host intersection as the gate. ARC-2: `active_mode` defaults to True, so
    an empty `allowed_hosts` admits no host. A caller that only replays traffic the
    operator supplied, and keeps the passive empty-scope admission, must pass
    active_mode=False explicitly (transport_for does, by its own default). Pass `gate` to
    reuse the caller's existing SafetyGate (e.g. the
    iterative agent's) so mutating-method decisions are unchanged; otherwise a fresh
    per-context gate is used. The caller owns the returned context and must aclose()
    it (or use `transport_for`, which reports ownership)."""
    rc = RunContext.create(allowed_hosts=allowed_hosts, config=config, timeout=timeout,
                           max_requests=max_requests, gate=gate)
    rc.scope = HostAllowScope(hosts=tuple(scope_lock.configured_entries(allowed_hosts)),
                              active_mode=active_mode)
    return rc


def transport_for(run_context, *, allowed_hosts, config: dict | None = None, gate=None,
                  active_mode: bool, timeout: float = 15.0):
    """Return (transport, owned_context) for a call site that may or may not have a
    run of its own. `active_mode` has no default (a1 open item): each caller states
    whether an EMPTY `allowed_hosts` admits any host (False, a caller that only
    replays traffic the operator supplied) or none (True, a caller that originates
    the request). It only matters when a standalone context is built. If `run_context` is provided, its TargetTransport is used and
    owned_context is None (the caller must NOT close the shared run). Otherwise a
    `standalone_context` is built and returned as owned_context, which the caller
    must aclose() when done. An entered run is never found implicitly: a call site
    inside a run passes that run, or its sends escape the run's budget and
    cancellation."""
    if run_context is not None:
        return run_context.target_transport(), None
    rc = standalone_context(allowed_hosts, config=config, gate=gate,
                            active_mode=active_mode, timeout=timeout)
    return rc.target_transport(), rc


# ---------------------------------------------------------------------------
# RunContext -- the per-run bundle
# ---------------------------------------------------------------------------

def _new_change_log(run_id: str):
    from harness.run_handoff import ChangeLog
    return ChangeLog(run_id)


@dataclass
class RunContext:
    run_id: str
    scope: ScopePolicy
    gate: SafetyGate
    budget: RequestBudget
    cancel: CancelToken
    sessions: SessionManager
    config: dict = field(default_factory=dict)
    cache_namespace: str = ""
    timeout: float = 15.0
    _default_client: httpx.AsyncClient | None = None
    _fixture_clients: dict = field(default_factory=dict, repr=False)
    tls_policy: TLSPolicy = field(default_factory=TLSPolicy.from_config, repr=False)
    # I05-B: one connect address per name for the whole run (None = opted out).
    address_pins: "AddressPins | None" = field(default_factory=AddressPins, repr=False)
    target_policy: TargetRequestPolicy = field(default_factory=TargetRequestPolicy, repr=False)
    # E5a: the run's route circuits and one-time health events (see health_report).
    health: TransportHealth = field(default_factory=TransportHealth, repr=False)
    # The server errors this run's own sends drew, scanned for the follow-up
    # (harness.server_errors; investigate_engagement turns it into findings/leads).
    server_errors: ServerErrorLedger = field(default_factory=ServerErrorLedger, repr=False)
    # Passive facts learned from this run's own answers (harness.run_observations):
    # the external targets an endpoint redirected to, and public keys a body served.
    observations: RunObservations = field(default_factory=RunObservations, repr=False,
                                          compare=False)
    # AR-2 (LOOP half): a per-run Ollama circuit breaker + fail-open counter,
    # built in __aenter__ and named explicitly by the run's model calls (see
    # circuit_breaker.ollama_breaker_for, coordinator.counters_for), so
    # concurrent/sequential runs cannot poison each other's model-backend
    # state. Only an `async with`-entered run has them; any other run's calls
    # use the shared breaker and counters.
    _ollama_breaker: object = field(default=None, repr=False, compare=False)
    fail_open_counters: object = field(default=None, repr=False, compare=False)
    # E4: the run's one validator-execution registry (execution_registry.py), set
    # by the engagement that owns the run; None means every path runs its own checks.
    execution_registry: object = field(default=None, repr=False, compare=False)
    # Borrowed, in-memory experiment graph/capture context for typed worker handoff.
    # Never serialized and never supplied by the model.
    experiment_runs: int = field(default=0, repr=False, compare=False)
    experiment_context: dict | None = field(default=None, repr=False, compare=False)
    # E7: the run's durable journal of finished units (run_journal.RunJournal), set by the
    # server when runs.journal is on; None means the run is not journaled or resumed.
    run_journal: object = field(default=None, repr=False, compare=False)
    # R11-4b: the instrumentation.RunInstrumentation of the engagement that owns this
    # run, set by investigate_engagement, so a job cancelled before the engagement
    # returned still reports its phase_timings. None: no engagement started.
    instrumentation: object = field(default=None, repr=False, compare=False)
    # LB-6: the run's caller-declared objective (objective_profiles.ObjectiveTask),
    # or None, which means objective completion is never attempted. Set only by
    # the code that creates the run (a benchmark runner, a test), never by a model
    # or from observed content.
    objective_task: object = field(default=None, repr=False, compare=False)
    # session_freshness.SessionFreshness, built on first use when
    # transport.session_freshness.enabled; None (and never built) when off.
    # route_feed.RouteFeed, installed by an engagement with engagement.recrawl on;
    # the transport offers it every route it first sees. None: nothing is offered.
    route_feed: object = field(default=None, repr=False, compare=False)
    # client_routes.ClientRouteMap of the engagement this run is investigating, set
    # once discovery is built or restored. The XSS legs read it to load the page
    # route that issued an API call (routes_for_api). None: no route is known.
    client_routes: object = field(default=None, repr=False, compare=False)
    # R11-5: the engagement's declared protected_paths (EngagementState.protected_paths,
    # docs/PROTECTED_ROUTES.md patterns), set with the run's ownership. The write
    # checks match them alongside config authz.protected_paths. Empty: none declared.
    protected_paths: list = field(default_factory=list, repr=False, compare=False)
    # HU-5: the run's target change log (run_handoff.ChangeLog; every non-read send
    # that ended 2xx, in memory) and its handoff (run_handoff.RunHandoff, attached
    # by the server per job; None: no handoff is kept). Bookkeeping only.
    change_log: object = field(default=None, repr=False, compare=False)
    handoff: object = field(default=None, repr=False, compare=False)
    # True only for the leg self-test's own run against its disposable loopback
    # fixture: its sends skip the shared rate and per-origin pacing
    # (global_throttle.pacing_exempt). Every other run is paced.
    pacing_exempt: bool = field(default=False, repr=False, compare=False)
    # identity_headers.Lease of the engagement running on this run (set and restored by
    # identity_headers.leased), so its readers see the roles it registered. None: only
    # the operator's identities.
    identity_lease: object = field(default=None, repr=False, compare=False)
    _freshness: object = field(default=None, repr=False, compare=False)
    _freshness_built: bool = field(default=False, repr=False, compare=False)
    _transport_settings: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        # The first cancel's cause becomes a `run.cancelled` event of this run.
        if isinstance(self.cancel, CancelToken):
            self.cancel.bind(self._record_cancel)

    def _record_cancel(self, reason: str, at: float) -> None:
        """One `run.cancelled` event naming the cause, on the one stream
        (harness.events); its sink files it with the run's health events."""
        from harness import events

        def sink(_ev):
            self.health.record_event("run.cancelled", f"run cancelled: {reason}", reason=reason)
        events.emit("run_context", "run.cancelled", {"reason": reason, "at": at},
                    run_id=self.run_id, sink=sink)

    def transport_settings(self) -> "TransportSettings":
        """The typed `transport` section of this run's config, parsed (strictly, over
        config.yaml's values) on first use and kept: every send reads it."""
        if self._transport_settings is None:
            from harness import config_model
            self._transport_settings = config_model.section_of(self.config, "transport")
        return cast("TransportSettings", self._transport_settings)

    def freshness(self):
        """The run's session-freshness tracker, or None when the feature is off."""
        if not self._freshness_built:
            from harness.session_freshness import FreshnessConfig, SessionFreshness
            cfg = FreshnessConfig.from_config(self.config)
            self._freshness = SessionFreshness(cfg) if cfg.enabled else None
            self._freshness_built = True
        return self._freshness
    # The run's self_ownership.SelfOwnership (authz.self_observed_ownership), or
    # None: ownership facts observed from this run's own exchanges, never a model's.
    self_ownership: object = field(default=None, repr=False, compare=False)
    # case_ref -> evidence_ledger.LedgerAttribution of the analyze() call that made
    # the case, registered by _validate_findings before its validators run. The
    # transport's ledger rows for a case look their owner up here: concurrent
    # analyze() calls share this run, and a case belongs to exactly one of them.
    case_attribution: dict = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def create(cls, *, run_id: str | None = None, allowed_hosts=None,
               gate_config: "ValidatorsSettings | dict | None" = None,
               gate: "SafetyGate | None" = None, max_requests: int | None = None,
               config: dict | None = None, timeout: float = 15.0,
               objective_task=None) -> "RunContext":
        """A new run. Its gate policy is `gate_config`: the typed validators section
        (orchestrator_helpers.per_run_gate_config gives the live one), or a
        validators-section dict parsed strictly over config.yaml's values (a
        misspelt or wrong-typed key raises ConfigError); None = config.yaml's."""
        # A FRESH gate per run (never the process-global default) -- the #3 isolation
        # fix: authorization state is per run, so two runs cannot contaminate each
        # other's mutation budgets or audit log. Pass `gate` to reuse an existing
        # gate (e.g. the caller's own) instead of building one from gate_config.
        from harness import config_model
        resolved_run_id = run_id or uuid.uuid4().hex
        config_snapshot = deepcopy(config or {})
        target_policy = TargetRequestPolicy.from_config(config_snapshot)
        tls_policy = TLSPolicy.from_config(config_snapshot)
        config_snapshot['transport_tls_provenance'] = tls_policy.provenance()
        configured_namespace = config_model.section_of(config_snapshot, "runs").cache_namespace or ""
        # Safety item #12: fold this run's scope into the gate config so the gate
        # itself refuses any off-scope send (central defense-in-depth), matching
        # the ScopePolicy the transport already enforces.
        entries = scope_lock.configured_entries(allowed_hosts)
        if gate is None:
            if gate_config is None or isinstance(gate_config, dict):
                policy = SafetyGateConfig.from_dict({**(gate_config or {}),
                                                     "allowed_hosts": list(entries),
                                                     "target_policy": target_policy})
            else:
                policy = SafetyGateConfig.from_settings(gate_config, allowed_hosts=list(entries),
                                                        target_policy=target_policy)
            gate = SafetyGate(policy)
        resolved_gate = gate
        from harness import self_ownership
        return cls(
            run_id=resolved_run_id,
            scope=ScopePolicy(allowed_hosts=entries),
            gate=resolved_gate,
            budget=RequestBudget(max_requests), cancel=CancelToken(),
            sessions=SessionManager(), config=config_snapshot,
            tls_policy=tls_policy,
            address_pins=_address_pins_from_config(config_snapshot),
            target_policy=target_policy,
            cache_namespace=(f"{configured_namespace}:{resolved_run_id}"
                             if configured_namespace else resolved_run_id), timeout=timeout,
            objective_task=objective_task,
            change_log=_new_change_log(resolved_run_id),
            self_ownership=(self_ownership.SelfOwnership(run_id=resolved_run_id)
                            if self_ownership.enabled(config_snapshot) else None))

    def default_client(self, *, destination: str | None = None) -> httpx.AsyncClient:
        profile = self.tls_policy.profile_for(destination)
        use_http2 = self.transport_settings().http2 is True
        if profile.pool_key:
            if profile.pool_key not in self._fixture_clients:
                self._fixture_clients[profile.pool_key] = _target_client(
                    verify=profile.context, timeout=self.timeout, http2=use_http2,
                    pins=self.address_pins)
            return self._fixture_clients[profile.pool_key]
        if self._default_client is None:
            self._default_client = _target_client(verify=profile.context, timeout=self.timeout,
                                                  http2=use_http2, pins=self.address_pins)
        return self._default_client

    def target_transport(self) -> "TargetTransport":
        return TargetTransport(self)

    def health_report(self) -> dict:
        """What the run learned about its own transport: each session's health, the
        routes currently paused, the one-time health events, and the request budget
        spent per label (capability). Plain data, safe to serialise."""
        return {
            "sessions": [{"name": s.name, "principal": s.principal_id, "health": s.health,
                          "generation": s.generation, "auth_failures": s.auth_failures}
                         for s in self.sessions.all()],
            "routes_paused": self.health.paused_routes(),
            "events": self.health.events(),
            "budget_by_label": dict(getattr(self.budget, "by_label", {}) or {}),
            "cancel": self.cancel.state(),
        }

    def executor(self) -> "TargetTransport":   # back-compat name for target_transport()
        return self.target_transport()

    async def aclose(self) -> None:
        if self._default_client is not None:
            await self._default_client.aclose()
            self._default_client = None
        for client in self._fixture_clients.values():
            await client.aclose()
        self._fixture_clients.clear()
        await self.sessions.aclose()
        self.experiment_context = None

    async def __aenter__(self) -> "RunContext":
        # The provenance snapshot (git subprocesses) once at run start, off the loop,
        # instead of on the run's first analysis.
        from harness import evidence_ledger
        await asyncio.to_thread(evidence_ledger.take_run_snapshot)

        # AR-2 (LOOP half): this run's OWN Ollama circuit breaker and fail-open
        # counters, so model-backend state cannot leak between concurrent or
        # sequential runs. Model calls for the run name it (staged(..., run=),
        # RunEffortBudget.run -> ollama_client.on_run / coordinator.counters_for).
        # Constructed here (not at create()/field-default time) so a RunContext
        # that is never `async with`-entered keeps the shared breaker/counters.
        from harness.circuit_breaker import CircuitBreakerConfig, OllamaCircuitBreaker
        if self._ollama_breaker is None:
            # Same config OllamaClient.__init__ uses, so a per-run breaker
            # trips/heals identically to the shared singleton, including which
            # exceptions don't count as failures.
            from harness.ollama_client import BREAKER_EXCLUDED_ERRORS
            self._ollama_breaker = OllamaCircuitBreaker(
                "ollama",
                CircuitBreakerConfig(
                    failure_threshold=3,
                    success_threshold=2,
                    timeout_seconds=60.0,
                    half_open_max_requests=1,
                    excluded_exceptions=BREAKER_EXCLUDED_ERRORS,
                    enabled=True,
                ),
                run_id=self.run_id,
            )
        if self.fail_open_counters is None:
            self.fail_open_counters = {"count": 0, "by_reason": {}}

        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()
