"""
Missing-authentication probe.

The single-shot agents and the iterative agent both reason about an exchange the
tester already captured *with* their credentials attached. That leaves a whole
class of finding invisible: an endpoint the front end only ever calls while
logged in, which the server nonetheless serves to *anyone* because it forgot to
check the session. You never see it passively, because your captured traffic is
always authenticated. This is the Aikido "generateReport unauthenticated" bug --
a privileged report endpoint that returned data with no credentials at all.

This module closes that gap deterministically. Given a call shape recovered from
the application's own JavaScript (js_endpoint_extractor.extract_call_shapes) --
or any discovered (method, path) -- it RECONSTRUCTS the request and fires it with
authentication deliberately stripped:

  1. unauthenticated: no Authorization / Cookie / API-key headers at all.
  2. (optional) garbage-token: a syntactically-valid but bogus bearer token,
     to tell "this endpoint needs no auth" apart from "this endpoint accepts
     *any* token" (an auth check that runs but doesn't actually validate).

An endpoint is flagged `missing_authentication` when the stripped request comes
back 2xx with *substantive* content -- not a login redirect (we never follow
redirects, so a 302 -> /login stays a 3xx), not a 401/403, not an empty body,
and not an HTML login page served with a 200. Those all mean the control worked;
only real data returned to an anonymous caller is the bug.

Safe by construction, same envelope as every other outbound path here:
  - Scope-gated against `allowed_hosts` (never probes off-target).
  - Paced by the run's shared per-origin throttle (TargetTransport).
  - Sends only through a required run_context: no raw client.
  - Read-only by default: only GET/HEAD/OPTIONS are probed unless the caller
    opts into mutating methods, which then go through the safety_gate exactly
    like the iterative agent and the mass-assignment validator.

Deterministic aside from the network I/O; no model call.
"""
from __future__ import annotations

from harness import scope_lock
import logging
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlsplit

from harness import security
from harness.engagement import is_public_request_header
from harness.js_endpoint_extractor import CallShape
from harness.models import Finding

log = logging.getLogger("harness.missing_auth_probe")

# Well-known credential header names. The probe itself does not decide with this
# list: the anonymous replay keeps only public headers, and
# the baseline's credentials follow security.is_credential_header (H1). Kept for the
# validators that still import it.
_AUTH_HEADERS = frozenset({
    "authorization", "cookie", "x-api-key", "api-key", "apikey",
    "x-auth-token", "x-access-token", "x-session-token", "authentication",
    "x-csrf-token", "x-xsrf-token",
})

# A deliberately-invalid bearer token: well-formed enough to pass a header-shape
# check, but not a credential the server ever issued. If the endpoint returns
# data for THIS, its auth check runs but doesn't actually validate the token.
_GARBAGE_TOKEN = "Bearer harness.invalid.0000000000000000000000000000"

# Markers that a 2xx HTML body is actually a login / auth-challenge page rather
# than the protected resource -- so we don't call a served login form a leak.
_LOGIN_PAGE = re.compile(
    r"""(?:type\s*=\s*['"]password['"]|name\s*=\s*['"]password['"]"""
    r"""|<form[^>]*(?:action|id|name)\s*=\s*['"][^'"]*(?:login|signin|sign-in)"""
    r"""|please\s+(?:log\s?in|sign\s?in)"""
    r"""|<title[^>]*>[^<]*(?:log\s?in|sign\s?in)[^<]*</title>)""",
    re.IGNORECASE,
)

# Bodies that are technically 2xx but carry no protected data.
_EMPTY_BODIES = frozenset({"", "[]", "{}", "null", "[ ]", "{ }"})

_MAX_EVIDENCE_CHARS = 400
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass
class ProbeOutcome:
    """The result of probing one (method, path) for missing authentication."""
    method: str
    url: str
    # missing_auth | unauthenticated_access | any_token_accepted | protected
    # | inconclusive | skipped | error. unauthenticated_access: data was served
    # without credentials, but the endpoint was not shown to be protected.
    classification: str
    unauth_status: int | None = None
    unauth_len: int = 0
    garbage_status: int | None = None
    garbage_len: int = 0
    baseline_status: int | None = None   # authenticated baseline, when one was sent
    note: str = ""
    finding: Finding | None = None

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "classification": self.classification,
            "unauth_status": self.unauth_status,
            "unauth_len": self.unauth_len,
            "garbage_status": self.garbage_status,
            "garbage_len": self.garbage_len,
            "baseline_status": self.baseline_status,
            "note": self.note,
            "finding": self.finding.model_dump() if self.finding else None,
        }


def _host_allowed(url: str, allowed_hosts: list[str] | None) -> bool:
    # Every probe is a live send, so an empty or unset scope fails CLOSED: nothing is
    # in scope, nothing is sent (the same contract crawler._host_allowed holds).
    if not allowed_hosts:
        return False
    return scope_lock.host_in_scope(url, allowed_hosts)


def _build_url(base_url: str, path: str, id_fill: str) -> str:
    """Combine the target origin with a (possibly normalized) path. `{id}`
    placeholders left by the extractor's normalization are filled with a benign
    concrete value so the request is actually dispatchable."""
    concrete = path.replace("{id}", id_fill)
    if not concrete.startswith("/"):
        concrete = "/" + concrete
    parts = urlsplit(base_url)
    return f"{parts.scheme}://{parts.netloc}{concrete}"


def _substantive(status: int | None, body: str) -> bool:
    """True when a response is a real protected payload returned to an
    anonymous caller: a 2xx, with a non-empty body that isn't just an empty
    collection and isn't an HTML login page."""
    if status is None or not (200 <= status < 300):
        return False
    stripped = (body or "").strip()
    if stripped.lower() in _EMPTY_BODIES or len(stripped) < 2:
        return False
    if _LOGIN_PAGE.search(stripped):
        return False
    return True


def credential_header(name: str, identity_headers: Iterable[str] = ()) -> bool:
    """True when a request header carries a credential for the authenticated
    baseline: one the H1 rule names (Authorization, Cookie, X-Tenant-Session ...),
    or one the caller says its identities set (`identity_headers`, lower-cased),
    which covers a custom scheme H1 cannot name (X-Tenant). A public header
    (Accept, User-Agent) is never a credential."""
    if is_public_request_header(name):
        return False
    return security.is_credential_header(name) or name.lower() in identity_headers


def _strip_auth(headers: dict[str, str] | None) -> dict[str, str]:
    """Keep only the public headers (Accept, User-Agent, content negotiation), so
    only the auth dimension changes. Every other header may say who is calling,
    including a custom session header no list names, so none of them rides along
    on the "anonymous" replay."""
    out = {k: v for k, v in (headers or {}).items() if is_public_request_header(k)}
    out.setdefault("User-Agent", "harness-missing-auth-probe/1.0")
    return out


async def _send(method: str, url: str, headers: dict[str, str], *,
                run_context, session_ref: str | None = None) -> tuple[int | None, str]:
    """One probe send through the run's executor (scope, gate, budget, pins). There is no raw-client branch, so `run_context` is required."""
    from harness.run_context import TypedRequest
    outcome = await run_context.executor().execute(
        TypedRequest(method, url, headers=headers),
        capability="missing_auth_probe", session_ref=session_ref)
    if not outcome.ok:
        return None, f"request {outcome.outcome}: {outcome.error}"
    return outcome.status, outcome.body or ""


def _finding(kind: str, method: str, url: str, outcome: ProbeOutcome,
             expected_protected: bool, *, unconfirmed_reason: str = "") -> Finding:
    if kind == "missing_auth":
        conf = 0.85 if expected_protected else 0.75
        summary = (f"{method} {url} returns data with no authentication -- the endpoint "
                   f"served a {outcome.unauth_status} response ({outcome.unauth_len} bytes) "
                   f"to a request with all credentials stripped.")
        if unconfirmed_reason:
            summary += f" Not confirmed as missing authentication: {unconfirmed_reason}."
        evidence = (f"Unauthenticated {method} (no Authorization/Cookie/API-key) -> "
                    f"HTTP {outcome.unauth_status}, {outcome.unauth_len} bytes of substantive body.")
        suggested = ("Confirm the response contains protected data (not a public resource), then "
                     "add an authentication/authorization check to this route.")
    else:  # any_token_accepted
        conf = 0.6
        summary = (f"{method} {url} accepts ANY bearer token -- unauthenticated it returned "
                   f"{outcome.unauth_status}, but with a bogus (never-issued) token it returned "
                   f"{outcome.garbage_status} ({outcome.garbage_len} bytes). The auth check runs "
                   f"but does not validate the token.")
        evidence = (f"No token -> HTTP {outcome.unauth_status}; garbage token -> HTTP "
                    f"{outcome.garbage_status}, {outcome.garbage_len} bytes of substantive body.")
        suggested = ("Verify token signature/issuer/expiry server-side; a forged or expired token "
                     "must be rejected, not merely required to be present.")
    return Finding(
        vulnerability_class="missing_authentication",
        confidence=conf,
        summary=summary,
        evidence=evidence[:_MAX_EVIDENCE_CHARS],
        suggested_test=suggested,
        basis="derived",
        severity="high",
        owasp_category="A07:2021-Identification and Authentication Failures",
        # The anonymous send IS the active confirmation, but only of a protected
        # endpoint: a public resource served anonymously is not a leak.
        confirmed=not unconfirmed_reason,
        validation_hints=[f"{method} {url} with no credentials returned {outcome.unauth_status}"]
                         + ([unconfirmed_reason] if unconfirmed_reason else []),
    )


async def _unconfirmed_reason(method: str, url: str, unauth_body: str, outcome: ProbeOutcome, *,
                              baseline_headers: dict[str, str] | None, expected_protected: bool,
                              protected_baseline: bool, run_context,
                              identity_headers: frozenset = frozenset()) -> str:
    """Why an anonymous substantive response does NOT confirm missing
    authentication, or "" when it does.

    The caller must declare the endpoint protected (`expected_protected`): an
    anonymous 200 alone cannot tell a public catalogue from a leaked report.
    With `protected_baseline`, the caller's own credentials must also fetch a
    substantive payload, and the anonymous body must be that same payload."""
    if not expected_protected:
        return "the endpoint was not declared protected (expected_protected is false)"
    if not protected_baseline:
        return ""
    credentials = {k: v for k, v in (baseline_headers or {}).items()
                   if credential_header(k, identity_headers)}
    if not credentials:
        return "no credentials were supplied for an authenticated baseline"
    plain = {k: v for k, v in (baseline_headers or {}).items() if k not in credentials}
    from harness.run_context import ScopePolicy
    baseline_ref = "missing-auth:baseline"
    run_context.sessions.register(
        baseline_ref, baseline_ref, credentials,
        allowed_origins=[ScopePolicy.origin_of(url)], role="baseline", ephemeral=True)
    try:
        b_status, b_body = await _send(method, url, plain,
                                       run_context=run_context, session_ref=baseline_ref)
    finally:
        await run_context.sessions.unregister(baseline_ref)
    outcome.baseline_status = b_status
    if not _substantive(b_status, b_body):
        return "the authenticated baseline returned no protected payload"
    if (b_body or "").strip() != (unauth_body or "").strip():
        return "the anonymous response differs from the authenticated baseline"
    return ""


async def probe(
    base_url: str,
    shape: CallShape | tuple[str, str],
    *,
    allowed_hosts: list[str] | None = None,
    baseline_headers: dict[str, str] | None = None,
    send_garbage_token: bool = True,
    include_mutating: bool = False,
    expected_protected: bool = False,
    id_fill: str = "1",
    timeout: float = 15.0,
    run_context,
    protected_baseline: bool = False,
    identity_headers: Iterable[str] = (),
) -> ProbeOutcome:
    """Probe one endpoint for missing authentication.

    `base_url` supplies the target origin; `shape` supplies (method, path).
    `baseline_headers` are the headers a legitimate request would carry (e.g.
    from the tester's Burp session) -- they are passed through *with the auth
    ones stripped*, so non-auth headers (Accept, content negotiation) are
    preserved. `expected_protected=True` (caller knows the endpoint is meant to
    be authenticated, e.g. it was only found in authenticated JS) nudges the
    confidence up, and is required for a CONFIRMED missing-auth finding;
    without it an anonymous payload is an unconfirmed `unauthenticated_access`
    candidate. `protected_baseline=True` additionally requires the same payload
    from an authenticated baseline request (one extra send, only after an
    anonymous payload). `identity_headers` names headers the caller's identities
    set; they count as baseline credentials even when H1 does not recognise the
    name. Every non-public header is stripped from the
    anonymous replay either way. Read-only unless `include_mutating` and the
    safety gate allow the method.

    `run_context` is REQUIRED: every send goes through its executor, so scope,
    budget, pins and the gate apply. A caller with no run of its own builds one with
    `run_context.standalone_context()`. Passing None sends nothing and reports an
    error outcome. `timeout` is kept for compatibility; the run's timeout applies.
    An empty `allowed_hosts` fails closed: no scope, no send.
    """
    method = (shape.method if isinstance(shape, CallShape) else shape[0]).upper()
    path = shape.path if isinstance(shape, CallShape) else shape[1]
    url = _build_url(base_url, path, id_fill)
    outcome = ProbeOutcome(method=method, url=url, classification="skipped")
    if _not_sendable(outcome, allowed_hosts=allowed_hosts, include_mutating=include_mutating,
                     run_context=run_context):
        return outcome

    unauth_headers = _strip_auth(baseline_headers)
    status, body = await _send(method, url, unauth_headers, run_context=run_context)
    if status is None:
        outcome.classification = "error"
        outcome.note = body
        return outcome
    outcome.unauth_status = status
    outcome.unauth_len = len((body or "").strip())

    if _substantive(status, body):
        reason = await _unconfirmed_reason(
            method, url, body, outcome, baseline_headers=baseline_headers,
            expected_protected=expected_protected, protected_baseline=protected_baseline,
            run_context=run_context,
            identity_headers=frozenset(h.lower() for h in identity_headers))
        outcome.classification = "unauthenticated_access" if reason else "missing_auth"
        outcome.note = reason
        outcome.finding = _finding("missing_auth", method, url, outcome, expected_protected,
                                   unconfirmed_reason=reason)
        return outcome

    # Not served anonymously. Optionally check whether ANY token is accepted --
    # a distinct, weaker weakness (auth present but not validated).
    if send_garbage_token and await _any_token_accepted(
            outcome, unauth_headers, run_context=run_context,
            expected_protected=expected_protected):
        return outcome

    outcome.classification = "protected" if status in (401, 403) or (300 <= status < 400) else "inconclusive"
    outcome.note = f"unauth -> {status}" + (
        f", garbage token -> {outcome.garbage_status}" if send_garbage_token else "")
    return outcome


def _not_sendable(outcome: ProbeOutcome, *, allowed_hosts: list[str] | None,
                  include_mutating: bool, run_context) -> bool:
    """True (with the outcome's classification and note set) when nothing may be sent:
    no run, out of scope, or a mutating method that is not enabled."""
    method, url = outcome.method, outcome.url
    if run_context is None:
        outcome.classification = "error"
        outcome.note = ("no run context: the probe sends only through a run "
                        "(build one with run_context.standalone_context())")
        return True

    if not _host_allowed(url, allowed_hosts):
        outcome.classification = "skipped"
        outcome.note = (f"out of scope: {urlsplit(url).hostname}" if allowed_hosts
                        else "no scope configured: nothing is sent (set server.allowed_hosts)")
        return True

    if method not in _SAFE_METHODS and not include_mutating:
        outcome.note = f"mutating method {method} not probed (include_mutating is off)"
        return True
    return False


async def _any_token_accepted(outcome: ProbeOutcome, unauth_headers: dict[str, str], *,
                              run_context, expected_protected: bool) -> bool:
    """Replay with a never-issued bearer token; True (with the finding set) when the
    endpoint serves a substantive payload to it."""
    method, url = outcome.method, outcome.url
    garb_headers = dict(unauth_headers)
    garb_headers["Authorization"] = _GARBAGE_TOKEN
    from harness.run_context import ScopePolicy
    garbage_ref = "missing-auth:garbage"
    run_context.sessions.register(
        garbage_ref, garbage_ref, {"Authorization": _GARBAGE_TOKEN},
        allowed_origins=[ScopePolicy.origin_of(url)], role="negative-control",
        ephemeral=True)
    garb_headers = {k: v for k, v in garb_headers.items()
                    if k.lower() != "authorization"}
    g_status, g_body = await _send(
        method, url, garb_headers, run_context=run_context,
        session_ref=garbage_ref)
    if g_status is None:
        return False
    outcome.garbage_status = g_status
    outcome.garbage_len = len((g_body or "").strip())
    if _substantive(g_status, g_body):
        outcome.classification = "any_token_accepted"
        outcome.finding = _finding("any_token_accepted", method, url, outcome, expected_protected)
        return True
    return False


async def probe_call_shapes(
    base_url: str,
    shapes: Iterable[CallShape | tuple[str, str]],
    **kwargs,
) -> list[ProbeOutcome]:
    """Probe a list of call shapes, in sequence (the throttle already paces
    them). Returns every ProbeOutcome; callers pull `.finding` off the ones that
    flagged. Duplicate (method, path) shapes are collapsed."""
    seen: set[tuple[str, str]] = set()
    outcomes: list[ProbeOutcome] = []
    for shape in shapes:
        method = (shape.method if isinstance(shape, CallShape) else shape[0]).upper()
        path = shape.path if isinstance(shape, CallShape) else shape[1]
        key = (method, path)
        if key in seen:
            continue
        seen.add(key)
        outcomes.append(await probe(base_url, shape, **kwargs))
    return outcomes


def findings_from(outcomes: Iterable[ProbeOutcome]) -> list[Finding]:
    """Collect just the Findings from a list of outcomes."""
    return [o.finding for o in outcomes if o.finding is not None]
