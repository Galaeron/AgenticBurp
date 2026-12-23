"""
Role-aware crawl -> access matrix.

A plain crawl finds an application's endpoint surface. It doesn't tell you WHO
can reach each endpoint -- and that is exactly the question broken-access-control
testing turns on. This module crawls the same target once per supplied role
(using that role's real captured session headers), unions the discovered
surface, then probes every endpoint with every role and records the result as an
ACCESS MATRIX keyed by PRINCIPAL: endpoint -> {principal: {status, role,
session ref, observed time}}, with the role-keyed `by_role`/`reachable_roles`
kept as a derived view (see engagement.role_view_from_cells). Two accounts that
share a role are two columns. From that matrix two high-value candidate sets
fall out deterministically:

  - auth-bypass / missing-auth: an endpoint the ANONYMOUS role reaches with
    substantive 2xx content, or one a lower-trust role reaches that a
    higher-trust one doesn't -- a function-level access-control gap (BFLA).
  - IDOR / BOLA: an object-scoped endpoint (a path carrying an {id}) reachable
    by more than one authenticated identity -- the precise target the existing
    cross-identity compare needs (same object, two identities).

Credentials are never stored here. Each role's headers arrive per call from the
caller (Burp, which holds the real captured session) exactly like the plain
crawl and missing-auth probe -- the harness's standing rule that sessions record
fingerprints, not secrets, is preserved. Scope-gated to allowed_hosts and paced
by the global request throttle throughout.
"""
from __future__ import annotations
import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit


from harness import evidence
from harness import crawler
from harness import engagement as _engagement
from harness import global_throttle
import harness.missing_auth_probe as map_
from harness.models import (
    GENERIC_JSON_BODY, GUESSED_BODY_HEURISTICS, PLACEHOLDER_BODY_NOTE, Finding, HttpExchange,
)

log = logging.getLogger("harness.role_crawl")


# An object-id path segment -> {id}, so the same object-scoped endpoint
# (tickets/1, tickets/2 ...) collapses to one row the access matrix probes once
# per principal and the IDOR machinery recognises. This is the ONE rule
# engagement.normalize_path also uses (digits, 12+ hex, hyphenated UUIDs), so a
# matrix row and its engagement endpoint always share a key.
def _template_ids(path: str) -> str:
    return _engagement.template_object_ids(path)


def _observed_slot_values(raw_path: str) -> list:
    """For each `{id}` slot of _template_ids(raw_path), in order: the concrete
    OPAQUE id observed there (a UUID or long-hex value), else None. A numeric
    slot or an already-templated `{id}` is None, so it keeps the `id_fill`
    probe value; an opaque id keeps the concrete value the route was discovered
    with, since `id_fill` ("1") can never address it."""
    out: list = []
    for i, seg in enumerate((raw_path or "").split("/")):
        if seg == "{id}":
            out.append(None)
        elif i > 0 and _engagement.is_object_id_segment(seg):
            out.append(None if seg.isdigit() else seg)
    return out


def _fill_observed_ids(path: str, values: list | None) -> str:
    """Put the observed opaque ids back into a templated path's `{id}` slots;
    slots without one stay `{id}` for map_._build_url's id_fill."""
    if not values or not any(values):
        return path
    slots = iter(values)
    out = []
    for seg in path.split("/"):
        if seg == "{id}":
            value = next(slots, None)
            out.append(value if value else seg)
        else:
            out.append(seg)
    return "/".join(out)


def _matrix_principal_id(r: "RoleSession") -> str:
    """The key of a principal's column in the access matrix. Two
    sessions with the same role but different credentials are different
    principals (RoleSession.principal_id), so they never collapse into one
    role-labelled column."""
    return r.principal_id()


def _split_discovered_endpoint(endpoint: str) -> tuple[str, str]:
    """Return the normalized sitemap path and its observed query template."""
    parts = urlsplit(endpoint)
    return _template_ids(parts.path or "/"), parts.query


# Probe only these declared write methods, in stable order. DELETE needs a
# purpose-built confirmation flow and is excluded from speculative crawl.
_NON_GET_PREFERENCE = ("POST", "PUT", "PATCH")


# Endpoints whose own path names them as a search/filter/query surface but
# were discovered with no captured query string -- probe with a plausible
# parameter rather than an empty query that returns default/no results and
# exercises no input-handling code at all.
_QUERY_KEYWORDS = ("search", "query", "find", "filter")

# Synthetic credential submissions can invalidate an already-authenticated
# session (or rotate its CSRF state) before the crawl reaches the protected
# forms we actually need to inspect. Authentication is setup owned by the
# caller; role crawl must observe login forms, but must not submit invented
# credentials to them.
_SESSION_SETUP_PATH = re.compile(
    r"(?:^|[-_/])(login|log-in|signin|sign-in|authenticate)(?:[-_/]|$)",
    re.IGNORECASE,
)


def _synthesize_body(method: str, path: str) -> tuple[str, str]:
    """Guess a minimal JSON body for a POST/PUT/PATCH endpoint with no
    captured template. Returns (body, content_type); ("", "") for GET."""
    if method == "GET":
        return "", ""
    low = path.lower()
    for keywords, body in GUESSED_BODY_HEURISTICS:
        if any(k in low for k in keywords):
            return body, "application/json"
    return GENERIC_JSON_BODY, "application/json"


_FIELD_VALUES: tuple[tuple[re.Pattern, object], ...] = (
    (re.compile(r"(?i)e-?mail"), "probe@example.com"),
    (re.compile(r"(?i)pass(?:word|wd|code)?$|pwd"), "ProbeUser123!"),
    (re.compile(r"(?i)url|uri|link|website|callback"), "https://example.com/"),
    (re.compile(r"(?i)date|_at$|(?<=[a-z])At$"), "2024-01-01"),
    (re.compile(r"^(?:is|has|can|enable|allow)(?:[A-Z_])"), False),
    (re.compile(r"(?i)(?:^|_)ids?$|(?<=[a-z])Ids?$|qty|quantity|amount|count|price|total"
                r"|limit|page|offset|number|rating|age$"), 1),
)


def _body_from_fields(names) -> tuple[str, str]:
    """A JSON body with the field names the application's own script sends for this
    operation (js_call_parser), each with a plausible placeholder value."""
    out: dict = {}
    for name in names:
        out[name] = next((value for rx, value in _FIELD_VALUES if rx.search(name)), "probe")
    return json.dumps(out), "application/json"


def _synthesize_query(path: str) -> str:
    """Guess a plausible query string for a GET endpoint that looks like a
    search/filter surface but was discovered with no captured query."""
    low = path.lower()
    if "?" in path:
        return ""
    if "filter" in low:
        return "category=test"
    if any(k in low for k in _QUERY_KEYWORDS):
        return "q=test"
    return ""


def mutating_policy_reason(run_context=None) -> str:
    """Why this run's gate refuses every write, or "" when writes are allowed."""
    from harness.safety_gate import run_gate
    cfg = getattr(run_gate(run_context), "config", None)
    if not getattr(cfg, "active_enabled", False):
        return "active_testing_disabled"
    if not getattr(cfg, "allow_mutating_replay", False):
        return "mutating_replay_disabled"
    return ""


def _suppressed_as_withheld(suppressed) -> list[dict]:
    """The destructive/session-setup guard's suppressions as withheld operations.
    An entry is "METHOD /path" (an operation) or a bare path/URL (a link, form or
    JS reference dropped before any method was known: method "*")."""
    out = []
    for entry in sorted(suppressed or ()):
        method, _, rest = str(entry).partition(" ")
        if rest and method.isupper():
            path = rest
        else:
            method, path = "*", str(entry)
        path = urlsplit(path).path or path
        reason = ("destructive_path_guard" if crawler._DESTRUCTIVE_NAVIGATION.search(path)
                  or method == "*" else "session_setup_guard")
        out.append({"method": method, "path": path, "reason": reason})
    return out


def _resolve_probe_methods(methods: set[str] | None) -> tuple[str, ...]:
    """Pick bounded operations to exercise for one discovered path.
    `methods` are the REAL accepted verbs from discovery (an Allow header),
    not a guess. A path can have both GET and PUT operations; collapsing it
    to one method hides the write shape. None/empty defaults to GET."""
    if not methods:
        return ("GET",)
    selected = (("GET",) if "GET" in methods else ()) + tuple(
        m for m in _NON_GET_PREFERENCE if m in methods)
    if selected:
        return selected
    # DELETE and unusual protocol verbs are never chosen for speculative
    # access-matrix probing. They require a purpose-built confirmation leg.
    return ()


# Trust ordering for the built-in identity roles (identity.IdentityRole). A role
# reaching something a STRICTLY higher-trust role also reaches is normal; a
# lower-trust role reaching something a higher one can't is the interesting
# (privilege) direction. Unknown/custom role labels sort as mid-trust.
_TRUST = {"anonymous": 0, "user": 1, "service": 2, "admin": 3}


def _trust(role: str) -> int:
    return _TRUST.get((role or "").lower(), 1)


# Role "feature" words used to de-duplicate discovery sweeps by the feature-set a
# role plausibly unlocks (not by trust -- custom labels like "carol-agent-org1"
# all default to trust 1 yet gate DIFFERENT features). Distinct roles differing
# only by tenant/instance (two "user" accounts) collapse to one sweep.
_ROLE_WORDS = ("admin", "administrator", "superuser", "root", "manager", "supervisor",
               "agent", "operator", "staff", "moderator", "support", "service",
               "editor", "author", "reviewer", "auditor", "billing", "finance",
               "user", "member", "customer", "guest")


def _feature_key(role: str) -> str:
    low = (role or "").lower()
    for w in _ROLE_WORDS:
        if w in low:
            return w
    return low


def _distinct_discovery_roles(roles: list, cap: int = 6) -> list:
    """Authenticated roles to run the discovery sweep AS, one per distinct feature
    key -- so an agent-only / manager-only endpoint (404 or 403 for other roles)
    is reached by sweeping as that role. Falls back to the highest-trust role, or
    anonymous, when no authenticated role is present. Highest-trust always kept."""
    authed = [r for r in roles if r.norm_headers()]
    if not authed:
        return [max(roles, key=lambda r: _trust(r.role))] if roles else []
    top = max(authed, key=lambda r: _trust(r.role))
    picked: dict[str, object] = {_feature_key(top.role): top}
    for r in authed:
        picked.setdefault(_feature_key(r.role), r)
    out = list(picked.values())
    # keep the highest-trust first, then stable order; cap the fan-out.
    out.sort(key=lambda r: (r is not top, r.role))
    return out[:cap]


def _principal_discovery_roles(roles: list, cap: int = 8) -> list:
    """crawl_per_principal: one crawl per DISTINCT registered principal -- two
    same-role users are two sweeps, because what each can reach (their own
    basket, their own orders) differs even when their feature set does not.
    Authenticated principals first (highest trust leading), then anonymous;
    capped so the fan-out stays bounded."""
    picked: dict[str, object] = {}
    for r in roles:
        picked.setdefault(r.principal_id(), r)
    out = list(picked.values())
    out.sort(key=lambda r: (not r.norm_headers(), -_trust(r.role)))
    return out[:cap]


def crawl_roles_for(roles: list, per_principal: bool = False) -> list:
    """The roles a crawl or sweep runs as: one per distinct feature key (the
    default, as before) or, with `per_principal`, one per registered principal."""
    return _principal_discovery_roles(roles) if per_principal else _distinct_discovery_roles(roles)


@dataclass
class RoleSession:
    role: str                 # "anonymous" | "user" | "admin" | "service" | free label
    headers: dict             # real captured session headers; empty/none for anonymous
    name: str | None = None   # explicit principal id (username) when the tester supplies one
    # operator-declared identity metadata, kept distinct from the
    # credential. tenant is never inferred from a URL or role label, and
    # expected_permissions are declared by the tester/fixture, never role rank.
    tenant: str | None = None
    expected_permissions: frozenset = frozenset()
    # Operator-declared login request (session_freshness.login_refresher) used to
    # re-establish this principal's session when it goes stale mid-run. Holds a
    # credential, so it is kept out of repr and never journaled or reported.
    login: dict | None = field(default=None, repr=False, compare=False)

    def norm_headers(self) -> dict:
        return dict(self.headers or {})

    def principal_id(self) -> str:
        """A STABLE, DISTINCT identifier for this principal. Two sessions
        with the SAME role but different credentials are different principals and
        must not collapse to one identity/matrix column. Uses the explicit `name`
        when supplied, else the role plus a short hash of the credentials (so
        alice@user and bob@user stay distinct); anonymous (no credentials) keeps
        its role label."""
        if self.name:
            return self.name
        cred = "".join(f"{k.lower()}={v};" for k, v in (self.headers or {}).items()
                       if (k or "").lower() in ("authorization", "cookie"))
        if not cred:
            return self.role or "anonymous"
        import hashlib
        return f"{self.role}#{hashlib.sha256(cred.encode()).hexdigest()[:8]}"

    def to_principal(self):
        """Adapt this session to a durable principals.Principal. The id is
        stable across credential renewal (it uses the explicit name, or the role
        for anonymous, never the current cookie/token); an id that could only be
        derived from a credential hash is flagged `provisional` so callers do not
        treat it as an authoritative account or merge/split people on it."""
        from harness import principals
        provisional = not self.name and bool(self.headers)  # id came from a credential hash
        trust = principals.TRUST_BY_ROLE.get((self.role or "").lower(), 1)
        return principals.Principal(
            id=self.principal_id(), role=self.role or "user", trust=trust, tenant=self.tenant,
            expected_permissions=frozenset(self.expected_permissions or ()),
            provisional=provisional, label=self.name or self.role or "")


@dataclass
class EndpointAccess:
    method: str
    path: str                 # normalized (may contain {id})
    # ROLE VIEW (backward compatible, derived from by_principal):
    # role -> status (int, or None on error); when principals sharing a role
    # observed different statuses, the sorted list of those statuses (e.g.
    # [200, 403]) instead of one status that would contradict reachability.
    by_role: dict = field(default_factory=dict)
    reachable_roles: list = field(default_factory=list)  # unique roles with a principal that got substantive 2xx
    # role view of principal_fingerprints: role -> {"len": int, "hash": str|None}
    # (a list of the distinct fingerprints when the role's principals differ).
    fingerprints: dict = field(default_factory=dict)
    # AUTHORITATIVE: principal_id -> engagement.principal_cell(...)
    # {status, role, reachable, session_ref, observed_at, source}.
    by_principal: dict = field(default_factory=dict)
    reachable_principals: list = field(default_factory=list)
    # principal_id -> {"len", "hash"} for the SAME probed object id, so the same
    # object's response can be compared ACROSS principals (BOLA test).
    principal_fingerprints: dict = field(default_factory=dict)
    # The concrete path the matrix actually requested ("" when nothing was
    # probed, e.g. a row created from a supplied capture).
    probed_path: str = ""

    @property
    def object_scoped(self) -> bool:
        return "{id}" in self.path

    def record(self, principal_id: str, *, role: str, status, reachable: bool,
               fingerprint: dict | None = None, session_ref: str | None = None,
               observed_at: float | None = None, source: str = "role_crawl") -> bool:
        """Merge one principal's observation of this operation and re-derive the
        role view. Returns whether it was applied (an older observation of the
        same principal does not overwrite a newer one)."""
        applied = _engagement.merge_principal_cell(self.by_principal, principal_id,
                                                  _engagement.principal_cell(
                                                      role=role, status=status, reachable=reachable,
                                                      session_ref=session_ref, observed_at=observed_at,
                                                      source=source))
        if applied and fingerprint is not None:
            self.principal_fingerprints[principal_id] = dict(fingerprint)
        self._refresh_views()
        return applied

    def _refresh_views(self) -> None:
        self.by_role, self.reachable_roles = _engagement.role_view_from_cells(
            self.by_principal, self.by_role, self.reachable_roles)
        self.reachable_principals = [pid for pid, c in self.by_principal.items() if c.get("reachable")]
        grouped: dict[str, list] = {}
        for pid, fp in self.principal_fingerprints.items():
            role = (self.by_principal.get(pid) or {}).get("role") or pid
            if fp not in grouped.setdefault(role, []):
                grouped[role].append(fp)
        fingerprints = {role: fp for role, fp in self.fingerprints.items() if role not in grouped}
        fingerprints.update({role: (fps[0] if len(fps) == 1 else fps) for role, fps in grouped.items()})
        self.fingerprints = fingerprints

    def to_dict(self) -> dict:
        return {"method": self.method, "path": self.path, "by_role": self.by_role,
                "reachable_roles": self.reachable_roles, "object_scoped": self.object_scoped,
                "fingerprints": self.fingerprints,
                "by_principal": self.by_principal,
                "reachable_principals": self.reachable_principals,
                "principal_fingerprints": self.principal_fingerprints,
                "probed_path": self.probed_path}


@dataclass
class CrossRoleOutcome:
    """Result of one ACTIVE cross-role object probe: role `requester_role`
    replaying its own credentials against an object id known to be OWNED by
    `owner_role` (a specific, real id -- not the shared templated id_fill
    `_compare_identities` uses). This is the direct test broken object-level
    authorization turns on: does B's session get A's actual data."""
    method: str
    path: str
    owner_role: str
    owner_object_id: str
    requester_role: str
    status: int | None
    classification: str   # "leaked" | "denied" | "error"
    finding: Finding | None = None

    def to_dict(self) -> dict:
        return {
            "method": self.method, "path": self.path,
            "owner_role": self.owner_role, "owner_object_id": self.owner_object_id,
            "requester_role": self.requester_role, "status": self.status,
            "classification": self.classification,
            "finding": self.finding.model_dump() if self.finding else None,
        }


def _cross_role_finding(method: str, url: str, owner_role: str, requester_role: str,
                        status: int | None) -> Finding:
    finding = Finding(
        vulnerability_class="idor",
        confidence=0.9,
        summary=(f"{method} {url} -- role '{requester_role}' was served role '{owner_role}'s' "
                 f"own object (HTTP {status}) using {requester_role}'s own credentials. "
                 f"Object-level authorization is not enforced across identities."),
        evidence=(f"{requester_role}'s session requested the object id owned by {owner_role} "
                  f"at {method} {url} and received a substantive HTTP {status} response."),
        suggested_test=(f"Repeat this exact request as '{requester_role}' against an object id "
                        f"known to belong to '{owner_role}'; a proper control returns 403/404, "
                        f"not the owner's data."),
        basis="derived",
        severity="high",
        owasp_category="A01:2021-Broken Access Control",
        validation_hints=[f"cross_role_probe:{method}:{url}"],
    )
    # This IS the active confirmation -- sent and observed the leak.
    evidence.confirm_finding(finding, leg="cross_role_probe")
    return finding


def _cross_role_addresses(roles: list[RoleSession]) -> dict:
    """The principals the active cross-role probe pairs up, as {address:
    (index, session)}: one entry per principal (_matrix_principal_id), so two
    same-role users are probed against each other and a renewed credential is
    never probed against itself. A principal is addressed by its name; an
    unnamed one by its role label while that label names exactly one supplied
    principal (the historical role-keyed address), else by its principal id."""
    first: dict[str, tuple[int, RoleSession]] = {}
    for i, r in enumerate(roles):
        first.setdefault(_matrix_principal_id(r), (i, r))
    per_role: dict[str, int] = {}
    for _i, r in first.values():
        per_role[r.role] = per_role.get(r.role, 0) + 1
    out: dict = {}
    for pid, (i, r) in first.items():
        address = r.name or (r.role if per_role[r.role] == 1 else pid)
        out.setdefault(address, (i, r))
    return out


def _cross_role_owner(key: str, roles: list[RoleSession], addresses: dict) -> str:
    """An owned_object_ids key -> its probe address; a key that is a principal id
    (e.g. "user#1a2b3c4d") resolves to that principal's address."""
    if key in addresses:
        return key
    for address, (_i, r) in addresses.items():
        if _matrix_principal_id(r) == key:
            return address
    return key


async def probe_cross_role_objects(
    base_url: str,
    roles: list[RoleSession],
    method: str,
    path: str,
    owned_object_ids: dict,        # owner principal (see _cross_role_addresses) -> the real object id it owns
    *,
    allowed_hosts: list[str] | None = None,
    timeout: float = 15.0,
    run_context=None,
    session_refs: list[str | None] | None = None,
) -> list[CrossRoleOutcome]:
    """ACTIVELY probe every (owner, requester) pair, owner != requester, for one
    object-scoped endpoint: build the URL from the OWNER's real object id, send
    it with the REQUESTER's own credentials, and classify the result.

      - "leaked": the requester got a substantive 2xx for another role's object
        -- broken object-level authorization (BOLA/IDOR), carries a Finding.
      - "denied": 401/403/404/redirect/empty -- the negative control proving
        the endpoint DOES scope this object to its owner for this pair.
      - "error": the request itself failed (network/scope), not a security
        signal either way.

    `session_refs`, when supplied, must align 1:1 with `roles` (same contract
    as `crawl_roles`)."""
    role_by_name = _cross_role_addresses(roles)
    outcomes: list[CrossRoleOutcome] = []
    for owner_role, obj_id in owned_object_ids.items():
        owner_role = _cross_role_owner(owner_role, roles, role_by_name)
        if not obj_id or owner_role not in role_by_name:
            continue
        url = map_._build_url(base_url, path, str(obj_id))
        if not map_._host_allowed(url, allowed_hosts):
            continue
        for requester_role, (role_index, r) in role_by_name.items():
            if requester_role == owner_role:
                continue
            session_ref = session_refs[role_index] if session_refs is not None else None
            status, body, _ = await _probe(method, url, r.norm_headers(), timeout,
                                           run_context=run_context, session_ref=session_ref,
                                           allowed_hosts=allowed_hosts)
            if status is None:
                classification = "error"
            elif map_._substantive(status, body):
                classification = "leaked"
            else:
                classification = "denied"
            outcome = CrossRoleOutcome(method=method, path=path, owner_role=owner_role,
                                       owner_object_id=str(obj_id), requester_role=requester_role,
                                       status=status, classification=classification)
            if classification == "leaked":
                outcome.finding = _cross_role_finding(method, url, owner_role, requester_role, status)
            outcomes.append(outcome)
    return outcomes


async def probe_cross_role_matrix(
    result: RoleCrawlResult,
    roles: list[RoleSession],
    owned_object_ids: dict,        # owner principal -> {normalized path: object id it owns}
    *,
    allowed_hosts: list[str] | None = None,
    timeout: float = 15.0,
    run_context=None,
    session_refs: list[str | None] | None = None,
) -> None:
    """Wire `probe_cross_role_objects` across every object-scoped endpoint
    already in the crawl matrix (`result.endpoints`) for which at least two
    roles have a declared owned object id -- "auto-test cross-role access on
    every crawl-matrix endpoint" once ownership is known. Mutates `result` in
    place: appends to `result.cross_role_outcomes` and folds `leaked`
    outcomes into `result.idor_findings` (the same sink `_compare_identities`
    uses), so downstream consumers see one unified IDOR-findings list."""
    for endpoint in result.endpoints:
        if not endpoint.object_scoped:
            continue
        per_role_id = {role: paths.get(endpoint.path) for role, paths in owned_object_ids.items()
                       if paths.get(endpoint.path)}
        if len(per_role_id) < 2:
            continue
        outcomes = await probe_cross_role_objects(
            result.base_url, roles, endpoint.method, endpoint.path, per_role_id,
            allowed_hosts=allowed_hosts, timeout=timeout, run_context=run_context,
            session_refs=session_refs)
        result.cross_role_outcomes.extend(o.to_dict() for o in outcomes)
        result.idor_findings.extend(o.finding.model_dump() for o in outcomes if o.finding is not None)


def _body_fp(body: str) -> str:
    return hashlib.sha1((body or "")[:4000].encode("utf-8", "ignore")).hexdigest()[:16]


@dataclass
class RoleCrawlResult:
    base_url: str
    roles: list = field(default_factory=list)
    endpoints: list = field(default_factory=list)          # EndpointAccess
    auth_bypass_candidates: list = field(default_factory=list)  # dicts
    idor_candidates: list = field(default_factory=list)         # dicts
    # Findings from the same-object cross-identity comparison (Finding.model_dump()).
    idor_findings: list = field(default_factory=list)
    # Every substantive 2xx encountered during discovery, retained as an
    # analyzable HttpExchange (model_dump dict) so content-level review can reach
    # it. The access-matrix lens above only asks "does this differ across
    # identities?"; a body correctly scoped to its authorized identity that
    # itself leaks (a secret, PII, an internal path) yields no signal there and
    # would otherwise be dropped without ever becoming reviewable. Deduped by
    # response content, so identical bodies across roles collapse to one.
    captured: list = field(default_factory=list)
    # E5b: one record per probe that got a response, as ANY identity and with ANY
    # status -- {url, method, request_headers, request_body, identity_key,
    # response_status, response_headers, response_body_sha256, response_body_len,
    # principal_id, role}. `captured` keeps one exchange per distinct response
    # body, so an identity that drew the same body as an earlier one (or a 401/403)
    # has no replayable request there; this is what lets the engagement replay a
    # check AS that identity. The body itself is never kept (captured holds it),
    # and the records stay out of to_dict(): they carry the probe's credentials.
    identity_probes: list = field(default_factory=list)
    sensitive_file_hits: list = field(default_factory=list)
    # Destructive-looking operations (delete/remove/reset/... paths, or forms with
    # such actions) that were deliberately NOT probed, so a run can show it never
    # attempted a state-destroying request. Mirrors CrawlResult.suppressed_navigation.
    suppressed_navigation: set = field(default_factory=set)
    # r5: every write operation the surface named but this run did not send, with
    # why (withheld_operation_reasons), so a policy choice is visible in the run
    # result and coverage report instead of a silent omission.
    withheld_operations: list = field(default_factory=list)
    # Discovery expansion caps that applied (reported, never silent).
    discovery_bounds: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    # P1.3: per-(owner,requester) results of the ACTIVE cross-role object probe
    # (probe_cross_role_matrix) -- dicts from CrossRoleOutcome.to_dict(). Leaked
    # outcomes are ALSO folded into idor_findings; this list additionally keeps
    # the "denied" negative controls, which idor_findings (a findings-only sink)
    # has no slot for.
    cross_role_outcomes: list = field(default_factory=list)
    sensitive_file_evidence: list = field(default_factory=list)  # SurfaceResult records
    # source_maps.exposure_record, one per map path, across every role's crawl.
    source_maps: list = field(default_factory=list)
    # client_routes.ClientRouteMap: the client-side routes every role's crawl mined
    # (names only). Kept out of to_dict(); build_engagement puts it on the state.
    client_routes: object = None
    # js_api_harvest seeds handed to SurfaceDiscovery (engagement_builder): how
    # many were passed, which discovery kept, how many harvest answers it reused.
    harvest_seeds: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "base_url": self.base_url,
            "roles": self.roles,
            "endpoint_count": len(self.endpoints),
            "endpoints": [e.to_dict() for e in self.endpoints],
            "auth_bypass_candidates": self.auth_bypass_candidates,
            "idor_candidates": self.idor_candidates,
            "idor_findings": self.idor_findings,
            "captured": self.captured,
            "suppressed_navigation": sorted(self.suppressed_navigation),
            "withheld_operations": list(self.withheld_operations),
            "discovery_bounds": list(self.discovery_bounds),
            "errors": self.errors,
            "cross_role_outcomes": self.cross_role_outcomes,
            **({"harvest_seeds": dict(self.harvest_seeds)} if self.harvest_seeds else {}),
            "source_maps": list(self.source_maps),
        }


async def _probe(method: str, url: str, headers: dict, timeout: float, *,
                 run_context=None, session_ref: str | None = None,
                 body: str = "", content_type: str = "",
                 allowed_hosts=None) -> tuple[int | None, str, dict]:
    if not method:
        method = "GET"
    if run_context is None and method not in ("GET", "HEAD", "OPTIONS"):
        return None, "mutating role crawl requires a gated run context", {}
    req_headers = dict(headers or {})
    if content_type and not any((k or "").lower() == "content-type" for k in req_headers):
        req_headers["Content-Type"] = content_type
    if run_context is not None:
        from harness.run_context import TypedRequest
        await global_throttle.acquire()
        outcome = await run_context.executor().execute(
            TypedRequest(method=method, url=url, body=body or None,
                        headers={"Content-Type": content_type} if content_type else {}),
            capability="role_crawl", session_ref=session_ref)
    else:
        # No raw client. A caller with no run sends through a standalone one
        # (transport_for), so scope, budget and the connect-time pin still apply;
        # an empty scope admits no host (active_mode).
        from harness.run_context import transport_for
        await global_throttle.acquire()
        _tt, _owned = transport_for(None, allowed_hosts=allowed_hosts or [],
                                    active_mode=True, timeout=timeout)
        try:
            outcome = await _tt.send_creds(method, url, capability="role_crawl",
                                           headers=req_headers or None, body=body or None,
                                           max_redirects=0)
        finally:
            if _owned is not None:
                await _owned.aclose()
    if not outcome.ok:
        return None, f"request {outcome.outcome}: {outcome.error}", {}
    return outcome.status, outcome.body or "", dict(outcome.headers or {})


@dataclass(frozen=True)
class _RoleCrawlArgs:
    """crawl_roles' inputs, as the steps read them."""
    base_url: str
    roles: list
    allowed_hosts: list | None
    max_pages: int
    max_endpoints: int
    id_fill: str
    timeout: float
    active_discovery: bool
    discovery_max_probes: int
    max_captured: int
    run_context: object
    session_refs: list | None
    owned_object_ids: dict | None
    seed_paths: list | None
    discovery_ffuf: bool
    discovery_ffuf_wordlist: str
    discovery_ffuf_image: str
    discovery_recursion_depth: int
    discovery_recursion_max_requests: int
    per_principal: bool
    harvest_seeds: list
    harvest_responses: list | None

    def session_ref(self, role_index: int) -> str | None:
        return self.session_refs[role_index] if self.session_refs is not None else None


@dataclass
class _SurfaceSeen:
    """The surface the crawl and discovery steps found, which the probe steps read."""
    discovered: set = field(default_factory=set)
    observed_queries: dict = field(default_factory=dict)
    # path -> real accepted HTTP verbs, from active discovery's Allow-header
    # introspection. A path with no entry here came from the passive JS/HTML
    # crawl only, which carries no method signal -- default GET for those.
    path_methods: dict = field(default_factory=dict)
    # Passive HTML forms supply both the accepted method and the real parameter
    # schema. Tokens and hidden identifiers are commonly session-bound, so keep
    # the concrete template per role rather than reusing the first role's form
    # for every principal. GET fields become a query string at replay time;
    # only write methods carry a request body.
    # (path, method, role_index) -> (body, content type, query)
    form_templates: dict = field(default_factory=dict)
    # (path, method) -> body field names a client script sends for that operation.
    script_fields: dict = field(default_factory=dict)
    script_paths: set = field(default_factory=set)     # methods named by a client script
    server_methods: set = field(default_factory=set)   # methods named by the server or a form
    # js_api_harvest seeds discovery kept, and how many harvest answers it reused.
    harvest_kept: set = field(default_factory=set)
    harvest_reused: int = 0
    # Templated path -> the opaque ids (UUID / long hex) it was discovered
    # with, so templating such a path does not change the URL the matrix probes
    # (see _observed_slot_values). First observation wins, deterministically.
    observed_ids: dict = field(default_factory=dict)

    def remember_observed_ids(self, raw_path: str, templated: str) -> None:
        values = _observed_slot_values(raw_path)
        if any(values):
            self.observed_ids.setdefault(templated, values)


async def crawl_roles(
    base_url: str,
    roles: list[RoleSession],
    *,
    allowed_hosts: list[str] | None = None,
    max_pages: int = 40,
    max_endpoints: int = 150,
    id_fill: str = "1",
    timeout: float = 15.0,
    active_discovery: bool = False,
    discovery_max_probes: int = 6000,
    max_captured: int = 200,
    run_context=None,
    session_refs: list[str | None] | None = None,
    owned_object_ids: dict | None = None,
    seed_paths: list[str] | None = None,
    discovery_ffuf: bool = False,
    discovery_ffuf_wordlist: str = "harness",
    discovery_ffuf_image: str = "harness/ffuf:2.1.0",
    discovery_recursion_depth: int = 0,
    discovery_recursion_max_requests: int = 0,
    per_principal: bool = False,
    harvest_seed_paths: list[str] | None = None,
    harvest_responses: list | None = None,
) -> RoleCrawlResult:
    """Crawl `base_url` once per role, union the surface, probe every endpoint
    with every role, and derive auth-bypass + IDOR candidates from the matrix.

    `roles` is a list of RoleSession; include an anonymous role (empty headers)
    to detect auth bypass. Probing is bounded by `max_endpoints` method+path
    operations so a large surface cannot fan out without limit; 0 probes every
    discovered operation (the engagement default).

    `active_discovery` augments the JS-mined surface with black-box API discovery
    (api_surface_discovery) -- essential on a headless API where the JS crawler
    finds nothing. The engagement builder turns active discovery on.

    `harvest_seed_paths` / `harvest_responses` (js_api_harvest.discovery_seeds):
    extra discovery seed paths and the harvest's answers discovery may read in
    place of an identical GET; which seeds discovery kept is `harvest_seeds`.

    `owned_object_ids` (P1.3, optional): {role -> {normalized_path: object_id}}
    -- when the caller knows which real object id each role owns (e.g. "alice
    created ticket 101"), every object-scoped matrix endpoint with >=2 declared
    owners is AUTOMATICALLY cross-role probed (probe_cross_role_matrix): each
    other role's own credentials are replayed against that owner's real object
    id. Omitted/empty -> unchanged behaviour (matches the shared id_fill lens
    `_compare_identities` already runs)."""
    args = _RoleCrawlArgs(
        base_url=base_url, roles=roles, allowed_hosts=allowed_hosts, max_pages=max_pages,
        max_endpoints=max_endpoints, id_fill=id_fill, timeout=timeout,
        active_discovery=active_discovery, discovery_max_probes=discovery_max_probes,
        max_captured=max_captured, run_context=run_context, session_refs=session_refs,
        owned_object_ids=owned_object_ids, seed_paths=seed_paths, discovery_ffuf=discovery_ffuf,
        discovery_ffuf_wordlist=discovery_ffuf_wordlist, discovery_ffuf_image=discovery_ffuf_image,
        discovery_recursion_depth=discovery_recursion_depth,
        discovery_recursion_max_requests=discovery_recursion_max_requests,
        per_principal=per_principal,
        harvest_seeds=[p for p in (harvest_seed_paths or []) if isinstance(p, str)],
        harvest_responses=harvest_responses)
    result = RoleCrawlResult(base_url=base_url, roles=[r.role for r in roles])
    if not roles:
        result.errors.append("no roles supplied")
        return result
    if run_context is not None and (session_refs is None or len(session_refs) != len(roles)):
        result.errors.append("run_context requires one explicit session reference per role")
        return result
    seen = await _crawl_step_role_surfaces(args, result)
    if args.harvest_seeds:
        result.harvest_seeds = {"passed": len(args.harvest_seeds) if active_discovery else 0,
                                "kept": [], "responses_reused": 0,
                                **({} if active_discovery else {"note": "active discovery off"})}
    if active_discovery:
        await _crawl_step_active_discovery(args, result, seen)
    operations = _crawl_step_operations(args, result, seen)
    await _crawl_step_probe_matrix(args, result, seen, operations)
    await _crawl_step_derive(args, result)
    return result


async def _crawl_step_role_surfaces(args: _RoleCrawlArgs, result: RoleCrawlResult) -> _SurfaceSeen:
    """1. Discover the surface, per role (authenticated pages/JS may reveal more)."""
    seen = _SurfaceSeen()
    for role_index, r in enumerate(args.roles):
        try:
            cr = await crawler.crawl(args.base_url, headers=r.norm_headers(),
                                     allowed_hosts=args.allowed_hosts, max_pages=args.max_pages,
                                     run_context=args.run_context,
                                     session_ref=args.session_ref(role_index))
            _fold_role_crawl(result, seen, cr, role_index)
            result.suppressed_navigation |= getattr(cr, "suppressed_navigation", set()) or set()
            result.errors.extend(f"[{r.role}] {e}" for e in cr.errors)
        except Exception as e:  # boundary: a bad role's crawl must not sink the whole run
            result.errors.append(f"[{r.role}] crawl failed: {e.__class__.__name__}")
    return seen


def _fold_role_crawl(result: RoleCrawlResult, seen: _SurfaceSeen, cr, role_index: int) -> None:
    """Fold one role's crawl (routes, endpoints, call shapes, forms) into the surface."""
    mined_routes = getattr(cr, "client_routes", None)
    if mined_routes is not None:
        if result.client_routes is None:
            from harness.client_routes import ClientRouteMap
            result.client_routes = ClientRouteMap()
        result.client_routes.merge(mined_routes)
    known_maps = {m.get("path") for m in result.source_maps}
    result.source_maps.extend(m for m in getattr(cr, "source_maps", None) or []
                              if m.get("path") not in known_maps)
    for endpoint in sorted(cr.endpoints):
        discovered_path, observed_query = _split_discovered_endpoint(endpoint)
        seen.remember_observed_ids(urlsplit(endpoint).path or "/", discovered_path)
        seen.discovered.add(discovered_path)
        if observed_query:
            seen.observed_queries.setdefault(discovered_path, observed_query)
    for shape in getattr(cr, "call_shapes", []):
        shape_path, _ = _split_discovered_endpoint(shape.path)
        seen.remember_observed_ids(urlsplit(shape.path).path or "/", shape_path)
        seen.discovered.add(shape_path)
        seen.path_methods.setdefault(shape_path, set()).add(shape.method.upper())
        seen.script_paths.add(shape_path)
        known_fields = seen.script_fields.setdefault((shape_path, shape.method.upper()), [])
        known_fields.extend(f for f in shape.fields if f not in known_fields)
    for form in getattr(cr, "forms", []):
        parts = urlsplit(form.action)
        form_path = _template_ids(parts.path or "/")
        seen.remember_observed_ids(parts.path or "/", form_path)
        form_method = (form.method or "GET").upper()
        seen.discovered.add(form_path)
        seen.path_methods.setdefault(form_path, set()).add(form_method)
        seen.server_methods.add(form_path)
        if parts.query:
            seen.observed_queries.setdefault(form_path, parts.query)
        seen.form_templates.setdefault(
            (form_path, form_method, role_index),
            (form.body(), form.enctype or "application/x-www-form-urlencoded", parts.query),
        )


async def _crawl_step_active_discovery(args: _RoleCrawlArgs, result: RoleCrawlResult,
                                       seen: _SurfaceSeen) -> None:
    """1b. Active black-box API discovery (opt-in). Runs ONCE as the most-trusted
    role -- route EXISTENCE is ~role-independent (a 401 still proves the route);
    per-role ACCESS is the probe step below. Concrete ids are templated to {id}."""
    try:
        # Sweep discovery AS each distinct-feature authenticated role, not just
        # the single highest-trust one: role feature-sets differ (an agent-only
        # integrations/webhook endpoint is 404/403 for admin), so a one-identity
        # sweep structurally misses them. Union the routes; split the probe
        # budget across the sweeps so the total stays within discovery_max_probes.
        sweep_roles = crawl_roles_for(args.roles, args.per_principal)
        totals = [0, 0]  # routes, probes
        for sr in sweep_roles:
            try:
                await _discovery_sweep(args, result, seen, sr, totals)
            except Exception as e:  # boundary: error recorded in the result's errors
                result.errors.append(f"[discovery] sweep as {sr.role!r} failed: {e.__class__.__name__}")
        log.info("role_crawl: active discovery swept %d role(s) -> %d routes (%d probes), "
                 "%d unique paths", len(sweep_roles), totals[0], totals[1], len(seen.discovered))
    except Exception as e:  # boundary: error recorded in the result's errors
        result.errors.append(f"[discovery] failed: {e.__class__.__name__}")
    if args.harvest_seeds:
        result.harvest_seeds.update(kept=sorted(seen.harvest_kept),
                                    responses_reused=seen.harvest_reused)


async def _discovery_sweep(args: _RoleCrawlArgs, result: RoleCrawlResult, seen: _SurfaceSeen,
                           sr: RoleSession, totals: list) -> None:
    """One discovery sweep as role `sr`; adds its route and probe counts to `totals`."""
    from harness.api_surface_discovery import SurfaceDiscovery
    # Each sweep gets the FULL budget, not a split share: the wordlist needs
    # the whole budget to complete, and discovery probes are cheap HTTP GETs
    # (the iterative agent, not discovery, dominates wall time). Splitting it
    # (budget // n) truncated the wordlist and REGRESSED coverage below the
    # single-sweep baseline (session-13 re-run: 21 -> 17 endpoints). Full
    # budget per sweep can only ADD role-gated routes, never subtract.
    per_budget = args.discovery_max_probes
    # Feed the crawler's HTML/JS-mined links (and routes found by an
    # earlier sweep) in as seed paths so active discovery derives the
    # namespaces they reveal (Phase 0.2(a)) and later sweeps benefit.
    disc = SurfaceDiscovery(args.base_url, headers=sr.norm_headers(),
                            allowed_hosts=args.allowed_hosts, max_probes=per_budget,
                            seed_paths=sorted(seen.discovered | set(args.seed_paths or [])
                                              | set(args.harvest_seeds)),
                            prior_responses=args.harvest_responses,
                            run_context=args.run_context,
                            ffuf_in_runs=args.discovery_ffuf,
                            ffuf_wordlist=args.discovery_ffuf_wordlist,
                            ffuf_image=args.discovery_ffuf_image,
                            **({"recursion_depth": args.discovery_recursion_depth,
                                "recursion_max_requests":
                                    args.discovery_recursion_max_requests}
                               if args.discovery_recursion_depth > 0 else {}),
                            session_ref=args.session_ref(args.roles.index(sr)))
    sres = await disc.discover()
    route_paths = {rt.path for rt in sres.routes}
    seen.harvest_kept.update(p for p in args.harvest_seeds
                             if p.replace("{id}", "1") in route_paths)
    seen.harvest_reused += getattr(disc, "prior_responses_reused", 0)
    for rt in sres.routes:
        tp = _template_ids(rt.path)
        seen.remember_observed_ids(rt.path, tp)
        seen.discovered.add(tp)
        if rt.methods:
            seen.server_methods.add(tp)
            seen.path_methods.setdefault(tp, set()).update(
                m.upper() for m in rt.methods if m.upper() != "OPTIONS")
    totals[0] += len(sres.routes); totals[1] += sres.probes_sent
    result.sensitive_file_hits.extend(sres.sensitive_file_hits)
    result.sensitive_file_evidence.extend(sres.sensitive_file_evidence)
    if sres.spec_found:
        result.errors.append(f"[discovery] used spec {sres.spec_found}")
    # Expansion bounds are reported with the run, never silent.
    result.discovery_bounds.extend(
        e for e in sres.errors
        if e.startswith(("backup suffixes", "recursive discovery"))
        and e not in result.discovery_bounds)


def _crawl_step_operations(args: _RoleCrawlArgs, result: RoleCrawlResult,
                           seen: _SurfaceSeen) -> list:
    """The (path, method) operations to probe, with the withheld and suppressed ones recorded."""
    # Defense in depth (matches the crawler's link/form suppression): never send
    # a state-changing method to a destructive-looking path (delete/remove/reset/
    # ...), even if active discovery surfaced it. Detection reaches the vulnerable
    # surface via safe reads; it never needs to execute the destructive action.
    _MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
    write_policy = mutating_policy_reason(args.run_context)
    # A script that only writes to a path proves that write, not that the path has no
    # read. Without the server's own method list, still read an item route known only
    # through PUT/PATCH/DELETE, and any route whose writes this run may not send.
    for path in seen.script_paths - seen.server_methods:
        methods = seen.path_methods[path]
        if "GET" not in methods and ("POST" not in methods or write_policy):
            methods.add("GET")
    operations = []
    for path in sorted(seen.discovered):
        for method in _resolve_probe_methods(seen.path_methods.get(path)):
            if method.upper() in _MUTATING and crawler._DESTRUCTIVE_NAVIGATION.search(path):
                result.suppressed_navigation.add(f"{method} {path}")
                continue
            if method.upper() in _MUTATING and _SESSION_SETUP_PATH.search(path):
                result.suppressed_navigation.add(f"{method} {path}")
                continue
            if method.upper() in _MUTATING and write_policy:
                # The gate refuses it; say so rather than leave a silent gap.
                result.withheld_operations.append(
                    {"method": method.upper(), "path": path, "reason": write_policy})
            operations.append((path, method))
    result.withheld_operations.extend(_suppressed_as_withheld(result.suppressed_navigation))
    if args.max_endpoints > 0 and len(operations) > args.max_endpoints:
        result.errors.append(f"surface truncated to {args.max_endpoints} of {len(operations)} "
                             "endpoint operations for probing")
    return operations


async def _crawl_step_probe_matrix(args: _RoleCrawlArgs, result: RoleCrawlResult,
                                   seen: _SurfaceSeen, operations: list) -> None:
    """2. Probe each endpoint with each principal -> access matrix. every
    cell is keyed by the PRINCIPAL (two same-role accounts are two cells) and
    records status, role, session ref and observation time; by_role /
    reachable_roles / fingerprints are the role view derived from the cells."""
    captured_keys: set[tuple] = set()   # (method, path, body-fp) -> dedup captures
    max_endpoints = args.max_endpoints
    for path, probe_method in (operations[:max_endpoints] if max_endpoints > 0 else operations):
        # Use the endpoint's REAL accepted method (from discovery's Allow-header
        # introspection) rather than always GET -- a POST/PUT-only endpoint
        # probed with GET returns a uniform wrong-method error to every role
        # and is misread as unreachable/dead, never exercising the endpoint's
        # actual logic. No method info (passive JS/HTML crawl only) -> GET.
        access = EndpointAccess(method=probe_method, path=path)
        probe_path = _fill_observed_ids(path, seen.observed_ids.get(path))
        for role_index, r in enumerate(args.roles):
            await _probe_cell(args, result, seen, access, probe_path, role_index, r, captured_keys)
        result.endpoints.append(access)


def _probe_request(seen: _SurfaceSeen, path: str, probe_method: str,
                   role_index: int) -> tuple[str, str, str, str]:
    """The (body, content type, query, capture note) one cell's probe sends."""
    form_template = seen.form_templates.get((path, probe_method, role_index))
    named_fields = None
    if form_template:
        form_body, form_ctype, form_query = form_template
        if probe_method == "GET":
            # HTML GET form controls are URL query parameters. Sending
            # them as a body loses the replay shape downstream.
            req_body, req_ctype = "", ""
            query = "&".join(q for q in (form_query, form_body) if q)
        else:
            req_body, req_ctype = form_body, form_ctype
            query = form_query
    else:
        named_fields = (seen.script_fields.get((path, probe_method))
                        if probe_method != "GET" else None)
        req_body, req_ctype = (_body_from_fields(named_fields) if named_fields
                               else _synthesize_body(probe_method, path))
        query = ((seen.observed_queries.get(path) or _synthesize_query(path))
                 if probe_method == "GET" else "")
    # A synthesized body is a guess: say so on the capture, so analysis
    # does not take its keys for the endpoint's real parameters. Names read
    # from the application's script are real; only their values are not.
    body_note = ("" if form_template or not req_body
                 else "; body field names from the client script, values are placeholders"
                 if named_fields else f"; {PLACEHOLDER_BODY_NOTE}")
    return req_body, req_ctype, query, body_note


async def _probe_cell(args: _RoleCrawlArgs, result: RoleCrawlResult, seen: _SurfaceSeen,
                      access: EndpointAccess, probe_path: str, role_index: int, r: RoleSession,
                      captured_keys: set) -> None:
    """Probe one endpoint as one principal and record the cell (and its capture)."""
    path, probe_method = access.path, access.method
    req_body, req_ctype, query, body_note = _probe_request(seen, path, probe_method, role_index)
    url = map_._build_url(args.base_url, probe_path, args.id_fill)
    if query:
        url = f"{url}?{query}"
    if not map_._host_allowed(url, args.allowed_hosts):
        return
    access.probed_path = urlsplit(url).path
    session_ref = args.session_ref(role_index)
    status, body, resp_headers = await _probe(
        probe_method, url, r.norm_headers(), args.timeout, run_context=args.run_context,
        session_ref=session_ref, body=req_body, content_type=req_ctype,
        allowed_hosts=args.allowed_hosts)
    substantive = map_._substantive(status, body)
    if status is not None:
        probe_headers = dict(r.norm_headers())
        if req_ctype and not any((k or "").lower() == "content-type" for k in probe_headers):
            probe_headers["Content-Type"] = req_ctype
        result.identity_probes.append({
            "url": url, "method": access.method,
            "request_headers": probe_headers, "request_body": req_body,
            "identity_key": _engagement.capture_identity_key(probe_headers),
            "response_status": status, "response_headers": resp_headers,
            "response_body_sha256": hashlib.sha256(
                (body or "").encode("utf-8", errors="replace")).hexdigest(),
            "response_body_len": len(body or ""),
            "principal_id": _matrix_principal_id(r), "role": r.role})
    # For object-scoped endpoints also record a body fingerprint, so the
    # SAME object's response can be compared across principals below.
    access.record(
        _matrix_principal_id(r), role=r.role, status=status, reachable=substantive,
        fingerprint=({"len": len((body or "").strip()),
                      "hash": _body_fp(body) if substantive else None}
                     if access.object_scoped else None),
        session_ref=session_ref, observed_at=time.time())
    if substantive:
        # Phase 0.1: retain the substantive 2xx as an analyzable exchange
        # so full content-level review reaches it, AND so the
        # request body/query the harness actually used to reach it
        # survives as this endpoint's replay template -- not an empty
        # fabrication -- via record_template downstream. Dedup by
        # response content -- identical bodies returned to several
        # roles are one exchange for content purposes (the
        # cross-identity lens already owns the "same body to two
        # identities" signal separately).
        cap_key = (access.method, path, _body_fp(body))
        if cap_key not in captured_keys and len(result.captured) < args.max_captured:
            captured_keys.add(cap_key)
            req_headers = dict(r.norm_headers())
            if req_ctype and not any((k or "").lower() == "content-type" for k in req_headers):
                req_headers["Content-Type"] = req_ctype
            result.captured.append(HttpExchange(
                url=url, method=access.method,
                request_headers=req_headers, request_body=req_body,
                response_status=status, response_headers=resp_headers,
                response_body=body,
                analyst_note=(f"role_crawl discovery capture as '{r.role}' (HTTP {status})"
                              f"{body_note}"),
            ).model_dump())


async def _crawl_step_derive(args: _RoleCrawlArgs, result: RoleCrawlResult) -> None:
    """Candidates and identity comparison from the matrix, then the active cross-role probe."""
    roles = args.roles
    _derive_candidates(result, roles)
    _compare_identities(result, roles, args.id_fill)
    if args.owned_object_ids:
        try:
            await probe_cross_role_matrix(
                result, roles, args.owned_object_ids, allowed_hosts=args.allowed_hosts,
                timeout=args.timeout, run_context=args.run_context, session_refs=args.session_refs)
        except Exception as e:  # boundary: active cross-role probing must not sink the whole crawl
            result.errors.append(f"[cross_role] failed: {e.__class__.__name__}")
    log.info("role_crawl: %s -- %d endpoints, %d auth-bypass, %d idor candidates, "
             "%d idor findings, %d captured exchanges, %d cross-role outcomes",
             args.base_url, len(result.endpoints), len(result.auth_bypass_candidates),
             len(result.idor_candidates), len(result.idor_findings), len(result.captured),
             len(result.cross_role_outcomes))


def _compare_identities(result: RoleCrawlResult, roles: list[RoleSession], id_fill: str) -> None:
    """The queued same-object comparison, run deterministically: for each
    object-scoped endpoint, group the AUTHENTICATED identities that reached it by
    their response fingerprint. When the SAME object id returns byte-identical
    substantive content to two or more DISTINCT identities, the endpoint isn't
    scoping the object per-identity -- either it's a shared/public object or it's
    a broken object-level authorization (BOLA/IDOR). That distinction needs a
    human (is object {id} meant to be private?), so this ships as an unconfirmed,
    moderate-confidence finding, not a confirmation.

    Identities are PRINCIPALS (RoleSession.principal_id) that are
    authenticated by role (trust > 0), not role labels -- so two accounts with
    the same role (alice and bob, both `user`) are compared, which a role-keyed
    matrix collapsed into one column and never could be."""
    authed = {_matrix_principal_id(r): r.role for r in roles if _trust(r.role) > 0}
    for e in result.endpoints:
        if not e.object_scoped:
            continue
        by_hash: dict[str, list[str]] = {}
        for pid in e.reachable_principals:
            if pid not in authed:
                continue
            h = (e.principal_fingerprints.get(pid) or {}).get("hash")
            if h:
                by_hash.setdefault(h, []).append(pid)
        for _hash, sharing in by_hash.items():
            distinct = sorted(set(sharing))
            if len(distinct) < 2:
                continue
            url_shown = e.probed_path or e.path.replace("{id}", id_fill)
            object_ref = ", ".join(_engagement.path_id_values(url_shown)) or id_fill
            principal_roles = {pid: (e.by_principal.get(pid) or {}).get("role") or authed[pid]
                               for pid in distinct}
            shown = ", ".join(_principal_label(pid, principal_roles[pid]) for pid in distinct)
            finding = Finding(
                vulnerability_class="idor",
                confidence=0.65,
                summary=(f"Object-scoped endpoint {e.method} {e.path} returns identical content "
                         f"for object id={object_ref} to distinct identities ({shown}) "
                         f"-- object-level authorization is not enforced per-identity."),
                evidence=(f"Same request ({e.method} {url_shown}) sent as each identity returned "
                          f"byte-identical substantive responses across {shown}. "
                          f"If object id={object_ref} is meant to be private to one identity, this is "
                          f"BOLA/IDOR; if it is a shared/public object it is benign -- confirm ownership."),
                suggested_test=(f"Fetch an object that belongs to one identity, then request the SAME "
                                f"object id as another identity; a proper control returns 403/404 or that "
                                f"identity's own object, not the first identity's data."),
                basis="derived",
                severity="high",
                owasp_category="A01:2021-Broken Access Control",
                confirmed=False,
                validation_hints=[f"cross_identity_compare:{e.path}"],
            ).model_dump()
            # Which principals were compared, and their roles.
            finding["principals"] = distinct
            finding["principal_roles"] = principal_roles
            result.idor_findings.append(finding)


def _principal_label(principal_id: str, role: str) -> str:
    """A principal as shown in a lead: its id, plus the role when the id does
    not already carry it (alice [user]; user#1a2b3c4d stays as is)."""
    if not role or principal_id == role or principal_id.startswith(f"{role}#"):
        return principal_id
    return f"{principal_id} [{role}]"


def _principal_summary(e: EndpointAccess, principal_ids) -> dict:
    """principal_id -> {role, status} for a candidate row."""
    return {pid: {"role": (e.by_principal.get(pid) or {}).get("role"),
                  "status": (e.by_principal.get(pid) or {}).get("status")}
            for pid in principal_ids}


def _derive_candidates(result: RoleCrawlResult, roles: list[RoleSession]) -> None:
    """Auth-bypass, function-level and IDOR candidates from the matrix. Roles
    decide the privilege direction (that is a role-level question); every
    candidate also names the PRINCIPALS behind it (`reached_by_principals`,
    `by_principal`) next to the existing role keys."""
    anon_roles = {r.role for r in roles if _trust(r.role) == 0}
    for e in result.endpoints:
        reachable = set(e.reachable_roles)
        if not reachable:
            continue
        reached_principals = list(e.reachable_principals)

        # Auth bypass: reachable anonymously at all -> served without credentials.
        anon_reach = reachable & anon_roles
        if anon_reach:
            result.auth_bypass_candidates.append({
                "path": e.path, "method": e.method, "reached_by": sorted(reachable),
                "reason": "reachable with no authentication (anonymous role got substantive 2xx)",
                "severity": "high", "class": "missing_authentication",
                "by_role": e.by_role,
                "reached_by_principals": sorted(reached_principals),
                "by_principal": _principal_summary(e, e.by_principal),
            })
        else:
            # Function-level authz gap: a lower-trust role reaches something a
            # strictly higher-trust role in this run does NOT -- the privilege
            # direction is inverted from what RBAC would produce.
            reached_trust = min(_trust(x) for x in reachable)
            higher_absent = sorted({r.role for r in roles
                                    if r.role not in reachable and _trust(r.role) > reached_trust})
            if higher_absent and reached_trust > 0:
                result.auth_bypass_candidates.append({
                    "path": e.path, "method": e.method, "reached_by": sorted(reachable),
                    "reason": f"reachable by lower-trust role(s) but not higher-trust role(s) "
                              f"{higher_absent} -- inverted privilege direction, a broken "
                              f"function-level authorization candidate",
                    "severity": "medium", "class": "authz",
                    "by_role": e.by_role,
                    "reached_by_principals": sorted(reached_principals),
                    "by_principal": _principal_summary(e, e.by_principal),
                })

        # IDOR/BOLA: an object-scoped endpoint reachable by >=1 authenticated
        # identity -- the target for a same-object cross-identity comparison.
        authed_reach = sorted(x for x in reachable if _trust(x) > 0)
        if e.object_scoped and authed_reach:
            authed_principals = sorted(
                pid for pid in reached_principals
                if _trust((e.by_principal.get(pid) or {}).get("role") or "") > 0)
            result.idor_candidates.append({
                "path": e.path, "method": e.method, "reached_by": authed_reach,
                "reason": "object-scoped endpoint ({id} in path) reachable by an authenticated "
                          "identity -- test same object id across identities for IDOR/BOLA",
                "severity": "high", "class": "idor",
                "by_role": e.by_role,
                "reached_by_principals": authed_principals,
                "by_principal": _principal_summary(e, e.by_principal),
            })
