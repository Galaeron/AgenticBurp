"""issues.py -- stable issue identity + reproducible export.

The harness has two finer identities: a *case* id (one concrete
test scenario -- principal + request template + check + input/state) and a
*proof* id (one attempt at that scenario). What it lacks is the third: a stable
*issue* id for the underlying bug that several findings/cases share, so that:

  - retesting a scenario (a new run, a new case/proof) maps back to the SAME
    issue instead of spawning a new one -- a patched-fixture retest links to the
    original issue rather than deleting history; and
  - grouping is conservative: it keys on endpoint family + method + canonical
    class + affected input + authorization boundary, so two SQLi inputs on one
    endpoint stay distinct, read and write boundaries stay distinct, and an
    unknown value never acts as a wildcard that collapses unrelated findings.

An `Issue` keeps ALL of its member findings (their urls/object ids, evidence,
and case/proof references) -- never just a winning representative and a count --
and `export_issue`/`replay_view` render a reproducible, secret-free report: the
prerequisites, principal aliases, request sequence, expected-vs-observed
behavior, impact, proof references, limitations, and retest instructions.

Pure and deterministic; no network, no model call. Issue ids deliberately EXCLUDE
the run id so they are stable across runs (the whole point of retest linkage).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

from harness.categories import canonicalize, is_lead_label
from harness.engagement import normalize_path
from harness.issues_header_policy import (  # noqa: F401
    _short, _DEPENDENCY_CLASS_PREFIXES, _is_dependency_class, _HOST_WIDE_CLASSES,
    _HEADER_POLICY_CLASSES, _policy_of, HeaderPolicy, _CSP_VALIDATOR, _AUDIT_VALIDATOR,
    _CSP_HEADERS, _CSP_VALUE_LIMIT, _AUDIT_VALUE_LIMIT, _RECORDED_POLICY_CLASSES, _POLICY_HEADERS,
    _ABSENCE_RE, _CSP_OBSERVED_RE, _CSP_TEST_RE, _CSP_TEST_HEADER, _AUDIT_RE, _label_words,
    _named_headers, _header_label_class, _recorded_texts, _policy_identity, _shown, _csp_policy,
    _audit_policy, header_policy, issue_class)
from harness import cwe_ids, issues_mechanism, security
from harness.finding_triage import finding_triage, proof_kind

_ISSUE_VERSION = 2   # 2: csp/cors issues group by host + header_fingerprint (E2)
# 3: a proven finding that names no input is keyed by the flaw it proves, where that is not
# its class's usual one (issues_mechanism). Only those issues take version 3; every other
# id is unchanged. Issue.previous_id is the version-2 id, which merges and retests accept.
_FLAW_ISSUE_VERSION = 3

# Method -> the authorization boundary it crosses. A safe method reads; a
# body/state method writes. Kept explicit (not merely implied by the method) so
# the same class on the same endpoint under a read vs a write stays two issues.
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", ""})


def _boundary_for(method: str) -> str:
    return "read" if (method or "").upper() in _READ_METHODS else "write"


def _affected_input(finding: dict) -> str:
    """The concrete input coordinate a finding concerns, as a stable token.
    Empty when the finding is whole-request/endpoint-scoped -- and an empty value
    groups only with other empties, never as a wildcard over known inputs."""
    loc = (finding.get("parameter_location") or "").strip()
    name = (finding.get("parameter_name") or "").strip()
    if not loc and not name:
        return ""
    # headers fold case for identity (the coverage layer already lower-cases them)
    return f"{loc}:{name}"


# Confirmation mechanisms whose proven flaw is a host trust policy,
# not a route (a token verifier accepting forgeries). One policy fingerprint on several
# routes is one issue listing every route. The per-mechanism decisions and reasons are
# in .test-work/ar08b-issue-identity-20261102/BATCH.md; assessment_health reads this set.
ROUTE_INDEPENDENT_MECHANISMS = frozenset({"jwt_forge"})


def _route_independent_identity(finding: dict) -> str:
    """The trust-boundary identity of a route-independent mechanism's finding, or ""
    when it is not one (or its policy is unknown). Mechanism, policy fingerprint,
    principal and workflow state: a different policy or principal is another issue."""
    validator = finding.get("validator") or ""
    policy = _policy_of(finding)
    if validator not in ROUTE_INDEPENDENT_MECHANISMS or not policy:
        return ""
    return "\x1f".join(("mechanism", validator, policy, finding.get("principal_id") or "",
                        finding.get("workflow_state_id") or ""))


# --------------------------------------------------------------------------- #
# Redaction -- an export/replay must never carry a live secret
# --------------------------------------------------------------------------- #

# Secret-bearing key names, matched in query strings, form bodies, JSON, and headers.
_SECRET_KEYS = (r"session|sessionid|session_id|token|access_token|refresh_token|id_token|sid|"
                r"jsessionid|csrf|xsrf|api[_-]?key|apikey|secret|client_secret|password|passwd|"
                r"pwd|passwd|auth|authorization|cookie|bearer|private_key")

_SECRET_PATTERNS = (
    # Authorization: Bearer <token> / Basic <b64>
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 <REDACTED>"),
    # Cookie / Set-Cookie / Authorization header lines
    (re.compile(r"(?i)\b(set-cookie|cookie|authorization)\s*:\s*[^\r\n]+"), r"\1: <REDACTED>"),
    # key=value in a form/query (secret keys only)
    (re.compile(r"(?i)\b(" + _SECRET_KEYS + r")=([^&\s;]+)"), r"\1=<REDACTED>"),
    # JSON "key": "value" or "key": value (secret keys only). null, "" and a marked
    # placeholder hold no secret and stay, so a reader sees that none was there.
    (re.compile(r'(?i)("(?:' + _SECRET_KEYS + r')")(\s*:\s*)(?!null\b|""|"'
                + re.escape(security.SECRET_STAND_IN) + r'")("[^"]*"|[^,}\s]+)'), r"\1\2<REDACTED>"),
    # a bare JWT (three base64url segments)
    (re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}"), "<REDACTED-JWT>"),
)


def redact(text: str) -> str:
    """Mask anything that looks like a credential/session value in free text --
    Authorization/Cookie lines, secret-keyed query/form/JSON values, and bare JWTs.
    Conservative and idempotent: it never fabricates, only masks recognizable
    secret shapes."""
    from harness import security
    out = security.sanitize_text(text or "")
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_url(url: str) -> str:
    """Return a URL with any credential in userinfo or a secret query parameter
    masked -- so an exported/affected URL never leaks a `?token=...` or
    `user:pass@` while keeping the endpoint itself legible."""
    if not url:
        return url or ""
    from harness import security
    url = security.redact_secrets_in_url(url)
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact(url)
    netloc = parts.netloc
    if "@" in netloc:  # user:pass@host -> mask the userinfo
        netloc = "<REDACTED>@" + netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        secret_re = re.compile(r"(?i)^(" + _SECRET_KEYS + r")$")
        pairs = [(k, "<REDACTED>" if secret_re.match(k) else v)
                 for k, v in parse_qsl(query, keep_blank_values=True)]
        query = urlencode(pairs, safe="<>")   # keep the <REDACTED> placeholder legible
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


# --------------------------------------------------------------------------- #
# Issue
# --------------------------------------------------------------------------- #

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Issue:
    """A stable-identity grouping of findings that share one underlying bug."""
    issue_id: str
    endpoint_family: str
    method: str
    vulnerability_class: str          # canonical
    affected_input: str               # "" = whole-request
    authorization_boundary: str       # "read" | "write"
    host: str = ""                    # application namespace (scheme+host)
    members: list[dict] = field(default_factory=list)   # the raw finding dicts, ALL kept
    version: int = _ISSUE_VERSION

    previous_id: str = ""             # its id before version 3, when that differs
    flaw: str = ""                    # the proven flaw that tells it from its class's usual one

    # --- aggregates over members (a proven member floats the issue up) ---

    def deciding_members(self, proofs_by_case: dict | None = None) -> list[dict]:
        """The members the issue's severity and confidence come from: those the harness
        proved, else those a tool reported, else every member. An unproven member never
        raises a proven issue (see `unproven_claims`)."""
        proven = [m for m in self.members if m.get("confirmed")]
        own = [m for m in proven if not _member_tool_reported(m, proofs_by_case or {})]
        return own or proven or self.members

    def unproven_claims(self, proofs_by_case: dict | None = None) -> list[dict]:
        """The other members that claim a higher severity than the issue has."""
        deciding = self.deciding_members(proofs_by_case)
        top = _SEV_ORDER.get(_strongest_severity(deciding).lower(), 99)
        return [m for m in self.members if not any(m is d for d in deciding)
                and _SEV_ORDER.get((m.get("severity") or "info").lower(), 99) < top]

    @property
    def confirmed(self) -> bool:
        return any(m.get("confirmed") for m in self.members)

    @property
    def lead(self) -> bool:
        """Every member is labelled a lead ("potential_idor"). The marker is a
        flag, not part of the class: a lead and a confirmed finding of the class on
        one route are one issue, which is no longer a lead."""
        return bool(self.members) and all(
            is_lead_label(m.get("vulnerability_class")) for m in self.members)

    @property
    def oracle_verified(self) -> bool:
        """The oracle-verification axis (orthogonal to `confirmed`, the
        legacy "a leg fired once" bar) must survive issue aggregation and
        export -- a leg-confirmed issue whose oracle never reproduced it is
        NOT the same claim as one the oracle actually verified."""
        return any(m.get("oracle_verified") for m in self.members)

    @property
    def verification_state(self) -> str:
        """The strongest operator-facing oracle label across members:
        "verified" if any member reached it, else "candidate" -- distinct
        from `confirmed`, which only means a leg fired at least once."""
        return "verified" if self.oracle_verified else "candidate"

    @property
    def oracle_capsule_ids(self) -> list[str]:
        return sorted({m.get("oracle_capsule_id") for m in self.members if m.get("oracle_capsule_id")})

    @property
    def severity(self) -> str:
        return _strongest_severity(self.deciding_members())

    @property
    def confidence(self) -> float:
        return _highest_confidence(self.deciding_members())

    @property
    def case_ids(self) -> list[str]:
        return sorted({m.get("case_id") for m in self.members if m.get("case_id")})

    @property
    def proof_ids(self) -> list[str]:
        return sorted({m.get("proof_id") for m in self.members if m.get("proof_id")})

    @property
    def affected_instances(self) -> list[str]:
        """Every concrete URL (object id) the bug was observed on -- kept in full,
        so grouping never loses which instances were affected."""
        seen, out = set(), []
        for m in self.members:
            u = m.get("url") or ""
            if u and u not in seen:
                seen.add(u)
                out.append(u)
        return out

    @property
    def best_member(self) -> dict:
        """The strongest single observation (confirmed > oracle-verified > not a
        demoted LEAD > severe > confident), used for the export's headline evidence
        and triage -- without discarding the others. The verdict terms come before
        severity so a merged issue never shows a weaker verdict than a member has."""
        return max(self.members, key=verdict_rank) if self.members else {}

    @property
    def member_ids(self) -> list[str]:
        """Every member's finding id (fingerprint when it has none), in member order."""
        return [m.get("finding_id") or m.get("fingerprint") or "" for m in self.members]

    @property
    def header_policy(self) -> HeaderPolicy | None:
        """The members' header policy (see `header_policy`): every header named, and
        recorded only when every member recorded its value. None when no member is a
        header-policy finding."""
        policies = [p for p in (header_policy(m) for m in self.members) if p is not None]
        if not policies:
            return None
        return HeaderPolicy(policies[0].vulnerability_class,
                            tuple(sorted({h for p in policies for h in p.headers})),
                            policies[0].identity, all(p.recorded for p in policies),
                            next((p.observed for p in policies if p.observed), ()))


def _strongest_severity(members: list[dict]) -> str:
    return min((m.get("severity", "info") or "info" for m in members),
               key=lambda s: _SEV_ORDER.get(s.lower(), 99), default="info")


def _highest_confidence(members: list[dict]) -> float:
    return max((float(m.get("confidence", 0.0) or 0.0) for m in members), default=0.0)


def verdict_rank(m: dict) -> tuple:
    """Order observations strongest-verdict first (a harness proof before a tool's report),
    then severity, then confidence."""
    from harness.evidence import is_tool_reported
    from harness.finding_lifecycle import STATE_LEAD, finding_lifecycle_state
    return (1 if m.get("confirmed") else 0,
            0 if is_tool_reported(m) else 1,
            1 if m.get("oracle_verified") else 0,
            0 if finding_lifecycle_state(m) == STATE_LEAD else 1,
            -_SEV_ORDER.get((m.get("severity") or "info").lower(), 99),
            float(m.get("confidence", 0.0) or 0.0))


def _host_of(url: str) -> str:
    """The application/target namespace of a URL (scheme+host+port). Without it,
    same-path findings on different targets collide."""
    if not url:
        return ""
    try:
        p = urlsplit(url)
    except ValueError:
        return ""
    if not p.netloc:
        return ""
    return f"{p.scheme}://{p.netloc}" if p.scheme else p.netloc


def issue_key(finding: dict, *, recorded_policy: bool = True) -> tuple:
    """The conservative grouping key. Application namespace (scheme+host),
    endpoint family (object ids collapsed), method, canonical class, affected
    input, and authorization boundary. When the affected input is UNKNOWN, a
    per-finding disambiguator (finding_id/fingerprint) is added so two distinct
    unattributed findings do NOT collapse into one issue; attributed
    inputs and repeated object ids that share a known input still group. Finding
    dedup: the disambiguator is dropped when the class is canonical
    (`issue_class`), except for an input-bearing class on a row stored before its
    input was recorded, which keeps its stored fingerprint.

    Dependency/banner exception: a dependency/banner-class finding (see
    `_is_dependency_class`) is a host-level advisory about running software,
    not an endpoint-scoped claim -- the identical advisory can be
    independently re-observed on many different exchanges/endpoints (each
    carrying its own url/finding_id), and, having no parameter_location/
    parameter_name, would otherwise always hit the UNKNOWN-input branch above
    and get the finding_id/fingerprint disambiguator appended -- turning every
    repeat into its own issue. That disambiguator exists to stop an unknown
    input acting as a wildcard over otherwise-unrelated findings; it is
    not needed here because `canon` already carries the exact component
    identity (canonicalize() returns None for these compound
    "prefix:<component>" strings -- no CANONICAL_CATEGORIES/_SYNONYMS entry
    matches -- so `canon` falls back to the raw lowercased string, keeping two
    DIFFERENT components, e.g. Werkzeug vs Flask, on different keys). So this
    branch groups by host + canonical class/component only: endpoint_family
    and method are dropped (irrelevant to a host-wide banner) and no
    disambiguator is added, letting genuinely identical advisories collapse to
    ONE issue regardless of which exchange first surfaced them.

    E2 exception: a header-policy finding (csp, cors; see `_HEADER_POLICY_CLASSES`)
    groups by host + class + the policy fingerprint (`_policy_of`), with no endpoint
    family or method. insecure_transport and missing_headers do too, and also when
    the policy is unknown (`_HOST_WIDE_CLASSES`).

    Recorded-policy exception (2026-11-13): a header-policy row (`header_policy`) groups
    by host + class + the header names and observed policy its record holds, a stored
    row as much as an in-run one. `recorded_policy=False` gives the key as it was before
    (pivot_memory's same-route attach reads that one, so binding is unchanged).

    Route-independent exception: a finding confirmed by a route-independent mechanism (see
    `ROUTE_INDEPENDENT_MECHANISMS`) with a known policy groups by host + class +
    affected input (the carrier) + read/write boundary + `_route_independent_identity`
    (mechanism, policy, principal, workflow state), with no endpoint family or method.
    The read/write boundary is kept so a read and a write never merge.

    Flaw exception: a confirmed finding of a canonical class that names no input carries
    the flaw its proof shows (issues_mechanism.flaw_token) when that is not the class's
    usual one. This is the key of one row on its own; `issue_keys` places the unproven
    rows of a set beside the proven ones."""
    url = finding.get("url", "")
    host = _host_of(url)
    method = (finding.get("method") or "").upper()
    vc = finding.get("vulnerability_class", "") or ""
    if _is_dependency_class(vc):
        return (host, "", "", canonicalize(vc) or vc.strip().lower(), "", "read", "")
    canon = issue_class(vc)
    policy = header_policy(finding) if recorded_policy else None
    if policy is not None:
        return (host, "", "", policy.vulnerability_class, "", "read", policy.identity)
    # Without a fingerprint (a model finding, or a proof stored before fingerprints were recorded) nothing
    # says the policy is the same, so it keeps the endpoint-family key below rather
    # than matching every route -- except for the host-wide classes (see above).
    if canon in _HEADER_POLICY_CLASSES and (_policy_of(finding) or canon in _HOST_WIDE_CLASSES):
        return (host, "", "", canon, "", "read", _policy_of(finding))
    affected = _affected_input(finding)
    identity = _route_independent_identity(finding)
    if identity:
        return (host, "", "", canon, affected, _boundary_for(method), identity)
    family = normalize_path(url) if url else ""
    # Unknown input is not a wildcard: keep distinct findings distinct -- unless the
    # class is canonical. Then (host, endpoint family, method, class, boundary) already
    # names one issue, and the disambiguator only split every model finding (which never
    # carries an input) into its own issue. A raw-label fallback still keeps it.
    # A row stored before the findings table recorded its input (`input_recorded`
    # False) may have named one: for an input-bearing class its stored fingerprint,
    # which always hashed the input, keeps different inputs apart.
    if affected:
        disambiguator = ""
    elif canon in _CANONICAL_SET:
        disambiguator = (finding.get("fingerprint") or "") if (
            canon in _INPUT_BEARING_CLASSES and finding.get("input_recorded") is False) else ""
        flaw = issues_mechanism.flaw_token(finding, canon, _usual_legs(canon))
        if flaw and not disambiguator:
            disambiguator = issues_mechanism.FLAW_PREFIX + flaw
    else:
        disambiguator = finding.get("finding_id") or finding.get("fingerprint") or ""
    return (host, family, method, canon, affected, _boundary_for(method), disambiguator)


def _usual_legs(canon: str) -> frozenset[str]:
    return frozenset(leg for leg, classes in ROOT_CAUSE_MECHANISMS.items() if canon in classes)


def issue_keys(findings: list[dict]) -> list[tuple]:
    """The issue key of each finding within the set: an unproven finding joins the one
    issue proven on its route and class (issues_mechanism.settle)."""
    return issues_mechanism.settle([issue_key(f) for f in findings],
                                   [bool(f.get("confirmed")) for f in findings])


from harness.categories import CANONICAL_CATEGORIES as _CANONICAL_CATEGORIES  # noqa: E402
from harness.categories import GROUPING_CLASSES as _GROUPING_CLASSES  # noqa: E402

# Classes that name one issue on (host, family, method, class, boundary) by themselves.
_CANONICAL_SET = frozenset(_CANONICAL_CATEGORIES) | frozenset(_GROUPING_CLASSES)
# Classes whose identity is the injected input, not the route or object.
_INPUT_BEARING_CLASSES = frozenset({
    "sqli", "nosql", "ldap_injection", "xpath_injection", "xss", "dom_xss", "command_injection",
    "ssti", "path_traversal", "xxe", "header_injection", "open_redirect", "ssrf", "file_upload",
    "deserialization", "code_eval", "argument_injection", "page_directive_injection",
    "mail_header_injection", "mail_command_injection", "formula_injection", "format_string", "padding_oracle", "weak_cipher",
    "xml_value_injection", "stream_event_injection"})


def issue_id_for(key: tuple) -> str:
    """Deterministic, run-independent id for a grouping key, so a retest maps to
    the same issue. Versioned so the scheme can evolve without silently colliding."""
    return _short(_FLAW_ISSUE_VERSION if issues_mechanism.has_flaw(key) else _ISSUE_VERSION, *key)


def group_findings_into_issues(findings: list[dict]) -> list[Issue]:
    """Group findings into stable issues by the conservative key, keeping ALL
    members. Chain hypotheses (potential-attack-chain:*) are left to the report's
    own chain section and skipped here. Order-stable on first appearance."""
    by_key: dict[tuple, Issue] = {}
    order: list[tuple] = []
    rows = [f for f in findings
            if not (f.get("vulnerability_class", "") or "").startswith("potential-attack-chain:")]
    for f, key in zip(rows, issue_keys(rows)):
        issue = by_key.get(key)
        if issue is None:
            host, family, method, canon, ainput, boundary, _disambig = key
            issue = Issue(issue_id=issue_id_for(key), endpoint_family=family, method=method,
                          vulnerability_class=canon, affected_input=ainput,
                          authorization_boundary=boundary, host=host)
            if issues_mechanism.has_flaw(key):
                issue.version = _FLAW_ISSUE_VERSION
                issue.flaw = key[-1].removeprefix(issues_mechanism.FLAW_PREFIX)
                issue.previous_id = issue_id_for(issues_mechanism.base_key(key))
            by_key[key] = issue
            order.append(key)
        issue.members.append(f)
    return [by_key[k] for k in order]


def apply_merge_overrides(issues: list[Issue], merges: dict[str, str]) -> list[Issue]:
    """Apply operator-declared merge overrides on top of the automatic
    grouping (P1.8's "root-cause dedup" -- an operator's "these two issues
    are actually the same underlying bug" call that the conservative
    automatic key alone cannot make).

    `merges` maps a SOURCE issue_id to the TARGET issue_id it should be
    folded into -- typically `store.all_issue_merges(host)`. Resolved
    transitively (A->B, B->C folds A and B into C); a cycle or a target that
    is not among `issues` leaves that entry unresolved rather than dropping
    data or looping forever. Every member from every folded issue survives
    on the resulting Issue (duplicate members, from applying the override to
    the target issue itself, are not double-counted).

    Reversible BY CONSTRUCTION: `merges` is plain, separately-persisted data
    (see store.record_issue_merge/remove_issue_merge) applied on top of
    `group_findings_into_issues`'s deterministic output -- it never mutates
    a finding or an Issue. Removing an entry and recomputing from the SAME
    `issues` restores the pre-merge grouping exactly; no history is lost.

    An entry recorded under an issue's id from before version 3 still applies: as a
    source to every issue that had that id, as a target when only one did."""
    by_id = {iss.issue_id: iss for iss in issues}
    renamed: dict[str, list[str]] = {}
    for iss in issues:
        if iss.previous_id and iss.previous_id not in by_id:
            renamed.setdefault(iss.previous_id, []).append(iss.issue_id)
    if renamed:
        merges = {new: (renamed[target][0] if len(renamed.get(target, ())) == 1 else target)
                  for source, target in merges.items() for new in renamed.get(source, [source])}

    def _resolve(issue_id: str, seen: frozenset[str] = frozenset()) -> str:
        target = merges.get(issue_id)
        if not target or target not in by_id or target == issue_id or issue_id in seen:
            return issue_id
        return _resolve(target, seen | {issue_id})

    merged: dict[str, Issue] = {}
    order: list[str] = []
    for iss in issues:
        final_id = _resolve(iss.issue_id)
        canonical_source = by_id[final_id]
        canonical = merged.get(final_id)
        if canonical is None:
            canonical = Issue(
                issue_id=canonical_source.issue_id,
                endpoint_family=canonical_source.endpoint_family,
                method=canonical_source.method,
                vulnerability_class=canonical_source.vulnerability_class,
                affected_input=canonical_source.affected_input,
                authorization_boundary=canonical_source.authorization_boundary,
                host=canonical_source.host, version=canonical_source.version,
                previous_id=canonical_source.previous_id, flaw=canonical_source.flaw,
            )
            merged[final_id] = canonical
            order.append(final_id)
        for member in iss.members:
            if member not in canonical.members:
                canonical.members.append(member)
    return [merged[k] for k in order]


# --------------------------------------------------------------------------- #
# Root causes
# --------------------------------------------------------------------------- #
# r11 reported "117 unique" vulnerabilities against about 16-18 root causes: one CSP
# issue had 135 records, and 15 groups were a proof of one class filed under another.
# Three counts, each with its unit (ISSUE_UNITS), are reported side by side:
# occurrences (records), issues (issue_key groups) and root causes (root_cause_key).

ROOT_CAUSE_VERSION = 1

# The class a confirming mechanism (proof_records.validator, confirmed_by_leg) proves,
# primary first. A confirmed record whose label reads as one of these classes keeps
# it; any other label is a wrong-class duplicate and takes the primary class. A
# mechanism not listed here leaves the label's class as it is.
ROOT_CAUSE_MECHANISMS: dict[str, tuple[str, ...]] = {
    # Injection legs.
    "inband_injection": ("sqli", "ldap_injection", "xpath_injection"),
    "graphql": ("graphql", "api_security"),
    "sqlmap": ("sqli",),
    "nosql": ("nosql",),
    "command_injection": ("command_injection",),
    "ssti": ("ssti",),
    "code_eval": ("code_eval",), "argument_option": ("argument_injection",),
    "page_directives": ("page_directive_injection",),
    "xxe": ("xxe",), "ssrf": ("ssrf",), "path_traversal": ("path_traversal",),
    "filter_bypass_validator": ("path_traversal",), "open_redirect": ("open_redirect",),
    "file_upload": ("file_upload",), "header_injection_validator": ("header_injection",),
    "browser_xss": ("xss",), "stored_xss": ("xss",), "dom_xss": ("dom_xss",),
    "browser_messages": ("web_messaging", "client_request_path", "open_redirect", "dom_xss"),
    "client_injection": ("client_template_injection", "client_prototype_pollution", "dom_clobbering", "html_injection"),
    "browser_isolation": ("framed_action", "script_inclusion", "cross_site_leak"),
    "browser_storage": ("stored_credential", "credential_kept_after_logout", "cached_account_page", "script_policy_gap",
                        "service_worker_script"),
    "deserialization_validator": ("deserialization",),
    "prototype_pollution": ("prototype_pollution",),
    "deserialization_oob": ("deserialization",),
    "web_cache_poisoning_validator": ("web_cache_poisoning",),
    "query_injection": ("ldap_injection", "xpath_injection", "query_language_injection"),
    "http_request_smuggling_validator": ("http_request_smuggling",),
    # Access control and business rules.
    "access_bypass": ("bfla", "idor"),
    "cross_identity": ("idor", "bfla"),
    "idor_read": ("idor",),
    "authz_reads": ("header_identity_trust", "idor", "info_disclosure"),
    "graphql_authz": ("idor", "bfla"),
    "write_integrity": ("business_logic", "idor", "bfla", "api_security"),
    "client_trust": ("business_logic",),
    "business_flow": ("business_logic",),
    "workflow_misuse": ("workflow_circumvention",),
    "optimistic_lock": ("lost_update",),
    "type_confusion": ("type_confusion",), "repeated_parameters": ("repeated_parameter",),
    "service_exposure": ("service_exposure",), "leaked_key": ("leaked_key",),
    "assistant_instructions": ("system_prompt_leak",), "prompt_canary": ("document_instruction",),
    "assistant_tools": ("assistant_tool_call",), "mcp_server": ("mcp_exposure",),
    "setting_audit": ("insecure_setting",),
    "platform_packs": ("platform_exposure", "auth", "crypto"),
    "public_backends": ("public_backend_exposure", "idor", "info_disclosure"),
    "csrf": ("csrf",), "rate_limit": ("rate_limit",), "verb_tamper": ("misconfig",),
    "race_condition_validator": ("race_condition", "toctou"),
    "uniqueness_race": ("race_condition",),
    "one_time_credential": ("otp_reuse", "refresh_token_reuse"),
    "toctou": ("toctou",),
    # Session and token policy.
    "jwt_forge": ("jwt",), "password_change_session": ("session_after_password_change",),
    "auth_sequence": ("auth", "session_fixation", "session_timeout", "session_expiry"),
    "reset_token": ("reset_token",),
    "oauth_validator": ("oauth",),
    "session_puzzling": ("session_puzzling",),
    "parallel_sessions": ("parallel_sessions",),
    "computable_ids": ("computable_identifier",),
    "lookalike_name": ("lookalike_account",),
    "captcha_bypass": ("captcha_bypass",),
    "passkey": ("passkey_bypass",),
    "password_checks": ("default_credentials", "guessable_password"),
    "oauth_flow": ("oauth_redirect_address", "oauth_pkce_bypass", "oauth_code_replay", "oauth_code_binding",
                   "oauth_account_link", "oauth_scope_upgrade"),
    "reset_flow": ("reset_link_poisoning", "reset_token_reuse", "reset_account_swap", "reset_without_token",
                   "reset_token_outlives_change"),
    "mail_header": ("mail_header_injection",), "mail_command": ("mail_command_injection",),
    "export_formula": ("formula_injection",), "format_string": ("format_string",),
    "upload_two_kinds": ("two_kind_upload",),
    "upload_photo": ("photo_location",),
    "upload_active": ("active_upload",), "upload_tools": ("file_tool_fetch",), "remote_include": ("remote_file_inclusion",),
    "reach_metadata": ("cloud_metadata_read",), "reach_services": ("internal_service_reach",), "reach_protocols": ("fetch_protocol_reach",), "reach_filter": ("fetch_filter_bypass",),
    "soap_action": ("soap_action_mismatch",), "xml_value": ("xml_value_injection",), "stream_event": ("stream_event_injection",),
    "upload_settings": ("upload_server_settings",), "upload_archive": ("archive_path_traversal",),
    "upload_race": ("upload_race",),
    "desync_http2": ("h2_downgrade_smuggling",), "desync_length": ("ignored_length_smuggling",),
    "request_capture": ("request_capture",),
    "padding_oracle": ("padding_oracle",),
    "weak_cipher": ("weak_cipher",), "pseudo_headers": ("pseudo_header_bypass",),
    "parser_disagreement": ("parser_disagreement",),
    "saml_signature": ("saml_signature_bypass",),
    "websocket_validator": ("websocket",), "identity_drift": ("account_identity_confusion",),
    # Exposure.
    "api_security_validator": ("api_security",),
    "metrics_exposure_validator": ("metrics_exposure",),
    "sensitive_file_validator": ("info_disclosure",),
    "listing_exposure_validator": ("info_disclosure",),
    "content_exposure_validator": ("info_disclosure",),
    "well_known_validator": ("recon",), "recon_validator": ("recon",),
    "subdomain_takeover_validator": ("subdomain_takeover",),
    # Header and configuration legs.
    "csp_validator": ("csp",), "security_headers_validator": ("missing_headers",),
    "cors_validator": ("cors",), "crypto_validator": ("crypto",),
    "verbose_error_validator": ("verbose_error",), "error_handling_validator": ("verbose_error",),
}

# Root-cause classes that are one host's header or configuration policy. The names are
# scanner_overlap.SCANNER_OVERLAP_CLASSES (framing folded into csp, as the taxonomy
# files it; JWT header hygiene goes to the session-token rule) plus transport and TLS.
_CONFIG_ROOT_CLASSES = frozenset({"csp", "cors", "missing_headers", "cookie_flags",
                                  "verbose_error", "server_banner", "insecure_transport",
                                  "crypto"})
_OVERLAP_ROOT_CLASS = {"clickjacking": "csp", "jwt_header": "jwt"}
# One host's session-token or session-lifetime policy.
_SESSION_ROOT_CLASSES = frozenset({"jwt", "session_fixation", "session_timeout",
                                   "session_expiry", "session_after_password_change"})
# Object- and function-level authorization.
_ACCESS_ROOT_CLASSES = frozenset({"idor", "bfla"})
# api_security_validator's wording (validators/api_security_validator._probe_exposure)
# for credential material inside the caller's session token, against a credential
# field in the response body. Only the token reading is a host-wide root cause.
_TOKEN_CLAIM_MARK = "accepts a session token whose payload carries"
_RESPONSE_FIELD_MARK = "unmasked credential field"
# cross_identity_validator's proof summaries name the identity that crossed into the
# case principal's object: the second principal of an access-control pair, which no
# record field carries (captured_principal_id is the case principal's own capture).
_CROSSING_PRINCIPAL_RES = (re.compile(r"^Cross-identity \(([^)]+)\):"),
                           re.compile(r"^Broken object-level write authorization: ['\"]([^'\"]+)['\"]"))

ISSUE_UNITS = {
    "occurrences": "finding records: every stored or in-run row, repeats included",
    "issues": "issue groups by issues.issue_key: host, endpoint family, method, class, "
              "affected input (or, when none is named, the proven flaw) and read/write boundary",
    "root_causes": "root-cause groups by issues.root_cause_key: one per host policy, "
                   "injectable parameter, authorization check or endpoint flaw",
}


def _confirming_mechanism(finding: dict) -> str:
    """The mechanism that confirmed the record, or "" when it is not confirmed."""
    if not finding.get("confirmed"):
        return ""
    for key in ("validator", "confirmed_by_leg", "confirmation_method"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    return ""


def root_cause_class(finding: dict) -> str:
    """The class a record counts under for root causes: what its confirming mechanism
    proved (ROOT_CAUSE_MECHANISMS), else the label's class (issue_class), else, for an
    unconfirmed or unlisted record, the scanner-overlap reading of a header or
    configuration label ("Missing HSTS header" -> missing_headers)."""
    label = issue_class(finding.get("vulnerability_class", "") or "")
    proven = ROOT_CAUSE_MECHANISMS.get(_confirming_mechanism(finding))
    if proven:
        return label if label in proven else proven[0]
    if label in _CONFIG_ROOT_CLASSES or label in _SESSION_ROOT_CLASSES:
        return label
    from harness import scanner_overlap
    overlap = scanner_overlap.overlap_class(finding)
    if overlap:
        return _OVERLAP_ROOT_CLASS.get(overlap, overlap)
    return label


def _principal_pair(finding: dict, observed: str) -> tuple[str, ...]:
    """The sorted principals of an access-control record (see root_cause_key)."""
    names = {str(finding.get("principal_id") or "").strip()}
    for pattern in _CROSSING_PRINCIPAL_RES:
        match = pattern.match(observed.strip())
        if match:
            names.add(match.group(1).strip())
    return tuple(sorted(n for n in names if n))


def root_cause_key(finding: dict) -> tuple | None:
    """The root-cause grouping key, or None for a chain hypothesis.

    Every key starts with the host (scheme://host:port, lower case) and a rule name.
    The class is root_cause_class: a confirmed record takes the class its mechanism
    proved, so a wrong-class duplicate (an sqli label on a well-known observation)
    adds no root cause of its own. Rules, first match wins:

    | Rule          | Classes                                              | Key after host   |
    |---------------|------------------------------------------------------|------------------|
    | `dependency`  | known-vulnerable- / recently-published-dependency:*  | component        |
    | `config`      | csp (framing), cors, missing_headers, cookie_flags,  | class            |
    |               | verbose_error, server_banner, insecure_transport,    |                  |
    |               | crypto                                               |                  |
    | `session`     | jwt, session_fixation / _timeout / _expiry,          | class (+token:   |
    |               | session_after_password_change; an api_security       |                  |
    |               | proof of a secret in the session token only          |      shape)       |
    | `injection`   | sqli, nosql, xss, dom_xss, command_injection, ssti,  | endpoint         |
    |               | path_traversal, xxe, header_injection, open_redirect,| template,        |
    |               | ssrf, file_upload, deserialization                   | input, class     |
    | `access`      | idor, bfla                                           | endpoint         |
    |               |                                                      | template,        |
    |               |                                                      | principal pair   |
    | `endpoint`    | everything else                                      | endpoint         |
    |               |                                                      | template, class  |

    - The endpoint template is engagement.normalize_path (object ids to {id}, no
      query, no trailing slash) folded to lower case: /Metrics and /metrics are one
      route on a case-insensitive router. The method is not part of it.
    - The input is the record's parameter_location:parameter_name; "" (none
      recorded) groups only with other unattributed records of that class there.
    - The principal pair is unordered: the record's principal_id and the identity a
      cross_identity proof names as crossing into that principal's object. A reading
      B's object and B reading A's are one missing check. A record that names one
      principal keys on that one; captured_principal_id is not a second principal.
    - Unlike issue_key, a header policy groups per host and class whatever its value
      or route, and an unknown input adds no per-record disambiguator.
    - A class the taxonomy does not read (free text) keeps its label: two different
      unread labels on one route stay two root causes."""
    vc = finding.get("vulnerability_class", "") or ""
    if vc.startswith("potential-attack-chain:"):
        return None
    url = finding.get("url", "") or ""
    host = _host_of(url).lower()
    if _is_dependency_class(vc):
        return (host, "dependency", canonicalize(vc) or vc.strip().lower())
    cls = root_cause_class(finding)
    if cls in _CONFIG_ROOT_CLASSES:
        return (host, "config", cls)
    observed = str(finding.get("proof_observed_result") or finding.get("observed_result") or "")
    if cls in _SESSION_ROOT_CLASSES or (
            cls == "api_security" and _TOKEN_CLAIM_MARK in observed
            and _RESPONSE_FIELD_MARK not in observed):
        shapes = re.findall(r"token shape ([0-9a-f]{12})", observed) if cls == "session_expiry" else []
        return (host, "session", cls, *shapes[:1])
    template = normalize_path(url).lower() if url else ""
    if cls in _INPUT_BEARING_CLASSES:
        return (host, "injection", template, _affected_input(finding), cls)
    if cls in _ACCESS_ROOT_CLASSES:
        return (host, "access", template, _principal_pair(finding, observed))
    return (host, "endpoint", template, cls)


def root_cause_id_for(key: tuple) -> str:
    """Deterministic, run-independent id for a root-cause key."""
    return _short("root-cause", ROOT_CAUSE_VERSION, *key)


def count_units(findings: list[dict]) -> dict:
    """The three counts over the same records, each with its unit (ISSUE_UNITS):
    occurrences, issues (issue_key groups, before operator merge overrides) and root
    causes (root_cause_key groups). Chain hypotheses are not counted, as in
    group_findings_into_issues."""
    rows = [f for f in findings
            if not (f.get("vulnerability_class", "") or "").startswith("potential-attack-chain:")]
    return {"occurrences": len(rows),
            "issues": len(set(issue_keys(rows))),
            "root_causes": len({root_cause_key(f) for f in rows}),
            "units": dict(ISSUE_UNITS)}


# --------------------------------------------------------------------------- #
# Export -- reproducible, secret-free
# --------------------------------------------------------------------------- #

def _principal_aliases(issue: Issue) -> dict[str, str]:
    """Map the real principal labels seen on the members to stable aliases (P1,
    P2, ...) so an export names *which identity* without leaking a credential."""
    principals: list[str] = []
    for m in issue.members:
        p = m.get("principal_id") or m.get("identity") or ""
        if p and p not in principals:
            principals.append(p)
    return {f"P{i+1}": p for i, p in enumerate(principals)}


def _normalize_attempts(value) -> list[dict]:
    """Accept a single proof dict or a list of them; return a list."""
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    return [v for v in value if isinstance(v, dict)]


def _proof_references(issue: Issue, proofs_by_case: dict) -> list[dict]:
    """Reference the case/proof artifacts, resolving each verdict by the EXACT
    proof id and listing EVERY recorded attempt per case -- so a
    patched-fixture retest's outcome is preserved as its own attempt rather than
    overwriting the original. A member's own proof pointer is emitted only when the
    ledger has no recorded attempt for its case, and never with a fabricated verdict."""
    refs: list[dict] = []
    seen: set[tuple] = set()
    for m in issue.members:
        cid = m.get("case_id") or ""
        attempts = _normalize_attempts(proofs_by_case.get(cid)) if cid else []
        if attempts:
            for pr in attempts:
                pid = pr.get("proof_id", "")
                if (cid, pid) in seen:
                    continue
                seen.add((cid, pid))
                refs.append({"case_id": cid, "proof_id": pid, "verdict": pr.get("verdict", "")})
        else:
            pid = m.get("proof_id") or ""
            if (cid or pid) and (cid, pid) not in seen:
                seen.add((cid, pid))
                # no recorded attempt -> reference the pointer WITHOUT a verdict and
                # mark it unavailable: a dangling pointer is not replayable evidence
                refs.append({"case_id": cid, "proof_id": pid, "verdict": None,
                             "availability": "unavailable"})
    return refs


def _audited_oracle_state(issue: Issue, proofs_by_case: dict) -> tuple[bool, str, list[str]]:
    """evidence_audit.audit_proof's real production consumer. Rather than
    exporting the raw, self-reported Finding.oracle_verified/verification_state
    fields at face value, audit EACH member's "verified" claim against its own
    linked, PERSISTED proof (via proofs_by_case, the same ledger
    _proof_references already resolves). A member claiming verified with no
    matching, executed, CONFIRMED proof reachable here is downgraded to
    candidate in the export -- a claim without an auditable backing proof is
    unverifiable, never exported as verified (enforced at the export
    boundary)."""
    from harness import evidence_audit
    from harness.evidence import Verdict
    verified_any = False
    capsule_ids: set[str] = set()
    for m in issue.members:
        if not (m.get("oracle_verified") or m.get("verification_state") == "verified"):
            continue
        cid = m.get("case_id") or ""
        attempts = _normalize_attempts(proofs_by_case.get(cid)) if cid else []
        best = None
        if attempts:
            try:
                best = max(attempts, key=lambda p: Verdict(p.get("verdict", "inconclusive")).rank())
            except ValueError:
                best = attempts[0]
        run_id = ((best or {}).get("case") or {}).get("run_id", "")
        if evidence_audit.audit_proof(m, best, run_id) == evidence_audit.AUDIT_VERIFIED:
            verified_any = True
            if m.get("oracle_capsule_id"):
                capsule_ids.add(m["oracle_capsule_id"])
    return verified_any, ("verified" if verified_any else "candidate"), sorted(capsule_ids)


def _member_tool_reported(m: dict, proofs_by_case: dict) -> bool:
    """True when a member's own proof is an external tool's detection the harness did
    not reproduce: the store row's `evidence_source`, else its exact recorded proof."""
    from harness.evidence import is_tool_reported
    if is_tool_reported(m):
        return True
    cid, pid = m.get("case_id") or "", m.get("proof_id") or ""
    return any(p.get("proof_id") == pid and is_tool_reported(p)
               for p in (_normalize_attempts(proofs_by_case.get(cid)) if cid and pid else []))


def evidence_state(issue: Issue, proofs_by_case: dict | None = None) -> str:
    """The issue's evidence tier: "confirmed" when a confirmed member rests on the
    harness's own proof, "tool_reported" when every confirmed member's proof is an
    external tool's unreproduced detection, else "candidate". A tool-reported issue
    is neither confirmed nor a generic candidate."""
    proofs_by_case = proofs_by_case or {}
    confirmed = [m for m in issue.members if m.get("confirmed")]
    if not confirmed:
        return "candidate"
    if all(_member_tool_reported(m, proofs_by_case) for m in confirmed):
        return "tool_reported"
    return "confirmed"


_ROUTE_STATE_RANK = {"candidate": 0, "tool_reported": 1, "confirmed": 2}


def _member_state(m: dict, proofs_by_case: dict) -> str:
    """One member's own state: "candidate", "tool_reported" or "confirmed"."""
    return ("candidate" if not m.get("confirmed") else
            "tool_reported" if _member_tool_reported(m, proofs_by_case) else "confirmed")


def _route_status(issue: Issue, proofs_by_case: dict) -> dict[str, str]:
    """Each affected route's own state, strongest member first: "confirmed" (the
    harness's own proof), "tool_reported" (an external tool's only), else "candidate"."""
    status: dict[str, str] = {}
    for m in issue.members:
        if not m.get("url"):
            continue
        route = normalize_path(m["url"])
        state = _member_state(m, proofs_by_case)
        if _ROUTE_STATE_RANK[state] >= _ROUTE_STATE_RANK[status.get(route, "candidate")]:
            status[route] = state
    return dict(sorted(status.items()))


def _member_evidence(issue: Issue, proofs_by_case: dict) -> list[dict]:
    """Per-member evidence, redacted -- so grouping keeps every affected instance's
    own evidence, not only the best member's -- with the member's own `state`."""
    out = []
    for m in issue.members:
        out.append({
            "url": redact_url(m.get("url", "")),
            "case_id": m.get("case_id") or "",
            "proof_id": m.get("proof_id") or "",
            "confirmed": bool(m.get("confirmed")), "state": _member_state(m, proofs_by_case),
            "proof_status": m.get("proof_status") or "none",
            "evidence": redact((m.get("evidence") or "")[:400]),
        })
    return out


def _run_history(issue: Issue) -> dict:
    """{"run_history": the runs that reported any member of the issue}, oldest first, times
    in UTC; {} when the members were not read from the store by the export."""
    runs: dict[str, dict] = {}
    rows = {(m.get("fingerprint"), h["run_id"]): h for m in issue.members for h in m.get("run_history") or ()}
    for h in rows.values():         # members that share a fingerprint share its rows
        seen = runs.setdefault(h["run_id"], {**h, "exchanges": 0})
        seen["first_seen"] = min(seen["first_seen"], h["first_seen"])
        seen["last_seen"] = max(seen["last_seen"], h["last_seen"])
        seen["exchanges"] += h["exchanges"]

    def utc(stamp: float) -> str:
        return datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec="seconds")
    history = [{**h, "first_seen": utc(h["first_seen"]), "last_seen": utc(h["last_seen"])}
               for h in sorted(runs.values(), key=lambda h: h["first_seen"])]
    return {"run_history": history} if history else {}


def _missing_artifacts(has_proof: bool) -> list[str]:
    """Honest artifact accounting: findings persist references, not raw
    request/response bytes, so the export says what is and is NOT resolvable."""
    return ([] if has_proof else ["no structured proof attempt is linked to this issue"]) + [
        "raw captured request/response bytes are not stored with the finding; "
        "replay from the linked proof/exchange artifacts"]


def _severity_fields(issue: Issue, proofs_by_case: dict) -> dict:
    """Severity and confidence, of the proven members only when there is one, and the
    higher claims of the others."""
    deciding = issue.deciding_members(proofs_by_case)
    return {"severity": _strongest_severity(deciding), "confidence": round(_highest_confidence(deciding), 3),
            "unconfirmed_claims": [
                {"member_id": m.get("finding_id") or m.get("fingerprint") or "", "url": redact_url(m.get("url", "")),
                 "severity": m.get("severity") or "info", "confidence": round(float(m.get("confidence") or 0.0), 3)}
                for m in issue.unproven_claims(proofs_by_case)]}


def _title(issue: Issue) -> str:
    return (f"{issue.vulnerability_class} on {redact_url(issue.host)}{issue.endpoint_family or '/'}"
            + (f" [{issue.affected_input}]" if issue.affected_input else "")
            + (f" ({issue.flaw})" if issue.flaw else ""))


def _claims_limitation(claims: list[dict]) -> list[str]:
    return [f"{len(claims)} unproven observation(s) of this issue claim a higher severity (up to "
            f"{_strongest_severity(claims)}); that claim is not confirmed and does not set the severity."] if claims else []


def export_issue(issue: Issue, *, proofs_by_case: dict | None = None) -> dict:
    """A redacted, shareable export of one issue: enough to understand and
    reproduce the bug without any embedded secret. `proofs_by_case` maps a case id
    to its recorded proof attempt(s) (a dict or a list); verdicts are resolved by
    exact proof id and the full attempt history is preserved."""
    proofs_by_case = proofs_by_case or {}
    best = issue.best_member
    severity = _severity_fields(issue, proofs_by_case)
    aliases = _principal_aliases(issue)
    proof_refs = _proof_references(issue, proofs_by_case)
    has_proof = any(r.get("proof_id") and r.get("availability") != "unavailable" for r in proof_refs)
    audited_verified, audited_verification_state, audited_capsule_ids = \
        _audited_oracle_state(issue, proofs_by_case)
    state = evidence_state(issue, proofs_by_case)
    confirmed = state == "confirmed"
    policy = issue.header_policy

    boundary_word = "read" if issue.authorization_boundary == "read" else "state-changing"
    first_alias = next(iter(aliases), None)

    return security.sanitize_data({
        "issue_id": issue.issue_id,
        "version": issue.version,
        **({"previous_issue_id": issue.previous_id, "proven_flaw": issue.flaw} if issue.previous_id else {}),
        "title": _title(issue),
        "vulnerability_class": issue.vulnerability_class,
        **cwe_ids.cwe_fields(issue.vulnerability_class, best),   # by class, else its proof
        **severity,
        "confirmed": confirmed,
        # "confirmed" | "tool_reported" | "candidate" (see evidence_state).
        "evidence_state": state,
        # What the best member's proof is (finding_triage.proof_kind); "none" when unproven.
        "proof_kind": proof_kind(best) if best.get("confirmed") else "none",
        **finding_triage(
            {**best, "confirmed": confirmed}),
        # Oracle verification state must survive export, distinct
        # from the legacy `confirmed` (leg fired once) axis -- a consumer
        # reading only `confirmed` cannot tell a leg-confirmed-but-unverified
        # claim from an oracle-verified one. AUDITED (evidence_audit.audit_proof)
        # against the linked proof ledger, not the members' raw self-reported
        # fields -- a "verified" claim with no reachable backing proof exports
        # as candidate (see _audited_oracle_state).
        "oracle_verified": audited_verified,
        "verification_state": audited_verification_state,
        "oracle_capsule_ids": audited_capsule_ids,
        "host": redact_url(issue.host),
        "endpoint_family": issue.endpoint_family,
        "method": issue.method,
        "affected_input": issue.affected_input or "(whole request)",
        "authorization_boundary": issue.authorization_boundary,
        "prerequisites": [
            f"A session/credentials for principal {alias}" for alias in aliases
        ] or ["A session able to reach the endpoint"],
        "principal_aliases": aliases,
        "request_sequence": [
            f"1. Establish a session for {first_alias}."
            if first_alias else "1. Establish a session able to reach the endpoint.",
            f"2. Send the {issue.method or 'captured'} request to {issue.endpoint_family or 'the endpoint'}"
            + (f", varying {issue.affected_input}" if issue.affected_input else " as captured")
            + ".",
            "3. Compare the observed response against the expected-vs-observed note below.",
        ],
        "expected_vs_observed": {
            "expected": _expected_invariant(issue),
            "observed": redact((best.get("summary") or best.get("evidence") or "")[:600]),
        },
        "impact": _impact_line(issue, state),
        "evidence": redact((best.get("evidence") or "")[:800]),
        "member_evidence": _member_evidence(issue, proofs_by_case),
        "proof_references": proof_refs,
        "affected_instances": [redact_url(u) for u in issue.affected_instances],
        "instances_count": len(issue.members),
        "member_ids": issue.member_ids, **_run_history(issue),
        **({"affected_routes": sorted({normalize_path(u) for u in issue.affected_instances})}
           if policy is not None or issue.vulnerability_class in _HEADER_POLICY_CLASSES
           or any(_route_independent_identity(m) for m in issue.members) else {}),
        # A header-policy issue names its headers, whether their value is recorded
        # (False: grouped by header name, the routes may differ) and each route's state.
        **({"header_policy": {"headers": list(policy.headers), "recorded": policy.recorded,
                              "observed": dict(policy.observed)},
            "route_status": _route_status(issue, proofs_by_case)} if policy is not None else {}),
        "captured_auth_contexts": sorted({member.get("captured_principal_id") for member in issue.members
                                          if member.get("captured_principal_id")}),
        "artifacts": {"replayable": has_proof, "missing": _missing_artifacts(has_proof)},
        "limitations": _limitations(issue, state) + _claims_limitation(severity["unconfirmed_claims"]),
        "retest": (
            f"Re-run the same {issue.method or 'captured'} request on a patched build; "
            f"a fix means the {boundary_word} attempt no longer succeeds. This retest "
            f"maps to issue {issue.issue_id} (stable id), so the result links to this "
            f"issue -- and is appended as a new attempt -- instead of opening a new one."),
        # The representative finding's next step, as the API,
        # Burp "Next step" and the Markdown report already show it.
        "suggested_test": redact((best.get("suggested_test") or "")[:1200]),
    })


def replay_view(issue: Issue) -> dict:
    """A LOCAL replay representation: the request steps to reproduce, with
    credential/session values replaced by placeholders (never the real values).
    Instances and sample evidence are redacted -- no secret survives even locally."""
    aliases = _principal_aliases(issue)
    steps = []
    for alias, principal in (aliases or {"P1": ""}).items():
        steps.append({
            "principal_alias": alias,
            "authorization": f"<<SESSION:{alias}>>",   # placeholder, filled from the operator's vault
            "note": f"session for {alias}" if principal else "session able to reach the endpoint",
        })
    return {
        "issue_id": issue.issue_id,
        "method": issue.method,
        "host": redact_url(issue.host),
        "endpoint_family": security.sanitize_text(issue.endpoint_family),
        "affected_input": security.sanitize_text(issue.affected_input),
        "principals": steps,
        "instances": [redact_url(u) for u in issue.affected_instances],
        # request bodies/evidence are redacted even in the local view -- the
        # placeholder tells the operator where their own session value goes.
        "sample_evidence": redact((issue.best_member.get("evidence") or "")[:400]),
    }


# --- small English helpers (generic, never target-specific claims) ---

# Class-keyed expected invariant: the security property the class violates,
# so the export does not label every GET issue an "authorization read".
_CLASS_INVARIANTS: dict[str, str] = {
    "idor": "A principal must only access objects it is authorized to; an object reference "
            "must be authorized server-side, not merely hard to guess.",
    "sqli": "User input must not alter SQL query structure (parameterized queries).",
    "xss": "User input rendered in a page must be context-encoded so it cannot execute as script.",
    "ssrf": "The server must not fetch attacker-controlled URLs / internal addresses.",
    "csrf": "A state-changing request must require an unpredictable, validated anti-CSRF token.",
    "auth": "Authentication and session handling must resist bypass, fixation, and weak credentials.",
    "jwt": "A single signing algorithm must be enforced and every token signature verified.",
    "path_traversal": "A user-supplied path must not escape its intended base directory.",
    "command_injection": "User input must never reach a shell/command interpreter.",
    "ssti": "User input must not be evaluated as a server-side template expression.",
    "code_eval": "User input must never be passed to an evaluator of the application's own language.",
    "argument_injection": "User input handed to a program must not be read as one of its options.",
    "page_directive_injection": "User input written into a page must not be read as a server-side or edge-side include.",
    "mail_header_injection": "User input must not add a header or a recipient to a mail the application sends.",
    "mail_command_injection": "User input must not end one command to the mail server and begin another.",
    "formula_injection": "A stored value must reach a spreadsheet as text, never as a formula.",
    "format_string": "User input must be an argument of an output function, never its format.",
    "two_kind_upload": "An uploaded picture must never be served as a page of the application.",
    "photo_location": "A picture shown to others must not say where it was taken.",
    "active_upload": "An uploaded file must never be run by the server.",
    "file_tool_fetch": "A tool that reads an uploaded picture must not fetch what the picture refers to.",
    "cloud_metadata_read": "A server-side fetch must never reach the cloud's metadata service.",
    "internal_service_reach": "A server-side fetch must never reach an internal service that the caller names.",
    "fetch_protocol_reach": "A server-side fetch must take http and https only.",
    "fetch_filter_bypass": "The filter of a server-side fetch must judge the address that is really called.",
    "soap_action_mismatch": "The operation that is authorised must be the one that is carried out.",
    "xml_value_injection": "A value written into an XML document must stay text.",
    "stream_event_injection": "A value written into an event stream must never end its event.",
    "remote_file_inclusion": "User input must never choose the file or the address a page is included from.",
    "upload_server_settings": "An uploaded file must never be read by the web server as its settings.",
    "archive_path_traversal": "An entry of an archive must never be written outside the folder the archive is unpacked in.",
    "h2_downgrade_smuggling": "A request rewritten from HTTP/2 to HTTP/1.1 must end where the HTTP/2 request ended.",
    "ignored_length_smuggling": "Every server must read the length of a request, also where it expects no body.",
    "request_capture": "One client's request must never become part of another one's.",
    "padding_oracle": "An encrypted value must pass a check of its signature before it is decrypted.",
    "parser_disagreement": "The value that was checked must be the value that is used: one parser, or a request that can be read in one way only.",
    "pseudo_header_bypass": "Access must be decided on the address the application uses, and HTTP/2 pseudo-headers that disagree refused.",
    "weak_cipher": "A value must be made with authenticated encryption and a new nonce, or with a keyed hash.",
    "upload_race": "An uploaded file must be judged before it lies where it is served.",
    "open_redirect": "A redirect target must be validated against an allowlist.",
    "xxe": "The XML parser must not resolve external entities / DTDs.",
}


def _expected_invariant(issue: Issue) -> str:
    inv = _CLASS_INVARIANTS.get(issue.vulnerability_class)
    if inv:
        return inv
    if issue.authorization_boundary == "read":
        return ("A principal should only read objects it is authorized to read; an "
                "unauthorized or cross-identity read should be denied.")
    return ("A state-changing request should be accepted only from an authorized "
            "principal with valid anti-CSRF protection and enforced input validation.")


def _impact_line(issue: Issue, state: str = "") -> str:
    n = len({m.get("url") for m in issue.members if m.get("url")})
    scope = f" across {n} observed instance(s)" if n > 1 else ""
    state = state or ("confirmed" if issue.confirmed else "candidate")
    verdict = {"confirmed": "confirmed",
               "tool_reported": "tool-reported (not reproduced by the harness)"}.get(
                   state, "suspected (unconfirmed)")
    return (f"{verdict.capitalize()} {issue.vulnerability_class} at "
            f"{issue.endpoint_family or 'the host'}{scope}.")


def _limitations(issue: Issue, state: str = "") -> list[str]:
    lims = []
    if state == "tool_reported":
        lims.append("Reported by an external tool only; the harness did not reproduce it with "
                    "its own exchanges, so it is not counted as confirmed.")
    elif not issue.confirmed:
        lims.append("No member of this issue is validator-confirmed; treat as a hypothesis "
                    "pending manual verification.")
    if not issue.proof_ids:
        lims.append("No structured proof is linked to this issue; evidence is unstructured.")
    policy = issue.header_policy
    if policy is not None and not policy.recorded:
        routes = {normalize_path(u) for u in issue.affected_instances}
        lims.append("The observed header value was not recorded for every member"
                    + ("; these routes are grouped by header name only and may differ."
                       if len(routes) > 1 else "."))
    if not issue.affected_input:
        lims.append("The specific affected input was not attributed; the issue is scoped to "
                    "the whole request.")
    return lims
