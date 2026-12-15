"""
Engagement state -- the shared spine the discrete capabilities hang off.

Every other module here is a leaf: it takes an input and returns a result and
forgets. That makes a good toolbox and a bad agent -- nothing lets a crawl, an
access matrix, an LLM rating, and a finding inform ONE picture of the target so
the next action can be chosen from all of them at once. This module is that
picture.

An `EngagementState` is a per-host graph of:
  - SURFACE: every known endpoint, carrying whatever signals we've gathered
    about it -- a static path tier (PathScorer, from Burp), an LLM structure
    rating (surface_prioritizer), the per-role access matrix (role_crawl), and
    any findings the agents/validators produced for it.
  - IDENTITIES: the roles/credentials in play and HOW each was obtained (seeded
    by the tester vs. derived from a finding) -- the substrate the closed loop
    (slice 2) will re-crawl from.

Its one job today is FUSION: collapse those separate, currently-disjoint signals
into a single, auditable "test-next" ranking, so the worklist reflects
everything known -- "reachable by anonymous but shaped like admin" outranks "a
static high tier with nothing else behind it," and an endpoint already validated
drops down the list. The score is a transparent weighted sum with per-endpoint
reasons (same discipline as resource_governor), never an opaque number.

Pure and deterministic: ingest_* mutate the state, fusion is arithmetic, no LLM
call and no network. Persistence is a JSON snapshot per host (see store).
"""
from __future__ import annotations
import re
import hashlib
import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from harness.telemetry import record_error

try:
    from harness.categories import canonicalize as _canon
except ImportError:  # pragma: no cover - categories is always present in the harness
    def _canon(x):  # type: ignore
        return (x or "").lower().strip() or None

_SEV_W = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.1}
# Presentation assets: nothing in them takes input (is_parameterless_static).
_STATIC_ASSET = re.compile(r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf)$", re.I)
_TIER_W = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.1, "unscored": 0.1}

# Path shapes that read as privileged/sensitive -- used to flag the high-value
# anomaly "a low-trust role can reach something that looks admin-only".
_PRIVILEGED = re.compile(
    r"/(admin|administrator|manage|management|config|configuration|settings|internal|debug|"
    r"actuator|console|dashboard|billing|payment|invoice|account|users?|profile|report|export|"
    r"backup|token|secret|key|password|role|permission|privilege)(s)?(?:[-_/]|$)",
    re.IGNORECASE,
)

# WL-02: the ONE object-id path-segment rule shared by role_crawl's matrix rows
# and this module's endpoint keys (normalize_path / path_id_values). A whole
# segment is an object id when it is all digits, 12+ contiguous hex characters
# (a Mongo ObjectId, a hex digest), or a canonical hyphenated UUID. Before this,
# role_crawl templated digits only and normalize_path digits plus long hex, and
# neither recognized a UUID, so one object mapped to different keys and a
# UUID-addressed object was never object-scoped. Kept free of other imports so
# role_crawl can use it without a cycle. (allocation_prioritizer and store keep
# their own, separately-owned rules.)
_UUID_SEGMENT = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_OBJECT_ID_SEGMENT = re.compile(rf"\d+|[0-9a-fA-F]{{12,}}|{_UUID_SEGMENT}")


def is_object_id_segment(segment: str) -> bool:
    """True when one path segment is an object id under the shared rule."""
    return bool(_OBJECT_ID_SEGMENT.fullmatch(segment or ""))


def template_object_ids(path: str) -> str:
    """Replace every object-id path segment with `{id}` (/orders/42 ->
    /orders/{id}, /vehicles/<uuid>/location -> /vehicles/{id}/location). Only a
    segment that follows a "/" is a candidate, and anything else (an existing
    `{id}`, a route word, a query glued to the last segment) is left as is."""
    segments = (path or "").split("/")
    return "/".join(seg if i == 0 or not is_object_id_segment(seg) else "{id}"
                    for i, seg in enumerate(segments))

# 2026-09-17 coverage-recovery plan, Step 2: a percent-encoded byte surviving
# INTO the normalized path is a discovery artifact (an encoded traversal probe,
# a doubly-encoded fuzz payload), not a distinct real route -- a legitimate
# captured path is decoded before it ever reaches here. Left unscored, one of
# these can still out-rank a real endpoint just by containing a privileged
# keyword substring (e.g. "/admin%2f..") or a high path_tier/LLM rating, which
# is exactly how a max-coverage run's worklist got crowded with them.
_PERCENT_ENCODED = re.compile(r"%[0-9a-fA-F]{2}")


def _looks_malformed_or_encoded(path: str) -> bool:
    return bool(_PERCENT_ENCODED.search(path or ""))


def normalize_path(url_or_path: str) -> str:
    """A stable key that aligns a crawl's normalized path with a finding's
    concrete URL: strip scheme/host/query, collapse object-id segments (digits,
    long hex, UUIDs -- the shared rule above) to {id} (so /orders/42 and
    /orders/{id} map together)."""
    s = url_or_path or ""
    if "://" in s:
        parts = urlsplit(s)
        s = parts.path or "/"
    else:
        s = s.split("?", 1)[0].split("#", 1)[0]
    s = template_object_ids(s)
    if len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    return s or "/"


def path_id_values(url_or_path: str) -> list[str]:
    """The concrete value at each `{id}` slot that normalize_path() produces for
    this URL, in path order. /accounts/17/orders/42 -> ["17", "42"]. Matches the
    same segments normalize_path collapses (the shared object-id rule), so the
    n-th value belongs to the n-th `{id}` of the normalized path."""
    s = url_or_path or ""
    if "://" in s:
        s = urlsplit(s).path or "/"
    else:
        s = s.split("?", 1)[0].split("#", 1)[0]
    return [seg for i, seg in enumerate(s.split("/")) if i > 0 and is_object_id_segment(seg)]


def _looks_privileged(path: str) -> bool:
    return bool(_PRIVILEGED.search(path or ""))


# The request template's object_id: the LAST path segment of digits or of 8+ hex
# or dash characters. The coverage case CaseKey("path", "object_id") names it, so a
# leg that injects into that case's input finds the segment with this same rule.
_LEAF_OBJECT_ID_SEGMENT = re.compile(r"\d+|[0-9a-fA-F-]{8,}")


def leaf_object_id_index(path: str) -> int | None:
    """Index, in `path.split("/")`, of the segment template_from_exchange records as
    the request's object_id (the leaf object id); None when the path has none."""
    found = None
    for i, seg in enumerate((path or "").split("/")):
        if seg and _LEAF_OBJECT_ID_SEGMENT.fullmatch(seg):
            found = i
    return found


# R11-9: `template["body_source"]` of a write body built from the object's observed
# read (settable fields only), not a captured request's body.
READ_BUILT_BODY = "read"


def template_body_is_read_built(template: dict | None) -> bool:
    return (template or {}).get("body_source") == READ_BUILT_BODY


def _body_quality(template: dict | None) -> int:
    """0: no body; 1: the crawler's guess; 2: built from a read; 3: captured."""
    from harness.models import body_is_placeholder
    body = str((template or {}).get("body") or "")
    if not body.strip():
        return 0
    if template_body_is_read_built(template):
        return 2
    return 1 if body_is_placeholder(body) else 3


def template_from_exchange(ex) -> dict:
    """A compact, replayable request TEMPLATE captured from a real exchange (R05):
    method, query string, request body, content-type, and the observed leaf object
    id -- the detail the graph otherwise fabricates away (empty body, {id}->1, query
    stripped). Accepts an HttpExchange or a dict."""
    if isinstance(ex, dict):
        get = lambda k, d=None: ex.get(k, d)
    else:
        get = lambda k, d=None: getattr(ex, k, d)
    url = get("url", "") or ""
    method = (get("method", "GET") or "GET").upper()
    headers = dict(get("request_headers", {}) or {})
    body = get("request_body", "") or ""
    parts = urlsplit(url)
    ctype = next((v for k, v in headers.items() if (k or "").lower() == "content-type"), "")
    leaf = leaf_object_id_index(parts.path or "")
    obj_id = (parts.path or "").split("/")[leaf] if leaf is not None else None
    # object_id is the LEAF id only. path_ids keeps every id in path order, so a
    # nested route (/accounts/17/orders/42) can be replayed with each parameter
    # intact rather than the leaf id copied into every slot.
    return {"method": method, "query": parts.query or "", "body": body,
            "content_type": ctype or "", "object_id": obj_id,
            "path_ids": path_id_values(url)}


# Request headers that never say who is calling. Every other header may carry an
# identity: capture_identity_key hashes them, and the missing-auth probe's anonymous
# replay drops them (RV-S residual 3).
PUBLIC_REQUEST_HEADERS = frozenset({
    "host", "content-type", "content-length", "accept", "accept-encoding",
    "accept-language", "user-agent", "connection", "referer", "origin",
    "cache-control", "pragma", "upgrade-insecure-requests"})


def is_public_request_header(name) -> bool:
    """True for a request header that carries no identity (Sec-* included)."""
    lowered = (name or "").lower()
    return lowered in PUBLIC_REQUEST_HEADERS or lowered.startswith('sec-')


def capture_identity_key(headers) -> str:
    """Match observed credentials without storing another copy in the graph."""
    credentials = {k.lower(): v for k, v in (headers or {}).items()
                   if not is_public_request_header(k)}
    return hashlib.sha256(json.dumps(credentials, sort_keys=True).encode()).hexdigest()


def capture_variant(exchange) -> dict:
    from harness import security
    data = exchange if isinstance(exchange, dict) else exchange.model_dump()
    variant = {"template": template_from_exchange(data), "url": data.get("url", ""),
               "identity_key": capture_identity_key(data.get("request_headers")),
               "response_status": data.get("response_status"),
               "response_headers": security.redact_headers(data.get("response_headers") or {}),
               "response_body": security.redact_secrets_in_body(data.get("response_body") or "")}
    variant["capture_id"] = hashlib.sha256(json.dumps(variant, sort_keys=True).encode()).hexdigest()
    return variant


def _variant_digest(fields: dict) -> str:
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


def stable_capture_id(variant: dict) -> str:
    """A capture's id without its credentials: capture_id's digest over the same
    fields minus `identity_key`. identity_key (and so capture_id) hashes the
    credential VALUES, which a re-login changes; this does not (r9: a resumed run
    whose roles logged in again re-ran every finished authenticated worklist node)."""
    return _variant_digest({k: v for k, v in (variant or {}).items()
                            if k not in ("capture_id", "identity_key")})


def rekey_variant(variant: dict, identity_key: str) -> dict:
    """The same capture under another identity key (the same principal after a
    re-login), with capture_id recomputed the way capture_variant() computes it."""
    moved = {k: v for k, v in variant.items() if k != "capture_id"}
    moved["identity_key"] = identity_key
    moved["capture_id"] = _variant_digest(moved)
    return moved


# Marks a variant built from an access-matrix probe rather than a full capture.
ACCESS_MATRIX_SOURCE = "access_matrix"


def identity_probe_variant(probe: dict) -> dict:
    """A capture variant for one role-crawl probe (E5b), built with
    capture_variant()'s semantics: the replayable request template, the identity
    key computed from the probe's own credential headers, the response status and
    redacted headers. The response body is NOT kept ("" plus its sha256 and
    length); the deduped full capture already holds it, and bodies are most of a
    snapshot. `source` and the digest fields make its capture_id differ from a full
    capture's, so dedup by capture_id still tells the two apart."""
    variant = capture_variant(dict(probe, response_body=""))
    variant.update(response_body_sha256=probe.get("response_body_sha256") or "",
                   response_body_len=int(probe.get("response_body_len") or 0),
                   source=ACCESS_MATRIX_SOURCE)
    variant.pop("capture_id", None)
    variant["capture_id"] = hashlib.sha256(json.dumps(variant, sort_keys=True).encode()).hexdigest()
    return variant


def identity_variants(ep, identity_key: str) -> list:
    """The variants a check can replay AS this identity: its full captures, plus
    its access-matrix probe unless a full capture already holds the same request
    (the full one also carries the response). Empty when the identity was never
    observed on this endpoint. Only observed requests count; nothing is built.
    (R11-10's credential substitution, `substituted_variant`, is separate: the
    coverage drive asks for it only when this is empty.)"""
    mine = [v for v in (getattr(ep, "capture_variants", None) or [])
            if v.get("identity_key") == identity_key]
    shapes = lambda v: json.dumps(v.get("template"), sort_keys=True)   # noqa: E731
    full = [v for v in mine if v.get("source") != ACCESS_MATRIX_SOURCE]
    held = {shapes(v) for v in full}
    return full + [v for v in mine if v.get("source") == ACCESS_MATRIX_SOURCE
                   and shapes(v) not in held]


def replayable_variants(ep, identity_key: str) -> list:
    """`identity_variants`, with captures that differ only by throwaway values and
    drew the same response replayed once (replay_dedupe.distinct_replays). Object
    ids, identities and differing responses are never merged."""
    from harness.replay_dedupe import distinct_replays
    return distinct_replays(identity_variants(ep, identity_key),
                            endpoint_variants=getattr(ep, "capture_variants", None) or [])



# R11-10 (owner decision 2026-11-19): credential substitution. A query or body
# field whose name says it carries a credential; a capture holding one is not
# replayed under another identity (it would send the source identity's secret).
_CREDENTIAL_FIELD = re.compile(
    r"(?i)(?:csrf|xsrf|token|session|sessid|jwt|bearer|password|passwd|secret|"
    r"api[_-]?key|access[_-]?key|authorization|(?<![a-z0-9])auth(?![a-z])|(?<![a-z0-9])sid(?![a-z]))"
    r"[\w.-]*[\"']?\s*[:=]")
_SECRET_MIN_LEN = 6


def _source_secrets(headers) -> list:
    """The credential values the source identity sends: each non-public header
    value, each cookie value and a bearer/basic token without its scheme."""
    found = []
    for name, value in (headers or {}).items():
        if is_public_request_header(name) or not value:
            continue
        value = str(value)
        found.append(value)
        if (name or "").lower() == "cookie":
            found += [part.split("=", 1)[1] for part in value.split(";") if "=" in part]
        elif " " in value:
            found.append(value.split(" ", 1)[1])
    return [v.strip() for v in found if len(v.strip()) >= _SECRET_MIN_LEN]


def substituted_variant(variant: dict, identity_key: str, source: str,
                        source_headers=None) -> dict | None:
    """Another identity's capture, to replay AS the identity `identity_key` names.

    Captures hold no request headers, and the replay attaches only the replaying
    identity's own credentials (worklist_investigator._seed_exchange), so the
    source identity's Authorization, cookies and session headers never travel. Its
    response is dropped too: it was the source identity's, and a verdict must not
    read it as this identity's. `substituted_from` names the source so every
    verdict built on it says so. None when the captured URL, query or body
    carries a credential (a field named like one, or one of the source's own
    credential values): replaying it would send the source's secret."""
    template = dict(variant.get("template") or {})
    text = " ".join(str(template.get(k) or "") for k in ("query", "body")) + " " + str(
        variant.get("url") or "")
    if _CREDENTIAL_FIELD.search(text) or any(
            secret in text for secret in _source_secrets(source_headers)):
        return None
    moved = {k: v for k, v in variant.items()
             if k not in ("capture_id", "response_body_sha256", "response_body_len")}
    moved.update(template=template, identity_key=identity_key, response_status=None,
                 response_headers={}, response_body="", substituted_from=source,
                 substituted_capture_id=variant.get("capture_id") or "")
    moved["capture_id"] = _variant_digest(moved)
    return moved


_RESULT_BODY_HEAD = 200


def compact_variant_bodies(entry: dict) -> dict:
    """A COPY of a worklist entry whose capture_variants carry a digest of each
    response body (sha256, length, a short head) instead of the body itself. The
    job result is read, not replayed: the full bodies stay in the engagement
    state and its snapshot, which `entry` (a live to_dict()) is never mutated by."""
    variants = []
    for variant in entry.get("capture_variants") or []:
        if not isinstance(variant, dict) or "response_body" not in variant:
            variants.append(variant)
            continue
        body = variant.get("response_body") or ""
        slim = {k: v for k, v in variant.items() if k != "response_body"}
        if variant.get("source") != ACCESS_MATRIX_SOURCE:
            # (a probe variant already holds the digest of a body it never kept)
            slim["response_body_sha256"] = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
            slim["response_body_len"] = len(body)
        slim["response_body_head"] = body[:_RESULT_BODY_HEAD]
        variants.append(slim)
    return dict(entry, capture_variants=variants) if "capture_variants" in entry else dict(entry)


def persist_surface(state):
    """Atomically retain observed variants alongside existing concurrent findings."""
    from harness import store
    def merge(prior):
        combined = EngagementState.from_dict(prior)
        combined.merge_from(state)
        return combined.to_dict()
    return store.mutate_engagement(state.host, merge)


# --- WL-02: principal-keyed access cells and the derived role view -----------
#
# The AUTHORITATIVE access record is per principal (RoleSession.principal_id()):
# one cell per (endpoint operation, principal) holding
#   {"status": int|None, "role": str, "reachable": bool,
#    "session_ref": str|None, "observed_at": float|None, "source": str}.
# Two accounts with the same role are two cells, never one column.
#
# The role-keyed `access`/`by_role` and `reachable_roles` fields are a DERIVED,
# backward-compatible view for existing readers (fused_score, coverage, the
# /crawl-roles JSON, the Burp tools panel). Derivation rule, per role R with
# at least one principal cell:
#   - access[R] is the status when every principal of R observed the same one,
#     otherwise the SORTED LIST of the distinct statuses (None last), e.g.
#     alice 200 + bob 403 -> [200, 403]. A single status is never claimed for a
#     role whose principals disagree.
#   - R is in reachable_roles iff at least one principal of R reached the
#     operation (substantive 2xx); reachable_roles has no duplicates.
# So a role cell can never read "403" while the same role is listed reachable.
# A role with NO principal cell (a legacy role-only snapshot, a pseudo-role such
# as burp_sitemap's "imported:burp") keeps whatever role-view entry it had.

PRINCIPAL_CELL_SOURCE_ROLE_VIEW = "role_view"   # adopted from a role-only record


def principal_cell(*, role: str, status, reachable: bool, session_ref: str | None = None,
                   observed_at: float | None = None, source: str = "") -> dict:
    """One principal's observation of one endpoint operation (WL-02)."""
    return {"status": status, "role": role or "", "reachable": bool(reachable),
            "session_ref": session_ref, "observed_at": observed_at, "source": source or ""}


def merge_principal_cell(cells: dict, principal_id: str, cell: dict) -> bool:
    """Merge one observation into `cells` (principal_id -> cell) in place.

    A different principal's cell is never touched (merge, not replace). For the
    SAME principal the incoming observation replaces the stored one unless both
    carry an `observed_at` and the incoming one is strictly older -- a stale
    import cannot overwrite a newer observation, and an observation with an
    unknown time is ordered by arrival. Returns whether the cell was applied."""
    if not principal_id:
        return False
    current = cells.get(principal_id)
    if current is not None:
        old_t, new_t = current.get("observed_at"), cell.get("observed_at")
        if old_t is not None and new_t is not None and new_t < old_t:
            return False
    cells[principal_id] = dict(cell)
    return True


def role_status_view(statuses: list):
    """The role-view status for one role: the status itself when its principals
    agree, else the sorted list of the distinct statuses (None last)."""
    distinct: list = []
    for s in statuses:
        if s not in distinct:
            distinct.append(s)
    if len(distinct) == 1:
        return distinct[0]
    return sorted(distinct, key=lambda s: (s is None, s if isinstance(s, int) else 0))


def role_view_from_cells(cells: dict, prior_access: dict | None = None,
                         prior_reachable: list | None = None) -> tuple[dict, list]:
    """Derive (role -> status view, reachable roles) from principal cells.

    Roles with at least one cell are derived from the cells only (see the rule
    above); roles without one keep their prior role-view entry, so a legacy or
    pseudo-role record is not erased. Order is stable: prior roles first, then
    newly seen roles in cell order."""
    prior_access = dict(prior_access or {})
    prior_reachable = list(prior_reachable or [])
    grouped: dict[str, list[dict]] = {}
    for pid, cell in (cells or {}).items():
        grouped.setdefault(cell.get("role") or pid, []).append(cell)
    order = list(prior_access) + [r for r in grouped if r not in prior_access]
    access: dict = {}
    for role in order:
        if role in grouped:
            access[role] = role_status_view([c.get("status") for c in grouped[role]])
        else:
            access[role] = prior_access[role]
    reachable: list = []
    for role in prior_reachable + list(grouped):
        if role in reachable:
            continue
        if role in grouped:
            if any(c.get("reachable") for c in grouped[role]):
                reachable.append(role)
        elif role in prior_reachable:
            reachable.append(role)
    return access, reachable


def principal_reached(cells: dict | None, reachable_roles, principal_id: str, role: str) -> bool:
    """Whether ONE principal reached an operation, for readers that pick or
    skip an identity (coverage, the worklist probe, the JWT leg). The
    principal's own cell decides when it has one: a principal denied with 403
    never counts as reaching because another principal of its role -- or one
    NAMED like its role -- did. A principal with no cell (a legacy role-only
    record, or one this matrix never probed) falls back to the role view."""
    cell = (cells or {}).get(principal_id)
    if isinstance(cell, dict):
        return bool(cell.get("reachable"))
    return (role or principal_id) in (reachable_roles or [])


def _status_values(v) -> list:
    return list(v) if isinstance(v, (list, tuple)) else [v]


@dataclass
class SurfaceEndpoint:
    method: str
    path: str                         # normalized key path
    path_tier: str | None = None      # PathScorer tier (from Burp)
    llm_priority: str | None = None   # surface_prioritizer ai_priority
    llm_score: float | None = None    # surface_prioritizer ai_score 0..1
    # Role view (derived from access_by_principal when that has cells -- see
    # role_view_from_cells): role -> status, or the sorted distinct statuses
    # when principals sharing the role disagree.
    access: dict = field(default_factory=dict)
    reachable_roles: list = field(default_factory=list)  # roles with a principal that got substantive 2xx
    object_scoped: bool = False
    findings: list = field(default_factory=list)         # [{class, severity, confidence, confirmed}]
    status: str = "discovered"        # discovered | analyzed | validated
    # Captured request TEMPLATE (R05): the real query/body/content-type/object-id
    # observed for this endpoint, so the graph + coverage replay its actual shape
    # instead of fabricating an empty body, a stripped query, and id=1. None until
    # a capture is recorded (record_template); replay falls back to fabrication.
    template: dict | None = None
    # P2-1: business-impact contribution from the Application Semantic Model,
    # set by EngagementState.apply_semantic_model (default-off business-context
    # pass). None until an ASM is applied -- and while None, fused_score() adds
    # NOTHING for it, so a run without the ASM ranks byte-for-byte as before (the
    # negative control). Never a confirmation; only re-ranking.
    business_score: float | None = None
    business_reasons: list = field(default_factory=list)
    # WL-02: the authoritative per-principal access record (principal_id ->
    # principal_cell) and the principals that reached this operation. The role
    # view above is derived from these.
    access_by_principal: dict = field(default_factory=dict)
    reachable_principals: list = field(default_factory=list)
    capture_variants: list = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"

    def record_principal_observation(self, principal_id: str, *, role: str, status,
                                     reachable: bool, session_ref: str | None = None,
                                     observed_at: float | None = None,
                                     source: str = "") -> bool:
        """Merge one principal's observation of this operation (WL-02) and
        re-derive the role view. Other principals' cells are kept; see
        merge_principal_cell for the same-principal time rule."""
        self._adopt_role_only_entries()
        applied = merge_principal_cell(self.access_by_principal, principal_id, principal_cell(
            role=role, status=status, reachable=reachable, session_ref=session_ref,
            observed_at=observed_at, source=source))
        self._refresh_role_view()
        return applied

    def _adopt_role_only_entries(self) -> None:
        """Before the first principal cell lands for a role, keep that role's
        role-only status (a legacy snapshot or a role-only ingest) as a cell keyed
        by the role label, so merging principal data never silently erases it.
        A role listed only in reachable_roles with no status (a pseudo-role such
        as "imported:burp") is left in the role view untouched."""
        roles_with_cells = {c.get("role") for c in self.access_by_principal.values()}
        for role, status in list(self.access.items()):
            if role in roles_with_cells or role in self.access_by_principal:
                continue
            values = _status_values(status)
            for value in values:
                # a role-only list value has no per-principal split to recover;
                # keep one cell per distinct value under the role label.
                pid = role if len(values) == 1 else f"{role}#{value}"
                reached = role in self.reachable_roles and (
                    len(values) == 1 or (isinstance(value, int) and 200 <= value < 300))
                self.access_by_principal[pid] = principal_cell(
                    role=role, status=value, reachable=reached,
                    source=PRINCIPAL_CELL_SOURCE_ROLE_VIEW)

    def _refresh_role_view(self) -> None:
        self.access, self.reachable_roles = role_view_from_cells(
            self.access_by_principal, self.access, self.reachable_roles)
        self.reachable_principals = [pid for pid, c in self.access_by_principal.items()
                                     if c.get("reachable")]

    def merge_access_record(self, by_principal=None, by_role=None, reachable_roles=None) -> None:
        """Merge one matrix record (an EndpointAccess.to_dict(), another state's
        endpoint, or a legacy role-only record) into this endpoint (WL-02).

        Principal cells merge per principal. Roles of the record that no cell
        covers (role-only data) are kept as cells keyed by the role label; a role
        listed reachable with no status at all (a pseudo-role label) is unioned
        into reachable_roles as before. Nothing already recorded is dropped."""
        cells = by_principal if isinstance(by_principal, dict) else {}
        covered = set()
        for pid, cell in cells.items():
            if not isinstance(cell, dict):
                continue
            role = str(cell.get("role") or pid)
            covered.update((str(pid), role))
            self.record_principal_observation(
                str(pid), role=role, status=cell.get("status"),
                reachable=bool(cell.get("reachable")), session_ref=cell.get("session_ref"),
                observed_at=cell.get("observed_at"), source=cell.get("source") or "")
        by_role = by_role if isinstance(by_role, dict) else {}
        reach = [str(r) for r in (reachable_roles or [])]
        for role, value in by_role.items():
            if role in covered:
                continue
            values = _status_values(value)
            for v in values:
                pid = role if len(values) == 1 else f"{role}#{v}"
                reached = role in reach and (len(values) == 1 or (isinstance(v, int) and 200 <= v < 300))
                self.record_principal_observation(pid, role=role, status=v, reachable=reached,
                                                  source=PRINCIPAL_CELL_SOURCE_ROLE_VIEW)
        for role in reach:
            if role not in covered and role not in by_role and role not in self.reachable_roles:
                self.reachable_roles.append(role)

    def is_malformed_or_encoded(self) -> bool:
        """A discovery artifact (residual percent-encoding), not a distinct
        real route to test -- Step 2 of the 2026-09-17 coverage-recovery plan."""
        return _looks_malformed_or_encoded(self.path)

    def is_repeat_5xx_artifact(self) -> bool:
        """Every role that was probed got a server error (or no substantive
        response at all) and none reached it -- a dead/broken discovery
        artifact, not a real endpoint worth a bounded agent investigation."""
        if not self.access or self.reachable_roles:
            return False
        # a role-view value is a status, or the list of distinct statuses its
        # principals observed (WL-02); every one must be an error for "dead".
        return all(v is None or (isinstance(v, int) and v >= 500)
                   for value in self.access.values() for v in _status_values(value))

    def is_input_bearing(self) -> bool:
        """A concrete, replayable shape exists to probe with -- a captured
        body/query TEMPLATE, or a live object id to enumerate -- rather than a
        bare path the graph would have to fabricate a probe for."""
        tmpl = self.template or {}
        return bool(tmpl.get("body") or tmpl.get("query") or self.object_scoped)

    def captured_parameters(self) -> list[str]:
        """`location:name` of each query, form or JSON parameter a capture of this
        endpoint carried, blank values included (coverage_model.captured_parameter_names)."""
        from harness.coverage_model import captured_parameter_names
        return captured_parameter_names({"template": self.template,
                                         "capture_variants": self.capture_variants})

    def is_parameterless_static(self) -> bool:
        """A GET/HEAD of a presentation asset (stylesheet, script, image, font) with
        no captured parameter, no object id and no confirmed finding: nothing to
        inject into, so it should not hold a worklist slot ahead of a route that
        takes input. Decided by method, extension and captured shape only."""
        if self.method not in ("GET", "HEAD") or self.object_scoped:
            return False
        if not _STATIC_ASSET.search(self.path or ""):
            return False
        if any(f.get("confirmed") for f in self.findings or []):
            return False
        return not self.captured_parameters()

    def best_finding(self) -> dict | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: (
            1 if f.get("confirmed") else 0, _SEV_W.get((f.get("severity") or "info").lower(), 0.1),
            f.get("confidence", 0.0)))

    def add_finding(self, f: dict) -> None:
        """Attach a finding, de-duped by vulnerability_class, MONOTONICALLY (R07).

        A CONFIRMED finding is proof. It is never overwritten or downgraded by a
        later UNCONFIRMED hypothesis, whatever the hypothesis's model confidence
        (the reproduced bug: confirmed@0.9 replaced by unconfirmed@0.99). A
        hypothesis is superseded only by a stronger hypothesis or by a
        confirmation. Proof/context fields (evidence, summary, url, validator,
        identity, basis) are PRESERVED rather than dropped to a 4-key slim, and
        every superseded entry is retained under `_superseded` so the history and
        the proof that backed a finding are never silently lost."""
        # Step 4 (2026-09-17 coverage-recovery plan): reject an active-class
        # confirmation with no leg proof behind it -- the honesty backstop, not
        # the primary path (see confirmation_gate.active_confirmation_is_unproven's
        # docstring for exactly what this does and does not police).
        from harness import confirmation_gate
        confirmed = bool(f.get("confirmed", False))
        if confirmed and confirmation_gate.active_confirmation_is_unproven(f):
            confirmed = False
        slim = {
            "vulnerability_class": f.get("vulnerability_class", ""),
            "severity": f.get("severity", "info"),
            "confidence": f.get("confidence", 0.0),
            "confirmed": confirmed,
        }
        # Carry proof/context when present -- never fabricate empty keys.
        # (T04: proof_id/case_id link a finding to its case-bound structured proof so
        # the link survives ingestion into state and the report projection.)
        for k in ("evidence", "summary", "url", "confirmation_method",
                  "validator", "identity", "basis", "proof_id", "case_id",
                  "confirmed_by_leg", "header_fingerprint",
                  # R11-10: a verdict on another identity's capture says so.
                  "replayed_from_identity", "credential_substitution"):
            if f.get(k):
                slim[k] = f[k]

        def _sev(x) -> float:
            return _SEV_W.get((x or "info").lower(), 0.1)

        for existing in self.findings:
            if existing["vulnerability_class"] != slim["vulnerability_class"]:
                continue
            ex_conf = bool(existing.get("confirmed"))
            new_conf = slim["confirmed"]
            # A proof is never downgraded by an unconfirmed hypothesis (R07).
            if ex_conf and not new_conf:
                return
            stronger = (
                (new_conf and not ex_conf)                       # confirmation beats hypothesis
                or (new_conf == ex_conf and (                    # same tier: stronger sev/conf wins
                    _sev(slim["severity"]) > _sev(existing.get("severity"))
                    or slim["confidence"] >= existing.get("confidence", 0.0)))
            )
            if stronger:
                history = existing.get("_superseded", [])
                prior = {k: v for k, v in existing.items() if k != "_superseded"}
                existing.clear()
                existing.update(slim)
                existing["_superseded"] = history + [prior]
            return
        self.findings.append(slim)

    def fused_score(self) -> tuple[float, list[str]]:
        """Collapse every signal into one 'worth testing next' value with the
        reasons that drove it. Higher = attack value still on the table."""
        score = 0.0
        reasons: list[str] = []

        bf = self.best_finding()
        if bf:
            sev = _SEV_W.get((bf.get("severity") or "info").lower(), 0.1)
            if bf.get("confirmed"):
                score += 1.0 * sev
                reasons.append(f"confirmed {bf.get('vulnerability_class', 'finding')} (sev {bf.get('severity')})")
            else:
                score += 0.6 * sev * float(bf.get("confidence", 0.0) or 0.0)
                reasons.append(f"unconfirmed {bf.get('vulnerability_class', 'finding')} @ {bf.get('confidence', 0):.2f}")

        if self.llm_score is not None:
            score += 0.4 * float(self.llm_score)
            reasons.append(f"LLM rating {self.llm_priority or ''} {self.llm_score:.2f}".strip())

        if self.path_tier:
            score += 0.3 * _TIER_W.get(self.path_tier.lower(), 0.1)
            reasons.append(f"path tier {self.path_tier}")

        # Access-matrix anomalies -- the highest-signal cross-source insight.
        low_trust_reaches = any(r.lower() in ("anonymous", "user") for r in self.reachable_roles)
        if low_trust_reaches and _looks_privileged(self.path):
            score += 0.7
            reasons.append("low-trust role reaches a privileged-looking path (authz gap)")
        if self.object_scoped and any(r.lower() not in ("anonymous",) for r in self.reachable_roles):
            score += 0.3
            reasons.append("object-scoped endpoint reachable by an identity (IDOR candidate)")
        if _looks_privileged(self.path) and not self.findings and not self.reachable_roles:
            score += 0.15
            reasons.append("privileged-looking path, not yet tested")

        # Step 2 (2026-09-17 coverage-recovery plan): a concrete, replayable
        # shape (a captured body/query, or a live object id) means a real probe
        # can be built, not a fabricated one -- rank it above a bare path with
        # the same other signals.
        if self.is_input_bearing():
            score += 0.2
            reasons.append("input-bearing route (body/query/object-id) -- concrete probe available")
        # r7: a search route whose captures carried a (blank) query parameter tied
        # with parameterless routes and was skipped for time. A named parameter a
        # capture carried is a concrete injection point: rank it ahead.
        params = self.captured_parameters()
        if params:
            score += 0.3
            reasons.append(f"captured parameter(s) {', '.join(params[:3])} -- injection point")

        # P2-1: business impact from the Application Semantic Model (a
        # value-bearing checkout/payment/role endpoint outranks a generic static
        # page). Additive and STRICTLY OPT-IN: None (no ASM applied) adds nothing,
        # so the ranking is unchanged without the business-context pass. Placed
        # with the other additive signals -- BEFORE the validated/malformed/dead
        # multipliers below -- so a proven, dead, or malformed endpoint is still
        # demoted regardless of its business score (business context never
        # resurrects a dead route or a confirmation).
        if self.business_score:
            score += float(self.business_score)
            reasons.extend(self.business_reasons or ["business impact (ASM)"])

        # Already validated -> mostly done; keep a little so it stays visible.
        if self.status == "validated":
            score *= 0.3
            reasons.append("already validated (deprioritized)")

        # A discovery artifact competing on borrowed signal (a privileged
        # keyword substring inside an encoded probe, a path_tier/LLM score that
        # doesn't know the route is dead) must not out-rank a real endpoint --
        # multiplicative, so it demotes regardless of which additive signal fired.
        if self.is_malformed_or_encoded():
            score *= 0.05
            reasons.append("malformed/encoded discovery artifact (deprioritized)")
        if self.is_repeat_5xx_artifact():
            score *= 0.05
            reasons.append("every probed role got a server error here -- dead endpoint (deprioritized)")
        if not params and self.is_parameterless_static():
            score *= 0.2
            reasons.append("parameterless static resource (deprioritized)")

        return round(score, 4), reasons

    def to_dict(self) -> dict:
        s, reasons = self.fused_score()
        return {
            "method": self.method, "path": self.path, "status": self.status,
            "path_tier": self.path_tier, "llm_priority": self.llm_priority, "llm_score": self.llm_score,
            "access": self.access, "reachable_roles": self.reachable_roles,
            "object_scoped": self.object_scoped, "findings": self.findings,
            "template": self.template,
            "capture_variants": self.capture_variants,
            "score": s, "reasons": reasons,
            # Step 2/3 (2026-09-17 coverage-recovery plan): surfaced so a
            # dict-based consumer (investigate_worklist) can preserve a bounded
            # per-run budget (max_precondition_legs) for real, live endpoints
            # instead of spending it on a discovery artifact that already
            # proved dead or malformed.
            "dead_endpoint": self.is_repeat_5xx_artifact(),
            "malformed_or_encoded": self.is_malformed_or_encoded(),
            # P2-1: surfaced only when an ASM was applied (None otherwise), so a
            # dict consumer / the report can see WHY an endpoint was re-ranked.
            "business_score": self.business_score,
            "business_reasons": self.business_reasons,
            # WL-02: the authoritative per-principal access record; `access` and
            # `reachable_roles` above are the role view derived from it.
            "access_by_principal": self.access_by_principal,
            "reachable_principals": self.reachable_principals,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "SurfaceEndpoint":
        return cls(
            method=d.get("method", "GET"), path=d.get("path", "/"),
            path_tier=d.get("path_tier"), llm_priority=d.get("llm_priority"), llm_score=d.get("llm_score"),
            access=d.get("access", {}) or {}, reachable_roles=d.get("reachable_roles", []) or [],
            object_scoped=bool(d.get("object_scoped", False)), findings=d.get("findings", []) or [],
            status=d.get("status", "discovered"), template=d.get("template"),
            capture_variants=list(d.get("capture_variants") or []),
            business_score=d.get("business_score"),
            business_reasons=d.get("business_reasons", []) or [],
            access_by_principal={str(k): dict(v) for k, v in
                                 (d.get("access_by_principal") or {}).items() if isinstance(v, dict)},
            reachable_principals=list(d.get("reachable_principals", []) or []),
        )


# --- capability detection (slice 2: the closed loop) ------------------------
# Access-control finding classes that, once real, mean a new part of the surface
# just became reachable and is worth re-testing (possibly as a new identity).
_REACHABLE_CLASSES = {"idor", "auth", "missing_authentication", "broken_access_control",
                      "access_control", "session_fixation"}

# A JWT anywhere in a response is a directly-usable bearer credential.
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b")
# Session-ish cookie names worth replaying as an identity.
_SESSION_COOKIE = re.compile(
    r"\b(session|sess|sid|sessionid|jsessionid|phpsessid|connect\.sid|auth|token|jwt)=([^;,\s]+)",
    re.IGNORECASE)
# Token fields in a JSON body.
_JSON_TOKEN = re.compile(
    r"""["'](?:access_?token|auth_?token|id_?token|jwt|token)["']\s*:\s*["']([^"']{12,})["']""",
    re.IGNORECASE)


def _extract_credential(resp_headers: dict | None, resp_body: str | None) -> dict | None:
    """A directly-replayable credential the harness just observed in a response,
    as {"kind","headers"} -- an Authorization bearer or a Cookie header a
    re-crawl can send as a new identity. None when nothing usable is present.

    This is the ONE place the harness holds a learned credential; it is passed to
    an in-process re-crawl and never persisted (see EngagementState -- the queue
    stores the fact 'a credential was learned here', never the value)."""
    body = resp_body or ""
    headers = resp_headers or {}
    set_cookie = " ; ".join(v for k, v in headers.items() if k.lower() == "set-cookie")
    # 1. JWT (in a Set-Cookie, an Authorization echo, or the body) -> bearer.
    for source in (set_cookie, body):
        m = _JWT_RE.search(source or "")
        if m:
            return {"kind": "bearer", "headers": {"Authorization": f"Bearer {m.group(0)}"}}
    # 2. JSON token field -> bearer.
    m = _JSON_TOKEN.search(body)
    if m:
        return {"kind": "bearer", "headers": {"Authorization": f"Bearer {m.group(1)}"}}
    # 3. Session cookie -> Cookie header.
    m = _SESSION_COOKIE.search(set_cookie)
    if m:
        return {"kind": "cookie", "headers": {"Cookie": f"{m.group(1)}={m.group(2)}"}}
    return None


# Business-logic hand-off (AppSecSanta 2026: ~70% of critical web vulns are
# business logic, and no autonomous agent detects them reliably -- it requires
# understanding what the app is SUPPOSED to do. So instead of letting an agent
# fake-confirm these, we flag the surface for a human and stop there.
_BUSINESS_LOGIC_CLASSES = {"business_logic", "business_logic_enhanced", "workflow",
                          "race_condition"}
_BUSINESS_LOGIC_PATH = re.compile(
    r"/(checkout|cart|basket|order|orders|payment|pay|purchase|transfer|coupon|discount|promo|"
    r"voucher|balance|refund|reward|loyalty|subscription|plan|quantity|qty|price|amount|wallet|"
    r"credit|invoice|withdraw|deposit)(s)?(/|$)",
    re.IGNORECASE)


def business_logic_review(finding_class: str, url: str) -> dict | None:
    """Whether an endpoint warrants human business-logic review -- either the
    finding's class is a business-logic one, or the path shape is (checkout,
    transfer, coupon, ...). Returns a review-task spec (blocked on human
    judgment) or None. This is deliberately a HAND-OFF, not a confirmation: the
    harness flags it and lets the tester reason about intent."""
    canon = _canon(finding_class or "") or (finding_class or "").lower()
    path = normalize_path(url)
    is_bl_class = canon in _BUSINESS_LOGIC_CLASSES
    is_bl_path = bool(_BUSINESS_LOGIC_PATH.search(path))
    if not (is_bl_class or is_bl_path):
        return None
    why = ("finding class is business-logic" if is_bl_class
           else "endpoint shape suggests a business-logic flow (value/quantity/workflow)")
    return {"target": path, "reason": f"needs human business-logic review -- {why}. "
                                      f"Automated agents don't reliably detect intent-level flaws "
                                      f"(price/quantity tampering, workflow bypass, race conditions).",
            "needs": "human judgment (business logic)"}


def needs_human_review(finding_class: str, url: str) -> dict | None:
    """Whether a finding's class has NO automated confirmation leg at all, so the
    only honest disposition is a HUMAN verification hand-off -- never a fabricated
    confirmation. This is the general guard the operator asked for on the classes
    with no leg (V2/V37 and any other no-leg class): the harness must flag them for
    a tester, not let an agent's guess masquerade as confirmed and not silently
    drop them. Business-logic classes are handled by their own richer hand-off
    (business_logic_review), so this defers to that and covers everything else.

    Returns a review-task spec (blocked on human judgment) or None. Deterministic;
    keyed off the leg-tier table (confirmation_gate), not free text."""
    # business logic has its own, more specific hand-off -- don't double-flag.
    if business_logic_review(finding_class, url) is not None:
        return None
    try:
        from harness.confirmation_gate import leg_tier
        tier = leg_tier(finding_class)
    except Exception:  # boundary: fails closed: unknown tier = no leg  # pragma: no cover
        tier = "none"
    if tier != "none":
        return None  # a leg exists (live or provisional) -> confirmation path owns it
    path = normalize_path(url)
    return {"target": path,
            "reason": (f"finding class {finding_class!r} has no automated confirmation leg in this "
                       f"harness -- it is reported UNCONFIRMED and flagged for human verification. "
                       f"The harness never fabricates confirmation for a class it cannot actually test."),
            "needs": "human verification (no automated leg for this class)"}


def detect_capabilities(finding: dict, resp_headers: dict | None, resp_body: str | None,
                        url: str) -> list[dict]:
    """What new access, if any, a finding grants -- the trigger for the closed
    loop. Two kinds:

      - "credential": a directly-replayable token/cookie was observed. Carries
        `headers` (ephemeral -- used by an in-process re-crawl, never persisted).
      - "reachable_area": an access-control finding means this area is reachable
        (perhaps as a role we should re-crawl as); persisted as a queued action.

    Deterministic; keyed off the finding's class + the raw response, no LLM."""
    caps: list[dict] = []
    canon = _canon(finding.get("vulnerability_class", "")) or (finding.get("vulnerability_class", "") or "").lower()
    confirmed = bool(finding.get("confirmed"))
    conf = float(finding.get("confidence", 0.0) or 0.0)

    # A credential is only interesting from an auth-relevant or confirmed finding
    # (a token echoed in some unrelated benign response isn't a capability gain).
    if canon in ("auth", "jwt", "session_fixation", "missing_authentication") or confirmed or conf >= 0.7:
        cred = _extract_credential(resp_headers, resp_body)
        if cred:
            caps.append({"type": "credential", "kind": cred["kind"], "headers": cred["headers"],
                         "source_url": url,
                         "reason": f"a replayable {cred['kind']} credential was observed in the response"})

    if canon in _REACHABLE_CLASSES and (confirmed or conf >= 0.5):
        caps.append({"type": "reachable_area", "area": normalize_path(url), "source_url": url,
                     "finding_class": finding.get("vulnerability_class", ""),
                     "reason": f"{finding.get('vulnerability_class', 'access-control')} makes this area "
                               f"reachable -- re-crawl/re-test it, possibly as a new identity"})
    return caps


def add_chain_hypothesis_task(graph, hyp, *, needs="operator review (proposed chain -- not confirmed)",
                              depends_on=None, extra_meta=None):
    """The BLOCKED `chain-hypothesis` proposal task for one ChainingHypothesis. By
    default it waits on the operator; the experiment cycle (experiment.py) instead
    gates it on an experiment task. Either way it is a PROPOSAL: never auto-run,
    never marked confirmed, and it selects no URL for a validator."""
    meta = {"auto_runnable": False,
            "rank": getattr(hyp, "rank", 0.0),
            "classes": list(getattr(hyp, "classes", []) or []),
            "proposed_only": True}
    meta.update(extra_meta or {})
    return graph.add(
        "chain-hypothesis", getattr(hyp, "id", "") or "hypothesis",
        reason=(getattr(hyp, "rationale", "") or
                f"{getattr(hyp, 'source', '?')} -> {getattr(hyp, 'target', '?')}"),
        needs=needs, depends_on=depends_on,
        source=",".join(getattr(hyp, "endpoints", []) or [])[:200], meta=meta)


@dataclass
class EngagementState:
    host: str
    endpoints: dict = field(default_factory=dict)   # key "METHOD path" -> SurfaceEndpoint
    identities: list = field(default_factory=list)  # [{name, role, source, obtained_from}]
    # The work model: a dependency graph of escalation tasks (task_graph.py),
    # replacing the old flat queue. Never holds a credential value -- only the
    # fact one was learned and where.
    graph: "object" = None
    # RV-S: operator-declared protected path patterns for this engagement's target
    # (protected_routes.py has the syntax). Only an operator sets it; nothing
    # derived from target content or a model writes here. The missing-auth leg
    # confirms only a route listed here or in config authz.protected_paths.
    protected_paths: list = field(default_factory=list)
    owners: list = field(default_factory=list)
    # Ticket G: values the experiment cycle observed (name -> value, e.g. the id of
    # an object it created) and the ASM its tasks were derived from. Working state
    # only: deliberately NOT part of to_dict(), so observed values are never
    # persisted or logged with the surface.
    observed_values: dict = field(default_factory=dict)
    semantic_model: "object" = None
    # client_routes.ClientRouteMap: the app's client-side routes and the parameter
    # NAMES they read (never values). Persisted; coverage gives each route input
    # its own cells (coverage_tracker.endpoint_view).
    client_routes: "object" = None

    def __post_init__(self):
        from harness import task_graph
        if self.graph is None:
            self.graph = task_graph.TaskGraph()

    # --- ingest: every source writes into the SAME model ---

    def _ep(self, method: str, path: str) -> SurfaceEndpoint:
        key = f"{method.upper()} {path}"
        ep = self.endpoints.get(key)
        if ep is None:
            ep = SurfaceEndpoint(method=method.upper(), path=path)
            self.endpoints[key] = ep
        return ep

    def ingest_endpoints(self, paths, method: str = "GET") -> int:
        """From a plain /crawl: add discovered paths as GET endpoints."""
        n = 0
        for p in paths or []:
            self._ep(method, normalize_path(p))
            n += 1
        return n

    def merge_from(self, other: "EngagementState") -> int:
        """Fold another engagement's discoveries into this one (R19).

        The closed-loop re-crawl builds a SEPARATE state (`st2`) as a newly-leaked
        identity; without merging, the surface and findings reachable only as that
        identity never reach the primary state's summary/worklist/report. This
        merges the other state's endpoints (adding new ones, unioning findings via
        the monotonic add_finding, unioning reachable roles, adopting a template
        where we lack one) and its identities. Returns the count of NEW endpoints
        added."""
        added = 0
        for key, ep in (other.endpoints or {}).items():
            mine = self.endpoints.get(key)
            if mine is None:
                self.endpoints[key] = ep
                added += 1
                continue
            for f in ep.findings or []:
                mine.add_finding(f)
            # WL-02: merge per principal (and any role-only entries), never
            # replacing another principal's observation.
            mine.merge_access_record(ep.access_by_principal, ep.access, ep.reachable_roles)
            if ep.template and not mine.template:
                mine.template = ep.template
            known = {v.get("capture_id") for v in mine.capture_variants}
            mine.capture_variants.extend(v for v in ep.capture_variants if v.get("capture_id") not in known)
            # a proven endpoint status propagates upward, never downward
            if ep.status == "validated":
                mine.status = "validated"
        for ident in getattr(other, "identities", []) or []:
            if not any(i.get("name") == ident.get("name") for i in self.identities):
                self.identities.append(ident)
        owners = getattr(other, "owners", None)
        if isinstance(owners, list) and isinstance(self.owners, list):
            self.owners.extend(entry for entry in owners if entry not in self.owners)
        theirs = getattr(other, "protected_paths", None)
        if isinstance(theirs, list) and isinstance(self.protected_paths, list):
            self.protected_paths.extend(p for p in theirs if p not in self.protected_paths)
        routes = getattr(other, "client_routes", None)
        if routes is not None:
            if self.client_routes is None:
                from harness.client_routes import ClientRouteMap
                self.client_routes = ClientRouteMap()
            self.client_routes.merge(routes)
        return added

    def ingest_role_crawl(self, result: dict) -> int:
        """From /crawl-roles: the access matrix + object-scoping per endpoint,
        plus the derived IDOR findings.

        WL-02: the matrix is MERGED per principal (`by_principal` cells), not
        replaced: a later crawl that saw only bob never erases alice's cell, and a
        newer observation of the same principal/operation updates it (see
        merge_principal_cell). A role-only record (no `by_principal`, e.g. an
        older client or snapshot) is kept as cells keyed by the role label. The
        role view (`access`, `reachable_roles`) is re-derived from the cells."""
        n = 0
        for e in result.get("endpoints", []) or []:
            ep = self._ep(e.get("method", "GET"), normalize_path(e.get("path", "/")))
            ep.merge_access_record(e.get("by_principal"), e.get("by_role"),
                                   e.get("reachable_roles"))
            ep.object_scoped = ep.object_scoped or bool(e.get("object_scoped", False))
            n += 1
        for f in result.get("idor_findings", []) or []:
            # idor_findings carry a validation_hint "cross_identity_compare:<path>"
            for hint in f.get("validation_hints", []) or []:
                if hint.startswith("cross_identity_compare:"):
                    path = normalize_path(hint.split(":", 1)[1])
                    self._ep("GET", path).add_finding(f)
        return n

    def ingest_prioritization(self, items) -> int:
        """From /prioritize (surface_prioritizer LLM ratings)."""
        n = 0
        for it in items or []:
            method = it.get("method", "GET")
            path = normalize_path(it.get("url", "/"))
            ep = self._ep(method, path)
            ep.llm_priority = it.get("ai_priority")
            try:
                ep.llm_score = float(it.get("ai_score")) if it.get("ai_score") is not None else None
            except (TypeError, ValueError):
                ep.llm_score = None
            n += 1
        return n

    def record_template(self, url: str, method: str, exchange) -> None:
        """Attach the captured request TEMPLATE to the endpoint so the graph and
        coverage replay its real shape instead of fabricating (R05). When several
        captures map to one endpoint, keep the most informative (a body/query/
        object-id beats an empty one)."""
        ep = self._ep(method, normalize_path(url))
        tmpl = template_from_exchange(exchange)
        variant = capture_variant(exchange)
        if not any(v.get("capture_id") == variant["capture_id"] for v in ep.capture_variants):
            ep.capture_variants.append(variant)

        def _richness(t: dict | None) -> tuple:
            if not t:
                return (-1, 0)
            # R11-9: at equal richness a captured body beats one built from a read,
            # which beats the crawler's guess, so a real body always takes over.
            return ((1 if t.get("body") else 0) + (1 if t.get("query") else 0)
                    + (1 if t.get("object_id") else 0), _body_quality(t))

        if _richness(tmpl) > _richness(ep.template):
            ep.template = tmpl
        self._read_built_writes(normalize_path(url))

    def _read_built_writes(self, path: str) -> None:
        """R11-9: give each PUT/PATCH of one object at `path` whose only body is the
        crawler's guess a template body built from the object's observed
        GET: its settable fields only (`read_body.body_from_read`), marked
        `body_source="read"` (not captured). A captured body is never replaced."""
        from harness.validators.read_body import body_from_read
        read_ep = self.endpoints.get(f"GET {path}")
        if read_ep is None:
            return
        for method in ("PUT", "PATCH"):
            ep = self.endpoints.get(f"{method} {path}")
            # Only a write that was sent with the guess: a captured body is kept,
            # one already built is kept, and an unsent route gets none here.
            if ep is None or _body_quality(ep.template) != 1:
                continue
            write = ep.template
            ids = list(write.get("path_ids") or [])
            if not write.get("object_id"):
                continue   # a write of no one object: nothing to read
            built = None
            for variant in read_ep.capture_variants:
                status = variant.get("response_status")
                read = variant.get("template") or {}
                if not (isinstance(status, int) and 200 <= status < 300) or not read.get("object_id"):
                    continue
                try:
                    doc = json.loads(variant.get("response_body") or "")
                except (TypeError, ValueError):
                    continue
                fields, _ = body_from_read(doc)
                if not fields:
                    continue
                same = list(read.get("path_ids") or []) == ids
                if built is None or same:
                    built = (fields, read)
                if same:
                    break   # the object the write named: its own fields
            if built is None:
                continue
            fields, read = built
            base = {k: v for k, v in write.items() if k not in ("body", "content_type")}
            ep.template = dict(base, method=method, query=write.get("query", "") or "",
                               body=json.dumps(fields), content_type="application/json",
                               object_id=read.get("object_id"),
                               path_ids=list(read.get("path_ids") or []),
                               body_source=READ_BUILT_BODY, read_from=f"GET {path}")

    def record_identity_probe(self, url: str, method: str, probe: dict) -> None:
        """Attach one role-crawl probe (E5b) to its endpoint as a replayable
        variant AS the identity that sent it, whatever the response was. This
        only adds a variant: the endpoint's template, status and ranking are
        left to record_template, so what is applicable and prioritised is
        unchanged. An identity that was never probed gets nothing."""
        ep = self._ep(method, normalize_path(url))
        variant = identity_probe_variant(dict(probe, url=url, method=method))
        if not any(v.get("capture_id") == variant["capture_id"] for v in ep.capture_variants):
            ep.capture_variants.append(variant)

    def ingest_findings(self, url: str, method: str, findings) -> int:
        """From /analyze (agents + validators): attach findings to the endpoint,
        promoting its status."""
        ep = self._ep(method, normalize_path(url))
        n = 0
        for f in findings or []:
            ep.add_finding(f if isinstance(f, dict) else _finding_to_dict(f))
            n += 1
        if any(fd.get("confirmed") for fd in ep.findings):
            ep.status = "validated"
        elif ep.findings:
            ep.status = "analyzed"
        return n

    def ingest_identity(self, name: str, role: str, source: str = "seed", obtained_from: str = "") -> None:
        if any(i["name"] == name for i in self.identities):
            return
        self.identities.append({"name": name, "role": role, "source": source, "obtained_from": obtained_from})

    def enqueue_action(self, kind: str, target: str, reason: str, source: str = "",
                       auto_runnable: bool = False, depends_on: list | None = None,
                       needs: str = "") -> None:
        """Add an escalation task to the graph, de-duped by (kind, target). Never
        carries a credential value -- only the pointer to what to do. BLOCKED
        automatically when it has unmet dependencies or a human `needs`."""
        self.graph.add(kind, target, reason=reason, source=source,
                       depends_on=depends_on or [], needs=needs,
                       meta={"auto_runnable": auto_runnable})

    def apply_capabilities(self, caps: list, url: str) -> list:
        """Fold detected capabilities into the task graph as a DEPENDENCY chain.
        Returns the subset that are `credential` type (carrying ephemeral headers)
        so the caller can act on them in-process -- these are NOT stored."""
        from harness import task_graph
        credential_caps: list = []
        for cap in caps or []:
            if cap.get("type") == "credential":
                # obtain(DONE) -> recrawl_as_derived(READY): the re-crawl depends on
                # having obtained the credential, which we just did. This is the
                # smallest real edge in the DAG. The identity is label-only; the
                # header value travels with the returned cap, never into the graph.
                name = f"derived:{cap.get('kind', 'cred')}@{normalize_path(url)}"
                self.ingest_identity(name, role="derived", source="finding", obtained_from=url)
                obtain = self.graph.add("obtain", name, reason="credential observed in a response",
                                        source=url)
                self.graph.mark(obtain.id, task_graph.DONE)
                self.graph.add("recrawl_as_derived", name,
                               reason=cap.get("reason", "credential learned -- re-crawl as this identity"),
                               source=url, depends_on=[obtain.id], meta={"auto_runnable": True})
                credential_caps.append(cap)
            elif cap.get("type") == "reachable_area":
                area = cap.get("area", normalize_path(url))
                self.graph.add("recrawl_area", area,
                               reason=cap.get("reason", "access-control finding -- re-test this area"),
                               source=url, meta={"auto_runnable": False})
                # If a privileged area is only reachable anonymously, the deeper
                # move needs a privileged session -- a human/credential input.
                # Model it as a BLOCKED task so the operator sees what would
                # unlock it rather than it silently not happening.
                if _looks_privileged(area):
                    obtain = self.graph.add("obtain", f"privileged-session@{area}",
                                            reason="a privileged session for this area",
                                            needs="privileged credentials (human)", source=url)
                    self.graph.add("recrawl_as_privileged", area,
                                   reason="re-crawl this privileged area as a privileged identity",
                                   source=url, depends_on=[obtain.id])
        return credential_caps

    def resolve_action(self, kind: str, target: str) -> None:
        from harness import task_graph
        self.graph.mark_by(kind, target, task_graph.DONE)

    def flag_business_logic(self, finding_class: str, url: str) -> bool:
        """If this finding/endpoint warrants human business-logic review, add a
        BLOCKED 'review' task (needs=human judgment) so it's surfaced to the
        tester rather than auto-tested or fake-confirmed. Returns whether one was
        added."""
        spec = business_logic_review(finding_class, url)
        if spec is None:
            return False
        self.graph.add("review", spec["target"], reason=spec["reason"],
                       needs=spec["needs"], source=url)
        return True

    def flag_unconfirmable(self, finding_class: str, url: str) -> bool:
        """If this finding's class has NO automated confirmation leg, add a BLOCKED
        'verify' task (needs=human verification) so it is surfaced to the tester as
        reported-not-verified rather than fake-confirmed or dropped. Returns whether
        one was added. De-duped by (kind, target) via the task graph."""
        spec = needs_human_review(finding_class, url)
        if spec is None:
            return False
        self.graph.add("verify", spec["target"], reason=spec["reason"],
                       needs=spec["needs"], source=url)
        return True

    def apply_semantic_model(self, asm, *, ledger=None, experiments=None) -> int:
        """P2-1: fold an Application Semantic Model into the surface + graph.

        Two effects, both additive and reversible, NEITHER a confirmation:
          1. RE-RANK: stamp each endpoint's `business_score`/`business_reasons`
             from `asm.business_impact_for(method, path)`, so the fused worklist
             lifts value-bearing endpoints (checkout/payment/role/id) above
             generic ones. Endpoints the ASM says nothing about get score 0 --
             their ranking is unchanged.
          2. PROPOSE: record each ranked chaining hypothesis as a BLOCKED
             `chain-hypothesis` task (needs operator review). It is a PROPOSAL
             surfaced to the tester / the chain proposer -- never auto-run, never
             marked confirmed, and it selects no URL for a validator.

        `asm` is duck-typed (anything with `business_impact_for` +
        `chaining_hypotheses`), so this never hard-imports the ASM module.
        Returns the number of endpoints that received a positive business score.
        Sends nothing.

        `experiments` (Ticket G, default None = off) is a dict {"expectations",
        "sessions", optional "values"/"base_url"}. When given, each IDOR/BOLA
        hypothesis is translated into a cross-account experiment (experiment.py)
        instead of the blanket operator-review disposition: a READY or BLOCKED
        `experiment` task, with the proposal's chain-hypothesis task gated on it.
        Hypotheses of other classes keep the operator-review task either way."""
        if asm is None:
            return 0
        self.semantic_model = asm
        scored = 0
        for ep in self.endpoints.values():
            try:
                score, reasons = asm.business_impact_for(ep.method, ep.path)
            except Exception as e:  # boundary: ranking only; the endpoint keeps score 0, recorded
                record_error("apply_semantic_model.business_impact", e, detail=f"{ep.method} {ep.path}")
                continue
            ep.business_score = score
            ep.business_reasons = list(reasons)
            if score > 0:
                scored += 1
        if experiments is not None:
            from harness import experiment as _experiment
        for hyp in getattr(asm, "chaining_hypotheses", []) or []:
            try:
                if experiments is not None and _experiment.supports(hyp):
                    continue   # evaluate_experiments below records it, gated on its experiment
                add_chain_hypothesis_task(self.graph, hyp)
            except Exception as e:  # boundary: a proposal that cannot be filed is recorded, never dropped silently
                record_error("apply_semantic_model.chain_hypothesis", e, detail=str(getattr(hyp, "id", "") or ""))
                continue
        if experiments is not None:
            try:
                _experiment.evaluate_experiments(
                    self, asm, experiments.get("expectations") or [],
                    experiments.get("sessions") or [], experiments.get("values"),
                    base_url=experiments.get("base_url", ""))
            except Exception as e:  # boundary: falls back to the blanket disposition, recorded
                record_error("apply_semantic_model.experiments", e)
                # Never lose a proposal: fall back to the blanket disposition.
                for hyp in getattr(asm, "chaining_hypotheses", []) or []:
                    if _experiment.supports(hyp):
                        add_chain_hypothesis_task(self.graph, hyp)
        return scored

    # --- the fused output ---

    def worklist(self, limit: int = 25) -> list:
        ranked = sorted(self.endpoints.values(), key=lambda e: e.fused_score()[0], reverse=True)
        return [e.to_dict() for e in ranked[:limit]]

    def result_worklist(self, limit: int = 25) -> list:
        """The worklist as the JOB RESULT carries it: the same ranked entries with
        each capture variant's response body reduced to a digest (E11)."""
        return [compact_variant_bodies(e) for e in self.worklist(limit)]

    def pending(self) -> list:
        """Ready-to-act tasks (all prerequisites satisfied)."""
        return [t.to_dict() for t in self.graph.ready()]

    def blocked(self) -> list:
        """Tasks waiting on a prerequisite -- each names what would unlock it."""
        return [t.to_dict() for t in self.graph.blocked()]

    def summary(self) -> dict:
        by_status: dict[str, int] = {}
        for e in self.endpoints.values():
            by_status[e.status] = by_status.get(e.status, 0) + 1
        return {"host": self.host, "endpoint_count": len(self.endpoints),
                "by_status": by_status, "identities": self.identities,
                "ready_task_count": len(self.graph.ready()),
                "blocked_task_count": len(self.graph.blocked())}

    def to_dict(self) -> dict:
        d = {"host": self.host,
             "endpoints": {k: v.to_dict() for k, v in self.endpoints.items()},
             "identities": self.identities,
             "task_graph": self.graph.to_dict()}
        if self.owners:
            d["owners"] = self.owners
        if self.protected_paths:
            d["protected_paths"] = self.protected_paths
        if self.client_routes is not None:
            d["client_routes"] = self.client_routes.to_dict()
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "EngagementState":
        from harness import task_graph
        st = cls(host=d.get("host", ""))
        for k, v in (d.get("endpoints", {}) or {}).items():
            st.endpoints[k] = SurfaceEndpoint.from_dict(v)
        st.identities = d.get("identities", []) or []
        if d.get("task_graph"):
            st.graph = task_graph.TaskGraph.from_dict(d["task_graph"])
        # Kept as stored, whatever its type: protected_routes ignores a malformed
        # value with a warning instead of this load guessing at it.
        if d.get("owners") is not None:
            st.owners = d["owners"]
        if d.get("protected_paths") is not None:
            st.protected_paths = d["protected_paths"]
        if d.get("client_routes"):
            from harness.client_routes import ClientRouteMap
            st.client_routes = ClientRouteMap.from_dict(d["client_routes"])
        return st


def _finding_to_dict(f) -> dict:
    return {
        "vulnerability_class": getattr(f, "vulnerability_class", ""),
        "severity": getattr(f, "severity", "info"),
        "confidence": getattr(f, "confidence", 0.0),
        "confirmed": getattr(f, "confirmed", False),
    }
