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
import json
from dataclasses import dataclass, field

from harness.telemetry import record_error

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

# The shared object-id path-segment rule and the endpoint key live in
# harness/path_keys.py (no harness imports, so protected_routes and the config
# validation it serves can use them without importing this module).
from harness.path_keys import (  # noqa: E402,F401
    _OBJECT_ID_SEGMENT, _UUID_SEGMENT, is_object_id_segment, normalize_path, template_object_ids)
from harness.engagement_capture import (  # noqa: E402,F401
    path_id_values, _LEAF_OBJECT_ID_SEGMENT, leaf_object_id_index, READ_BUILT_BODY,
    template_body_is_read_built, _body_quality, template_from_exchange, PUBLIC_REQUEST_HEADERS,
    is_public_request_header, capture_identity_key, capture_variant, _variant_digest,
    stable_capture_id, rekey_variant, ACCESS_MATRIX_SOURCE, identity_probe_variant,
    identity_variants, replayable_variants, _CREDENTIAL_FIELD, _SECRET_MIN_LEN, _source_secrets,
    substituted_variant, _RESULT_BODY_HEAD, compact_variant_bodies)
from harness.engagement_review import (  # noqa: E402,F401
    _REACHABLE_CLASSES, _JWT_RE, _SESSION_COOKIE, _JSON_TOKEN, _extract_credential,
    _BUSINESS_LOGIC_CLASSES, _BUSINESS_LOGIC_PATH, business_logic_review, needs_human_review,
    detect_capabilities, add_chain_hypothesis_task)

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


def _looks_privileged(path: str) -> bool:
    return bool(_PRIVILEGED.search(path or ""))


def persist_surface(state):
    """Atomically retain observed variants alongside existing concurrent findings."""
    from harness import store
    def merge(prior):
        combined = EngagementState.from_dict(prior)
        combined.merge_from(state)
        return combined.to_dict()
    return store.mutate_engagement(state.host, merge)


# --- Principal-keyed access cells and the derived role view -----------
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
    """One principal's observation of one endpoint operation."""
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
    # Captured request TEMPLATE: the real query/body/content-type/object-id
    # observed for this endpoint, so the graph + coverage replay its actual shape
    # instead of fabricating an empty body, a stripped query, and id=1. None until
    # a capture is recorded (record_template); replay falls back to fabrication.
    template: dict | None = None
    # business-impact contribution from the Application Semantic Model,
    # set by EngagementState.apply_semantic_model (default-off business-context
    # pass). None until an ASM is applied -- and while None, fused_score() adds
    # NOTHING for it, so a run without the ASM ranks byte-for-byte as before (the
    # negative control). Never a confirmation; only re-ranking.
    business_score: float | None = None
    business_reasons: list = field(default_factory=list)
    # The authoritative per-principal access record (principal_id ->
    # principal_cell) and the principals that reached this operation. The role
    # view above is derived from these.
    access_by_principal: dict = field(default_factory=dict)
    reachable_principals: list = field(default_factory=list)
    capture_variants: list = field(default_factory=list)
    # Inputs no capture showed, with the proof that the endpoint reads them (hidden_inputs).
    discovered: list = field(default_factory=list)
    # Paths of the application's own source from an input of this endpoint to a dangerous call (source_stage).
    source_leads: list = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"

    def record_principal_observation(self, principal_id: str, *, role: str, status,
                                     reachable: bool, session_ref: str | None = None,
                                     observed_at: float | None = None,
                                     source: str = "") -> bool:
        """Merge one principal's observation of this operation and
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
        endpoint, or a legacy role-only record) into this endpoint.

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
        # principals observed; every one must be an error for "dead".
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
        """Attach a finding, de-duped by vulnerability_class, MONOTONICALLY.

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
        # (proof_id/case_id link a finding to its case-bound structured proof so
        # the link survives ingestion into state and the report projection.)
        for k in ("evidence", "summary", "url", "confirmation_method",
                  "validator", "identity", "basis", "proof_id", "case_id",
                  "confirmed_by_leg", "header_fingerprint",
                  # A verdict on another identity's capture says so.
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
            # A proof is never downgraded by an unconfirmed hypothesis.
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

        # engagement.source: the code shows an input of this endpoint in a dangerous call. First in the list.
        if self.source_leads:
            score += 3.0
            reasons.append(f"the source shows {self.source_leads[0]['input'] or 'an input'} in {self.source_leads[0]['reaches']}")

        # Business impact from the Application Semantic Model (a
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
            # Surfaced only when an ASM was applied (None otherwise), so a
            # dict consumer / the report can see WHY an endpoint was re-ranked.
            "business_score": self.business_score,
            "business_reasons": self.business_reasons,
            # The authoritative per-principal access record; `access` and
            # `reachable_roles` above are the role view derived from it.
            "access_by_principal": self.access_by_principal,
            "reachable_principals": self.reachable_principals,
            **({"discovered": self.discovered} if self.discovered else {}),
            **({"source_leads": self.source_leads} if self.source_leads else {}),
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
            discovered=list(d.get("discovered") or []),
            source_leads=list(d.get("source_leads") or []),
        )


@dataclass
class EngagementState:
    host: str
    endpoints: dict = field(default_factory=dict)   # key "METHOD path" -> SurfaceEndpoint
    identities: list = field(default_factory=list)  # [{name, role, source, obtained_from}]
    # The work model: a dependency graph of escalation tasks (task_graph.py),
    # replacing the old flat queue. Never holds a credential value -- only the
    # fact one was learned and where.
    graph: "object" = None
    # operator-declared protected path patterns for this engagement's target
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
        """Fold another engagement's discoveries into this one.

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
            # Merge per principal (and any role-only entries), never
            # replacing another principal's observation.
            mine.merge_access_record(ep.access_by_principal, ep.access, ep.reachable_roles)
            if ep.template and not mine.template:
                mine.template = ep.template
            known = {v.get("capture_id") for v in mine.capture_variants}
            mine.capture_variants.extend(v for v in ep.capture_variants if v.get("capture_id") not in known)
            mine.discovered.extend(d for d in ep.discovered if d not in mine.discovered)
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

        The matrix is MERGED per principal (`by_principal` cells), not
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
        coverage replay its real shape instead of fabricating. When several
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
            # At equal richness a captured body beats one built from a read,
            # which beats the crawler's guess, so a real body always takes over.
            return ((1 if t.get("body") else 0) + (1 if t.get("query") else 0)
                    + (1 if t.get("object_id") else 0), _body_quality(t))

        if _richness(tmpl) > _richness(ep.template):
            ep.template = tmpl
        self._read_built_writes(normalize_path(url))

    def _read_built_writes(self, path: str) -> None:
        """Give each PUT/PATCH of one object at `path` whose only body is the
        crawler's guess a template body built from the object's observed
        GET: its settable fields only (`read_bodies.body_from_read`), marked
        `body_source="read"` (not captured). A captured body is never replaced."""
        from harness.read_bodies import body_from_read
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

    def apply_semantic_model(self, asm, *, ledger=None, experiments=None, run_id: str = "") -> int:
        """Fold an Application Semantic Model into the surface + graph.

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
        Sends nothing. A recorded error counts in run `run_id`'s telemetry.

        `experiments` (default None = off; no caller in the product passes one) is any object
        with supports(hypothesis) and evaluate(state, asm). When given, each IDOR/BOLA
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
                record_error("apply_semantic_model.business_impact", e, detail=f"{ep.method} {ep.path}", run_id=run_id)
                continue
            ep.business_score = score
            ep.business_reasons = list(reasons)
            if score > 0:
                scored += 1
        for hyp in getattr(asm, "chaining_hypotheses", []) or []:
            try:
                if experiments is not None and experiments.supports(hyp):
                    continue   # evaluate_experiments below records it, gated on its experiment
                add_chain_hypothesis_task(self.graph, hyp)
            except Exception as e:  # boundary: a proposal that cannot be filed is recorded, never dropped silently
                record_error("apply_semantic_model.chain_hypothesis", e, run_id=run_id,
                             detail=str(getattr(hyp, "id", "") or ""))
                continue
        if experiments is not None:
            try:
                experiments.evaluate(self, asm)
            except Exception as e:  # boundary: falls back to the blanket disposition, recorded
                record_error("apply_semantic_model.experiments", e, run_id=run_id)
                for hyp in getattr(asm, "chaining_hypotheses", []) or []:
                    if experiments.supports(hyp):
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
