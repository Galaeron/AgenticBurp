"""Response models for the routes that return a plain dict.

These routes build their reply by hand (a store row, an activity-feed window,
an effort projection). Each model here names that reply's shape so the
committed API schema (api/openapi.json, written by harness.api_contract)
documents it, and the Burp extension's copies of these shapes are checked
against that schema (burp-extension ApiContractDriftTest).

They are declared on the routes as documentation (`responses=`), not as
`response_model=`: the reply is still sent exactly as built, with no
filtering. harness/test_api_contract.py checks that the producers' real output
validates against each model, so a producer that drifts from its model fails
there. Every model accepts extra keys: a field added to a reply is not an
error until it is added here and to the schema.
"""
from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field

from harness.models import AnalysisResponse, HttpExchange, TestPlan


class _Reply(BaseModel):
    model_config = ConfigDict(extra="allow")


class ModelsInfo(_Reply):
    """GET /models: the model choices the UI's dropdowns offer."""
    local: list[str]
    cloud: list[str]
    all: list[str]
    coordinator_model: str
    agent_models: list[str]


class ActivityEvent(_Reply):
    """One event of the live activity feed (harness/activity_feed.py)."""
    seq: int
    ts: float
    kind: str
    message: str
    agent: str = ""
    level: str = "info"
    detail: dict[str, Any] = Field(default_factory=dict)


class ActivitySnapshot(_Reply):
    """GET /activity: a window of events and the latest seq. `dropped` is set
    only when polling with ?since=N."""
    latest_seq: int
    dropped: int = 0
    events: list[ActivityEvent]


class IdentityInfo(_Reply):
    """One row of GET /identities, and the POST /identities reply."""
    id: str
    name: str
    role: str
    notes: str = ""
    created_at: Optional[float] = None


class SessionInfo(_Reply):
    """One row of GET /hosts/{host}/sessions (store.sessions_for_host)."""
    session_id: str
    identity_id: str
    identity_name: Optional[str] = None
    identity_role: Optional[str] = None
    host: str
    exchange_hash: str
    label: str = ""
    created_at: Optional[float] = None


class SessionCreated(_Reply):
    """POST /sessions reply. The new session's id is in both `id` and
    `session_id` (the name GET /hosts/{host}/sessions uses)."""
    id: str
    session_id: str
    identity_id: str
    host: str
    exchange_hash: str
    label: str = ""


class PlanePolicy(_Reply):
    """The live policy a Burp-plane run executes under."""
    active_enabled: bool
    allow_mutating_replay: bool


class PlaneTrafficMarker(_Reply):
    """The marker header the Burp plane adds to every send of a dispatched plan."""
    header: str
    value: str


class PlaneEngagementLimits(_Reply):
    """The engagement's limits the Burp plane checks on every send of a dispatched plan."""
    window_seconds: Optional[int] = None
    only_host: Optional[str] = None
    excluded_path_prefixes: list[str] = []


class PlaneDispatch(_Reply):
    """POST /test-plans/{plan_id}/dispatch: the single-use nonce and live policy. request_budget null = no request ceiling.
    traffic_marker null = the marker is off (traffic_marker.enabled: false).
    engagement_limits null = no engagement limit is set."""
    plan_id: str
    dispatch_nonce: str
    policy: PlanePolicy
    request_budget: Optional[int] = None
    traffic_marker: Optional[PlaneTrafficMarker] = None
    engagement_limits: Optional[PlaneEngagementLimits] = None


class ValidationResultAck(_Reply):
    """POST /validation-results: the accepted result and, for a retryable
    capability that did not confirm, the next attempt."""
    accepted: bool
    plan_id: str
    next_plan: Optional[TestPlan] = None
    handover_required: bool = False
    note: str = ""


class ObservationVerdict(ValidationResultAck):
    """POST /test-plans/{plan_id}/observations: the verdict the harness judged
    from the plane's observation and recorded."""
    status: str
    confidence: float = 0.0
    confirmed: bool = False
    summary: str = ""
    evidence: str = ""


class StoredTestPlan(_Reply):
    """GET /test-plans/{plan_id}: the stored plan row (store.get_test_plan),
    keyed `plan_id` (a TestPlan's `id`), with its current status."""
    plan_id: str
    host: Optional[str] = None
    url: Optional[str] = None
    capability: str
    finding_class: str
    status: str
    source_exchange_hash: str = ""
    mutation: dict[str, Any] = Field(default_factory=dict)
    success_signals: list[str] = Field(default_factory=list)
    category: Optional[str] = None
    execution_plane: str
    severity: Optional[str] = None
    confidence: Optional[float] = None
    escalated: bool = False


class EstimateResponse(_Reply):
    """POST /estimate: projected token cost (effort.estimate_for_urls)."""
    urls_total: int
    urls_scored: int
    urls_unscored: int
    urls_high_risk: int
    estimated_total_tokens: int
    calibrated_from_real_calls: bool
    breakdown: dict[str, int]
    assumptions: dict[str, float]


class ToolRecommendation(_Reply):
    """One tool recommendation (tool_catalog.Recommendation.to_dict), as in
    POST /tools/recommend and AnalysisResponse.tool_recommendations."""
    tool: str
    category: str
    reason: str
    command: str
    url: str
    kind: str
    for_finding: str = ""
    target_url: str = ""


class ToolRecommendations(_Reply):
    """POST /tools/recommend."""
    recommendations: list[ToolRecommendation]


class AnalysisJob(_Reply):
    """The /analyze/jobs replies. `result` (GET only) is the POST /analyze reply of a
    done job; `error_status` the HTTP status POST /analyze would have answered with."""
    job_id: str
    url: str
    status: str      # running, cancelling, done, error or cancelled
    started_at: float
    finished_at: Optional[float] = None
    error: Optional[str] = None
    error_status: Optional[int] = None
    result: Optional[AnalysisResponse] = None


class ImportedCredential(_Reply):
    """One credential of an identity: its kind and a keyed mark, never its value."""
    kind: str
    mark: str


class ImportedIdentity(_Reply):
    """One login of a recording, as the preview of POST /ui/api/session-import shows it."""
    id: str
    credentials: list[ImportedCredential]
    requests: int
    expired: str            # which credential has ended; "" when none is known to
    session: str            # what transport.session_probe said; "" when it was not asked
    kept: bool
    name: str


class ImportedRoute(_Reply):
    method: str
    route: str
    requests: Optional[int] = None


class ImportedReason(_Reply):
    """Requests left out for one reason (session_import.REASONS)."""
    reason: str
    text: str
    requests: int


class SessionImportPreview(_Reply):
    """What a run would take from a recording. Holds no credential value."""
    target: str
    formats: list[str]      # har, postman or burp, one for each file
    entries: int
    taken: int
    requests: list[ImportedRoute]
    without_answer: int
    left_out: list[ImportedReason]
    routes_not_taken: list[ImportedRoute]
    out_of_scope_hosts: dict[str, int]
    other_origins: dict[str, int]
    missing_variables: dict[str, int]
    scripts: int
    anonymous_requests: int
    identities: list[ImportedIdentity]
    notes: list[str]


class SessionImportRun(_Reply):
    """The fields of POST /engagement/{host}/investigate the recording fills. Holds credentials."""
    base_url: str
    roles: list[dict[str, Any]]
    seed_exchanges: list[HttpExchange]


class SessionImportReply(_Reply):
    """POST /ui/api/session-import."""
    preview: SessionImportPreview
    run: Optional[SessionImportRun] = None      # only with include_run


def documented(model) -> dict:
    """The `responses=` value that documents a route's 200 reply as `model`."""
    return {200: {"model": model, "description": "Successful Response"}}
