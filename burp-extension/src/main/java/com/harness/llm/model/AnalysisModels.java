package com.harness.llm.model;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Wire-format POJOs. The Python server is the single source of these
 * shapes: its API contract is committed as api/openapi.json (written from
 * create_app() by `python -m harness.api_contract`, and checked current by
 * harness/test_api_contract.py). ApiContractDriftTest fails when a field
 * here is not in that contract, has an incompatible JSON type, or when a
 * class the extension sends lacks a property the server requires.
 */
public class AnalysisModels {

    public static class HttpExchange {
        public String url;
        public String method;
        public Map<String, String> request_headers;
        public String request_body;
        public Integer response_status; // nullable
        public Map<String, String> response_headers;
        public String response_body;
        public String analyst_note;
    }

    public static class AnalysisRequest {
        public HttpExchange exchange;
        public List<String> force_agents;
        public boolean attempt_rediscovery;
        // Null (absent on the wire) unless the operator turned unsafe mode on;
        // HarnessClient.analyze sets it from the operator's choice.
        public Boolean unsafe_mode;
    }

    public static class Finding {
        public String vulnerability_class;
        public double confidence;
        public String severity;        // "info"|"low"|"medium"|"high"|"critical"
        public String owasp_category;  // nullable
        public String summary;
        public String evidence;
        public String suggested_test;
        public String basis;
        public Double original_confidence; // nullable
        public String review_verdict;      // nullable
        public String review_note;         // nullable
        public boolean confirmed;
        // Oracle and case/proof identity, kept in sync with harness/models.py's
        // Finding: Gson leaves an unmapped Java field at its default (false/"")
        // rather than erroring, so a field missing here would silently show every
        // finding as unconfirmed, non-oracle-verified and case/proof-less.
        public String case_id;             // nullable/"" -- case identity
        public String proof_id;            // nullable/"" -- proof identity
        public String confirmed_by_leg;    // nullable/"" -- the confirming validator's name
        public boolean oracle_verified;    // oracle_framework.py's N-of-N + negative-control verdict
        public String verification_state;  // "candidate" | "verified"
        public String oracle_capsule_id;   // nullable/"" -- ProofCapsule.capsule_id()
        public String oracle_reason;       // nullable/"" -- human-readable oracle verdict reason
        public String evidence_maturity;   // server-derived; unknown/older servers fail to unverified
        public String triage_priority;     // next action, independent of severity/confidence
        public String impact_severity;
    }

    public static class AgentReport {
        public String agent;
        public String model;
        public List<Finding> findings;
        public String raw_error; // nullable
    }

    public static class TestPlan {
        public String id;
        public String capability;
        public String finding_class;
        public String category; // nullable -- canonicalized category, see harness/categories.py
        public String source_exchange_url;
        public Map<String, String> mutation;
        public List<String> success_signals;
        public boolean requires_approval;
        public String execution_plane;
        public String rationale;
        public String source_exchange_hash;
        public String schema_version;
    }

    public static class ValidationSubmission {
        public String plan_id;
        public String status;
        public double confidence;
        public boolean confirmed;
        public String summary;
        public String evidence;
        public String executor;
        public String source_exchange_hash;
        /** The single-use nonce POST /test-plans/{id}/dispatch issued for this run. */
        public String dispatch_nonce;
    }

    /**
     * POST /test-plans/{plan_id}/observations. Exactly one observation
     * field is set: the one for the plan's capability. The harness judges it.
     */
    public static class ObservationSubmission {
        public String source_exchange_hash;
        public String executor;
        public String dispatch_nonce;
        public CspClickjackingObservation csp_clickjacking;
        public InfoDisclosureObservation info_disclosure;
        public CryptoTransportObservation crypto_transport;
        public WebCachePoisoningObservation web_cache_poisoning;
        public HeaderInjectionObservation header_injection;
        public OpenRedirectObservation open_redirect;
        public CsrfObservation csrf;
        public SstiObservation ssti;
        public NoSqlObservation nosql;
        public CommandInjectionObservation command_injection;
        public CorsObservation cors;
        public JwtObservation jwt;
        public XssObservation xss;
        public RateLimitObservation rate_limit;
        public WebsocketObservation websocket;
        public MassAssignmentObservation mass_assignment;
        public RaceObservation race;
        public FileUploadObservation file_upload;
        public DeserializationObservation deserialization;
        public OAuthObservation oauth;
        public SmugglingObservation smuggling;
        public SqlInjectionObservation sql_injection;
        public WorkflowReplayObservation workflow_replay;
        public IdentityCompareObservation identity_compare;
        public SessionFixationObservation session_fixation;
        public LogoutInvalidationObservation logout_invalidation;
        public CollaboratorObservation collaborator;
        public SubdomainTakeoverObservation subdomain_takeover;
    }

    /** One response from the identity pool: status_code -1 = no response; body capped. */
    public static class PoolProbeObservation {
        public int status_code = -1;
        public String body = "";
    }

    /** cross_identity_compare / authorization_boundary_compare. unavailable: no_candidates, cancelled,
     *  unknown_fingerprint ("" = compared). anon null = not sent. */
    public static class IdentityCompareObservation {
        public String unavailable = "";
        public boolean identifier_changed;
        public PoolProbeObservation source;
        public PoolProbeObservation candidate;
        public PoolProbeObservation attempt;
        public PoolProbeObservation anon;
    }

    /** session_fixation_compare: Set-Cookie name -> value pairs of both exchanges (nothing sent). */
    public static class SessionFixationObservation {
        public String unavailable = "";
        public Map<String, String> source_cookies = new LinkedHashMap<>();
        public Map<String, String> other_cookies = new LinkedHashMap<>();
    }

    /** logout_invalidation_compare: the pre-logout exchange as captured, its replay after logout, and the
     *  replay without Cookie/Authorization (null = not sent). */
    public static class LogoutInvalidationObservation {
        public String unavailable = "";
        public PoolProbeObservation pre_logout;
        public PoolProbeObservation post_logout;
        public PoolProbeObservation anon;
    }

    /** One Collaborator payload placed in the request (parameter "" = the XML body). */
    public static class OobPayloadObservation {
        public String payload_id = "";
        public String payload_host = "";
        public String parameter = "";
        public String role = "";           // "" = first probe; xxe closing proof: "repeat" or "control"
        public boolean sent;
        public long sent_at_ms = -1;
    }

    /** One interaction the Collaborator client returned (payload_id = its interaction id). */
    public static class OobInteractionObservation {
        public String payload_id = "";
        public String type = "";
        public long time_ms = -1;
    }

    /** controlled_callback_probe and xxe_validation; passive runs send no payload. */
    public static class CollaboratorObservation {
        public boolean active_mode;
        public boolean applicable;
        public boolean collaborator_available;
        public List<OobPayloadObservation> payloads = new ArrayList<>();
        public List<OobInteractionObservation> interactions = new ArrayList<>();
    }

    /** subdomain_takeover_detection (passive): DNS CNAME chain and the captured answer. */
    public static class SubdomainTakeoverObservation {
        public String host = "";
        public boolean dns_resolved;
        public List<String> cname_chain = new ArrayList<>();
        public boolean cname_dangling;   // the chain's last name is NXDOMAIN
        public Integer response_status;
        public String response_body = "";
    }

    /** sql_injection_validation: one parameter, the boolean pair and its reversed repeat [A, B, B, A]. */
    public static class SqlInjectionObservation {
        public String parameter;           // null = no non-cookie parameter
        public String marker = "";
        public String captured_response_body = "";
        public List<SqlProbeObservation> probes = new ArrayList<>();
    }

    /** workflow_replay_compare: the untampered control, then one quantity tamper. Status -1 = no response. */
    public static class WorkflowReplayObservation {
        public String parameter = "";      // "" = no positive numeric quantity-shaped parameter
        public String original_value = "";
        public String tampered_value = "";
        public int control_status = -1;
        public int tamper_status = -1;
        public String tamper_body = "";
    }

    /** One boolean probe: status -1 = no response; length in bytes; body capped. */
    public static class SqlProbeObservation {
        public String payload = "";
        public int status_code = -1;
        public int length;
        public String body = "";
    }

    /** http_request_smuggling_detection: the framing probe's answer; status -1 = no response. */
    public static class SmugglingObservation {
        public Integer original_status;   // null = no captured response
        public boolean response_received;
        public int status_code = -1;
        public String body = "";
        public String error = "";
    }

    /** oauth_flow_validation: the captured URL and the redirect_uri probe; status -1 = not sent / no response. */
    public static class OAuthObservation {
        public String request_url = "";
        public String redirect_parameter;
        public String injected_redirect_uri;
        public boolean probe_sent;
        public boolean response_received;
        public int status_code = -1;
        public String location;
    }

    /** deserialization_format_confirmation: the captured exchange's Cookie header and bodies (capped). */
    public static class DeserializationObservation {
        public String cookie;
        public String request_body = "";
        public String response_body = "";
    }

    /** file_upload_validation: the EICAR upload and its fetch-back; statuses -1 = no response. */
    public static class FileUploadObservation {
        public String method;
        public boolean multipart;
        public boolean file_part_found;
        public int upload_status = -1;
        public String fetch_url;
        public boolean fetch_sent;
        public int fetch_status = -1;
        public boolean fetch_has_marker;
        public String fetch_content_type;
        public String fetch_content_disposition;
    }

    /** race_condition_validation: the captured request replayed concurrently, every attempt. */
    public static class RaceObservation {
        public String method;
        public String request_body = "";
        public Integer original_status;   // null = no captured response
        public List<RaceAttemptObservation> attempts = new ArrayList<>();
    }

    /** One concurrent replay: status -1 = no response; body capped. */
    public static class RaceAttemptObservation {
        public int status_code = -1;
        public String body = "";
    }

    /** api_security_validation (mass assignment): the write with the injected field, a read before and after. */
    public static class MassAssignmentObservation {
        public String method;
        public boolean body_is_json_object;
        public String field_name;
        public String field_value_json;
        public boolean field_already_in_request;
        public String captured_response_body = "";
        public boolean create_style;
        public String read_targets = "";
        public MassAssignmentSendObservation before = new MassAssignmentSendObservation();
        public MassAssignmentSendObservation write = new MassAssignmentSendObservation();
        public MassAssignmentSendObservation after = new MassAssignmentSendObservation();
    }

    /** One mass-assignment send: status -1 = not sent or no response; body capped. */
    public static class MassAssignmentSendObservation {
        public boolean sent;
        public int status_code = -1;
        public String body = "";
    }

    /** websocket_cswsh_validation: the handshake replayed once with a foreign Origin. */
    public static class WebsocketObservation {
        public boolean is_websocket_upgrade;
        public boolean carries_credentials;
        public String probe_origin;
        public int status_code = -1;   // -1 = not sent or no response
    }

    /** bounded_rate_limit_probe: the captured request replayed `burst` times back-to-back. */
    public static class RateLimitObservation {
        public int burst;
        public List<RateLimitSendObservation> sends = new ArrayList<>();
    }

    /** One replay: status -1 = no response; body capped (the harness looks for throttle wording). */
    public static class RateLimitSendObservation {
        public int status_code = -1;
        public boolean retry_after_present;
        public String body = "";
    }

    /** reflection_context_validation: every payload sent, per mutable parameter. */
    public static class XssObservation {
        public List<XssProbeObservation> probes = new ArrayList<>();
    }

    /** One reflection probe: `template` with `canary` in its slot, set as `parameter`. The body
     * (capped) is posted only when the canary came back; canary_in_body checks the whole body. */
    public static class XssProbeObservation {
        public String parameter;
        public String template;
        public String canary;
        public boolean response_received;
        public boolean canary_in_body;
        public String body = "";
        public boolean body_truncated;   // the body was not posted in full
    }

    /** jwt_validation: the token's carrier ("" = none) and every send, each without other credentials. */
    public static class JwtObservation {
        public String carrier;
        public List<String> removed_headers = new ArrayList<>();
        public int original_status;
        public int original_body_length;
        public JwtSendObservation alg_none;  // null = not forgeable
        public JwtSendObservation garbled;
        public JwtSendObservation no_token;  // null = not sent
        public int token_alone_status = -1;
        public List<String> kept_cookie_names = new ArrayList<>();
        public int token_with_kept_status = -1;
        public JwtSendObservation kept_forged;
        public JwtSendObservation kept_no_token;
    }

    /** One jwt_validation send: status -1 = no response; body capped, body_length the full length. */
    public static class JwtSendObservation {
        public String variant;
        public int status_code = -1;
        public int body_length;
        public String body;
    }

    /** cors_misconfiguration_detection: the captured request resent once with a foreign Origin. */
    public static class CorsObservation {
        public String probe_origin;
        public boolean response_received;
        public Integer status_code;                     // null = no response
        public String access_control_allow_origin;      // null = absent
        public String access_control_allow_credentials; // null = absent
    }

    /** command_injection_validation: a baseline replay, then each sleep payload sent short and long. */
    public static class CommandInjectionObservation {
        public String parameter;
        public int short_seconds;
        public int long_seconds;
        public long baseline_ms = -1;
        public boolean baseline_received;
        public List<CommandInjectionProbeObservation> probes = new java.util.ArrayList<>();
    }

    /** One sleep payload `template` ({N} = seconds), timed at both durations. */
    public static class CommandInjectionProbeObservation {
        public String template;
        public long short_ms = -1;
        public boolean short_received;
        public long long_ms = -1;
        public boolean long_received;
    }

    /** nosql_validation: one operator probe of `parameter`; baseline_status -1 = no captured response. */
    public static class NoSqlObservation {
        public String parameter;
        public String payload;
        public int baseline_status = -1;
        public boolean response_received;
        public Integer status_code;        // null = no response
        public String response_body = "";  // at most 65536 characters
    }

    /** ssti_validation: the probes sent, in order; the arm stops after the first clean evaluation. */
    public static class SstiObservation {
        public List<SstiProbeObservation> probes = new java.util.ArrayList<>();
    }

    /** One SSTI probe: `payload` (nonce + template expression + nonce) set as `parameter`. */
    public static class SstiProbeObservation {
        public String parameter;
        public String payload;
        public boolean response_received;
        public boolean evaluated_in_response; // the body carried nonce + product + nonce
        public boolean payload_in_response;   // the body carried the raw payload
    }

    /** csrf_validation: the forged request, the no-cookie control and the read-back; -1 = not sent. */
    public static class CsrfObservation {
        public String method;
        public String content_type;
        public boolean cookie_auth_present;
        public List<String> token_carriers = new java.util.ArrayList<>();
        public List<String> removed_headers = new java.util.ArrayList<>();
        public List<String> cross_site_headers = new java.util.ArrayList<>();
        public List<String> set_cookies = new java.util.ArrayList<>();
        public int original_status = -1;
        public int text_plain_status = -1;
        public int forged_status = -1;
        public int anonymous_status = -1;
        public String marked_field;
        public CsrfReadBackObservation read_back;
        public String read_back_note = "";
    }

    /** The page showing the state, read before the forged request and twice after. */
    public static class CsrfReadBackObservation {
        public String target;
        public String field;
        public int before_status = -1;
        public boolean before_has_marker;
        public int after_status = -1;
        public boolean after_has_marker;
        public int again_status = -1;
        public boolean again_has_marker;
    }

    /** open_redirect_validation: one off-origin URL probe of `parameter`, redirects not followed. */
    public static class OpenRedirectObservation {
        public String parameter;
        public String injected_url;
        public boolean response_received;
        public Integer status_code; // null = no response
        public String location;     // null = absent
    }

    /** header_injection_validation: one CRLF probe of `parameter` with a marker header. */
    public static class HeaderInjectionObservation {
        public String parameter;
        public String marker_header;
        public String marker_value;
        public boolean baseline_has_marker;
        public boolean response_received;
        public String response_marker_value; // null = absent
    }

    /** web_cache_poisoning_detection: an X-Forwarded-Host probe, then a clean follow-up, or why neither was sent. */
    public static class WebCachePoisoningObservation {
        public String marker;
        public boolean probe_received;
        public boolean probe_reflected;
        public boolean followup_received;
        public boolean followup_reflected;
        public String followup_cache_status; // null = absent
        public String followup_age;          // null = absent
        public String not_run = "";          // why the header was not sent; "" = it was
    }

    /** crypto_transport_validation: the captured exchange's transport posture. */
    public static class CryptoTransportObservation {
        public String scheme;
        public String strict_transport_security; // null = absent
        public List<String> set_cookies;
        public boolean request_carries_credentials;
    }

    /** info_disclosure_scan: the captured response (same-name headers joined by a newline). */
    public static class InfoDisclosureObservation {
        public Integer response_status;
        public Map<String, String> response_headers;
        public String response_body;
    }

    /** csp_clickjacking_validation: the captured response's framing headers (null = absent). */
    public static class CspClickjackingObservation {
        public Integer response_status;
        public String content_type;
        public String content_security_policy;
        public String content_security_policy_report_only;
        public String x_frame_options;
    }

    /** The harness's verdict on an observation, as recorded. */
    public static class ObservationVerdict {
        public boolean accepted;
        public String plan_id;
        public String status;
        public double confidence;
        public boolean confirmed;
        public String summary;
        public String evidence;
        public TestPlan next_plan; // nullable
        public boolean handover_required;
        public String note;
    }

    public static class AnalysisResponse {
        public String engagement_id;         // the engagement the findings were stored under; "" = the site's shared one
        public String captured_principal_id; // whose request it was, as a keyed hash; "" when unknown
        public String coordinator_model;
        public List<String> dispatched_agents;
        public List<AgentReport> agent_reports;
        public String summary;
        public Finding highest_confidence_finding; // nullable
        public int findings_reviewed;
        public int findings_rejected;
        public List<TestPlan> test_plans;
        public int effort_spent_tokens;
        public Integer effort_budget_remaining; // nullable -- null means no cap configured
        public String effort_budget_warning;    // "" when nothing to report
        public List<ToolRec> tool_recommendations; // A3 -- may be null on older servers
        // X08: health of THIS analysis (harness/models.py AnalysisResponse).
        // degraded = a dispatched model agent or a stage failed, or the model
        // circuit breaker was open; partial_inference = some, not all, model
        // agents failed. Absent on older servers -> false/null, read as healthy.
        public boolean degraded;
        public boolean partial_inference;
        public List<String> agent_errors; // "<agent>: <error>"; may be null
        // Whether the model review took place; null or without a status on older servers.
        public AnalysisReview review;
    }

    /** One analysis's model review (harness/review_outcome.py of_analysis). */
    public static class AnalysisReview {
        public String status;  // complete | incomplete | failed (no agent answered)
        public int agents;
        public int failed;
        public String reason;  // "" when complete
        public String limit;   // the operator's setting when that alone kept it from being complete, else ""
    }

    public static class UrlEstimateItem {
        public String url;
        public Double risk_score; // nullable, 0.0-1.0
        public String category;   // nullable
    }

    public static class EstimateRequest {
        public List<UrlEstimateItem> urls;
    }

    public static class EstimateResponse {
        public int urls_total;
        public int urls_scored;
        public int urls_unscored;
        public int urls_high_risk;
        public long estimated_total_tokens;
        public boolean calibrated_from_real_calls;
        public Map<String, Long> breakdown;
        public Map<String, Double> assumptions;
    }

    /** Mirrors harness/models.py's PrioritizeRequestItem -- structure
     * only (method/URL/param names), no request/response bodies. See
     * server.py's POST /prioritize and surface_prioritizer.py. */
    public static class PrioritizeRequestItem {
        public String method;
        public String url;
        public List<String> param_names;
    }

    public static class PrioritizeRequest {
        public List<PrioritizeRequestItem> items;
    }

    public static class PrioritizeResultItem {
        public String method;
        public String url;
        public String ai_priority; // "critical" | "high" | "medium" | "low" | "unscored"
        public double ai_score;    // 0.0-1.0
        public String reasoning;
    }

    public static class PrioritizeResponse {
        public List<PrioritizeResultItem> results;
    }

    public static class EffortStatus {
        public String mode;
        public Integer total_tokens; // nullable
        public int spent_tokens;
        public Integer remaining_tokens; // nullable
        public boolean exhausted;
        public Map<String, Long> breakdown;
    }

    /** Mirrors harness/server.py's GET /identities response shape (see identity.Identity). */
    public static class IdentityInfo {
        public String id;
        public String name;
        public String role;
        public String notes;
    }

    /**
     * Mirrors harness/store.py's sessions_for_host() response shape --
     * NOT identity.Session's raw fields. sessions_for_host() already
     * JOINs against the identities table and returns identity_name/
     * identity_role directly, precisely so a caller (this one) doesn't
     * need a second round-trip to /identities just to label a session.
     * Field names matter here -- verified against store.py's actual
     * SELECT/dict-construction, not assumed from identity.Session's
     * dataclass fields, which don't match (that class has no
     * identity_name/identity_role -- only identity_id).
     */
    public static class SessionInfo {
        /** POST /sessions carries the id as both `id` and `session_id`; either is read. */
        @com.google.gson.annotations.SerializedName(value = "session_id", alternate = {"id"})
        public String session_id;
        public String identity_id;
        public String identity_name;
        public String identity_role;
        public String host;
        public String exchange_hash;
        public String label;
    }

    public static class ErrorBody {
        public String error;
    }

    // --- Session-3 additions: model selection, discovery, active testing,
    // resource governance, tool recommendations, and the live activity feed.
    // Deep/dynamic responses (active-probe, retry-agents, plan-allocation,
    // missing-auth, confidential scan) are handled as raw JsonObject in the
    // client rather than mirrored field-by-field here -- only the shapes that
    // drive a specific widget get a typed POJO. ---

    /** GET /models -- feeds the coordinator/agent model dropdowns. */
    public static class ModelsInfo {
        public List<String> local;
        public List<String> cloud;
        public List<String> all;
        public String coordinator_model;
        public List<String> agent_models;
    }

    /** POST /models/select body. Any field left null/blank is unchanged. */
    public static class SelectModelRequest {
        public String coordinator;
        public String agent_model;
        public String agent;
    }

    /** One event from GET /activity (the live agent-activity feed, V1). */
    public static class ActivityEvent {
        public long seq;
        public double ts;
        public String kind;
        public String message;
        public String agent;
        public String level;   // info | warn | error
        public Map<String, Object> detail;
    }

    /** GET /activity response: a window of events plus the latest seq seen. */
    public static class ActivitySnapshot {
        public long latest_seq;
        public int dropped;
        public List<ActivityEvent> events;
    }

    /** One tool recommendation from POST /tools/recommend / an analysis
     * response's tool_recommendations. */
    public static class ToolRec {
        public String tool;
        public String category;
        public String reason;
        public String command;
        public String url;
        public String kind;
        public String for_finding;
        public String target_url;
    }

    // --- The unsafe-mode agent (POST /unsafe-agent/runs and its run routes).
    // Bodies the extension sends; the server refuses unknown keys (422), so
    // nothing here names a host, scope, phase or actor. The replies are read
    // into UnsafeAgentModels.

    public static class UnsafeAgentStartRequest {
        public String target_url;
        // Exactly one capture source: an earlier run of this server, or exchanges.
        public String capture_run_id;
        public List<HttpExchange> exchanges;
        public String mode;
        public String model;
        // Only lower the agent's caps; absent names keep the cap.
        public Map<String, Double> limits;
    }

    public static class UnsafeAgentAnswer {
        public boolean approved;
    }

    public static class UnsafeAgentSteer {
        public String note;
    }
}
