"""Typed settings for mypy, generated from harness/config_model.py by
harness/config_settings_gen.py -- do not edit; run `python -m harness.config_settings_gen`.
Never imported at run time: config_model.Settings names HarnessConfig under TYPE_CHECKING."""
from typing import Any, Literal, overload

from pydantic import BaseModel


class AccessMatrixSettings(BaseModel):
    report_section: bool
    max_questions_per_round: int


class AdaptiveRespinSettings(BaseModel):
    enabled: bool
    max_rounds: int
    min_actionable_confidence: int | float


class AgentDefaultsSettings(BaseModel):
    model: str
    temperature: int | float


class AgentSection(BaseModel):
    enabled: bool | None
    model: str | None
    temperature: int | float | None


class AlertsDiscordSettings(BaseModel):
    webhook_env: str
    webhook_file: str


class AlertsEmailSettings(BaseModel):
    server: str
    port: int
    tls: str
    sender: str
    to: list[str]
    user: str
    secret_env: str
    secret_file: str


class AlertsSettings(BaseModel):
    enabled: bool
    on_run_finished: bool
    on_run_stopped: bool
    on_new_issue: str
    name_host: bool
    max_per_hour: int
    slack: AlertsSlackSettings
    discord: AlertsDiscordSettings
    email: AlertsEmailSettings


class AlertsSlackSettings(BaseModel):
    webhook_env: str
    webhook_file: str


class AnalyzeSettings(BaseModel):
    max_requests: int | None


class AppFilesSettings(BaseModel):
    max_file_mb: int
    max_unpacked_mb: int
    max_entries: int
    max_depth: int
    max_seconds: int


class AppMapSettings(BaseModel):
    report_section: bool


class AuthzSettings(BaseModel):
    protected_paths: dict[str, list[Any]] | None
    owners: dict[str, list[Any]] | None
    self_observed_ownership: bool


class AutonomousDiscoverySettings(BaseModel):
    enabled: bool
    trigger_categories: list[str]
    max_new_requests_per_trigger: int
    candidate_paths: list[str]


class BrowserXssSettings(BaseModel):
    enabled: bool
    wait_ms: int
    max_visits: int
    cdp_endpoint: str


class BusinessContextSettings(BaseModel):
    enabled: bool


class CollaboratorSettings(BaseModel):
    bind_host: str | None
    advertise_host: str | None
    port: int | None
    approved_origin: str | None
    ldap_port: int | None
    approved_ldap_endpoint: str | None
    dns_zone: str | None
    dns_port: int | None


class ConcurrencySettings(BaseModel):
    max_parallel_agents: int
    max_concurrent_validations: int
    early_termination_batch_size: int
    max_parallel_iterative: int


class CoordinatorSettings(BaseModel):
    model: str
    temperature: int | float
    fail_open_mode: str
    cloud_primary: bool
    cloud_model: str | None
    cloud_reasoning: bool
    routing_mode: str
    seed: int | None
    provider: str
    max_body_chars: int
    base_url: str


class CrawlerSettings(BaseModel):
    sitemap_max_urls: int
    lazy_chunks: bool
    well_known_links: bool


class CrossSitePocSettings(BaseModel):
    enabled: bool


class DriverCaptureSettings(BaseModel):
    enabled: bool
    wait_ms: int
    max_captured: int
    spa_navigation: bool
    max_views: int
    max_depth: int
    declared_views: int
    route_probes: int
    file_uploads: bool
    max_uploads: int
    click_explore: bool
    max_clicks_per_view: int
    max_clicks: int
    click_seconds: int
    api_harvest: bool
    api_harvest_max_chunks: int
    api_harvest_max_chunk_bytes: int
    api_harvest_max_probes: int
    api_harvest_infer_required: bool
    api_harvest_max_seeds: int


class EffortBudgetSettings(BaseModel):
    mode: str
    total_tokens: int | None


class EngagementExperimentsSettings(BaseModel):
    enabled: bool
    max_runs: int
    planner: bool


class EngagementFinalPassSettings(BaseModel):
    enabled: bool
    reserve_seconds: int | float


class EngagementFormTemplatesSettings(BaseModel):
    enabled: bool
    baseline: bool
    max_forms: int


class EngagementHiddenInputsSettings(BaseModel):
    enabled: bool
    max_requests_per_endpoint: int
    max_requests: int
    bodies: bool
    vhosts: bool


class EngagementKnowledgeSettings(BaseModel):
    memory_dir: str
    facts: bool
    max_facts: int
    questions: bool


class EngagementLateHoursSettings(BaseModel):
    repeat_suppression: bool
    skip_untestable_shapes: bool
    unconfirmed_streak: int


class EngagementRecrawlSettings(BaseModel):
    enabled: bool
    max_rounds: int
    min_new_routes: int
    max_new_routes: int
    max_routes_per_round: int


class EngagementRetryRoundsSettings(BaseModel):
    enabled: bool
    growth: int | float
    max_rounds: int
    reserve_seconds: int | float
    max_step_budget: int
    breaker_wait_seconds: int | float
    max_idle_rounds: int


class EngagementServerErrorsSettings(BaseModel):
    enabled: bool
    max_lead_confirmations: int


class EngagementSettings(BaseModel):
    practice_targets: list[Any]
    ai_canaries: list[str]
    ai_tools_allowed: list[str]
    source: str
    auto_escalate: bool
    max_auto_escalations: int
    driver_execute: bool
    feature_crawl: bool
    form_templates: EngagementFormTemplatesSettings
    coverage_drive_legs: bool
    discovery_ffuf: bool
    discovery_ffuf_wordlist: str
    discovery_ffuf_image: str
    discovery_recursion_depth: int
    discovery_recursion_max_requests: int
    discovery_state_changing: bool
    hidden_inputs: EngagementHiddenInputsSettings
    coverage_leg_budget: int
    coverage_parameter_field_cap: int
    capture_review_limit: int
    capture_review_seconds: int | float
    coverage_request_reserve: int
    investigation_seconds: int | float
    coverage_drive_seconds: int | float
    coverage_endpoint_check_share: int | float
    coverage_identity_substitution: bool
    coverage_drive_workers: int
    phase_slices: dict[str, int | float]
    review_overlap: bool
    review_on_idle_seconds: int | float
    crawl_per_principal: bool
    recrawl: EngagementRecrawlSettings
    max_precondition_legs: int | str
    discovery_max_endpoints: int
    retry_rounds: EngagementRetryRoundsSettings
    final_pass: EngagementFinalPassSettings
    late_hours: EngagementLateHoursSettings
    coverage_drive_rollover: bool
    server_errors: EngagementServerErrorsSettings
    experiments: EngagementExperimentsSettings
    access_expectations: list[dict[str, Any]]
    client: str
    knowledge: EngagementKnowledgeSettings
    steering: bool
    planted_secrets: bool
    driver_max_requests: int | None
    browser_bindings: list[dict[str, Any]] | None
    declared_workflows: list[Any] | None
    coverage_drive_cases: bool
    coverage_case_budget: int


class EngagementTermsSettings(BaseModel):
    start: Any
    end: Any
    daily_hours: str | None
    timezone: str
    excluded_hosts: list[str]
    forbidden_tool_categories: list[str]
    max_phase: str | None
    target: str | None
    operator: str | None
    internal_addresses: list[str]
    key_issuers: list[str]
    outside_services: list[str]
    audit_targets: list[str]
    one_session_per_account: bool
    password_accounts: list[dict[str, str]]


class EvidencePicturesSettings(BaseModel):
    enabled: bool
    max_per_run: int
    max_bytes: int


class GithubAdvisoriesSettings(BaseModel):
    enabled: bool
    token: str | None
    max_lookups_per_exchange: int
    snapshot_path: str | None
    offline: bool


class HarnessConfig(BaseModel):
    operating_profile: str
    transport: TransportSettings
    ollama: OllamaSettings
    prompt_budget: PromptBudgetSettings
    concurrency: ConcurrencySettings
    model_backups: ModelBackupsSettings
    coordinator: CoordinatorSettings
    adaptive_respin: AdaptiveRespinSettings
    throttle: ThrottleSettings
    models: ModelsSettings
    iterative_agent: IterativeAgentSettings
    browser_xss: BrowserXssSettings
    driver_capture: DriverCaptureSettings
    cross_site_poc: CrossSitePocSettings
    engagement: EngagementSettings
    web_search: WebSearchSettings
    business_context: BusinessContextSettings
    retry_budget: RetryBudgetSettings
    agent_defaults: AgentDefaultsSettings
    agents: dict[str, AgentSection]
    privacy: PrivacySettings
    github_advisories: GithubAdvisoriesSettings
    package_registry_checks: PackageRegistryChecksSettings
    kev_check: KevCheckSettings
    effort_budget: EffortBudgetSettings
    server: ServerSettings
    validators: ValidatorsSettings
    mail_sink: MailSinkSettings
    app_files: AppFilesSettings
    source: SourceSettings
    autonomous_discovery: AutonomousDiscoverySettings
    surface_prioritization: SurfacePrioritizationSettings
    oracle: OracleSettings
    reporting: ReportingSettings
    access_matrix: AccessMatrixSettings
    app_map: AppMapSettings
    writeups: WriteupsSettings
    pattern_memory: PatternMemorySettings
    store: StoreSettings
    runs: RunsSettings
    alerts: AlertsSettings
    evidence_pictures: EvidencePicturesSettings
    outside_tools: OutsideToolsSettings
    outside_names: OutsideNamesSettings
    team: TeamSettings
    authz: AuthzSettings
    analyze: AnalyzeSettings | None
    collaborator: CollaboratorSettings | None
    security: SecuritySettings
    traffic_marker: TrafficMarkerSettings
    leg_self_test: LegSelfTestSettings
    engagement_terms: EngagementTermsSettings
    unsafe_mode: UnsafeModeSettings
    unsafe_agent: UnsafeAgentSettings
    crawler: CrawlerSettings


class IterativeAgentSettings(BaseModel):
    enabled: bool
    max_steps: int
    model_error_retries: int
    history_window: int
    max_requests: int | None


class KevCheckSettings(BaseModel):
    enabled: bool
    local_file: str | None
    cache_ttl_hours: int | float


class LegSelfTestSettings(BaseModel):
    enabled: bool


class MailSinkSettings(BaseModel):
    enabled: bool
    listen: str
    folder: str
    catcher: str
    addresses: dict[str, Any]
    max_message_bytes: int
    max_messages: int
    max_connections: int
    connection_seconds: int | float
    max_mails: int
    seconds_between_mails: int | float
    wait_seconds: int | float


class ModelBackupsSettings(BaseModel):
    coordinator: list[str | dict[str, Any]]
    agents: list[str | dict[str, Any]]
    iterative: list[str | dict[str, Any]]
    helpers: list[str | dict[str, Any]]
    off_machine_allowed: list[str]


class ModelsSettings(BaseModel):
    cloud: list[str]


class OllamaRateLimitSettings(BaseModel):
    enabled: bool
    burst_calls: int
    calls_per_minute: int
    max_wait_seconds: int
    local_models: bool


class OllamaRecordSettings(BaseModel):
    enabled: bool
    directory: str
    bodies: bool
    max_call_bytes: int
    max_run_bytes: int


class OllamaSettings(BaseModel):
    base_url: str
    timeout_seconds: int
    transient_retries: int
    allow_cloud_models: bool
    own_hosts: list[str]
    forwards_remote: bool
    api_key_env: str | None
    private_routing: bool
    mask_unlabelled_secrets: bool
    max_cost_usd: int | float | None
    price_per_million: dict[str, int | float] | None
    rate_limit: OllamaRateLimitSettings
    record: OllamaRecordSettings
    num_ctx: int | None
    seed: int | None
    think: bool | list[str] | None
    api: str | None
    max_output_tokens: int | None
    reasoning_effort: str | None


class OracleSettings(BaseModel):
    enabled: bool
    n_required: int
    safe_passive_default: bool
    read_only_default: bool


class OutsideNamesSettings(BaseModel):
    enabled: bool
    certificate_logs: bool
    web_archive: bool
    github_search: bool
    breaches: bool
    dns: bool
    firewall: bool
    max_names: int
    max_requests: int
    pause_seconds: int | float


class OutsideToolsCommixSettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class OutsideToolsDalfoxSettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class OutsideToolsGarakSettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class OutsideToolsMetasploitSettings(BaseModel):
    enabled: bool
    report_file: str


class OutsideToolsNiktoSettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class OutsideToolsNucleiSettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class OutsideToolsOpenvasSettings(BaseModel):
    enabled: bool
    report_file: str


class OutsideToolsProwlerSettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class OutsideToolsSettings(BaseModel):
    enabled: bool
    max_leads: int
    nuclei: OutsideToolsNucleiSettings
    nikto: OutsideToolsNiktoSettings
    wapiti: OutsideToolsWapitiSettings
    testssl: OutsideToolsTestsslSettings
    dalfox: OutsideToolsDalfoxSettings
    commix: OutsideToolsCommixSettings
    garak: OutsideToolsGarakSettings
    prowler: OutsideToolsProwlerSettings
    trivy: OutsideToolsTrivySettings
    openvas: OutsideToolsOpenvasSettings
    metasploit: OutsideToolsMetasploitSettings


class OutsideToolsTestsslSettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class OutsideToolsTrivySettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class OutsideToolsWapitiSettings(BaseModel):
    enabled: bool
    image: str
    max_requests: int
    max_seconds: int


class PackageRegistryChecksSettings(BaseModel):
    enabled: bool
    minimum_age_days: int | float


class PatternMemorySettings(BaseModel):
    enabled: bool
    path: str | None
    skip_known_failures: bool


class PrivacySettings(BaseModel):
    external_lookups: bool


class PromptBudgetSettings(BaseModel):
    model_context_tokens: int | None
    answer_tokens: int
    unknown_context_tokens: int


class ReportingSettings(BaseModel):
    quarantine_unverified_leads: bool
    gate_low_confidence_generic: bool
    generic_confidence_floor: int | float
    gate_uncorroborated_catchall: bool
    handoff_section: bool
    guardrail_section: bool
    scanner_overlap_appendix: bool
    cvss: bool
    severity_calibration: bool
    privileged_principals: list[Any]
    passive_hygiene: bool


class RetryBudgetSettings(BaseModel):
    max_retries: int
    max_agents: int
    max_tokens_per_vuln: int
    stop_on_found: bool
    min_actionable_confidence: int | float


class RunsHypothesisCacheSettings(BaseModel):
    enabled: bool


class RunsSettings(BaseModel):
    max_requests: int | None
    hypothesis_cache: RunsHypothesisCacheSettings
    journal: bool
    output_dir: str | None
    cache_namespace: str | None
    request_timeout_seconds: int | float


class SecuritySettings(BaseModel):
    pin_connect_address: bool
    tool_egress_proxy: bool


class ServerSettings(BaseModel):
    host: str
    port: int
    auth_token: str | None
    allowed_hosts: list[Any]
    max_body_chars: int
    enable_wipe_endpoint: bool
    trusted_hosts: list[str] | None


class SessionProbe(BaseModel):
    path: str | None
    method: str | None
    expect_status: int | list[int] | None


class SourceFixSettings(BaseModel):
    model: str
    image: str
    port: int
    max_seconds: int
    ready_seconds: int


class SourceLikelihoodSettings(BaseModel):
    epss_file: str


class SourcePackagesSettings(BaseModel):
    enabled: bool
    ask_registries: bool
    max_names: int
    pause_seconds: int | float


class SourceScannersBanditSettings(BaseModel):
    enabled: bool
    image: str


class SourceScannersGitleaksSettings(BaseModel):
    enabled: bool
    image: str


class SourceScannersOpengrepSettings(BaseModel):
    enabled: bool
    image: str


class SourceScannersSettings(BaseModel):
    enabled: bool
    max_seconds: int
    max_leads: int
    opengrep: SourceScannersOpengrepSettings
    bandit: SourceScannersBanditSettings
    gitleaks: SourceScannersGitleaksSettings
    trufflehog: SourceScannersTrufflehogSettings
    trivy: SourceScannersTrivySettings


class SourceScannersTrivySettings(BaseModel):
    enabled: bool
    image: str
    database: str


class SourceScannersTrufflehogSettings(BaseModel):
    enabled: bool
    image: str


class SourceSettings(BaseModel):
    max_files: int
    max_file_mb: int
    max_total_mb: int
    max_depth: int
    max_seconds: int
    max_seeds: int
    max_leads: int
    scanners: SourceScannersSettings
    packages: SourcePackagesSettings
    likelihood: SourceLikelihoodSettings
    text_to_outside_models: bool
    build: str
    test: str
    start: str
    fix: SourceFixSettings
    pull_request_repository: str


class StatedCookie(BaseModel):
    same_site: str
    secure: bool
    partitioned: bool


class StoreSettings(BaseModel):
    evidence_retention_days: int | float
    engagement_retention_days: int | float


class SurfacePrioritizationSettings(BaseModel):
    enabled: bool
    model: str
    temperature: int | float
    max_items_per_call: int


class TeamSettings(BaseModel):
    enabled: bool
    tool_calls_per_minute: int
    tool_starts_per_hour: int


class ThrottleAdaptiveSettings(BaseModel):
    enabled: bool
    max_park_seconds: int
    default_park_seconds: int


class ThrottleSettings(BaseModel):
    max_requests_per_second: int
    adaptive: ThrottleAdaptiveSettings


class TrafficMarkerSettings(BaseModel):
    enabled: bool
    header: str
    value: str


class TransportBackoffSettings(BaseModel):
    enabled: bool
    statuses: list[int]
    initial_seconds: int | float
    max_seconds: int | float
    max_retry_after_seconds: int | float
    max_wait_seconds: int | float
    max_retries: int


class TransportIdentificationSettings(BaseModel):
    enabled: bool
    origins: list[Any]
    label: str
    reference: str


class TransportSessionFreshnessSettings(BaseModel):
    enabled: bool
    window: int
    min_denials: int
    min_routes: int
    denial_rate: int | float


class TransportSettings(BaseModel):
    tls: TransportTlsSettings
    session_probe: SessionProbe | None
    max_session_refreshes: int
    session_freshness: TransportSessionFreshnessSettings
    route_5xx_threshold: int
    route_circuit_cooldown_seconds: int
    backoff: TransportBackoffSettings
    max_in_flight_per_origin: int
    max_seconds_per_answer: int | float
    max_answer_bytes: int
    burst_sync: str
    identification: TransportIdentificationSettings
    http2: bool | None
    captured_only: bool
    form_prerequisites: bool
    excluded_path_prefixes: list[str]


class TransportTlsSettings(BaseModel):
    ca_bundle: str | None
    fixture_insecure_origins: list[str]
    fixture_insecure_reason: str | None


class UnsafeAgentLimitsSettings(BaseModel):
    max_turns: int
    max_tokens: int
    max_sends: int
    wall_clock_seconds: int | float
    recon_steps: int


class UnsafeAgentSettings(BaseModel):
    limits: UnsafeAgentLimitsSettings
    shell_tools: bool
    scripts: bool
    supervisor: UnsafeAgentSupervisorSettings


class UnsafeAgentSupervisorSettings(BaseModel):
    enabled: bool
    model: str
    max_reviews: int
    min_turns_between: int


class UnsafeModeSettings(BaseModel):
    enabled: bool


class ValidatorSection(BaseModel):
    enabled: bool | None
    timeout: int | float | None
    def __getattr__(self, name: str) -> Any: ...


class ValidatorsAccessBypassSettings(BaseModel):
    enabled: bool
    timeout: int | float
    older_api_versions: bool
    duplicate_parameters: bool


class ValidatorsAiApplicationsSettings(BaseModel):
    instructions_leak: bool
    tools: bool
    mcp_servers: bool
    max_questions: int
    max_question_chars: int
    max_fields: int
    pause_seconds: int | float
    answer_seconds: int | float
    enabled: bool | None


class ValidatorsArgumentOptionSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int


class ValidatorsAuthSequenceSettings(BaseModel):
    confirm_lookup: bool
    timeout: int | float | None
    enabled: bool | None


class ValidatorsAuthzReadsSettings(BaseModel):
    enabled: bool
    header_identity: bool
    owner_filters: bool
    id_variants: bool
    expansion: bool
    max_sends_per_endpoint: int
    timeout: int | float
    account_ids: dict[str, Any]


class ValidatorsBrowserIsolationSettings(BaseModel):
    enabled: bool
    max_pages: int
    page_timeout: int | float
    wait_ms: int
    stated_cookies: dict[str, dict[str, StatedCookie]]


class ValidatorsBrowserMessagesSettings(BaseModel):
    enabled: bool
    max_pages: int
    page_timeout: int | float
    wait_ms: int


class ValidatorsBrowserStorageSettings(BaseModel):
    enabled: bool
    stored_credentials: bool
    login_form: bool
    logout: bool
    cached_pages: bool
    script_policy: bool
    service_worker: bool
    max_pages: int
    page_timeout: int | float
    wait_ms: int


class ValidatorsBusinessFlowSettings(BaseModel):
    enabled: bool
    read_backs: list[str]
    mfa_status_reads: list[str]
    max_variants: int
    settlement_race: bool
    race_copies: int
    coupons: dict[str, Any] | None


class ValidatorsChallengeEchoSettings(BaseModel):
    enabled: bool
    timeout: int | float
    confirm: bool
    active_submit: bool
    max_submissions: int


class ValidatorsClientInjectionSettings(BaseModel):
    enabled: bool
    max_pages: int
    page_timeout: int | float
    wait_ms: int


class ValidatorsCodeEvalSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int


class ValidatorsCommandInjectionSettings(BaseModel):
    enabled: bool
    timeout: int | float


class ValidatorsCrossIdentitySettings(BaseModel):
    enabled: bool
    auto_arm: bool
    timeout: int | float
    max_identities: int
    role_header_variant: bool
    delete_restore_method: str | None


class ValidatorsDeserializationSettings(BaseModel):
    enabled: bool
    execution_proof: bool
    timeout: int | float | None


class ValidatorsEncodingParitySettings(BaseModel):
    enabled: bool


class ValidatorsExecutionProofSettings(BaseModel):
    max_payloads_per_input: int
    max_inputs: int
    repeats: int
    wait_seconds: int | float
    enabled: bool | None


class ValidatorsExportFormulaSettings(BaseModel):
    enabled: bool


class ValidatorsFormatStringSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int


class ValidatorsGraphqlAuthzSettings(BaseModel):
    enabled: bool
    query_as_read: bool
    checks: list[str]
    max_sends_per_operation: int
    max_identities: int
    max_foreign_ids: int
    candidate_ids: list[Any]
    timeout: int | float


class ValidatorsGraphqlSettings(BaseModel):
    enabled: bool
    timeout: int | float
    suggestions: bool
    max_suggestion_sends: int


class ValidatorsHttpRequestSmugglingSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_redirects: int
    raw_wire: bool
    http2_downgrade: bool
    ignored_length: bool
    early_answer: bool
    request_capture: bool
    answer_timeout: int | float
    seconds_between_rounds: int | float
    max_requests: int


class ValidatorsIdentityDriftSettings(BaseModel):
    enabled: bool
    max_variants: int
    mail_domains: list[Any]


class ValidatorsInbandInjectionSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_sends: int


class ValidatorsJndiInjectionSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_headers: int
    max_params: int
    modes: list[str]


class ValidatorsJwtForgeSettings(BaseModel):
    enabled: bool
    timeout: int | float
    key_sources: bool


class ValidatorsLeakedKeySettings(BaseModel):
    enabled: bool
    max_keys: int
    pause_seconds: int | float


class ValidatorsMailCommandSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int


class ValidatorsMailHeaderSettings(BaseModel):
    enabled: bool
    own_forms: list[Any]


class ValidatorsMessageChecksSettings(BaseModel):
    soap_action: bool
    xml_value: bool
    stream_event: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int
    enabled: bool | None


class ValidatorsMessagesSettings(BaseModel):
    soap: bool
    event_streams: bool
    grpc_web: bool
    websocket: bool
    read_messages: list[Any]
    max_messages: int
    connection_seconds: int | float
    max_stream_bytes: int
    enabled: bool | None


class ValidatorsOauthSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_redirects: int
    complete_flows: bool
    max_clients: int
    max_flows: int
    max_steps: int
    max_requests: int
    max_writes: int
    proof_repeats: int


class ValidatorsOneTimeCredentialSettings(BaseModel):
    enabled: bool
    burst_size: int
    totp_step: int
    totp_margin_seconds: int | float
    read_path: str


class ValidatorsOpenRedirectSettings(BaseModel):
    enabled: bool
    timeout: int | float


class ValidatorsOptimisticLockSettings(BaseModel):
    enabled: bool
    token_required_paths: list[Any]


class ValidatorsPaddingOracleSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int
    seconds_between_requests: int | float


class ValidatorsPageDirectivesSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int


class ValidatorsParserDisagreementSettings(BaseModel):
    enabled: bool
    timeout: int | float


class ValidatorsPasswordChecksSettings(BaseModel):
    enabled: bool
    max_tries_per_account: int
    max_tries_per_login: int
    pause_seconds: int | float
    password_file: str
    company: str


class ValidatorsPathTraversalSettings(BaseModel):
    enabled: bool
    timeout: int | float


class ValidatorsPlatformPacksPacksSettings(BaseModel):
    aspnet: bool
    django: bool
    drupal: bool
    fastapi: bool
    flask: bool
    github_enterprise: bool
    gitlab: bool
    go: bool
    grafana: bool
    jenkins: bool
    joomla: bool
    magento: bool
    moodle: bool
    nestjs: bool
    nextjs: bool
    php: bool
    prestashop: bool
    prometheus: bool
    rails: bool
    spring_actuator: bool
    spring_boot: bool
    vault: bool
    wordpress: bool


class ValidatorsPlatformPacksSettings(BaseModel):
    enabled: bool
    max_requests_per_pack: int
    max_requests: int
    packs: ValidatorsPlatformPacksPacksSettings


class ValidatorsPromptCanarySettings(BaseModel):
    enabled: bool
    documents: bool
    timeout: int | float


class ValidatorsPrototypePollutionSettings(BaseModel):
    enabled: bool
    timeout: int | float


class ValidatorsPseudoHeadersSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_requests: int
    seconds_between_requests: int | float


class ValidatorsPublicBackendsSettings(BaseModel):
    enabled: bool
    shared_projects: list[Any]


class ValidatorsQueryInjectionSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_sends_per_input: int
    max_inputs: int
    more_languages: bool


class ValidatorsRateLimitSettings(BaseModel):
    enabled: bool
    timeout: int | float
    min_attempts: int
    confirm_reset_answer: bool


class ValidatorsRepeatedParametersSettings(BaseModel):
    enabled: bool


class ValidatorsResetFlowSettings(BaseModel):
    enabled: bool
    max_requests: int
    max_wait_seconds: int


class ValidatorsResetTokenSettings(BaseModel):
    enabled: bool
    timeout: int | float
    samples: int


class ValidatorsSamlSignatureSettings(BaseModel):
    enabled: bool
    timeout: int | float
    wrapping: bool


class ValidatorsServiceExposureInfrastructureSettings(BaseModel):
    enabled: bool
    max_requests: int
    advisory_file: str


class ValidatorsServiceExposureSettings(BaseModel):
    enabled: bool
    ports: list[int]
    pause_seconds: int | float
    wait_seconds: int | float
    max_hosts: int
    max_requests: int
    ai_services: bool
    infrastructure: ValidatorsServiceExposureInfrastructureSettings


class ValidatorsSessionIdentitySettings(BaseModel):
    puzzling: bool
    parallel_sessions: bool
    computable_ids: bool
    lookalike_names: bool
    cookie_prefixes: bool
    captcha: bool
    passkeys: bool
    max_requests: int
    max_candidates: int
    enabled: bool | None


class ValidatorsSettingAuditAwsSettings(BaseModel):
    enabled: bool
    account_file: str
    account_env: str
    allow_writing_account: bool
    regions: list[str]


class ValidatorsSettingAuditAzureSettings(BaseModel):
    enabled: bool
    account_file: str
    account_env: str
    allow_writing_account: bool


class ValidatorsSettingAuditDockerSettings(BaseModel):
    enabled: bool
    allow_writing_account: bool


class ValidatorsSettingAuditEntraSettings(BaseModel):
    enabled: bool
    account_file: str
    account_env: str
    allow_writing_account: bool


class ValidatorsSettingAuditGcpSettings(BaseModel):
    enabled: bool
    account_file: str
    account_env: str
    allow_writing_account: bool


class ValidatorsSettingAuditKubernetesSettings(BaseModel):
    enabled: bool
    account_file: str
    account_env: str
    allow_writing_account: bool


class ValidatorsSettingAuditSettings(BaseModel):
    enabled: bool
    max_requests: int
    pause_seconds: int | float
    aws: ValidatorsSettingAuditAwsSettings
    azure: ValidatorsSettingAuditAzureSettings
    entra: ValidatorsSettingAuditEntraSettings
    gcp: ValidatorsSettingAuditGcpSettings
    kubernetes: ValidatorsSettingAuditKubernetesSettings
    docker: ValidatorsSettingAuditDockerSettings


class ValidatorsSettings(BaseModel):
    enabled: bool
    active_enabled: bool
    allow_mutating_replay: bool
    confirm_replay: bool
    structured_proof_controls: bool
    max_burst_size: int
    sqlmap: ValidatorsSqlmapSettings
    cross_identity: ValidatorsCrossIdentitySettings
    command_injection: ValidatorsCommandInjectionSettings
    timing_proof: ValidatorsTimingProofSettings
    query_injection: ValidatorsQueryInjectionSettings
    code_eval: ValidatorsCodeEvalSettings
    argument_option: ValidatorsArgumentOptionSettings
    page_directives: ValidatorsPageDirectivesSettings
    authz_reads: ValidatorsAuthzReadsSettings
    graphql_authz: ValidatorsGraphqlAuthzSettings
    jndi_injection: ValidatorsJndiInjectionSettings
    ssti: ValidatorsSstiSettings
    deserialization: ValidatorsDeserializationSettings
    execution_proof: ValidatorsExecutionProofSettings
    path_traversal: ValidatorsPathTraversalSettings
    open_redirect: ValidatorsOpenRedirectSettings
    verb_tamper: ValidatorsVerbTamperSettings
    inband_injection: ValidatorsInbandInjectionSettings
    jwt_forge: ValidatorsJwtForgeSettings
    saml_signature: ValidatorsSamlSignatureSettings
    access_bypass: ValidatorsAccessBypassSettings
    graphql: ValidatorsGraphqlSettings
    rate_limit: ValidatorsRateLimitSettings
    auth_sequence: ValidatorsAuthSequenceSettings
    challenge_echo: ValidatorsChallengeEchoSettings
    reset_token: ValidatorsResetTokenSettings
    toctou: ValidatorsToctouSettings
    write_integrity: ValidatorsWriteIntegritySettings
    encoding_parity: ValidatorsEncodingParitySettings
    http_request_smuggling: ValidatorsHttpRequestSmugglingSettings
    web_cache_deception: ValidatorsWebCacheDeceptionSettings
    prototype_pollution: ValidatorsPrototypePollutionSettings
    business_flow: ValidatorsBusinessFlowSettings
    identity_drift: ValidatorsIdentityDriftSettings
    workflow_misuse: ValidatorsWorkflowMisuseSettings
    public_backends: ValidatorsPublicBackendsSettings
    service_exposure: ValidatorsServiceExposureSettings
    leaked_key: ValidatorsLeakedKeySettings
    setting_audit: ValidatorsSettingAuditSettings
    platform_packs: ValidatorsPlatformPacksSettings
    uniqueness_race: ValidatorsUniquenessRaceSettings
    one_time_credential: ValidatorsOneTimeCredentialSettings
    prompt_canary: ValidatorsPromptCanarySettings
    ai_applications: ValidatorsAiApplicationsSettings
    optimistic_lock: ValidatorsOptimisticLockSettings
    browser_messages: ValidatorsBrowserMessagesSettings
    client_injection: ValidatorsClientInjectionSettings
    browser_isolation: ValidatorsBrowserIsolationSettings
    browser_storage: ValidatorsBrowserStorageSettings
    type_confusion: ValidatorsTypeConfusionSettings
    repeated_parameters: ValidatorsRepeatedParametersSettings
    parser_disagreement: ValidatorsParserDisagreementSettings
    oauth: ValidatorsOauthSettings
    session_identity: ValidatorsSessionIdentitySettings
    password_checks: ValidatorsPasswordChecksSettings
    reset_flow: ValidatorsResetFlowSettings
    mail_header: ValidatorsMailHeaderSettings
    mail_command: ValidatorsMailCommandSettings
    export_formula: ValidatorsExportFormulaSettings
    messages: ValidatorsMessagesSettings
    message_checks: ValidatorsMessageChecksSettings
    ssrf: ValidatorsSsrfSettings
    upload_depth: ValidatorsUploadDepthSettings
    format_string: ValidatorsFormatStringSettings
    padding_oracle: ValidatorsPaddingOracleSettings
    weak_cipher: ValidatorsWeakCipherSettings
    pseudo_headers: ValidatorsPseudoHeadersSettings
    plan_dispatch_max: int | None
    oob_callbacks_enabled: bool | None
    mutating_ceiling_by_check: dict[str, int] | None
    max_mutating_requests_per_finding: int | None


class ValidatorsSqlmapSettings(BaseModel):
    enabled: bool
    binary: str
    timeout_seconds: int
    level: int
    risk: int
    create_endpoint_max_requests: int
    endpoint_family_seconds: int
    container_image: str | None


class ValidatorsSsrfSettings(BaseModel):
    cloud_metadata: bool
    internal_services: bool
    other_protocols: bool
    filter_ways: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int
    enabled: bool | None


class ValidatorsSstiSettings(BaseModel):
    enabled: bool
    timeout: int | float
    execution_proof: bool


class ValidatorsTimingProofSettings(BaseModel):
    enabled: bool
    max_delay_seconds: int
    max_requests_per_input: int
    max_inputs: int


class ValidatorsToctouSettings(BaseModel):
    enabled: bool
    timeout: int | float
    burst_size: int


class ValidatorsTypeConfusionSettings(BaseModel):
    enabled: bool


class ValidatorsUniquenessRaceSettings(BaseModel):
    enabled: bool
    burst_size: int
    mail_domains: list[Any]


class ValidatorsUploadDepthSettings(BaseModel):
    photo_location: bool
    two_kinds: bool
    active_content: bool
    server_settings: bool
    file_tools: bool
    remote_include: bool
    archive_paths: bool
    upload_race: bool
    max_files: int
    max_bytes: int
    callback_timeout: int | float
    enabled: bool | None


class ValidatorsVerbTamperSettings(BaseModel):
    enabled: bool
    timeout: int | float
    try_mutating_methods: bool


class ValidatorsWeakCipherSettings(BaseModel):
    enabled: bool
    timeout: int | float
    max_requests_per_input: int
    max_inputs: int
    seconds_between_requests: int | float


class ValidatorsWebCacheDeceptionSettings(BaseModel):
    enabled: bool


class ValidatorsWorkflowMisuseSettings(BaseModel):
    enabled: bool


class ValidatorsWriteIntegritySettings(BaseModel):
    enabled: bool
    restore_routes: list[str]
    allow_unrestorable_self_service_creates: bool


class WebSearchSettings(BaseModel):
    enabled: bool
    url: str
    key_env: str | None
    key_header: str
    max_questions: int
    max_results: int
    max_chars: int


class WriteupsSettings(BaseModel):
    export_markdown: bool
    model_phrasing: bool
    model: str


@overload
def typed_section(name: Literal['operating_profile'], values: dict[str, Any] | None = None) -> str: ...
@overload
def typed_section(name: Literal['transport'], values: dict[str, Any] | None = None) -> TransportSettings: ...
@overload
def typed_section(name: Literal['ollama'], values: dict[str, Any] | None = None) -> OllamaSettings: ...
@overload
def typed_section(name: Literal['prompt_budget'], values: dict[str, Any] | None = None) -> PromptBudgetSettings: ...
@overload
def typed_section(name: Literal['concurrency'], values: dict[str, Any] | None = None) -> ConcurrencySettings: ...
@overload
def typed_section(name: Literal['model_backups'], values: dict[str, Any] | None = None) -> ModelBackupsSettings: ...
@overload
def typed_section(name: Literal['coordinator'], values: dict[str, Any] | None = None) -> CoordinatorSettings: ...
@overload
def typed_section(name: Literal['adaptive_respin'], values: dict[str, Any] | None = None) -> AdaptiveRespinSettings: ...
@overload
def typed_section(name: Literal['throttle'], values: dict[str, Any] | None = None) -> ThrottleSettings: ...
@overload
def typed_section(name: Literal['models'], values: dict[str, Any] | None = None) -> ModelsSettings: ...
@overload
def typed_section(name: Literal['iterative_agent'], values: dict[str, Any] | None = None) -> IterativeAgentSettings: ...
@overload
def typed_section(name: Literal['browser_xss'], values: dict[str, Any] | None = None) -> BrowserXssSettings: ...
@overload
def typed_section(name: Literal['driver_capture'], values: dict[str, Any] | None = None) -> DriverCaptureSettings: ...
@overload
def typed_section(name: Literal['cross_site_poc'], values: dict[str, Any] | None = None) -> CrossSitePocSettings: ...
@overload
def typed_section(name: Literal['engagement'], values: dict[str, Any] | None = None) -> EngagementSettings: ...
@overload
def typed_section(name: Literal['web_search'], values: dict[str, Any] | None = None) -> WebSearchSettings: ...
@overload
def typed_section(name: Literal['business_context'], values: dict[str, Any] | None = None) -> BusinessContextSettings: ...
@overload
def typed_section(name: Literal['retry_budget'], values: dict[str, Any] | None = None) -> RetryBudgetSettings: ...
@overload
def typed_section(name: Literal['agent_defaults'], values: dict[str, Any] | None = None) -> AgentDefaultsSettings: ...
@overload
def typed_section(name: Literal['agents'], values: dict[str, Any] | None = None) -> dict[str, AgentSection]: ...
@overload
def typed_section(name: Literal['privacy'], values: dict[str, Any] | None = None) -> PrivacySettings: ...
@overload
def typed_section(name: Literal['github_advisories'], values: dict[str, Any] | None = None) -> GithubAdvisoriesSettings: ...
@overload
def typed_section(name: Literal['package_registry_checks'], values: dict[str, Any] | None = None) -> PackageRegistryChecksSettings: ...
@overload
def typed_section(name: Literal['kev_check'], values: dict[str, Any] | None = None) -> KevCheckSettings: ...
@overload
def typed_section(name: Literal['effort_budget'], values: dict[str, Any] | None = None) -> EffortBudgetSettings: ...
@overload
def typed_section(name: Literal['server'], values: dict[str, Any] | None = None) -> ServerSettings: ...
@overload
def typed_section(name: Literal['validators'], values: dict[str, Any] | None = None) -> ValidatorsSettings: ...
@overload
def typed_section(name: Literal['mail_sink'], values: dict[str, Any] | None = None) -> MailSinkSettings: ...
@overload
def typed_section(name: Literal['app_files'], values: dict[str, Any] | None = None) -> AppFilesSettings: ...
@overload
def typed_section(name: Literal['source'], values: dict[str, Any] | None = None) -> SourceSettings: ...
@overload
def typed_section(name: Literal['autonomous_discovery'], values: dict[str, Any] | None = None) -> AutonomousDiscoverySettings: ...
@overload
def typed_section(name: Literal['surface_prioritization'], values: dict[str, Any] | None = None) -> SurfacePrioritizationSettings: ...
@overload
def typed_section(name: Literal['oracle'], values: dict[str, Any] | None = None) -> OracleSettings: ...
@overload
def typed_section(name: Literal['reporting'], values: dict[str, Any] | None = None) -> ReportingSettings: ...
@overload
def typed_section(name: Literal['access_matrix'], values: dict[str, Any] | None = None) -> AccessMatrixSettings: ...
@overload
def typed_section(name: Literal['app_map'], values: dict[str, Any] | None = None) -> AppMapSettings: ...
@overload
def typed_section(name: Literal['writeups'], values: dict[str, Any] | None = None) -> WriteupsSettings: ...
@overload
def typed_section(name: Literal['pattern_memory'], values: dict[str, Any] | None = None) -> PatternMemorySettings: ...
@overload
def typed_section(name: Literal['store'], values: dict[str, Any] | None = None) -> StoreSettings: ...
@overload
def typed_section(name: Literal['runs'], values: dict[str, Any] | None = None) -> RunsSettings: ...
@overload
def typed_section(name: Literal['alerts'], values: dict[str, Any] | None = None) -> AlertsSettings: ...
@overload
def typed_section(name: Literal['evidence_pictures'], values: dict[str, Any] | None = None) -> EvidencePicturesSettings: ...
@overload
def typed_section(name: Literal['outside_tools'], values: dict[str, Any] | None = None) -> OutsideToolsSettings: ...
@overload
def typed_section(name: Literal['outside_names'], values: dict[str, Any] | None = None) -> OutsideNamesSettings: ...
@overload
def typed_section(name: Literal['team'], values: dict[str, Any] | None = None) -> TeamSettings: ...
@overload
def typed_section(name: Literal['authz'], values: dict[str, Any] | None = None) -> AuthzSettings: ...
@overload
def typed_section(name: Literal['analyze'], values: dict[str, Any] | None = None) -> AnalyzeSettings | None: ...
@overload
def typed_section(name: Literal['collaborator'], values: dict[str, Any] | None = None) -> CollaboratorSettings | None: ...
@overload
def typed_section(name: Literal['security'], values: dict[str, Any] | None = None) -> SecuritySettings: ...
@overload
def typed_section(name: Literal['traffic_marker'], values: dict[str, Any] | None = None) -> TrafficMarkerSettings: ...
@overload
def typed_section(name: Literal['leg_self_test'], values: dict[str, Any] | None = None) -> LegSelfTestSettings: ...
@overload
def typed_section(name: Literal['engagement_terms'], values: dict[str, Any] | None = None) -> EngagementTermsSettings: ...
@overload
def typed_section(name: Literal['unsafe_mode'], values: dict[str, Any] | None = None) -> UnsafeModeSettings: ...
@overload
def typed_section(name: Literal['unsafe_agent'], values: dict[str, Any] | None = None) -> UnsafeAgentSettings: ...
@overload
def typed_section(name: Literal['crawler'], values: dict[str, Any] | None = None) -> CrawlerSettings: ...
@overload
def typed_section(name: str, values: dict[str, Any] | None = None) -> Any: ...
@overload
def section_from(name: Literal['operating_profile'], value: Any) -> str: ...
@overload
def section_from(name: Literal['transport'], value: Any) -> TransportSettings: ...
@overload
def section_from(name: Literal['ollama'], value: Any) -> OllamaSettings: ...
@overload
def section_from(name: Literal['prompt_budget'], value: Any) -> PromptBudgetSettings: ...
@overload
def section_from(name: Literal['concurrency'], value: Any) -> ConcurrencySettings: ...
@overload
def section_from(name: Literal['model_backups'], value: Any) -> ModelBackupsSettings: ...
@overload
def section_from(name: Literal['coordinator'], value: Any) -> CoordinatorSettings: ...
@overload
def section_from(name: Literal['adaptive_respin'], value: Any) -> AdaptiveRespinSettings: ...
@overload
def section_from(name: Literal['throttle'], value: Any) -> ThrottleSettings: ...
@overload
def section_from(name: Literal['models'], value: Any) -> ModelsSettings: ...
@overload
def section_from(name: Literal['iterative_agent'], value: Any) -> IterativeAgentSettings: ...
@overload
def section_from(name: Literal['browser_xss'], value: Any) -> BrowserXssSettings: ...
@overload
def section_from(name: Literal['driver_capture'], value: Any) -> DriverCaptureSettings: ...
@overload
def section_from(name: Literal['cross_site_poc'], value: Any) -> CrossSitePocSettings: ...
@overload
def section_from(name: Literal['engagement'], value: Any) -> EngagementSettings: ...
@overload
def section_from(name: Literal['web_search'], value: Any) -> WebSearchSettings: ...
@overload
def section_from(name: Literal['business_context'], value: Any) -> BusinessContextSettings: ...
@overload
def section_from(name: Literal['retry_budget'], value: Any) -> RetryBudgetSettings: ...
@overload
def section_from(name: Literal['agent_defaults'], value: Any) -> AgentDefaultsSettings: ...
@overload
def section_from(name: Literal['agents'], value: Any) -> dict[str, AgentSection]: ...
@overload
def section_from(name: Literal['privacy'], value: Any) -> PrivacySettings: ...
@overload
def section_from(name: Literal['github_advisories'], value: Any) -> GithubAdvisoriesSettings: ...
@overload
def section_from(name: Literal['package_registry_checks'], value: Any) -> PackageRegistryChecksSettings: ...
@overload
def section_from(name: Literal['kev_check'], value: Any) -> KevCheckSettings: ...
@overload
def section_from(name: Literal['effort_budget'], value: Any) -> EffortBudgetSettings: ...
@overload
def section_from(name: Literal['server'], value: Any) -> ServerSettings: ...
@overload
def section_from(name: Literal['validators'], value: Any) -> ValidatorsSettings: ...
@overload
def section_from(name: Literal['mail_sink'], value: Any) -> MailSinkSettings: ...
@overload
def section_from(name: Literal['app_files'], value: Any) -> AppFilesSettings: ...
@overload
def section_from(name: Literal['source'], value: Any) -> SourceSettings: ...
@overload
def section_from(name: Literal['autonomous_discovery'], value: Any) -> AutonomousDiscoverySettings: ...
@overload
def section_from(name: Literal['surface_prioritization'], value: Any) -> SurfacePrioritizationSettings: ...
@overload
def section_from(name: Literal['oracle'], value: Any) -> OracleSettings: ...
@overload
def section_from(name: Literal['reporting'], value: Any) -> ReportingSettings: ...
@overload
def section_from(name: Literal['access_matrix'], value: Any) -> AccessMatrixSettings: ...
@overload
def section_from(name: Literal['app_map'], value: Any) -> AppMapSettings: ...
@overload
def section_from(name: Literal['writeups'], value: Any) -> WriteupsSettings: ...
@overload
def section_from(name: Literal['pattern_memory'], value: Any) -> PatternMemorySettings: ...
@overload
def section_from(name: Literal['store'], value: Any) -> StoreSettings: ...
@overload
def section_from(name: Literal['runs'], value: Any) -> RunsSettings: ...
@overload
def section_from(name: Literal['alerts'], value: Any) -> AlertsSettings: ...
@overload
def section_from(name: Literal['evidence_pictures'], value: Any) -> EvidencePicturesSettings: ...
@overload
def section_from(name: Literal['outside_tools'], value: Any) -> OutsideToolsSettings: ...
@overload
def section_from(name: Literal['outside_names'], value: Any) -> OutsideNamesSettings: ...
@overload
def section_from(name: Literal['team'], value: Any) -> TeamSettings: ...
@overload
def section_from(name: Literal['authz'], value: Any) -> AuthzSettings: ...
@overload
def section_from(name: Literal['analyze'], value: Any) -> AnalyzeSettings | None: ...
@overload
def section_from(name: Literal['collaborator'], value: Any) -> CollaboratorSettings | None: ...
@overload
def section_from(name: Literal['security'], value: Any) -> SecuritySettings: ...
@overload
def section_from(name: Literal['traffic_marker'], value: Any) -> TrafficMarkerSettings: ...
@overload
def section_from(name: Literal['leg_self_test'], value: Any) -> LegSelfTestSettings: ...
@overload
def section_from(name: Literal['engagement_terms'], value: Any) -> EngagementTermsSettings: ...
@overload
def section_from(name: Literal['unsafe_mode'], value: Any) -> UnsafeModeSettings: ...
@overload
def section_from(name: Literal['unsafe_agent'], value: Any) -> UnsafeAgentSettings: ...
@overload
def section_from(name: Literal['crawler'], value: Any) -> CrawlerSettings: ...
@overload
def section_from(name: str, value: Any) -> Any: ...
@overload
def section_of(config: Any, name: Literal['operating_profile']) -> str: ...
@overload
def section_of(config: Any, name: Literal['transport']) -> TransportSettings: ...
@overload
def section_of(config: Any, name: Literal['ollama']) -> OllamaSettings: ...
@overload
def section_of(config: Any, name: Literal['prompt_budget']) -> PromptBudgetSettings: ...
@overload
def section_of(config: Any, name: Literal['concurrency']) -> ConcurrencySettings: ...
@overload
def section_of(config: Any, name: Literal['model_backups']) -> ModelBackupsSettings: ...
@overload
def section_of(config: Any, name: Literal['coordinator']) -> CoordinatorSettings: ...
@overload
def section_of(config: Any, name: Literal['adaptive_respin']) -> AdaptiveRespinSettings: ...
@overload
def section_of(config: Any, name: Literal['throttle']) -> ThrottleSettings: ...
@overload
def section_of(config: Any, name: Literal['models']) -> ModelsSettings: ...
@overload
def section_of(config: Any, name: Literal['iterative_agent']) -> IterativeAgentSettings: ...
@overload
def section_of(config: Any, name: Literal['browser_xss']) -> BrowserXssSettings: ...
@overload
def section_of(config: Any, name: Literal['driver_capture']) -> DriverCaptureSettings: ...
@overload
def section_of(config: Any, name: Literal['cross_site_poc']) -> CrossSitePocSettings: ...
@overload
def section_of(config: Any, name: Literal['engagement']) -> EngagementSettings: ...
@overload
def section_of(config: Any, name: Literal['web_search']) -> WebSearchSettings: ...
@overload
def section_of(config: Any, name: Literal['business_context']) -> BusinessContextSettings: ...
@overload
def section_of(config: Any, name: Literal['retry_budget']) -> RetryBudgetSettings: ...
@overload
def section_of(config: Any, name: Literal['agent_defaults']) -> AgentDefaultsSettings: ...
@overload
def section_of(config: Any, name: Literal['agents']) -> dict[str, AgentSection]: ...
@overload
def section_of(config: Any, name: Literal['privacy']) -> PrivacySettings: ...
@overload
def section_of(config: Any, name: Literal['github_advisories']) -> GithubAdvisoriesSettings: ...
@overload
def section_of(config: Any, name: Literal['package_registry_checks']) -> PackageRegistryChecksSettings: ...
@overload
def section_of(config: Any, name: Literal['kev_check']) -> KevCheckSettings: ...
@overload
def section_of(config: Any, name: Literal['effort_budget']) -> EffortBudgetSettings: ...
@overload
def section_of(config: Any, name: Literal['server']) -> ServerSettings: ...
@overload
def section_of(config: Any, name: Literal['validators']) -> ValidatorsSettings: ...
@overload
def section_of(config: Any, name: Literal['mail_sink']) -> MailSinkSettings: ...
@overload
def section_of(config: Any, name: Literal['app_files']) -> AppFilesSettings: ...
@overload
def section_of(config: Any, name: Literal['source']) -> SourceSettings: ...
@overload
def section_of(config: Any, name: Literal['autonomous_discovery']) -> AutonomousDiscoverySettings: ...
@overload
def section_of(config: Any, name: Literal['surface_prioritization']) -> SurfacePrioritizationSettings: ...
@overload
def section_of(config: Any, name: Literal['oracle']) -> OracleSettings: ...
@overload
def section_of(config: Any, name: Literal['reporting']) -> ReportingSettings: ...
@overload
def section_of(config: Any, name: Literal['access_matrix']) -> AccessMatrixSettings: ...
@overload
def section_of(config: Any, name: Literal['app_map']) -> AppMapSettings: ...
@overload
def section_of(config: Any, name: Literal['writeups']) -> WriteupsSettings: ...
@overload
def section_of(config: Any, name: Literal['pattern_memory']) -> PatternMemorySettings: ...
@overload
def section_of(config: Any, name: Literal['store']) -> StoreSettings: ...
@overload
def section_of(config: Any, name: Literal['runs']) -> RunsSettings: ...
@overload
def section_of(config: Any, name: Literal['alerts']) -> AlertsSettings: ...
@overload
def section_of(config: Any, name: Literal['evidence_pictures']) -> EvidencePicturesSettings: ...
@overload
def section_of(config: Any, name: Literal['outside_tools']) -> OutsideToolsSettings: ...
@overload
def section_of(config: Any, name: Literal['outside_names']) -> OutsideNamesSettings: ...
@overload
def section_of(config: Any, name: Literal['team']) -> TeamSettings: ...
@overload
def section_of(config: Any, name: Literal['authz']) -> AuthzSettings: ...
@overload
def section_of(config: Any, name: Literal['analyze']) -> AnalyzeSettings | None: ...
@overload
def section_of(config: Any, name: Literal['collaborator']) -> CollaboratorSettings | None: ...
@overload
def section_of(config: Any, name: Literal['security']) -> SecuritySettings: ...
@overload
def section_of(config: Any, name: Literal['traffic_marker']) -> TrafficMarkerSettings: ...
@overload
def section_of(config: Any, name: Literal['leg_self_test']) -> LegSelfTestSettings: ...
@overload
def section_of(config: Any, name: Literal['engagement_terms']) -> EngagementTermsSettings: ...
@overload
def section_of(config: Any, name: Literal['unsafe_mode']) -> UnsafeModeSettings: ...
@overload
def section_of(config: Any, name: Literal['unsafe_agent']) -> UnsafeAgentSettings: ...
@overload
def section_of(config: Any, name: Literal['crawler']) -> CrawlerSettings: ...
@overload
def section_of(config: Any, name: str) -> Any: ...
@overload
def section_types_only(name: Literal['operating_profile'], value: Any) -> str: ...
@overload
def section_types_only(name: Literal['transport'], value: Any) -> TransportSettings: ...
@overload
def section_types_only(name: Literal['ollama'], value: Any) -> OllamaSettings: ...
@overload
def section_types_only(name: Literal['prompt_budget'], value: Any) -> PromptBudgetSettings: ...
@overload
def section_types_only(name: Literal['concurrency'], value: Any) -> ConcurrencySettings: ...
@overload
def section_types_only(name: Literal['model_backups'], value: Any) -> ModelBackupsSettings: ...
@overload
def section_types_only(name: Literal['coordinator'], value: Any) -> CoordinatorSettings: ...
@overload
def section_types_only(name: Literal['adaptive_respin'], value: Any) -> AdaptiveRespinSettings: ...
@overload
def section_types_only(name: Literal['throttle'], value: Any) -> ThrottleSettings: ...
@overload
def section_types_only(name: Literal['models'], value: Any) -> ModelsSettings: ...
@overload
def section_types_only(name: Literal['iterative_agent'], value: Any) -> IterativeAgentSettings: ...
@overload
def section_types_only(name: Literal['browser_xss'], value: Any) -> BrowserXssSettings: ...
@overload
def section_types_only(name: Literal['driver_capture'], value: Any) -> DriverCaptureSettings: ...
@overload
def section_types_only(name: Literal['cross_site_poc'], value: Any) -> CrossSitePocSettings: ...
@overload
def section_types_only(name: Literal['engagement'], value: Any) -> EngagementSettings: ...
@overload
def section_types_only(name: Literal['web_search'], value: Any) -> WebSearchSettings: ...
@overload
def section_types_only(name: Literal['business_context'], value: Any) -> BusinessContextSettings: ...
@overload
def section_types_only(name: Literal['retry_budget'], value: Any) -> RetryBudgetSettings: ...
@overload
def section_types_only(name: Literal['agent_defaults'], value: Any) -> AgentDefaultsSettings: ...
@overload
def section_types_only(name: Literal['agents'], value: Any) -> dict[str, AgentSection]: ...
@overload
def section_types_only(name: Literal['privacy'], value: Any) -> PrivacySettings: ...
@overload
def section_types_only(name: Literal['github_advisories'], value: Any) -> GithubAdvisoriesSettings: ...
@overload
def section_types_only(name: Literal['package_registry_checks'], value: Any) -> PackageRegistryChecksSettings: ...
@overload
def section_types_only(name: Literal['kev_check'], value: Any) -> KevCheckSettings: ...
@overload
def section_types_only(name: Literal['effort_budget'], value: Any) -> EffortBudgetSettings: ...
@overload
def section_types_only(name: Literal['server'], value: Any) -> ServerSettings: ...
@overload
def section_types_only(name: Literal['validators'], value: Any) -> ValidatorsSettings: ...
@overload
def section_types_only(name: Literal['mail_sink'], value: Any) -> MailSinkSettings: ...
@overload
def section_types_only(name: Literal['app_files'], value: Any) -> AppFilesSettings: ...
@overload
def section_types_only(name: Literal['source'], value: Any) -> SourceSettings: ...
@overload
def section_types_only(name: Literal['autonomous_discovery'], value: Any) -> AutonomousDiscoverySettings: ...
@overload
def section_types_only(name: Literal['surface_prioritization'], value: Any) -> SurfacePrioritizationSettings: ...
@overload
def section_types_only(name: Literal['oracle'], value: Any) -> OracleSettings: ...
@overload
def section_types_only(name: Literal['reporting'], value: Any) -> ReportingSettings: ...
@overload
def section_types_only(name: Literal['access_matrix'], value: Any) -> AccessMatrixSettings: ...
@overload
def section_types_only(name: Literal['app_map'], value: Any) -> AppMapSettings: ...
@overload
def section_types_only(name: Literal['writeups'], value: Any) -> WriteupsSettings: ...
@overload
def section_types_only(name: Literal['pattern_memory'], value: Any) -> PatternMemorySettings: ...
@overload
def section_types_only(name: Literal['store'], value: Any) -> StoreSettings: ...
@overload
def section_types_only(name: Literal['runs'], value: Any) -> RunsSettings: ...
@overload
def section_types_only(name: Literal['alerts'], value: Any) -> AlertsSettings: ...
@overload
def section_types_only(name: Literal['evidence_pictures'], value: Any) -> EvidencePicturesSettings: ...
@overload
def section_types_only(name: Literal['outside_tools'], value: Any) -> OutsideToolsSettings: ...
@overload
def section_types_only(name: Literal['outside_names'], value: Any) -> OutsideNamesSettings: ...
@overload
def section_types_only(name: Literal['team'], value: Any) -> TeamSettings: ...
@overload
def section_types_only(name: Literal['authz'], value: Any) -> AuthzSettings: ...
@overload
def section_types_only(name: Literal['analyze'], value: Any) -> AnalyzeSettings | None: ...
@overload
def section_types_only(name: Literal['collaborator'], value: Any) -> CollaboratorSettings | None: ...
@overload
def section_types_only(name: Literal['security'], value: Any) -> SecuritySettings: ...
@overload
def section_types_only(name: Literal['traffic_marker'], value: Any) -> TrafficMarkerSettings: ...
@overload
def section_types_only(name: Literal['leg_self_test'], value: Any) -> LegSelfTestSettings: ...
@overload
def section_types_only(name: Literal['engagement_terms'], value: Any) -> EngagementTermsSettings: ...
@overload
def section_types_only(name: Literal['unsafe_mode'], value: Any) -> UnsafeModeSettings: ...
@overload
def section_types_only(name: Literal['unsafe_agent'], value: Any) -> UnsafeAgentSettings: ...
@overload
def section_types_only(name: Literal['crawler'], value: Any) -> CrawlerSettings: ...
@overload
def section_types_only(name: str, value: Any) -> Any: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['sqlmap']) -> ValidatorsSqlmapSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['cross_identity']) -> ValidatorsCrossIdentitySettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['command_injection']) -> ValidatorsCommandInjectionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['timing_proof']) -> ValidatorsTimingProofSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['query_injection']) -> ValidatorsQueryInjectionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['code_eval']) -> ValidatorsCodeEvalSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['argument_option']) -> ValidatorsArgumentOptionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['page_directives']) -> ValidatorsPageDirectivesSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['authz_reads']) -> ValidatorsAuthzReadsSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['graphql_authz']) -> ValidatorsGraphqlAuthzSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['jndi_injection']) -> ValidatorsJndiInjectionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['ssti']) -> ValidatorsSstiSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['deserialization']) -> ValidatorsDeserializationSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['execution_proof']) -> ValidatorsExecutionProofSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['path_traversal']) -> ValidatorsPathTraversalSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['open_redirect']) -> ValidatorsOpenRedirectSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['verb_tamper']) -> ValidatorsVerbTamperSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['inband_injection']) -> ValidatorsInbandInjectionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['jwt_forge']) -> ValidatorsJwtForgeSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['saml_signature']) -> ValidatorsSamlSignatureSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['access_bypass']) -> ValidatorsAccessBypassSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['graphql']) -> ValidatorsGraphqlSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['rate_limit']) -> ValidatorsRateLimitSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['auth_sequence']) -> ValidatorsAuthSequenceSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['challenge_echo']) -> ValidatorsChallengeEchoSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['reset_token']) -> ValidatorsResetTokenSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['toctou']) -> ValidatorsToctouSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['write_integrity']) -> ValidatorsWriteIntegritySettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['encoding_parity']) -> ValidatorsEncodingParitySettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['http_request_smuggling']) -> ValidatorsHttpRequestSmugglingSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['web_cache_deception']) -> ValidatorsWebCacheDeceptionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['prototype_pollution']) -> ValidatorsPrototypePollutionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['business_flow']) -> ValidatorsBusinessFlowSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['identity_drift']) -> ValidatorsIdentityDriftSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['workflow_misuse']) -> ValidatorsWorkflowMisuseSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['public_backends']) -> ValidatorsPublicBackendsSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['service_exposure']) -> ValidatorsServiceExposureSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['leaked_key']) -> ValidatorsLeakedKeySettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['setting_audit']) -> ValidatorsSettingAuditSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['platform_packs']) -> ValidatorsPlatformPacksSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['uniqueness_race']) -> ValidatorsUniquenessRaceSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['one_time_credential']) -> ValidatorsOneTimeCredentialSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['prompt_canary']) -> ValidatorsPromptCanarySettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['ai_applications']) -> ValidatorsAiApplicationsSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['optimistic_lock']) -> ValidatorsOptimisticLockSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['browser_messages']) -> ValidatorsBrowserMessagesSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['client_injection']) -> ValidatorsClientInjectionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['browser_isolation']) -> ValidatorsBrowserIsolationSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['browser_storage']) -> ValidatorsBrowserStorageSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['type_confusion']) -> ValidatorsTypeConfusionSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['repeated_parameters']) -> ValidatorsRepeatedParametersSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['parser_disagreement']) -> ValidatorsParserDisagreementSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['oauth']) -> ValidatorsOauthSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['session_identity']) -> ValidatorsSessionIdentitySettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['password_checks']) -> ValidatorsPasswordChecksSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['reset_flow']) -> ValidatorsResetFlowSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['mail_header']) -> ValidatorsMailHeaderSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['mail_command']) -> ValidatorsMailCommandSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['export_formula']) -> ValidatorsExportFormulaSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['messages']) -> ValidatorsMessagesSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['message_checks']) -> ValidatorsMessageChecksSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['ssrf']) -> ValidatorsSsrfSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['upload_depth']) -> ValidatorsUploadDepthSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['format_string']) -> ValidatorsFormatStringSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['padding_oracle']) -> ValidatorsPaddingOracleSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['weak_cipher']) -> ValidatorsWeakCipherSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: Literal['pseudo_headers']) -> ValidatorsPseudoHeadersSettings: ...
@overload
def validator_section(validators: ValidatorsSettings, name: str) -> Any: ...
def validator_sections(validators: ValidatorsSettings) -> dict[str, Any]: ...
