"""Config schema validation + reproducibility fingerprint.

The config is layered: config.yaml (safe committed defaults) with an optional
git-ignored config.local.yaml deep-merged over it (local wins). Nothing
previously validated the MERGED result, so a typo'd key or an incoherent
combination (allow_mutating_replay on while active_enabled is off) failed
silently or, worse, changed live behavior unnoticed.

This module:
  - validate_config(cfg): checks types and the safety-critical CROSS-FIELD
    constraints, returning structured errors/warnings. Non-fatal by default so
    it can be logged at startup without breaking a run; pass strict=True to raise.
  - config_fingerprint(cfg): a stable hash of the effective config, so a run's
    manifest can prove WHICH configuration produced it and a silent config change
    is not mistaken for a target change (reproducibility).
  - redacted_effective_config(cfg): the merged config with secrets removed, for
    an effective-config dump.

The pydantic model here is deliberately permissive (extra keys allowed): its job
is the cross-field safety rules, on any config dict a caller builds. The strict,
typed model of the whole file (unknown keys and wrong types are errors; the
server refuses to start on any error) is harness.config_model, which also runs
these cross-field checks.
"""
from __future__ import annotations

import copy
import logging
from dataclasses import dataclass, field

from pydantic import BaseModel, ConfigDict, StrictBool

_log = logging.getLogger("harness.config_schema")


_VALID_FAIL_OPEN_MODES = {"all", "curated"}
# Agent-family routing mode. "agents" (default, shipped) is
# today's per-agent fan-out. "families" collapses dispatched agents into
# per-family composed calls (harness/agent_families.py) -- NOT a safety flag
# (it only reduces model-call count; sends no live traffic, widens no
# scope), so it is intentionally NOT added to SafeDefaultGuardTests.SAFE_CHECKS.
_VALID_ROUTING_MODES = {"agents", "families"}


@dataclass
class ConfigValidationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"ok": self.ok, "errors": list(self.errors), "warnings": list(self.warnings)}


class _ServerSection(BaseModel):
    model_config = ConfigDict(extra="allow")
    allowed_hosts: list[str] = []
    trusted_hosts: list[str] | None = None


class _ConcurrencySection(BaseModel):
    model_config = ConfigDict(extra="allow")
    max_parallel_agents: int = 1
    max_concurrent_validations: int = 6
    early_termination_batch_size: int = 3
    max_parallel_iterative: int = 1


class _ValidatorsSection(BaseModel):
    model_config = ConfigDict(extra="allow")
    # StrictBool: only a real YAML/JSON boolean. A quoted "false" (truthy in
    # Python) is refused rather than coerced, as config_model refuses it.
    active_enabled: StrictBool = False
    allow_mutating_replay: StrictBool = False
    structured_proof_controls: StrictBool = False


class _PrivacySection(BaseModel):
    model_config = ConfigDict(extra="allow")
    # StrictBool: only a real YAML/JSON boolean is accepted. The quoted
    # string "false" (truthy in Python), "no", 0 and null are rejected rather
    # than coerced, so a typo can never silently turn third-party lookups on.
    external_lookups: StrictBool = True


def parse_privacy_flags(section) -> dict:
    """The ONE place the raw `privacy:` config section is turned into
    real booleans. `privacy.external_lookups` (default true, so default
    behaviour is unchanged) gates every outbound call the "passive" analysis
    makes to third-party services about components seen in captured traffic
    (GitHub advisories, npm/PyPI registries, Aikido malware feeds, CISA KEV).

    Strict on purpose, like the /settings toggles (server.py `StrictBool`):
    anything that is not a real boolean raises ValueError, so a quoted
    `external_lookups: "false"` fails startup loudly instead of being read as
    truthy and silently leaving lookups on. A missing or empty (`privacy:`)
    section yields the default."""
    if section is None:
        section = {}
    if not isinstance(section, dict):
        raise ValueError(
            f"invalid privacy config: `privacy` must be a mapping, got {type(section).__name__}")
    try:
        parsed = _PrivacySection.model_validate(section)
    except Exception as e:
        raise ValueError(
            "invalid privacy config: privacy.external_lookups must be a real boolean "
            f"(true or false, unquoted): {e}") from e
    return {"external_lookups": parsed.external_lookups}


class _CoordinatorSection(BaseModel):
    model_config = ConfigDict(extra="allow")
    model: str = ""
    cloud_reasoning: bool = False
    cloud_model: str | None = None
    fail_open_mode: str = "all"
    routing_mode: str = "families"


class ConfigModel(BaseModel):
    """Permissive typed view of the merged config. Extra keys pass through."""
    model_config = ConfigDict(extra="allow")
    server: _ServerSection = _ServerSection()
    concurrency: _ConcurrencySection = _ConcurrencySection()
    validators: _ValidatorsSection = _ValidatorsSection()
    coordinator: _CoordinatorSection = _CoordinatorSection()
    privacy: _PrivacySection | None = None


def validate_config(cfg: dict, *, strict: bool = False) -> ConfigValidationResult:
    """Validate the merged config. Returns a result with errors + warnings;
    raises ValueError(strict) only when strict=True and there are errors."""
    errors: list[str] = []
    warnings: list[str] = []

    try:
        model = ConfigModel.model_validate(cfg or {})
    except Exception as e:  # boundary: a type error in a known knob
        errors.append(f"config does not match schema: {e}")
        result = ConfigValidationResult(ok=False, errors=errors, warnings=warnings)
        if strict:
            raise ValueError("; ".join(errors))
        return result

    v = model.validators
    c = model.coordinator
    conc = model.concurrency

    # --- safety-critical cross-field constraints ---
    if v.allow_mutating_replay and not v.active_enabled:
        errors.append(
            "validators.allow_mutating_replay is true but validators.active_enabled "
            "is false: mutating replay can never run, and the combination signals a "
            "misconfigured active run (enable active_enabled or clear allow_mutating_replay)."
        )
    # The dangerous OTHER direction: active armed from the config FILE at startup
    # (how the crAPI eval was configured) but mutating replay off. This is a VALID
    # read-only-active config, so it's a warning not an error -- but silently every
    # validator whose proof needs a mutating replay is blocked by the gate and
    # skips, so a run can report "nothing found" for those classes without testing
    # them. (ValidatorRegistry.set_active_enabled warns the runtime POST /settings
    # path; this covers the startup-config path the same way.)
    if v.active_enabled and not v.allow_mutating_replay:
        warnings.append(
            "validators.active_enabled is true but validators.allow_mutating_replay "
            "is false: active mode is armed, but every validator whose proof needs a "
            "mutating replay (e.g. stored_xss, csrf, file_upload, auth_sequence, "
            "sequence, verb_tamper, command_injection, ssti, xxe, deserialization_oob) "
            "will be blocked by the safety gate and skip -- the run can report "
            "'nothing found' for those classes without having tested them. Set "
            "validators.allow_mutating_replay to exercise them."
        )
    if c.cloud_reasoning and not c.cloud_model:
        errors.append(
            "coordinator.cloud_reasoning is true but coordinator.cloud_model is unset: "
            "reasoning would silently fall back to the local model instead of the cloud one."
        )
    if c.fail_open_mode not in _VALID_FAIL_OPEN_MODES:
        errors.append(
            f"coordinator.fail_open_mode {c.fail_open_mode!r} is not one of "
            f"{sorted(_VALID_FAIL_OPEN_MODES)}."
        )
    if c.routing_mode not in _VALID_ROUTING_MODES:
        errors.append(
            f"coordinator.routing_mode {c.routing_mode!r} is not one of "
            f"{sorted(_VALID_ROUTING_MODES)}."
        )

    # --- range constraints ---
    for name, val in (("max_parallel_agents", conc.max_parallel_agents),
                      ("max_concurrent_validations", conc.max_concurrent_validations),
                      ("early_termination_batch_size", conc.early_termination_batch_size), ("max_parallel_iterative", conc.max_parallel_iterative)):
        if val < 1:
            errors.append(f"concurrency.{name} must be >= 1 (got {val}).")

    # --- warnings (coherent but worth surfacing) ---
    if v.active_enabled and not model.server.allowed_hosts:
        warnings.append(
            "validators.active_enabled is true but server.allowed_hosts is empty: "
            "live validators will fail closed (W-17), so nothing will be confirmed. "
            "Declare the target scope."
        )
    from harness import scope_lock
    for entry in model.server.allowed_hosts:
        parsed = scope_lock.parse_scope_entry(entry, extended=True)
        if parsed is not None and scope_lock.is_protected_host(parsed.host or ""):
            errors.append(f"server.allowed_hosts names {entry!r}, a government or military host; "
                          "this harness never tests one. Remove it.")
    # A malformed protected-route entry is ignored, so it declares nothing
    # protected (fail closed). A warning, not an error: the rest of the list stands.
    from harness import engagement_terms, practice_targets
    errors.extend(engagement_terms.config_problems(cfg))
    errors.extend(practice_targets.config_problems(cfg))
    from harness import unsafe_mode
    errors.extend(unsafe_mode.config_problems(cfg))
    from harness import ownership_declarations
    warnings.extend(ownership_declarations.config_problems(cfg))
    from harness import protected_routes
    for problem in protected_routes.config_problems(cfg):
        warnings.append(f"{problem}; a malformed entry declares no route protected.")
    # An entry the scope check cannot match authorizes nothing, so the target it
    # was meant to name is refused as out of scope.
    from harness.scope_lock import scope_problems
    warnings.extend(f"server.allowed_hosts: {problem}." for problem in scope_problems(model.server.allowed_hosts))

    result = ConfigValidationResult(ok=(not errors), errors=errors, warnings=warnings)
    if strict and errors:
        raise ValueError("; ".join(errors))
    return result


# The fingerprint and redaction live in the leaf module config_fingerprint (so a
# module that only fingerprints a config, such as evidence_ledger, imports no
# validation code); re-exported here for existing callers.
from harness.config_fingerprint import (  # noqa: E402,F401
    _SECRET_KEYS, _redact, config_fingerprint, redacted_effective_config)


# ---------------------------------------------------------------------------
# Named operating profiles.
#
# Presets bundle EXISTING config knobs (routing fail-open mode, concurrency,
# active/mutating validator flags, autonomous discovery, the oracle, model
# size) under one selector so an operator doesn't have to remember which of
# the ~10 behavioral toggles orchestrator.__init__ reads need to move
# together for a given situation. Profiles are defined HERE, in Python, not
# as active flags in the committed config.yaml -- the shipped config.yaml
# adds only ONE new key (`operating_profile`, default "none"), so the
# SafeDefaultGuardTests-covered flags in that committed file are untouched
# no matter which profiles exist here.
#
# Composition rule (see
# the module-level docstring on resolve_operating_profile for the full
# writeup). Two guarantees now hold, in this order:
#
#   1. SAFETY-AUTHORITATIVE profiles (currently just `passive-only`) force
#      every knob in _PASSIVE_FORCE_OFF_KNOBS to its safe (off) value
#      UNCONDITIONALLY -- even over an explicit operator override, and even
#      over a value the profile preset itself doesn't otherwise mention
#      (e.g. `engagement.*`, `coordinator.cloud_*`). This is applied LAST,
#      after the general per-knob loop, so nothing can put an active/
#      mutating/discovery/engagement/cloud flag back on under this profile.
#      Chosen over "reject startup on conflict" because forcing off keeps a
#      passive-only run usable (the whole point of the profile is "just
#      analyze captured traffic"); a logged warning documents the override
#      so it isn't silent.
#
#   2. For every other (enabling) profile, a profile's own preset value for
#      a knob is applied only when the operator has NOT explicitly set that
#      knob. "Explicitly set" is now sourced from `explicit_keys` when the
#      caller provides it -- the set of dotted paths the operator actually
#      wrote (e.g. the keys present in the git-ignored config.local.yaml
#      overlay; see harness/server.py's load_config()). The
#      "current != shipped baseline" heuristic alone cannot
#      tell an explicit value that happens to EQUAL the baseline (e.g. an
#      operator writing `validators.active_enabled: false` in
#      config.local.yaml, same as the shipped default) from a knob the
#      operator never touched -- so an enabling profile could silently flip
#      an explicit safety disable back on. When `explicit_keys` is None (no
#      provenance available to this call -- e.g. a caller that hasn't
#      adopted the seam, or a config assembled ad hoc in a test), resolution
#      falls back to the "current != baseline" heuristic; this is
#      strictly a fallback and is the documented residual limitation: an
#      explicit-but-baseline-equal disable in that no-provenance case is
#      indistinguishable from an untouched default and CAN be turned on by
#      an enabling profile. It is never less safe than the heuristic
#      alone.
# ---------------------------------------------------------------------------

# Every active/mutating/discovery/engagement/cloud knob a SAFETY-AUTHORITATIVE
# profile (passive-only) must force off. Deliberately broader than any single
# profile's preset dict above -- it also covers engagement.* and
# coordinator.cloud_* knobs that passive-only's preset never mentioned, which
# a preset-only rule would leave ON under passive-only. Kept in lockstep with
# SafeDefaultGuardTests.SAFE_CHECKS
# (everything there except server.allowed_hosts, which is a scope declaration,
# not an active/mutating/discovery/engagement/cloud toggle).
_PASSIVE_FORCE_OFF_KNOBS: tuple[str, ...] = (
    "privacy.external_lookups",
    "validators.active_enabled",
    "validators.allow_mutating_replay",
    "autonomous_discovery.enabled",
    "oracle.enabled",
    "engagement.auto_escalate",
    "engagement.driver_execute",
    "engagement.feature_crawl",
    "engagement.coverage_drive_legs",
    # identity-substituted replays of another identity's capture.
    "engagement.coverage_identity_substitution",
    # ffuf inside runs sends its own wordlist traffic to the target.
    "engagement.discovery_ffuf",
    # Recursive discovery sends wordlist traffic below the first level (False
    # reads as depth 0: off).
    "engagement.discovery_recursion_depth",
    # Guessed and revealed action addresses (disable, approve, ...) requested by discovery.
    "engagement.discovery_state_changing",
    "coordinator.cloud_primary",
    "coordinator.cloud_reasoning",
    # The business-context planning pass re-ranks the worklist and proposes
    # chains; passive-only ("just analyze captured traffic") forces it off too.
    "business_context.enabled",
    # driver-based request capture drives a real browser against the
    # target to observe JS-issued requests -- active target traffic, same as
    # autonomous_discovery.enabled above; passive-only forces it off too.
    "driver_capture.enabled",
    "iterative_agent.enabled",
    # Ticket G: the experiment cycle creates objects on the target and reads them
    # back as two identities (GET reads count as SAFE to the gate, so only this
    # flag stops them), and its planner is an extra model call. Passive-only
    # ("just analyze captured traffic") forces both off.
    "engagement.experiments.enabled",
    "engagement.experiments.planner",
    # Crawl loop: route feedback re-crawls new routes as every principal, and the
    # per-principal crawl multiplies crawl traffic -- both active target traffic.
    "engagement.recrawl.enabled",
    # Hidden parameters, learned request bodies (writes) and virtual hosts.
    "engagement.hidden_inputs.enabled",
    "engagement.hidden_inputs.bodies",
    "engagement.hidden_inputs.vhosts",
    "engagement.crawl_per_principal",
    # Retry rounds sweep the worklist again until the deadline -- active traffic.
    "engagement.retry_rounds.enabled",
    # The final pass sends the legs earlier budgets set aside -- active traffic.
    "engagement.final_pass.enabled",
    # The server-error follow-up hands database-error leads to sqlmap / the nosql
    # leg -- active traffic. Forced to False (= 0 leads); the passive ledger stays.
    "engagement.server_errors.max_lead_confirmations",
    # The form baseline submits each templated POST form once (a write), and the
    # browser file-input capture attaches a file and triggers the upload.
    "engagement.form_templates.baseline",
    "driver_capture.file_uploads",
    # Proofs by delay ask the target to wait.
    "validators.timing_proof.enabled",
    # Execution proofs make the target call our listener.
    "validators.ssti.execution_proof",
    "validators.deserialization.execution_proof",
    # A reset flow changes a password; the mailbox opens a port or asks a mail catcher.
    "validators.reset_flow.enabled",
    "mail_sink.enabled",
    # Ports beside the application; a key found in a capture, used at its issuer.
    "validators.service_exposure.enabled", "validators.service_exposure.ai_services", "validators.leaked_key.enabled",
    # Questions to the target's assistant, documents placed for it, its MCP servers.
    "validators.prompt_canary.enabled", "validators.prompt_canary.documents", "validators.ai_applications.instructions_leak",
    "validators.ai_applications.tools", "validators.ai_applications.mcp_servers",
    # A login of the client's, used at a provider.
    "validators.setting_audit.enabled",
    # Outside tools send their own requests to the target.
    "outside_tools.enabled",
    # Outside services learn who is tested.
    "outside_names.enabled",
    "source.packages.ask_registries",
    # P14: mails and objects are writes, the other two ask with values of their own.
    "validators.mail_header.enabled", "validators.mail_command.enabled",
    "validators.export_formula.enabled", "validators.format_string.enabled",
    "validators.padding_oracle.enabled",
    "validators.weak_cipher.enabled",
    "validators.pseudo_headers.enabled",
    "validators.parser_disagreement.enabled",
    # Finished OAuth flows sign in and redeem codes.
    "validators.oauth.complete_flows",
    # They log in, register and make objects with the run's accounts.
    "validators.session_identity.puzzling",
    "validators.session_identity.parallel_sessions",
    "validators.session_identity.computable_ids",
    "validators.session_identity.lookalike_names",
    "validators.session_identity.captcha",
    "validators.session_identity.passkeys",
    # Each uploads files of its own and removes them again.
    "validators.upload_depth.photo_location",
    "validators.upload_depth.two_kinds",
    "validators.upload_depth.active_content",
    "validators.upload_depth.server_settings",
    "validators.upload_depth.file_tools",
    "validators.upload_depth.remote_include",
    "validators.upload_depth.archive_paths",
    "validators.upload_depth.upload_race",
    # Requests framed by hand, with a second one hidden in them.
    "validators.http_request_smuggling.http2_downgrade",
    "validators.http_request_smuggling.ignored_length",
    "validators.http_request_smuggling.early_answer",
    "validators.http_request_smuggling.request_capture",
    # Messages: more inputs for the checks, and streams that are read for a while.
    "validators.messages.soap",
    "validators.messages.event_streams",
    "validators.messages.grpc_web",
    "validators.messages.websocket",
    "validators.message_checks.soap_action",
    "validators.message_checks.xml_value",
    "validators.message_checks.stream_event",
    # What an SSRF reaches: requests the target makes to itself, its cloud and its network.
    "validators.ssrf.cloud_metadata",
    "validators.ssrf.internal_services",
    "validators.ssrf.other_protocols",
    "validators.ssrf.filter_ways",
    # It tries passwords for the accounts the engagement terms list.
    "validators.password_checks.enabled",
    # Click exploration clicks page controls in the browser -- active traffic.
    "driver_capture.click_explore",
    # JS API harvest fetches lazy chunks and probes the API paths the bundles name.
    "driver_capture.api_harvest",
)

# Profiles whose entire purpose is "no active target traffic" and which
# therefore get the unconditional force-off in guarantee (1) above.
# The integer knobs among _PASSIVE_FORCE_OFF_KNOBS: forced to 0 rather than False.
_PASSIVE_FORCE_ZERO_KNOBS: frozenset[str] = frozenset({
    "engagement.discovery_recursion_depth",
    "engagement.server_errors.max_lead_confirmations",
})
_SAFETY_AUTHORITATIVE_PROFILES: frozenset[str] = frozenset({"passive-only"})

_MISSING = object()


def _get_dotted(d: dict, dotted_path: str):
    node = d
    for part in dotted_path.split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def flatten_explicit_keys(overlay: dict, prefix: str = "") -> set[str]:
    """Provenance helper: turn a config overlay (e.g. the parsed
    contents of the git-ignored config.local.yaml, BEFORE it's merged into
    the base config) into the set of dotted leaf paths it sets. This is the
    `explicit_keys` provenance source resolve_operating_profile accepts --
    every key an operator actually wrote in the overlay is, by construction,
    an explicit override, regardless of whether its value happens to equal
    the shipped baseline."""
    keys: set[str] = set()
    for k, v in (overlay or {}).items():
        path = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict) and v:
            keys |= flatten_explicit_keys(v, path)
        else:
            keys.add(path)
    return keys


def _set_dotted(d: dict, dotted_path: str, value) -> None:
    parts = dotted_path.split(".")
    node = d
    for part in parts[:-1]:
        nxt = node.setdefault(part, {})
        if not isinstance(nxt, dict):
            raise ValueError(f"cannot set {dotted_path!r}: {part!r} is not a dict")
        node = nxt
    node[parts[-1]] = value


# Shipped config.yaml's baseline value for every dotted path any profile
# below touches. Used only to detect an explicit operator override (see the
# composition rule above); test_operating_profiles.py separately asserts
# these actually match the committed config.yaml so this table can't drift
# silently.
_PROFILE_KNOB_DEFAULTS: dict[str, object] = {
    "coordinator.fail_open_mode": "all",
    "coordinator.model": "qwen3:8b",
    "concurrency.max_parallel_agents": 1,
    "concurrency.max_concurrent_validations": 6,
    "concurrency.early_termination_batch_size": 3,
    "validators.active_enabled": False,
    "validators.allow_mutating_replay": False,
    "autonomous_discovery.enabled": False,
    "oracle.enabled": False,
    "agent_defaults.model": "qwen3:8b",
    "reporting.quarantine_unverified_leads": False,
}


OPERATING_PROFILES: dict[str, dict[str, object]] = {
    # No active testing at all -- pure per-exchange LLM analysis of captured
    # traffic. Every active/mutating/discovery/oracle knob stays OFF; routing
    # stays at "all" (max recall) since that costs no extra TARGET traffic,
    # only local compute.
    "passive-only": {
        "coordinator.fail_open_mode": "all",
        "concurrency.max_parallel_agents": 1,
        "validators.active_enabled": False,
        "validators.allow_mutating_replay": False,
        "autonomous_discovery.enabled": False,
        "oracle.enabled": False,
    },
    # A single consumer GPU / limited-VRAM machine -- the exact situation
    # documented in config.yaml's ollama.timeout_seconds and
    # concurrency.max_parallel_agents comments. Serialize agent dispatch,
    # route through the curated subset to cut LLM call volume, stay passive.
    "laptop": {
        "coordinator.fail_open_mode": "curated",
        "concurrency.max_parallel_agents": 1,
        "concurrency.max_concurrent_validations": 3,
        "concurrency.early_termination_batch_size": 2,
        "validators.active_enabled": False,
        "validators.allow_mutating_replay": False,
        "autonomous_discovery.enabled": False,
        "oracle.enabled": False,
        "agent_defaults.model": "qwen3:8b",
    },
    # A machine with real headroom (more cores / VRAM): raise concurrency and
    # turn on read-only active validation (still scoped to
    # server.allowed_hosts). Mutating replay and autonomous discovery stay
    # opt-in on top of this -- this profile alone never sends a mutating or
    # discovery request.
    "workstation": {
        "coordinator.fail_open_mode": "all",
        "concurrency.max_parallel_agents": 3,
        "concurrency.max_concurrent_validations": 6,
        "concurrency.early_termination_batch_size": 3,
        "validators.active_enabled": True,
        "validators.allow_mutating_replay": False,
        "autonomous_discovery.enabled": False,
        "oracle.enabled": False,
    },
    # Maximum thoroughness for a deliberate, scoped, budgeted engagement:
    # active validation, mutating replay, autonomous discovery, and the
    # verification oracle all on. Every one of these stays gated by its own
    # EXISTING scope/throttle/budget controls (server.allowed_hosts,
    # global_throttle, effort_budget, retry_budget, safety_gate.py's own
    # ceilings) -- this profile only opts the flags in, it does not loosen
    # any of those other ceilings.
    "deep-assessment": {
        "coordinator.fail_open_mode": "all",
        "concurrency.max_parallel_agents": 3,
        "concurrency.max_concurrent_validations": 6,
        "concurrency.early_termination_batch_size": 5,
        "validators.active_enabled": True,
        "validators.allow_mutating_replay": True,
        "autonomous_discovery.enabled": True,
        "oracle.enabled": True,
    },
    # Deterministic, offline-friendly, for repeatable CI/benchmark runs: no
    # live traffic (active validation off), the curated routing subset for a
    # smaller/more stable dispatched-agent set, single-threaded dispatch for
    # reproducible timing, and unverified leads quarantined out of the main
    # findings list (an eval run cares about the confirmed/candidate split).
    "ci-eval": {
        "coordinator.fail_open_mode": "curated",
        "concurrency.max_parallel_agents": 1,
        "validators.active_enabled": False,
        "validators.allow_mutating_replay": False,
        "autonomous_discovery.enabled": False,
        "oracle.enabled": False,
        "reporting.quarantine_unverified_leads": True,
    },
}


def resolve_operating_profile(
    config: dict,
    profile_name: str | None,
    *,
    explicit_keys: set[str] | None = None,
) -> dict:
    """Apply a named operating profile to `config`, returning the EFFECTIVE config used to build the
    orchestrator and its sub-components (AgentManager, ValidatorRegistry,
    Coordinator, AnalysisPipeline all read straight from this same dict, not
    just orchestrator instance attributes, so the profile must be applied to
    the dict itself, before construction).

    `profile_name` unset / None / "" / "none" (case-insensitive) is a no-op:
    returns `config` UNCHANGED (the same object, not even copied), so
    behavior is byte-for-byte identical to today's when no profile is
    selected -- this is the required default (config.yaml ships
    `operating_profile: "none"`).

    `explicit_keys`: the set of dotted config paths the OPERATOR
    explicitly set, if the caller has a clean provenance source for that
    (harness/server.py's load_config() sources this from the keys present in
    the git-ignored config.local.yaml overlay). When given, it is
    authoritative for "did the operator touch this knob" -- see the module
    comment above resolve_operating_profile's definition for the full
    composition rule and the documented fallback when it's None.

    Otherwise returns a DEEP COPY of `config` with the named preset's knob
    values applied, except where the operator already explicitly set that
    knob (see the composition rule above). A SAFETY-AUTHORITATIVE profile
    (passive-only) additionally forces every _PASSIVE_FORCE_OFF_KNOBS entry
    to its safe value UNCONDITIONALLY, regardless of any explicit override --
    it must be impossible for passive-only to leave an active/mutating/
    discovery/engagement/cloud flag on.

    Raises ValueError for an unrecognized profile name (fails loudly at
    startup rather than silently ignoring a typo'd profile).
    """
    name = (profile_name or "none").strip().lower()
    if name in ("", "none", "unset", "null", "default"):
        return config
    preset = _checked_preset(name, profile_name)
    result = copy.deepcopy(config)
    for dotted_path, preset_value in preset.items():
        if _knob_is_explicit(config, dotted_path, explicit_keys):
            # Operator's explicit value wins; the profile leaves it alone.
            continue
        _set_dotted(result, dotted_path, preset_value)

    if name in _SAFETY_AUTHORITATIVE_PROFILES:
        _force_passive_off(result, name)

    return result


def _checked_preset(name: str, profile_name: str | None) -> dict:
    """The named profile's preset; ValueError for an unknown name or a preset that
    touches unsafe mode."""
    if name not in OPERATING_PROFILES:
        raise ValueError(
            f"Unknown operating_profile {profile_name!r}; valid values are "
            f"{sorted(OPERATING_PROFILES)} or 'none'."
        )

    preset = OPERATING_PROFILES[name]
    # A profile can never turn unsafe mode on (or touch it at all): only
    # config.local.yaml can.
    unsafe_keys = sorted(k for k in preset if k == "unsafe_mode" or k.startswith("unsafe_mode."))
    if unsafe_keys:
        raise ValueError(f"operating_profile {name!r} sets {', '.join(unsafe_keys)}: an "
                         f"operating profile can never set unsafe mode (config.local.yaml only)")
    return preset


def _knob_is_explicit(config: dict, dotted_path: str, explicit_keys: set[str] | None) -> bool:
    """Whether the operator set this knob, so the profile must leave it alone."""
    if explicit_keys is not None:
        # Provenance available: the operator touched this knob iff its
        # dotted path is in the known explicit-set. current-vs-baseline
        # is irrelevant here -- an explicit value equal to the baseline
        # (e.g. an explicit `false` matching the shipped default) still
        # counts as explicit and still wins.
        return dotted_path in explicit_keys
    # Fallback (documented residual limitation -- see module
    # comment): no provenance, so fall back to the baseline
    # heuristic. Cannot distinguish an explicit value equal to the
    # baseline from an untouched default.
    current = _get_dotted(config, dotted_path)
    baseline = _PROFILE_KNOB_DEFAULTS.get(dotted_path, _MISSING)
    return (
        current is not _MISSING and baseline is not _MISSING and current != baseline
    )


def _force_passive_off(result: dict, name: str) -> None:
    """Core safety guarantee: passive-only (and any future
    safety-authoritative profile) must NEVER leave an active/mutating/
    discovery/engagement/cloud flag on, even if the incoming config had
    it explicitly True and even for knobs the preset dict never
    mentions. Applied last, after the general per-knob/explicit-override
    loop, so nothing there can re-enable what this forces off."""
    for dotted_path in _PASSIVE_FORCE_OFF_KNOBS:
        current = _get_dotted(result, dotted_path)
        if current not in (_MISSING, False, None):
            _log.warning(
                "operating_profile=%r is safety-authoritative: forcing "
                "%s from %r to False (was explicitly or previously "
                "enabled in the incoming config).",
                name, dotted_path, current,
            )
        # Unconditional: force to False even if the key was absent from
        # the incoming config, so passive-only can never leave this knob
        # in a state where some other reader's own default would treat
        # missing-as-True.
        # An integer knob is forced to 0 (== False, so every reader sees the
        # same "off"), keeping the result valid for the typed config (G2).
        _set_dotted(result, dotted_path,
                    0 if dotted_path in _PASSIVE_FORCE_ZERO_KNOBS else False)
