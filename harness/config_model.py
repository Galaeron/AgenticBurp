"""The strict, typed harness configuration.

`harness/config.yaml` is the schema: every key it ships is a typed field, typed by
its shipped value (true/false -> a real boolean, 8 -> an integer, 0.5 -> a number,
"x" -> a string, [..] -> a list). A few keys ship null or are documented but not
shipped; their types are declared below. `config.local.yaml` is deep-merged over
config.yaml and the MERGED result is parsed:

  - an unknown key (a typo such as `validators.activ_enabled`) is an error;
  - a key written twice in one mapping of either file is an error (config_yaml.py);
  - a validator, agent, check, run phase or category name no registry holds is an
    error, with the closest real name (config_names.py; for a config dict built in
    code, build_config logs it as a warning instead);
  - a value of the wrong type (`active_enabled: "false"`, `port: "8787"`) is an error;
  - a config.local.yaml that is not valid YAML or not a mapping is an error;
  - the cross-field errors of config_schema.validate_config are errors.

load_config() raises ConfigError naming every problem by its dotted path, and the
server refuses to start on it (harness.server.main exits non-zero).

The typed model gives attribute access (`loaded.typed.server.port`). Consumers
read it instead of the plain merged dict (`loaded.data`, kept
for the few dict-shaped APIs); build_config() below is how anything other than
the server's startup load makes one.

Open maps (keys chosen by the operator) are typed per value: `agents.<name>`,
`engagement.phase_slices.<phase>`, `authz.*.<host>`, and validator sections that
config.yaml does not ship (`validators.<name>`: `enabled`/`timeout` are typed,
validator-specific keys are accepted until each validator declares its own, except
one that is a near miss of a key the validator reads; code
reaches one through validator_section(), never as an attribute).

Removed features: a `critique:` section, an `agents.<name>`
entry for a deleted agent, and a `critique` label in `ollama.think` still parse,
so an existing config.local.yaml or run kit keeps starting. Each is ignored and
named in one startup warning (LoadedConfig.warnings, logged by the server).
"""
from __future__ import annotations

import copy
import functools
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Optional, cast

import yaml
from pydantic import (BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr,
                      ValidationError, create_model)

from harness import config_names, config_yaml
from harness.stated_cookies import StatedCookies

log = logging.getLogger("harness.config_model")

HARNESS_DIR = Path(__file__).resolve().parent
CONFIG_PATH = HARNESS_DIR / "config.yaml"
LOCAL_CONFIG_PATH = HARNESS_DIR / "config.local.yaml"

_Number = StrictInt | StrictFloat  # a float knob also takes a YAML integer (10 for 10.0)
_Mapping = dict[str, Any]
# A count or a duration that must be above zero, with no upper bound.
_PositiveInt = Annotated[StrictInt, Field(gt=0)]
_PositiveNumber = Annotated[StrictInt | StrictFloat, Field(gt=0, allow_inf_nan=False)]


class ConfigError(ValueError):
    """The configuration cannot be used; `problems` lists each one."""

    def __init__(self, problems: list[str], *, source: str = "config"):
        self.problems = list(problems)
        self.source = source
        super().__init__(f"invalid {source}:\n  - " + "\n  - ".join(self.problems))


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _ValidatorSection(BaseModel):
    """A validator config.yaml does not ship a section for."""
    model_config = ConfigDict(extra="allow")
    enabled: Optional[StrictBool] = None
    timeout: Optional[_Number] = None


class _SessionProbe(_Strict):
    """transport.session_probe: the request that tells an expired session from a
    route that refuses it (run_context._probe_for). No path = never probe."""
    path: Optional[StrictStr] = None
    method: Optional[StrictStr] = None
    expect_status: Optional[StrictInt | list[StrictInt]] = None


class _AgentSection(_Strict):
    enabled: Optional[StrictBool] = None
    model: Optional[StrictStr] = None
    temperature: Optional[_Number] = None


_OUTSIDE_TOOLS = ("nuclei", "nikto", "wapiti", "testssl", "dalfox", "commix", "garak", "prowler", "trivy")

# Keys config.yaml ships as null, or as an empty list/map, typed here.
_SHIPPED_TYPES: dict[str, Any] = {
    "transport.tls.ca_bundle": Optional[StrictStr],
    "transport.tls.fixture_insecure_origins": list[StrictStr],
    "transport.tls.fixture_insecure_reason": Optional[StrictStr],
    "transport.session_probe": Optional[_SessionProbe],
    "ollama.own_hosts": list[StrictStr],
    **{f"model_backups.{role}": list[StrictStr | dict[str, Any]]     # backup_settings.of_settings
       for role in ("coordinator", "agents", "iterative", "helpers")},
    "model_backups.off_machine_allowed": list[StrictStr],
    "web_search.key_env": Optional[StrictStr],
    "alerts.email.to": list[StrictStr],
    "ollama.api_key_env": Optional[StrictStr],
    "ollama.max_cost_usd": Optional[_Number],
    "ollama.price_per_million": Optional[dict[str, _Number]],
    "prompt_budget.model_context_tokens": Optional[StrictInt],
    "coordinator.cloud_model": Optional[StrictStr],
    "engagement.max_precondition_legs": StrictInt | StrictStr,
    "engagement.phase_slices": dict[str, _Number],
    "engagement.access_expectations": list[_Mapping],
    "engagement.practice_targets": list[Any],       # hosts, or {host, resettable} (practice_targets.py)
    "github_advisories.token": Optional[StrictStr],
    "kev_check.local_file": Optional[StrictStr],
    "effort_budget.total_tokens": Optional[StrictInt],
    "server.auth_token": Optional[StrictStr],
    # Shipped as 0 but read as a number of seconds (a fraction is valid) (G2).
    "engagement.capture_review_seconds": _Number,
    "engagement.investigation_seconds": _Number,
    "engagement.coverage_drive_seconds": _Number,
    "engagement.review_on_idle_seconds": _Number,
    # Shipped as 0 but read as a number of days (a fraction is valid).
    "store.evidence_retention_days": _Number,
    "store.engagement_retention_days": _Number,
    # Shipped as integers but read as numbers (a fraction is valid).
    "engagement.retry_rounds.growth": _Number,
    "engagement.retry_rounds.reserve_seconds": _Number,
    "engagement.retry_rounds.breaker_wait_seconds": _Number,
    "engagement.final_pass.reserve_seconds": _Number,
    # null = no ceiling (RunContext); a consumer then falls back to analyze.max_requests.
    "runs.max_requests": Optional[StrictInt],
    # A delay holds one of the target's workers: never above 10 s. 19 = timing_proof.least_requests().
    "validators.timing_proof.max_delay_seconds": Annotated[StrictInt, Field(ge=2, le=10)],
    "validators.timing_proof.max_requests_per_input": Annotated[StrictInt, Field(ge=19)],
    "validators.timing_proof.max_inputs": _PositiveInt,
    # The owner's limits for execution proofs (validators/execution_proof.py): config may only lower
    # the first two. Fewer than 3 a side would prove too little; a wait is per request.
    "validators.execution_proof.max_payloads_per_input": Annotated[StrictInt, Field(ge=1, le=4)],
    "validators.execution_proof.max_inputs": Annotated[StrictInt, Field(ge=1, le=6)],
    "validators.execution_proof.repeats": Annotated[StrictInt, Field(ge=3, le=8)],
    "validators.execution_proof.wait_seconds": Annotated[StrictInt | StrictFloat, Field(ge=1, le=30)],
    # A tool in a container: its requests and its seconds (never under 30: it must start and report).
    **{f"source.{limit}": _PositiveInt for limit in ("max_files", "max_file_mb", "max_total_mb", "max_depth", "max_seconds", "max_seeds", "max_leads")},
    "source.scanners.max_seconds": Annotated[StrictInt, Field(ge=60, le=21600)],
    "source.scanners.max_leads": _PositiveInt,
    "source.packages.max_names": _PositiveInt,
    "source.fix.port": Annotated[StrictInt, Field(ge=1, le=65535)],
    "source.fix.max_seconds": _PositiveInt,
    "source.fix.ready_seconds": _PositiveInt,
    "source.packages.pause_seconds": Annotated[StrictInt | StrictFloat, Field(ge=0, le=60)],
    "outside_names.max_names": _PositiveInt,
    "outside_names.max_requests": _PositiveInt,
    "outside_names.pause_seconds": Annotated[StrictInt | StrictFloat, Field(ge=0, le=60)],
    "outside_tools.max_leads": _PositiveInt,
    **{f"outside_tools.{tool}.max_requests": _PositiveInt for tool in _OUTSIDE_TOOLS},
    **{f"outside_tools.{tool}.max_seconds": Annotated[StrictInt, Field(ge=30, le=21600)] for tool in _OUTSIDE_TOOLS},
    "validators.service_exposure.ports": list[Annotated[StrictInt, Field(ge=1, le=65535)]],
    "validators.service_exposure.pause_seconds": Annotated[StrictInt | StrictFloat, Field(ge=0, le=60)],
    "validators.service_exposure.wait_seconds": Annotated[StrictInt | StrictFloat, Field(gt=0, le=30)],
    "validators.service_exposure.max_hosts": _PositiveInt,
    "validators.service_exposure.max_requests": _PositiveInt,
    "validators.service_exposure.infrastructure.max_requests": _PositiveInt,
    "validators.setting_audit.max_requests": _PositiveInt,
    "validators.setting_audit.pause_seconds": Annotated[StrictInt | StrictFloat, Field(ge=0, le=60)],
    "validators.setting_audit.aws.regions": list[Annotated[StrictStr, Field(pattern=r"^[a-z]{2}(-[a-z]+)+-[0-9]$")]],
    "validators.leaked_key.max_keys": _PositiveInt,
    "validators.leaked_key.pause_seconds": Annotated[StrictInt | StrictFloat, Field(ge=0, le=60)],
    "engagement.ai_canaries": list[StrictStr],
    "engagement.ai_tools_allowed": list[StrictStr],
    "validators.ai_applications.max_questions": _PositiveInt,
    "validators.ai_applications.max_question_chars": Annotated[StrictInt, Field(ge=200, le=4000)],
    "validators.ai_applications.max_fields": _PositiveInt,
    "validators.ai_applications.pause_seconds": Annotated[StrictInt | StrictFloat, Field(ge=0, le=60)],
    "validators.ai_applications.answer_seconds": Annotated[StrictInt | StrictFloat, Field(gt=0, le=60)],
    "validators.write_integrity.restore_routes": list[StrictStr],
    "validators.browser_isolation.stated_cookies": StatedCookies,
    "validators.business_flow.read_backs": list[StrictStr],
    "validators.business_flow.mfa_status_reads": list[StrictStr],
}

# Keys config.yaml documents (in comments) or consumers read, but does not ship.
# They default to None (unset); a consumer's own .get() default then applies.
_OPTIONAL_KEYS: dict[str, Any] = {
    "authz.protected_paths": dict[str, list[Any]],
    "authz.owners": dict[str, list[Any]],
    "server.trusted_hosts": list[StrictStr],
    "transport.http2": StrictBool,
    "ollama.num_ctx": StrictInt,
    "ollama.seed": StrictInt,
    # true/false or a list of model_stage labels (ollama_client_wire.parse_think_setting).
    "ollama.think": StrictBool | list[StrictStr],
    "engagement.driver_max_requests": StrictInt,
    "engagement.browser_bindings": list[_Mapping],
    "engagement.declared_workflows": list[Any],
    "runs.output_dir": StrictStr,
    "runs.cache_namespace": StrictStr,
    "github_advisories.snapshot_path": StrictStr,
    "coordinator.seed": StrictInt,
    "pattern_memory.path": StrictStr,
    "validators.plan_dispatch_max": StrictInt,
    "validators.oob_callbacks_enabled": StrictBool,
    "validators.mutating_ceiling_by_check": dict[str, StrictInt],
    "validators.sqlmap.container_image": StrictStr,
    "validators.max_mutating_requests_per_finding": StrictInt,
    "validators.cross_identity.delete_restore_method": StrictStr,
    # The auth_sequence leg's per-request timeout (validators.factory: unset = 10 s).
    "validators.auth_sequence.timeout": _Number,
    # Accepted before config.yaml shipped the section; the check sends nothing.
    "validators.deserialization.timeout": _Number,
    # The model backend (ollama_client_wire.backend_options validates the values).
    "ollama.api": StrictStr,
    "ollama.max_output_tokens": StrictInt,
    "ollama.reasoning_effort": StrictStr,
    # The standalone /analyze run's request ceiling (orchestrator_detect: unset = 1000).
    "analyze.max_requests": StrictInt,
    # The iterative agent's standalone request ceiling (orchestrator_confirm:
    # unset = 2 * the step budget + 10).
    "iterative_agent.max_requests": StrictInt,
    "validators.business_flow.coupons": _Mapping,
    # The out-of-band callback listener (collaborator.Settings.load; an
    # AGENTICVIBE_OOB_<KEY> environment variable overrides each).
    "collaborator.bind_host": StrictStr,
    "collaborator.advertise_host": StrictStr,
    "collaborator.port": StrictInt,
    "collaborator.approved_origin": StrictStr,
    # The detection-only LDAP listener of the jndi_injection leg's `ldap` mode.
    "collaborator.ldap_port": StrictInt,
    "collaborator.approved_ldap_endpoint": StrictStr,
    # A domain of the operator's own, delegated to this listener, and its UDP port.
    "collaborator.dns_zone": StrictStr,
    "collaborator.dns_port": StrictInt,
}

# Keys config.yaml does not ship but consumers read with a fixed default:
# dotted path -> (type, default). The default lives here, not at each read
# an operator may set the key in config.local.yaml.
_DEFAULTED_KEYS: dict[str, tuple[Any, Any]] = {
    "runs.request_timeout_seconds": (_Number, 15.0),
    "coordinator.provider": (StrictStr, "ollama"),
    "github_advisories.offline": (StrictBool, False),
    "engagement.coverage_drive_cases": (StrictBool, False),
    "engagement.coverage_case_budget": (StrictInt, 8),
    "coordinator.max_body_chars": (StrictInt, 6000),
    # A remote provider's endpoint (llm_provider.build_provider; "" = the SDK default).
    "coordinator.base_url": (StrictStr, ""),
    # TargetRequestPolicy: send only to captured routes / never to these prefixes.
    # A denied GET also tried under lower API version numbers.
    "validators.access_bypass.older_api_versions": (StrictBool, False),
    # A denied GET's refused query value also sent beside one the user may read.
    "validators.access_bypass.duplicate_parameters": (StrictBool, False),
    # Informational header, cache and cleartext notes on captures (passive_hygiene.py).
    "reporting.passive_hygiene": (StrictBool, False),
    "transport.captured_only": (StrictBool, False),
    # Send a form's own first step (the GET that issued its token or challenge) before a
    # write leg posts the form, once every post of it has failed (form_prerequisites.py).
    "transport.form_prerequisites": (StrictBool, False),
    "transport.excluded_path_prefixes": (list[StrictStr], []),
    # Pin each connection to the address checked at admission (run_context_destination).
    "security.pin_connect_address": (StrictBool, True),
    # Tool containers reach out only through the egress-proxy allowlist (tool_runner_sandbox).
    "security.tool_egress_proxy": (StrictBool, False),
    # The marker header every request to a target carries (traffic_marker.py): on by
    # default; `value` is a template whose `{run_id}` is the run's id.
    "traffic_marker.enabled": (StrictBool, True),
    "traffic_marker.header": (StrictStr, "X-Harness-Run"),
    "traffic_marker.value": (StrictStr, "{run_id}"),
    # Ownership the harness observes for a second principal (self_ownership.enabled).
    "authz.self_observed_ownership": (StrictBool, False),
    # The owner's opt-in to leave self-service throwaway accounts in place when no
    # DELETE route exists (write_integrity_validator._allows_unrestorable).
    "validators.write_integrity.allow_unrestorable_self_service_creates": (StrictBool, False),
    # Sections config.yaml does not ship: consumers read them with
    # these defaults, but the strict parse refused the section, so an operator
    # could not turn them on at all.
    "leg_self_test.enabled": (StrictBool, False),
    "oracle.enabled": (StrictBool, False),
    "oracle.safe_passive_default": (StrictBool, True),
    "oracle.n_required": (StrictInt, 3),
    # Engagement terms (engagement_terms.py): every default constrains nothing. Dates
    # take a YAML date or an ISO string, so their values are checked there
    # (config_schema.validate_config reports the problems), not typed here.
    "engagement_terms.start": (Any, None),
    "engagement_terms.end": (Any, None),
    "engagement_terms.daily_hours": (Optional[StrictStr], None),
    "engagement_terms.timezone": (StrictStr, "UTC"),
    "engagement_terms.excluded_hosts": (list[StrictStr], []),
    "engagement_terms.forbidden_tool_categories": (list[StrictStr], []),
    "engagement_terms.max_phase": (Optional[StrictStr], None),
    "engagement_terms.target": (Optional[StrictStr], None),
    "engagement_terms.operator": (Optional[StrictStr], None),
    "engagement_terms.internal_addresses": (list[StrictStr], []),
    "engagement_terms.key_issuers": (list[StrictStr], []),
    "engagement_terms.outside_services": (list[StrictStr], []),
    "engagement_terms.audit_targets": (list[StrictStr], []),
    "engagement_terms.one_session_per_account": (StrictBool, False),
    "engagement_terms.password_accounts": (list[dict[str, StrictStr]], []),
    # Unsafe mode (unsafe_mode.py): off. Only config.local.yaml may turn it on, and
    # only with the engagement_terms acknowledgement (target, operator, start, end).
    "unsafe_mode.enabled": (StrictBool, False),
    # The unsafe agent's run budgets (unsafe_agent.gates.Limits.from_settings). Any
    # value above zero; the server's POST /settings changes them for the next run
    # and a run's start body may set its own.
    "team.tool_calls_per_minute": (_PositiveInt, 120),
    "team.tool_starts_per_hour": (_PositiveInt, 4),
    "unsafe_agent.limits.max_turns": (_PositiveInt, 40),
    "unsafe_agent.limits.max_tokens": (_PositiveInt, 400_000),
    "unsafe_agent.limits.max_sends": (_PositiveInt, 500),
    "unsafe_agent.limits.wall_clock_seconds": (_PositiveNumber, 1800.0),
    "unsafe_agent.limits.recon_steps": (_PositiveInt, 12),
    # The unsafe agent's bash and browser tools (unsafe_agent.shell): off. On, they
    # also need a passing live egress proof recorded on this machine.
    "unsafe_agent.shell_tools": (StrictBool, False),
    # Longer scripts the agent writes, on engagement.practice_targets only (unsafe_agent.tools_script): off.
    # They run by the shell tools, so shell_tools must be on too.
    "unsafe_agent.scripts": (StrictBool, False),
    # A second prompt that reviews an unsafe agent the harness measures as stuck
    # (unsafe_agent.supervisor): off. An empty model means the agent's own.
    "unsafe_agent.supervisor.enabled": (StrictBool, False),
    "unsafe_agent.supervisor.model": (StrictStr, ""),
    "unsafe_agent.supervisor.max_reviews": (_PositiveInt, 3),
    "unsafe_agent.supervisor.min_turns_between": (_PositiveInt, 8),
    # Skip an agent whose class tested as a controlled negative on this host and
    # shape before (pattern_memory.known_negatives); each skip is reported. Off:
    # known negatives are only dispatched last.
    "pattern_memory.skip_known_failures": (StrictBool, False),
    # The most page URLs one crawl takes from sitemap.xml documents, all levels
    # together (crawler._seed_sitemap). Every fetch still counts against max_pages.
    "crawler.sitemap_max_urls": (_PositiveInt, 500),
    # BN-5, both off (they add GETs, within the crawl's max_pages): fetch the script
    # chunks a bundler runtime declares but no page loaded; fetch /.well-known/
    # security.txt and csaf/provider-metadata.json and the same-origin URLs they list,
    # one level deep.
    "crawler.lazy_chunks": (StrictBool, False),
    "crawler.well_known_links": (StrictBool, False),
}

# Sections whose keys are the operator's names: section path -> value type.
_OPEN_SECTIONS: dict[str, Any] = {
    "agents": _AgentSection,
}
# Sections whose shipped keys are typed but which accept further named entries.
_EXTENSIBLE_SECTIONS: dict[str, Any] = {
    "validators": _ValidatorSection,
}


# Sections removed from config.yaml whose old keys are accepted, ignored and
# warned about: section -> why it went.
_DEPRECATED_SECTIONS: dict[str, str] = {
    "critique": "the adversarial critique pass was removed (refactor batch I2: the "
                "item-13 ablation measured it as no better, at +32% wall time)",
}
# Agents deleted after an ablation found no unique true positive for them. An
# `agents.<name>` entry for one is ignored with a warning.
# Their vulnerability CLASSES stay (categories, coverage, validators): only the
# specialists are gone.
REMOVED_AGENTS: frozenset[str] = frozenset(
    {"auth", "misconfig", "supply_chain", "anomaly", "rate_limit"})
# model_stage labels of removed passes, ignored with a warning in ollama.think.
_REMOVED_STAGES: frozenset[str] = frozenset({"critique"})


def deprecation_warnings(cfg: dict) -> list[str]:
    """One warning per removed feature that `cfg` still configures."""
    out = []
    for section, why in _DEPRECATED_SECTIONS.items():
        if section in cfg:
            out.append(f"{section}: deprecated and ignored -- {why}. "
                       f"Delete the `{section}:` section from your local config.")
    agents = cfg.get("agents")
    if isinstance(agents, dict):
        removed = sorted(name for name in agents if name in REMOVED_AGENTS)
        if removed:
            out.append(f"agents.{{{', '.join(removed)}}}: deprecated and ignored -- these "
                       "agents were removed (no unique true positive in "
                       "the item-13 ablation, refactor batch I3). Delete the entries from your local config.")
    think = (cfg.get("ollama") or {}).get("think") if isinstance(cfg.get("ollama"), dict) else None
    if isinstance(think, (list, tuple)):
        stale = sorted({str(x).strip() for x in think} & _REMOVED_STAGES)
        if stale:
            out.append(f"ollama.think lists removed model stage(s) {stale}: ignored, no call "
                       "runs under that label any more.")
    return out


def _without_deprecated(cfg: dict) -> dict:
    """`cfg` minus the removed sections (a shallow copy; `cfg` is not changed)."""
    if not any(section in cfg for section in _DEPRECATED_SECTIONS):
        return cfg
    return {k: v for k, v in cfg.items() if k not in _DEPRECATED_SECTIONS}


def _leaf_type(path: str, value: Any) -> Any:
    if path in _SHIPPED_TYPES:
        return _SHIPPED_TYPES[path]
    if isinstance(value, bool):
        return StrictBool
    if isinstance(value, int):
        return StrictInt
    if isinstance(value, float):
        return _Number
    if isinstance(value, str):
        return StrictStr
    if isinstance(value, list):
        return list[_leaf_type(path + "[]", value[0])] if value else list[Any]
    if isinstance(value, dict):
        return _Mapping
    raise TypeError(f"config.yaml {path}: no type is declared for a shipped {value!r}; "
                    "add it to config_model._SHIPPED_TYPES")


def _optional_tree(prefix: str) -> dict[str, Any]:
    """The optional keys directly under `prefix` (nested ones grouped by section);
    a defaulted key's entry is its (type, default) pair."""
    tree: dict[str, Any] = {}
    for dotted, annotation in [*_OPTIONAL_KEYS.items(), *_DEFAULTED_KEYS.items()]:
        if prefix and not dotted.startswith(prefix + "."):
            continue
        rest = dotted[len(prefix) + 1:] if prefix else dotted
        head, _, tail = rest.partition(".")
        if tail:
            tree.setdefault(head, {})[tail] = annotation
        else:
            tree[head] = annotation
    return tree


def _model_for(path: str, shipped: dict, model_name: str) -> type[BaseModel]:
    fields: dict[str, Any] = {}
    for key, value in shipped.items():
        dotted = f"{path}.{key}" if path else str(key)
        if dotted in _OPEN_SECTIONS:
            fields[key] = (dict[str, _OPEN_SECTIONS[dotted]], ...)
        elif isinstance(value, dict) and value and dotted not in _SHIPPED_TYPES:
            fields[key] = (_model_for(dotted, value, f"{model_name}_{key}"), ...)
        else:
            fields[key] = (_leaf_type(dotted, value), ...)
    for key, annotation in _optional_tree(path).items():
        if key in fields:
            continue  # a nested optional key under a shipped section: added by that section
        if isinstance(annotation, dict):  # a section config.yaml does not ship at all
            dotted = f"{path}.{key}" if path else key
            sub = _model_for(dotted, {}, f"{model_name}_{key}")
            if any(k.startswith(dotted + ".") for k in _DEFAULTED_KEYS):
                # A section of _DEFAULTED_KEYS: present (with its defaults) when unset.
                fields[key] = (sub, Field(default_factory=sub))
            else:
                fields[key] = (Optional[sub], None)
        elif isinstance(annotation, tuple):  # _DEFAULTED_KEYS: (type, default)
            fields[key] = annotation
        else:
            fields[key] = (Optional[annotation], None)
    if path.count(".") == 1 and path.split(".")[0] in _EXTENSIBLE_SECTIONS:
        # Every validator section takes the registry's per-validator switch.
        fields.setdefault("enabled", (Optional[StrictBool], None))
    extra_type = _EXTENSIBLE_SECTIONS.get(path)
    base = _Strict
    if extra_type is not None:
        base = type(f"{model_name}_Base", (BaseModel,), {
            "__annotations__": {"__pydantic_extra__": dict[str, extra_type]},
            "model_config": ConfigDict(extra="allow")})
    return create_model(model_name, __base__=base, **fields)


def _parse_yaml(text: str, source: str) -> Any:
    try:
        return config_yaml.load(text)
    except config_yaml.DuplicateKeyError as e:
        raise ConfigError(e.problems, source=source) from None
    except yaml.YAMLError as e:
        raise ConfigError([f"not valid YAML: {e}"], source=source) from None


@functools.lru_cache(maxsize=4)
def _model_from_text(text: str) -> type[BaseModel]:
    shipped = _parse_yaml(text, "config.yaml") or {}
    if not isinstance(shipped, dict):
        raise ConfigError(["config.yaml must be a mapping"], source="config.yaml")
    return _model_for("", shipped, "HarnessConfig")


def config_model(config_path: Path | None = None) -> type[BaseModel]:
    """The typed model of the configuration `config_path` (default config.yaml) ships."""
    path = Path(config_path or CONFIG_PATH)
    return _model_from_text(path.read_text(encoding="utf-8"))


def _problems(error: ValidationError) -> list[str]:
    out = []
    for item in error.errors():
        where = ".".join(str(p) for p in item["loc"]) or "<root>"
        if item["type"] == "extra_forbidden" or (
                item["type"] == "model_type" and len(item["loc"]) == 2
                and item["loc"][0] in _EXTENSIBLE_SECTIONS):
            out.append(f"{where}: unknown key (not in config.yaml; check the spelling, "
                       "or declare it in harness/config_model.py)")
        elif item["type"] == "missing":
            out.append(f"{where}: missing (config.yaml ships it; was it removed?)")
        else:
            out.append(f"{where}: {item['msg']} (got {item.get('input')!r})")
    return out


def parse_config(cfg: dict, *, config_path: Path | None = None) -> Any:
    """The typed model of a MERGED config dict; ConfigError on any problem,
    including config_schema.validate_config's cross-field errors."""
    if not isinstance(cfg, dict):
        raise ConfigError([f"the config must be a mapping, got {type(cfg).__name__}"])
    try:
        typed = config_model(config_path).model_validate(_without_deprecated(cfg))
    except ValidationError as e:
        raise ConfigError(_problems(e)) from None
    from harness import backup_settings, client_name, config_schema, team_access
    result = config_schema.validate_config(cfg)
    if result.errors:
        raise ConfigError(result.errors)
    try:
        backup_settings.of_settings(typed)
        client_name.client_id(cast(Any, typed).engagement.client)
        team_access.check_settings(typed)
    except ValueError as e:
        raise ConfigError([str(e)]) from None
    return typed


def _name_problems(typed: Any, config_path: Path | None) -> list[str]:
    """The names in the typed settings that no registry holds (config_names.py)."""
    shipped_agents = shipped_config(config_path).get("agents") or {}
    return config_names.name_problems(typed, shipped_agents, REMOVED_AGENTS)


def deep_merge(base: dict, overlay: dict) -> dict:
    """Recursively merge overlay into base (overlay wins); returns base."""
    for k, v in overlay.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            deep_merge(base[k], v)
        else:
            base[k] = v
    return base


def _read_yaml(path: Path, source: str) -> dict:
    try:
        data = _parse_yaml(path.read_text(encoding="utf-8"), source)
    except OSError as e:
        raise ConfigError([f"cannot be read: {type(e).__name__}: {e}"], source=source) from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError([f"must be a mapping of sections, got {type(data).__name__}"],
                          source=source)
    return data


@dataclass(frozen=True)
class LoadedConfig:
    """The merged config: `data` is the plain dict every consumer reads today,
    `typed` the validated model, `explicit_keys` the dotted paths config.local.yaml
    set (the provenance resolve_operating_profile reads)."""
    data: dict
    typed: Settings  # the generated model (see Settings below): read `typed.<section>.<key>`
    explicit_keys: frozenset[str] = frozenset()
    warnings: tuple[str, ...] = ()
    fingerprint: str = ""
    local_path: Path | None = field(default=None, compare=False)


def _refuse_committed_unsafe(committed: dict, config_path: Path) -> None:
    """ConfigError when the committed config.yaml (before any overlay) enables
    unsafe mode: only config.local.yaml may."""
    from harness import unsafe_mode
    problems = unsafe_mode.committed_config_problems(committed)
    if problems:
        raise ConfigError(problems, source=f"config file {config_path.name}")


def load_config(config_path: Path | None = None,
                local_path: Path | None = None) -> LoadedConfig:
    """config.yaml with config.local.yaml (when present) merged over it, parsed
    strictly. Raises ConfigError on any problem; nothing is returned half-valid."""
    from harness import config_schema
    config_path = Path(config_path or CONFIG_PATH)
    local_path = Path(local_path or LOCAL_CONFIG_PATH)
    cfg = _read_yaml(config_path, f"config file {config_path.name}")
    _refuse_committed_unsafe(cfg, config_path)
    explicit: set[str] = set()
    used_local = None
    if local_path.exists():
        local = _read_yaml(local_path, f"local config file {local_path.name}")
        if local:
            explicit = config_schema.flatten_explicit_keys(local)
            deep_merge(cfg, copy.deepcopy(local))
            used_local = local_path
    deprecated = deprecation_warnings(cfg)
    for section in _DEPRECATED_SECTIONS:
        cfg.pop(section, None)  # ignored: no consumer reads a removed section
    try:
        typed = parse_config(cfg, config_path=config_path)
        unknown_names = _name_problems(typed, config_path)
        if unknown_names:
            raise ConfigError(unknown_names)
    except ConfigError as e:
        source = (f"config ({config_path.name} merged with {local_path.name})" if used_local
                  else f"config ({config_path.name})")
        raise ConfigError(e.problems, source=source) from None
    warnings = tuple(deprecated) + tuple(config_schema.validate_config(cfg).warnings)
    return LoadedConfig(data=cfg, typed=typed, explicit_keys=frozenset(explicit),
                        warnings=warnings, fingerprint=config_schema.config_fingerprint(cfg),
                        local_path=used_local)


# --- How consumers and tests get the typed config (G2) -----
#
# A consumer reads `settings.<section>.<key>` from the typed model (the
# `typed` of a LoadedConfig), never `config.get(section, {}).get(key, default)`:
# a misspelt key is then an AttributeError instead of a silent default, and the
# default lives in ONE place, config.yaml. Keys in _OPTIONAL_KEYS default to None
# (unset) and keep their meaning there.
#
# The server builds the LoadedConfig with load_config(); everything else (the
# Orchestrator given a plain dict, a test, a tool) builds one with build_config(),
# which merges a possibly partial dict over config.yaml's shipped values and
# parses the result with the same strict rules. There is no other way to make a
# settings object: no bypass that skips validation.

if TYPE_CHECKING:
    from harness.config_settings import HarnessConfig as Settings
else:
    Settings = Any
"""The typed config model (built at import from config.yaml by config_model()).
The model is generated at run time, so at run time this is Any; for mypy it is
the HarnessConfig class of harness/config_settings.pyi, generated from the same
model (python -m harness.config_settings_gen; --check fails CI when it is
stale). A reader annotated `settings: Settings` has its reads type-checked: a
misspelt key is a mypy error, and at run time still an AttributeError."""

Section = Any
"""One section of Settings (`settings.<section>`) as the section helpers' run-time
implementations return it; for mypy each helper names the section's own class
(see the helpers' public names below)."""


@functools.lru_cache(maxsize=4)
def _shipped_from_text(text: str) -> dict:
    shipped = _parse_yaml(text, "config.yaml") or {}
    if not isinstance(shipped, dict):
        raise ConfigError(["config.yaml must be a mapping"], source="config.yaml")
    return shipped


def shipped_config(config_path: Path | None = None) -> dict:
    """A fresh copy of the values config.yaml ships (the defaults)."""
    path = Path(config_path or CONFIG_PATH)
    return copy.deepcopy(_shipped_from_text(path.read_text(encoding="utf-8")))


def _typed_section(name: str, values: dict | None = None) -> Section:
    """The typed `name` section of build_config({name: values}): config.yaml's
    values for the section with `values` merged over them, parsed strictly. For a
    component built from one section (Coordinator) in a test or a tool."""
    return getattr(build_config({name: values or {}}).typed, name)


def settings_from(config: Any) -> Settings:
    """The typed settings for `config`, whichever form a caller holds: typed
    settings are returned as is, a LoadedConfig gives its `typed`, and a dict
    (or None) goes through build_config -- merged over config.yaml's values and
    parsed strictly, so a misspelt or wrong-typed key raises ConfigError. The
    entry of a module that reads the config and is called with any of these."""
    if isinstance(config, LoadedConfig):
        return config.typed
    if config is None or isinstance(config, dict):
        return build_config(config).typed
    if isinstance(config, BaseModel):
        return cast("Settings", config)
    raise ConfigError([f"the config must be a mapping, got {type(config).__name__}"])


def _section_from(name: str, value: Any) -> Section:
    """The typed `name` section for `value`: a typed section is returned as is;
    a dict (or None) is typed_section(name, value), parsed strictly."""
    if value is None or isinstance(value, dict):
        return _typed_section(name, value)
    if isinstance(value, BaseModel):
        return value
    raise ConfigError([f"{name} must be a mapping, got {type(value).__name__}"])


def _section_of(config: Any, name: str) -> Section:
    """The typed `name` section of `config` -- typed settings, a LoadedConfig or a
    config dict (or None). Only that section of a dict is parsed (strictly, merged
    over config.yaml's values), so a run's config snapshot, which carries keys the
    run derives (transport_tls_provenance), is accepted."""
    if config is None or isinstance(config, dict):
        return _section_from(name, (config or {}).get(name))
    return getattr(settings_from(config), name)


def _section_types_only(name: str, value: Any) -> Section:
    """section_from without config_schema's cross-field rules: `value` (a dict or
    None) merged over config.yaml's `name` section and parsed strictly for
    unknown keys and types only. For a policy assembled at run time rather than
    read from a config file -- a run's safety gate, whose live active_enabled may
    be off while allow_mutating_replay stays on (the gate then refuses mutating
    sends; validate_config refuses that combination in a config file)."""
    if isinstance(value, BaseModel):
        return value
    if value is not None and not isinstance(value, dict):
        raise ConfigError([f"{name} must be a mapping, got {type(value).__name__}"])
    merged = shipped_config()
    deep_merge(merged, {name: copy.deepcopy(value or {})})
    try:
        typed = config_model().model_validate(_without_deprecated(merged))
    except ValidationError as e:
        raise ConfigError(_problems(e)) from None
    return getattr(typed, name)


def _validator_section(validators: Any, name: str) -> Section:
    """The `validators.<name>` section of the typed validators section: a section
    config.yaml ships (typed by its own class), one the operator added (enabled and
    timeout typed, its other keys open), or an empty section when neither sets it.
    The one way to reach a validator section by name: attribute reads on
    `settings.validators` see only what config.yaml ships, so a misspelt flag is a
    mypy error rather than an operator section."""
    if name in type(validators).model_fields:
        value = getattr(validators, name)
        if not isinstance(value, BaseModel):
            raise ValueError(f"validators.{name} is a flag, not a validator section")
        return value
    extra = (validators.model_extra or {}).get(name)
    return extra if extra is not None else _ValidatorSection()


def _validator_sections(validators: Any) -> dict[str, Section]:
    """Every validator section the typed validators section holds, by name: the
    ones config.yaml ships, then the ones the operator added."""
    out = {name: getattr(validators, name) for name in type(validators).model_fields
           if isinstance(getattr(validators, name), BaseModel)}
    out.update(validators.model_extra or {})
    return out


# The section helpers' public names. At run time they are the functions above; for
# mypy they are the overloads harness/config_settings.pyi generates, one per
# section name (`section_of(config, "transport")` -> TransportSettings), so a read
# of a section they return is type-checked like a read of Settings.
if TYPE_CHECKING:
    from harness.config_settings import section_from as section_from
    from harness.config_settings import section_of as section_of
    from harness.config_settings import section_types_only as section_types_only
    from harness.config_settings import typed_section as typed_section
    from harness.config_settings import validator_section as validator_section
    from harness.config_settings import validator_sections as validator_sections
else:
    typed_section = _typed_section
    section_from = _section_from
    section_of = _section_of
    section_types_only = _section_types_only
    validator_section = _validator_section
    validator_sections = _validator_sections


def attach_settings(host: Any, config: dict | None = None) -> Any:
    """Give `host` -- an object built without its __init__ (`object.__new__`, a
    test's stub host for an orchestrator mixin) -- the config attributes the
    Orchestrator sets: `config` (the dict, as given) and `settings` (the typed
    model, build_config(config).typed: parsed strictly, config.yaml's values for
    omitted keys). The one way such a host gets settings. Returns `host`."""
    host.config = {} if config is None else config
    host.settings = build_config(host.config).typed
    return host


def refresh_settings(owner: Any) -> Any:
    """Re-parse `owner.config` (an Orchestrator's or stub host's dict, changed in
    place after build by a test or tool) into `owner.settings`, strictly. Writing
    the dict alone no longer reaches code that reads `settings`.
    Returns the new settings."""
    owner.settings = build_config(owner.config).typed
    return owner.settings


def build_config(cfg: LoadedConfig | dict | None = None, *,
                 explicit_keys: frozenset[str] | set[str] | None = None,
                 config_path: Path | None = None) -> LoadedConfig:
    """`cfg` (a possibly partial config dict; None = no overrides) deep-merged over
    config.yaml's shipped values and parsed strictly (parse_config), as a
    LoadedConfig. `cfg` itself is not changed. A LoadedConfig is returned as is.

    Use it wherever a config is built from a dict: the Orchestrator when given a
    dict, tests (`build_config({"server": {"port": 1}}).typed`), tools. Unknown
    keys, wrong types and cross-field errors raise ConfigError, as at startup. A name no
    registry holds, which load_config refuses in the operator's files, is a warning here."""
    from harness import config_schema
    if isinstance(cfg, LoadedConfig):
        return cfg
    if cfg is not None and not isinstance(cfg, dict):
        raise ConfigError([f"the config must be a mapping, got {type(cfg).__name__}"])
    merged = shipped_config(config_path)
    _refuse_committed_unsafe(merged, Path(config_path or CONFIG_PATH))
    if cfg:
        deep_merge(merged, copy.deepcopy(cfg))
    deprecated = deprecation_warnings(merged)
    for section in _DEPRECATED_SECTIONS:
        merged.pop(section, None)
    typed = parse_config(merged, config_path=config_path)
    unknown_names = _name_problems(typed, config_path)
    for problem in unknown_names:
        log.warning("config: %s (the entry does nothing)", problem)
    return LoadedConfig(data=merged, typed=typed,
                        explicit_keys=frozenset(explicit_keys or ()),
                        warnings=tuple(deprecated) + tuple(unknown_names)
                        + tuple(config_schema.validate_config(merged).warnings),
                        fingerprint=config_schema.config_fingerprint(merged))
