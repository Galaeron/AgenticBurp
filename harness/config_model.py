"""The strict, typed harness configuration (refactor item 10).

`harness/config.yaml` is the schema: every key it ships is a typed field, typed by
its shipped value (true/false -> a real boolean, 8 -> an integer, 0.5 -> a number,
"x" -> a string, [..] -> a list). A few keys ship null or are documented but not
shipped; their types are declared below. `config.local.yaml` is deep-merged over
config.yaml and the MERGED result is parsed:

  - an unknown key (a typo such as `validators.activ_enabled`) is an error;
  - a value of the wrong type (`active_enabled: "false"`, `port: "8787"`) is an error;
  - a config.local.yaml that is not valid YAML or not a mapping is an error;
  - the cross-field errors of config_schema.validate_config are errors.

load_config() raises ConfigError naming every problem by its dotted path, and the
server refuses to start on it (harness.server.main exits non-zero).

The typed model gives attribute access (`loaded.typed.server.port`). Existing
consumers keep reading the plain merged dict (`loaded.data`, the same dict the
loader returned before), so no consumer had to change; moving them onto the typed
model is follow-up work.

Open maps (keys chosen by the operator) are typed per value: `agents.<name>`,
`engagement.phase_slices.<phase>`, `authz.*.<host>`, and validator sections that
config.yaml does not ship (`validators.<name>`: `enabled`/`timeout` are typed,
validator-specific keys are accepted until each validator declares its own).

Removed features (refactor batch I2): a `critique:` section, an `agents.<name>`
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
from typing import Any, Optional

import yaml
from pydantic import (BaseModel, ConfigDict, StrictBool, StrictFloat, StrictInt, StrictStr,
                      ValidationError, create_model)

log = logging.getLogger("harness.config_model")

HARNESS_DIR = Path(__file__).resolve().parent
CONFIG_PATH = HARNESS_DIR / "config.yaml"
LOCAL_CONFIG_PATH = HARNESS_DIR / "config.local.yaml"

_Number = StrictInt | StrictFloat  # a float knob also takes a YAML integer (10 for 10.0)
_Mapping = dict[str, Any]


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


class _AgentSection(_Strict):
    enabled: Optional[StrictBool] = None
    model: Optional[StrictStr] = None
    temperature: Optional[_Number] = None


# Keys config.yaml ships as null, or as an empty list/map, typed here.
_SHIPPED_TYPES: dict[str, Any] = {
    "transport.tls.ca_bundle": Optional[StrictStr],
    "transport.tls.fixture_insecure_origins": list[StrictStr],
    "transport.tls.fixture_insecure_reason": Optional[StrictStr],
    "transport.session_probe": Optional[_Mapping],
    "prompt_budget.model_context_tokens": Optional[StrictInt],
    "coordinator.cloud_model": Optional[StrictStr],
    "engagement.max_precondition_legs": StrictInt | StrictStr,
    "engagement.phase_slices": dict[str, _Number],
    "engagement.access_expectations": list[_Mapping],
    "github_advisories.token": Optional[StrictStr],
    "kev_check.local_file": Optional[StrictStr],
    "effort_budget.total_tokens": Optional[StrictInt],
    "server.auth_token": Optional[StrictStr],
    "validators.write_integrity.restore_routes": list[StrictStr],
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
    "coordinator.provider": StrictStr,
    "engagement.driver_max_requests": StrictInt,
    "engagement.browser_bindings": list[_Mapping],
    "engagement.declared_workflows": list[Any],
    "runs.output_dir": StrictStr,
    "runs.cache_namespace": StrictStr,
    "pattern_memory.path": StrictStr,
    "validators.plan_dispatch_max": StrictInt,
    "validators.oob_callbacks_enabled": StrictBool,
    "validators.mutating_ceiling_by_check": dict[str, StrictInt],
    "validators.sqlmap.container_image": StrictStr,
    "validators.business_flow.coupons": _Mapping,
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
# Agents deleted per the item-13 ablation (no unique true positive; removed in
# refactor batch I3). An `agents.<name>` entry for one is ignored with a warning.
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
    """The optional keys directly under `prefix` (nested ones grouped by section)."""
    tree: dict[str, Any] = {}
    for dotted, annotation in _OPTIONAL_KEYS.items():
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
            sub = create_model(f"{model_name}_{key}", __base__=_Strict,
                               **{k: (Optional[t], None) for k, t in annotation.items()})
            fields[key] = (Optional[sub], None)
        else:
            fields[key] = (Optional[annotation], None)
    extra_type = _EXTENSIBLE_SECTIONS.get(path)
    base = _Strict
    if extra_type is not None:
        base = type(f"{model_name}_Base", (BaseModel,), {
            "__annotations__": {"__pydantic_extra__": dict[str, extra_type]},
            "model_config": ConfigDict(extra="allow")})
    return create_model(model_name, __base__=base, **fields)


@functools.lru_cache(maxsize=4)
def _model_from_text(text: str) -> type[BaseModel]:
    shipped = yaml.safe_load(text) or {}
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


def parse_config(cfg: dict, *, config_path: Path | None = None) -> BaseModel:
    """The typed model of a MERGED config dict; ConfigError on any problem,
    including config_schema.validate_config's cross-field errors."""
    if not isinstance(cfg, dict):
        raise ConfigError([f"the config must be a mapping, got {type(cfg).__name__}"])
    try:
        typed = config_model(config_path).model_validate(_without_deprecated(cfg))
    except ValidationError as e:
        raise ConfigError(_problems(e)) from None
    from harness import config_schema
    result = config_schema.validate_config(cfg)
    if result.errors:
        raise ConfigError(result.errors)
    return typed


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
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ConfigError([f"not valid YAML: {e}"], source=source) from None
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
    set (P0-5 provenance for resolve_operating_profile)."""
    data: dict
    typed: BaseModel
    explicit_keys: frozenset[str] = frozenset()
    warnings: tuple[str, ...] = ()
    fingerprint: str = ""
    local_path: Path | None = field(default=None, compare=False)


def load_config(config_path: Path | None = None,
                local_path: Path | None = None) -> LoadedConfig:
    """config.yaml with config.local.yaml (when present) merged over it, parsed
    strictly. Raises ConfigError on any problem; nothing is returned half-valid."""
    from harness import config_schema
    config_path = Path(config_path or CONFIG_PATH)
    local_path = Path(local_path or LOCAL_CONFIG_PATH)
    cfg = _read_yaml(config_path, f"config file {config_path.name}")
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
    except ConfigError as e:
        source = (f"config ({config_path.name} merged with {local_path.name})" if used_local
                  else f"config ({config_path.name})")
        raise ConfigError(e.problems, source=source) from None
    warnings = tuple(deprecated) + tuple(config_schema.validate_config(cfg).warnings)
    return LoadedConfig(data=cfg, typed=typed, explicit_keys=frozenset(explicit),
                        warnings=warnings, fingerprint=config_schema.config_fingerprint(cfg),
                        local_path=used_local)
