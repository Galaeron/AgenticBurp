"""Which model slots send prompts off-host, and the run-start refusal.

A prompt leaves this machine when the model server is off it (model_access: a base_url
elsewhere that `ollama.own_hosts` does not list, or a relay marked
`ollama.forwards_remote`), or when the Ollama model's name ends in `-cloud` or
`:cloud`. The sanitised but real exchange content in each prompt then leaves the
host. That is refused unless `ollama.allow_cloud_models: true`
(default false in config.yaml). Two layers enforce it:

- `OllamaClient._chat` refuses every such call before anything is
  sent, whichever slot or live /settings toggle chose it (the backstop);
- `refuse_cloud_models` checks every configured slot when a run starts, so a run
  with a cloud model in a slot fails before its first model call, with the slots
  named, instead of degrading call by call.

`refuse_model_endpoints` (run start, before the cloud check) refuses a model
base_url that is, or resolves to, a link-local or cloud metadata address: the
Ollama base_url, and a remote provider's base_url when the coordinator uses one.

Every prompt that leaves this machine (an allowed off-machine server or `-cloud`
Ollama model, or a remote provider) first passes `cloud_redaction.redact_pair`, on the send path itself
(`OllamaClient._chat`, the remote providers' `chat_json`), so no slot can skip it.

`egress_state` is the plain-data record of the same check, for the run manifest
and the authenticated `/health/details`: the cloud models a run uses and that
their prompts are redacted.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from harness.config_model import Settings

from harness import model_access
from harness.backup_settings import of_settings
from harness.ollama_client import (ModelEndpointRefusedError, OllamaCloudModelRefusedError,
                                   cloud_refusal_reason, is_cloud_model, model_endpoint_refusal,
                                   parse_allow_cloud_models)

# Sections whose `model` key names an Ollama model a call is sent to.
log = logging.getLogger(__name__)

_MODEL_SECTIONS = ("coordinator", "agent_defaults", "surface_prioritization", "writeups")


def _settings(config: Any) -> "Settings":
    """The typed settings: a dict is merged over config.yaml's values and parsed
    strictly (a misspelt or wrong-typed key raises ConfigError)."""
    from harness import config_model
    return config_model.settings_from(config)


def allow_cloud_models(config) -> bool:
    """`ollama.allow_cloud_models` (a strict boolean in the typed config)."""
    return parse_allow_cloud_models(_settings(config).ollama.allow_cloud_models)


def access_of(config) -> model_access.ModelAccess:
    """The access rule for the configured model server (`ollama.base_url`)."""
    ollama = _settings(config).ollama
    # Without the login: the rule does not depend on it, and a run manifest's redacted
    # config does not hold the variable's name.
    return model_access.access_for(
        ollama.base_url, {**model_access.access_settings(ollama), "api_key_env": None})


def _routed_to_ollama(name: str, section) -> bool:
    """A role a config moved to another provider is not sent to Ollama; only the
    coordinator takes a `provider`."""
    return name != "coordinator" or str(section.provider or "ollama") == "ollama"


def model_slots(config, agent_models: dict | None = None) -> list[dict]:
    """Every slot that sends prompts to an Ollama model: [{slot, model}].

    `config` is typed settings, a LoadedConfig or a config dict (parsed strictly).

    - `<section>.model` for the coordinator, agent defaults, surface
      prioritization and writeups;
    - `coordinator.cloud_model` only while `cloud_primary` (routing) or
      `cloud_reasoning` (the iterative agent's reasoning) uses it;
    - `agents.<name>.model` for each agent not disabled;
    - `agent_models`, the models live agents resolved: {agent name: model}, or
      a list of models (the run manifest's model_versions.agents).
    """
    if isinstance(agent_models, (list, tuple, set, frozenset)):
        agent_models = {f"resolved[{i}]": m for i, m in enumerate(sorted(
            m for m in agent_models if isinstance(m, str)))}
    settings = _settings(config)
    slots: list[dict] = []

    def add(slot, model):
        if isinstance(model, str) and model.strip():
            slots.append({"slot": slot, "model": model.strip()})

    for name in _MODEL_SECTIONS:
        section = getattr(settings, name)
        if _routed_to_ollama(name, section):
            add(f"{name}.model", section.model)
    coord = settings.coordinator
    if coord.cloud_primary or coord.cloud_reasoning:
        add("coordinator.cloud_model", coord.cloud_model)
    for name, agent in sorted(settings.agents.items()):
        if agent.enabled is not False:
            add(f"agents.{name}.model", agent.model)
    for name, model in sorted((agent_models or {}).items()):
        add(f"agent:{name}", model)
    seen, unique = set(), []
    for row in slots:
        key = (row["slot"], row["model"])
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def backup_rows(settings: "Settings") -> list[dict]:
    """Each backup and where it runs: [{slot, model, base_url, off_machine}]."""
    out = []
    for role, entries in of_settings(settings).items():
        for i, b in enumerate(entries):
            access = model_access.access_for(b.base_url or settings.ollama.base_url, {
                **model_access.access_settings(settings.ollama), "api_key_env": None})
            out.append({"slot": f"model_backups.{role}[{i}]", "model": b.model, "base_url": b.base_url,
                        "off_machine": access.off_machine or is_cloud_model(b.model)})
    return out


def egress_state(config, agent_models: dict | None = None) -> dict:
    """{allow_cloud_models, cloud_slots: [{slot, model}], cloud_models, egress,
    refused, remote_providers, cloud_redaction, destination, model_host}.

    `destination` is where the model server is (model_access: this_machine, own_host,
    off_machine); off this machine, every slot is a cloud slot. `egress` is true when a run with this config sends prompts off-host (a
    cloud slot and the opt-in set); `refused` when such a run is refused (a
    cloud slot without the opt-in). The typed config holds the opt-in as a
    strict boolean, so a quoted "true" never gets this far: building the
    settings raises ConfigError. Remote providers (a role with `provider` other
    than ollama) are listed under `remote_providers`. `cloud_redaction` is true:
    every prompt to a cloud model or remote provider is redacted on the send
    path (cloud_redaction), whichever slot sends it."""
    settings = _settings(config)
    allowed = allow_cloud_models(settings)
    access = access_of(settings)
    cloud = [row for row in model_slots(settings, agent_models)
             if access.off_machine or is_cloud_model(row["model"])]
    cloud += [{"slot": row["slot"], "model": row["model"]} for row in backup_rows(settings)
              if row["off_machine"]]
    remote = [] if _routed_to_ollama("coordinator", settings.coordinator) else ["coordinator"]
    return {"allow_cloud_models": allowed, "cloud_slots": cloud,
            "cloud_models": sorted({row["model"] for row in cloud}),
            "egress": bool(cloud) and allowed, "refused": bool(cloud) and not allowed,
            "remote_providers": remote, "cloud_redaction": True,
            "destination": access.destination,
            "model_host": model_access.host_of(access.base_url)}


def agent_models_of(agent_manager) -> dict:
    """{agent name: model} for an AgentManager's live agents ({} without one)."""
    agents = getattr(agent_manager, "agents", None) or {}
    return {name: getattr(agent, "model", None) for name, agent in agents.items()
            if isinstance(getattr(agent, "model", None), str)}


def model_endpoints(config) -> list[dict]:
    """Every model base_url a run sends prompts to: [{slot, base_url}]."""
    settings = _settings(config)
    rows = [{"slot": "ollama.base_url", "base_url": model_access.shown_url(settings.ollama.base_url)}]
    coord = settings.coordinator
    if not _routed_to_ollama("coordinator", coord) and coord.base_url:
        rows.append({"slot": "coordinator.base_url", "base_url": model_access.shown_url(coord.base_url)})
    rows += [{"slot": row["slot"], "base_url": model_access.shown_url(row["base_url"])}
             for row in backup_rows(settings)]
    return [row for row in rows if row["base_url"].strip()]


def _resolve_all(host: str) -> list[str]:
    from harness import ollama_client
    return ollama_client._resolve_all(host)


def refuse_model_endpoints(config, resolver=None) -> None:
    """Raise ModelEndpointRefusedError, naming the slot, when a model base_url is
    or resolves to a link-local or cloud metadata address. A name that does not
    resolve is not refused here (its model call fails on its own)."""
    resolve = resolver or _resolve_all
    for row in model_endpoints(config):
        reason = model_endpoint_refusal(row["base_url"], resolve)
        if reason:
            reason = f"{reason} Slot: {row['slot']}."
            log.warning("run refused before any model call: %s", reason)
            raise ModelEndpointRefusedError(reason, slots=[row])


def refuse_cloud_models(config, agent_models: dict | None = None, *, resolver=None) -> dict:
    """Raise OllamaCloudModelRefusedError, naming each slot, when a slot's prompts
    leave this machine and `ollama.allow_cloud_models` is not true, and its subclass
    ModelEndpointRefusedError when a model base_url points at a metadata address
    (refuse_model_endpoints). Called at run start, before any model call. Returns
    the egress state otherwise."""
    refuse_model_endpoints(config, resolver)
    state = egress_state(config, agent_models)
    if state["refused"]:
        slots = state["cloud_slots"]
        where = "; ".join(f"{row['slot']}={row['model']}" for row in slots)
        why = (access_of(config).refusal(state["allow_cloud_models"])
               or cloud_refusal_reason(row["model"] for row in slots))
        reason = f"{why} Slots: {where}."
        # The API layer withholds exception text (safe_error_summary), so the
        # operator-facing reason is logged here, where the run is refused.
        log.warning("run refused before any model call: %s", reason)
        raise OllamaCloudModelRefusedError(reason, slots=slots)
    return state
