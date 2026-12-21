"""Authenticated run identity for HTTP evaluation clients; no secret values."""
import copy
import hashlib
import json

from harness.source_identity import capture_source_snapshot


def describe(config, orchestrator, startup_source):
    """The run identity: a hash of the effective config (with the values the
    orchestrator resolved at startup) and the nonsecret controls an evaluation
    client checks. `config` is the effective config dict; its controls are read
    from the typed settings (config_model.settings_from, strict), the
    resolved ones from `orchestrator`."""
    from harness import config_model
    settings = config_model.settings_from(config)
    agent_controls = {
        name: {"enabled": True, "model": agent.model, "temperature": agent.temperature}
        for name, agent in orchestrator.agent_manager.agents.items()}
    # The hash covers the whole config, so it is computed over a copy of the dict
    # with the resolved values written in.
    effective = copy.deepcopy(config)
    effective.setdefault("validators", {})["active_enabled"] = orchestrator.validator_registry.active_enabled
    effective.setdefault("server", {})["allowed_hosts"] = list(orchestrator.allowed_hosts)
    effective.setdefault("ollama", {})["seed"] = orchestrator.ollama.seed
    effective.setdefault("coordinator", {}).update(
        model=orchestrator.coordinator_model, temperature=orchestrator.coordinator.temperature,
        seed=orchestrator.coordinator.seed)
    effective.setdefault("agents", {})
    for name, agent_settings in effective["agents"].items():
        agent_settings["enabled"] = name in agent_controls
    for name, agent_settings in agent_controls.items():
        effective["agents"].setdefault(name, {}).update(agent_settings)
    digest = hashlib.sha256(json.dumps(effective, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    current = capture_source_snapshot()
    # Return only the nonsecret controls needed to check the requested overlay.
    # agent_defaults has no provider or seed key (the strict model refuses one):
    # its provider is always ollama and its seed unset.
    controls = {
        "server": {"allowed_hosts": list(orchestrator.allowed_hosts)},
        "validators": {"active_enabled": orchestrator.validator_registry.active_enabled,
                       "allow_mutating_replay": settings.validators.allow_mutating_replay,
                       "max_burst_size": settings.validators.max_burst_size},
        "ollama": {"seed": orchestrator.ollama.seed},
        "agents": agent_controls,
        "coordinator": {"model": orchestrator.coordinator_model,
                        "temperature": orchestrator.coordinator.temperature,
                        "provider": settings.coordinator.provider,
                        "seed": orchestrator.coordinator.seed},
        "agent_defaults": {"model": settings.agent_defaults.model,
                           "temperature": settings.agent_defaults.temperature,
                           "provider": "ollama", "seed": None},
    }
    return {
        "schema_version": 1, "config_hash": digest, "controls": controls,
        "harness_commit": startup_source.head, "source": startup_source.to_dict(),
        "source_matches_disk": startup_source.status == current.status == "captured"
                               and startup_source.content_id == current.content_id
                               and startup_source.head == current.head,
        "model_digest": None, "runtime_version": None,
    }
