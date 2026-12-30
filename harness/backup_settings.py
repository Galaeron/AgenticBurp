"""The `model_backups` section, read and checked (what it does: backup_models.py)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

MARK = "backup model "       # what a finding's `model` holds after a switch (backup_models.label)
ROLES = ("coordinator", "agents", "iterative", "helpers")


@dataclass(frozen=True)
class Backup:
    model: str
    base_url: str = ""          # "" = the server of `ollama.base_url`
    api_key_env: str | None = None


def _entry(role: str, value: Any) -> Backup:
    where = f"invalid model_backups.{role}: "
    if isinstance(value, str):
        value = {"model": value}
    if not isinstance(value, dict) or set(value) - {"model", "base_url", "api_key_env"}:
        raise ValueError(where + "an entry is a model name or {model, base_url, api_key_env}")
    model, base_url, env = value.get("model"), value.get("base_url") or "", value.get("api_key_env")
    if not isinstance(model, str) or not model.strip():
        raise ValueError(where + "an entry needs a model name")
    if not isinstance(base_url, str) or not (env is None or isinstance(env, str)):
        raise ValueError(where + "base_url and api_key_env are texts")
    if env and not base_url:
        raise ValueError(where + "api_key_env belongs to an entry with a base_url")
    return Backup(model.strip(), base_url.strip(), env)


def of_settings(settings: Any) -> dict[str, tuple[Backup, ...]]:
    """{role: its backups, best first} of the typed settings, checked; {} without a list."""
    section = settings.model_backups
    ranked = {role: tuple(_entry(role, v) for v in getattr(section, role)) for role in ROLES}
    return {role: entries for role, entries in ranked.items() if entries}
