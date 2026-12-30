"""The `model_backups` section, read and checked (what it does: backup_models.py)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

MARK = "backup model "       # what a finding's `model` holds after a switch (backup_models.label)
ROLES = ("coordinator", "agents", "iterative", "helpers")


@dataclass(frozen=True)
class Backup:
    model: str
    base_url: str = ""          # "" = the server of `ollama.base_url`
    api_key_env: str | None = None
    price: tuple[float, float] | None = None    # US dollars per million input, output tokens


def _entry(role: str, value: Any) -> Backup:
    where = f"invalid model_backups.{role}: "
    if isinstance(value, str):
        value = {"model": value}
    if not isinstance(value, dict) or set(value) - {"model", "base_url", "api_key_env", "price_per_million"}:
        raise ValueError(where + "an entry is a model name or {model, base_url, api_key_env, price_per_million}")
    model, base_url, env = value.get("model"), value.get("base_url") or "", value.get("api_key_env")
    if not isinstance(model, str) or not model.strip():
        raise ValueError(where + "an entry needs a model name")
    if not isinstance(base_url, str) or not (env is None or isinstance(env, str)):
        raise ValueError(where + "base_url and api_key_env are texts")
    if env and not base_url:
        raise ValueError(where + "api_key_env belongs to an entry with a base_url")
    if base_url:
        try:
            parts = urlsplit(base_url.strip())
            usable = parts.scheme in ("http", "https") and bool(parts.hostname) and "@" not in base_url and parts.port != 0
        except ValueError:
            usable = False
        if not usable:
            raise ValueError(where + "base_url is an http(s) address without a login")
    price = value.get("price_per_million")
    if price is not None and (not isinstance(price, dict) or set(price) != {"input", "output"} or any(
            type(v) not in (int, float) or not 0 <= v < float("inf") for v in price.values())):
        raise ValueError(where + "price_per_million is {input: .., output: ..}, US dollars per million tokens")
    return Backup(model.strip(), base_url.strip(), env, (float(price["input"]), float(price["output"])) if price else None)


def of_settings(settings: Any) -> dict[str, tuple[Backup, ...]]:
    """{role: its backups, best first} of the typed settings, checked; {} without a list."""
    section = settings.model_backups
    ranked = {role: tuple(_entry(role, v) for v in getattr(section, role)) for role in ROLES}
    return {role: entries for role, entries in ranked.items() if entries}
