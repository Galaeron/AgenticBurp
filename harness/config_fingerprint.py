"""The config fingerprint (W-20) and secret redaction of a config dict.

A leaf module (no harness imports): evidence_ledger fingerprints a run's config
without importing config_schema's validation code. config_schema re-exports both.
"""
from __future__ import annotations

import hashlib
import json

_SECRET_KEYS = {"auth_token", "bearer_token", "api_key", "cloud_api_key", "token", "password"}


def _redact(obj):
    if isinstance(obj, dict):
        return {k: ("***" if k.lower() in _SECRET_KEYS else _redact(val)) for k, val in obj.items()}
    if isinstance(obj, list):
        return [_redact(x) for x in obj]
    return obj


def redacted_effective_config(cfg: dict) -> dict:
    """The merged config with secret values removed -- for an effective-config dump."""
    return _redact(cfg or {})


def config_fingerprint(cfg: dict) -> str:
    """Stable sha256 over the redacted effective config -- so a run manifest can
    record exactly which configuration produced it (W-20). Redacted first so the
    fingerprint never depends on (or leaks) a secret value."""
    canonical = json.dumps(redacted_effective_config(cfg), sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
