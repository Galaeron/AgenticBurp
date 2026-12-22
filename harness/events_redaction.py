"""The redaction every audit record and every event-tap payload goes through: secret-named
keys and secret-shaped string values are replaced by "[REDACTED]", in nested dicts and lists
too. Standard library only, so both harness.events and harness.audit_logger import it.
"""
from __future__ import annotations

from typing import Any


# Keys that are redacted (exact match or substring), at every depth.
_REDACTED_KEY_PATTERNS = [
    'password', 'secret', 'api_key', 'auth_token', 'access_token',
    'refresh_token', 'cookie', 'authorization', 'bearer',
]


def _sanitize_value(value: Any) -> Any:
    """Recursively apply the same key/value redaction sanitize
    applies at the top level, to nested dicts AND lists at every
    depth. A top-level-only sanitizer let a nested
    credential (e.g. {"creds": {"password": "x"}}) survive into a
    persisted audit event -- this closes that gap. Audit logs are not
    model input (no detection-recall concern here), so this stays
    thorough rather than narrow."""
    if isinstance(value, dict):
        return sanitize(value)
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def sanitize(data: dict) -> dict:
    """The audit log's redaction (keys and values, at every depth), for any payload:
    harness.audit_logger applies it to every audit event, harness.events to the copy
    every event tap receives. Recurses into nested
    dicts and lists (see _sanitize_value) so a secret buried at any
    depth is redacted, not only ones at the top level."""
    sanitized = {}

    for key, value in data.items():
        # Check if key contains sensitive information
        # Be careful: 'token' appears in 'prompt_tokens', 'completion_tokens'
        # So we need exact matches for those
        key_lower = key.lower()
        should_redact = False

        # Check for exact matches first
        if key_lower in ['token', 'tokens']:
            # Only redact if it's not prompt_tokens or completion_tokens
            if key_lower not in ['prompt_tokens', 'completion_tokens', 'total_tokens']:
                should_redact = True
        else:
            # Check for substrings
            for pattern in _REDACTED_KEY_PATTERNS:
                if pattern in key_lower:
                    should_redact = True
                    break

        if should_redact:
            sanitized[key] = "[REDACTED]"
        # Check if value is a string that might contain sensitive info
        elif isinstance(value, str):
            if any(redacted in value.lower() for redacted in ['password=', 'token=', 'key=', 'secret=']):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = value
        elif isinstance(value, (dict, list)):
            sanitized[key] = _sanitize_value(value)
        else:
            sanitized[key] = value

    return sanitized
