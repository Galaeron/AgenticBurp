"""Reading tokens and cookies as text: no key, no signature check, nothing sent."""
from __future__ import annotations

import base64
import binascii
import json
import re

# A JWT anywhere in a text: three base64url segments.
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}")


def jwt_claims(value: str) -> dict | None:
    """The claims of a JWT, read without checking its signature; None for anything else."""
    token = value.partition(" ")[2].strip() if value[:7].lower() == "bearer " else value
    parts = token.split(".")
    if len(parts) != 3 or not token.startswith("eyJ") or len(token) > 16_384:
        return None
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, ValueError, RecursionError):
        return None
    return claims if isinstance(claims, dict) else None


def cookie_pairs(header: str) -> list[tuple[str, str]]:
    found = []
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name.strip():
            found.append((name.strip(), value.strip()))
    return found


def masked(secret: str) -> str:
    if len(secret) <= 8:
        return secret[0] + "*" * (len(secret) - 1) if secret else ""
    return f"{secret[:3]}…{secret[-3:]} ({len(secret)} chars)"
