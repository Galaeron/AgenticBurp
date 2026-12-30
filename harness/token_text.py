"""Reading tokens and cookies as text: no key, no signature check, nothing sent."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets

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


_MARK_KEY = secrets.token_bytes(32)


def value_mark(secret: str) -> str:
    """What tells two secrets apart that look the same when masked: a hash with a key of this process, for no output."""
    return hmac.new(_MARK_KEY, secret.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


def masked(secret: str) -> str:
    """The one mask of a secret for a report: its length, and from 20 characters on the first four, which name its kind."""
    return f"{secret[:4] + '… ' if len(secret) >= 20 else ''}({len(secret)} chars)" if secret else ""
