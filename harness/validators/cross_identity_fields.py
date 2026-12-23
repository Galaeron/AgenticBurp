"""The cross-identity write leg's pure field helpers: which captured field the
leg may change and restore, the distinct value it writes, and how an owner read
is compared with the baseline, and the principal an identity entry
authenticates as. No sends; CrossIdentityValidator and the write-integrity
helpers read these. Also a probe's "not reached" reading and the privileged-role rule."""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass

from harness import identity_compare
from harness.intermediary_block import throttled
from harness.read_bodies import _CAMEL_ID_FIELD, _ID_FIELD, _VOLATILE_KEY, _unwrap_envelope


_CREDENTIAL_ALIAS = re.compile(r"(?:#[0-9a-fA-F]{8}$|^captured:)")


def _principal_for(ident: dict):
    """The durable principal an identity entry authenticates as. A Principal carried
    by the run session is authoritative; otherwise one is built from the entry's
    name/role, marked provisional when the name is only a credential alias."""
    import harness.principals as _pr
    principal = ident.get("principal")
    if principal is not None:
        return principal
    pid = ident.get("principal_id") or ident.get("name") or ident.get("role") or "unknown"
    return _pr.Principal(
        id=pid, role=ident.get("role", "user"),
        trust=_pr.TRUST_BY_ROLE.get((ident.get("role") or "").lower(), 1),
        provisional=bool(_CREDENTIAL_ALIAS.search(pid)) or pid == "unknown")


def _stable(obj):
    """`obj` without volatile (server-rewritten) keys, recursively."""
    if isinstance(obj, dict):
        return {k: _stable(v) for k, v in obj.items()
                if not _VOLATILE_KEY.match(re.sub(r"[^a-z0-9]", "", str(k).lower()))}
    if isinstance(obj, list):
        return [_stable(v) for v in obj]
    return obj


# Matched anywhere in the normalized (lower-case, alphanumeric) key.
_PROTECTED_FIELD_WORDS = (
    # owner / user / account references
    "owner", "user", "author", "creator", "createdby", "account", "customer",
    "tenant", "member", "principal", "email", "login",
    # privilege / role
    "role", "admin", "privilege", "permission", "superuser", "access",
    # credentials / secrets
    "password", "passwd", "passphrase", "secret", "token", "apikey", "credential",
    "totp", "session", "cookie",
)
# Short words matched only as the whole normalized key, so "shipping" or
# "keyword" is not mistaken for a PIN or a key.
_PROTECTED_FIELD_EXACT = frozenset({
    "pin", "otp", "mfa", "key", "hash", "salt", "acl", "scope", "scopes", "grant",
    "grants", "group", "groups", "staff", "isstaff", "level", "tier", "plan",
})


def _protected_field(key) -> bool:
    """True for a field on the fixed write-leg denylist (see _ID_FIELD)."""
    raw = str(key or "")
    if _ID_FIELD.search(raw) or _CAMEL_ID_FIELD.search(raw):
        return True
    norm = re.sub(r"[^a-z0-9]", "", raw.lower())
    return (not norm or norm in _PROTECTED_FIELD_EXACT
            or any(word in norm for word in _PROTECTED_FIELD_WORDS))


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _mutation_for(value):
    """A distinct value of the same JSON type as `value`, or None when this type
    is not a supported mutation target. A string gets a unique marker; a number is
    moved by one (the smallest change a validating server is likely to accept);
    a boolean is flipped."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value + 1.0
    if isinstance(value, str):
        return "harness_authz_" + secrets.token_hex(12)
    return None


def _choose_write_field(captured: dict, original: dict):
    """The field the write leg mutates and restores: a key the captured write
    itself sent, that the owner's read returns with a scalar value, and that is not
    volatile or on the fixed denylist. A string is preferred (its unique marker
    cannot collide); a number or boolean is used only when no string qualifies."""
    eligible = [k for k in captured
                if k in original and not _protected_field(k)
                and not _VOLATILE_KEY.match(re.sub(r"[^a-z0-9]", "", str(k).lower()))]
    for k in eligible:
        if isinstance(original[k], str):
            return k
    for k in eligible:
        if _is_number(original[k]) or isinstance(original[k], bool):
            return k
    return None


def _object_body(answer):
    """The JSON object a 2xx answer carries (a single-object envelope unwrapped), else None."""
    if answer is None or not answer.ok or not 200 <= (answer.status or 0) < 300:
        return None
    try:
        obj = _unwrap_envelope(json.loads(answer.body))
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) and obj else None


_PRIVILEGED_ROLE = re.compile(
    r"admin|administrator|superuser|root|manager|supervisor|staff|operator|"
    r"moderator|sysadmin", re.IGNORECASE)


@dataclass
class _UnsentProbe(identity_compare.Probe):
    """A probe the executor refused or never sent (budget, safety gate, scope,
    cancellation). It still reads as status 0 / empty body, the 'policy-declined ->
    not reached' contract of ``_probe``, but carries why, so a caller can tell it
    from a response."""
    outcome: str = ""


def _not_reached(probe) -> bool:
    """True when the application gave no answer: a request refused or never sent
    (a real response never has status 0), or a 429/503 from the target's rate
    limiter. Neither is a denial nor an authorization verdict."""
    status = getattr(probe, "status", 0) or 0
    return isinstance(probe, _UnsentProbe) or status <= 0 or bool(throttled(status))
