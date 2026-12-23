"""The API-security leg's secret-field recognizer: which JSON fields carry an
unmasked credential secret, credential material by value shape (a password hash
or digest, a TOTP seed), the identity a request's JWTs name, and which account
owns each secret on a read. Pure functions over response text and headers; no
sends. ApiSecurityValidator, the planner and the orchestrator's routing read
exposure_evidence from here."""
from __future__ import annotations

import json as jsonlib
import re


# Sensitive-field exposure: exact normalized keys (lowercase, non-alphanumerics
# dropped), never substring matches, so a label such as "Password" in an i18n
# table or "passwordHint" is not a secret field.
_SECRET_FIELDS = frozenset({
    "password", "passwordhash", "passwd", "totpsecret", "twofactorsecret",
    "2fasecret", "mfasecret", "otpsecret", "apikey", "apitoken", "accesstoken",
    "refreshtoken", "sessiontoken", "sessionid", "authtoken", "token",
    "cardpan", "cardnumber", "pan",
})
# Secrets that are a finding even on the caller's own object: no client needs to
# read back its own password (hash) or second-factor seed. A caller's own token
# or card number is ordinary account data and is not.
_SELF_SECRETS = frozenset({"password", "passwordhash", "passwd", "totpsecret",
                           "twofactorsecret", "2fasecret", "mfasecret", "otpsecret"})
# Object keys whose scalar value names the account an object belongs to. An
# object's own primary "id" is deliberately absent: a card or order id that
# happens to equal another account's id names nobody. An account document is
# still attributed, by its identifying fields (email, username) -- the only
# shape in which its "id" would mean the account, and those fields name the
# account by themselves.
_OWNER_KEYS = frozenset({"userid", "owner", "ownerid", "accountid", "email",
                         "principalid", "username"})
# Fixed placeholder values that never carry a secret.
_PLACEHOLDERS = frozenset({"null", "none", "nil", "undefined", "redacted", "masked",
                           "hidden", "password", "passwordhash", "secret", "token",
                           "changeme", "placeholder", "n/a", "na", "[redacted]",
                           "<redacted>", "[filtered]", "filtered", "removed", "empty"})
_MASK_RE = re.compile(r"[*\u2022\u25cf]|[xX]{4,}|^(.)\1+$")
_MIN_SECRET_LEN = 4
_MAX_WALK_DEPTH = 12
_MAX_LIST_ITEMS = 1000


def _field_key(key) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


# Compound secret-like names ("<prefix>Token", "client_secret", "private-key"),
# counted ONLY on another account's object: the last word names a credential.
_COMPOUND_LAST = frozenset({"token", "secret", "password", "passwd", "apikey"})
_COMPOUND_PAIRS = frozenset({("api", "key"), ("private", "key")})
_COMPOUND_EXCLUDED = frozenset({"csrf", "xsrf"})
_NON_SECRET_LAST = frozenset({"type", "expires", "expiry", "at", "length", "len"})
_MIN_COMPOUND_LEN = 8


def _key_words(key) -> list[str]:
    """camelCase, snake_case and kebab-case key split into lowercase words."""
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(key))
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", text)
    return [w for w in re.split(r"[^A-Za-z0-9]+", text.lower()) if w]


def _compound_secret(key, value) -> bool:
    """A compound key whose last word names a credential, holding a value that
    can carry one: never a csrf/xsrf token, a *_type/*_expires/*_at/*length
    attribute, a boolean or a short enum-like value."""
    words = _key_words(key)
    if len(words) < 2 or _COMPOUND_EXCLUDED & set(words) or words[-1] in _NON_SECRET_LAST:
        return False
    if words[-1] not in _COMPOUND_LAST and tuple(words[-2:]) not in _COMPOUND_PAIRS:
        return False
    return (isinstance(value, str) and len(value.strip()) >= _MIN_COMPOUND_LEN
            and _secret_value(value))


def _secret_value(value) -> bool:
    """True for a value that can carry a secret: a non-empty scalar that is not
    a fixed placeholder, not masked, and not prose (a label has whitespace)."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return False
    text = str(value).strip()
    return (len(text) >= _MIN_SECRET_LEN and text.lower() not in _PLACEHOLDERS
            and not _MASK_RE.search(text) and not re.search(r"\s", text))


# Credential material recognised by value shape. A crypt/PHC hash (bcrypt,
# argon2, pbkdf2, scrypt, sha-crypt) is a password hash under any key; a bare
# hex or base64 digest is one only under a password-named key (a checksum,
# etag or content hash is not); a base32 seed is a TOTP secret only under a
# one-time-password-named key.
_CRYPT_HASH = re.compile(
    r"^(?:\$(?:2[abxy]?|argon2(?:id|i|d)|pbkdf2(?:-sha\d+)?|scrypt|sha(?:256|512)|[1356]|apr1|y|7)"
    r"\$[./A-Za-z0-9$=,+-]{16,}"
    r"|(?:pbkdf2_sha(?:1|256|512)|bcrypt(?:_sha256)?|argon2|scrypt)\$[./A-Za-z0-9$=,+-]{16,})$")
_HEX_DIGEST = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}"
                         r"|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})$")
_B64_DIGEST = re.compile(r"^[A-Za-z0-9+/]{22,88}={0,2}$")
_BASE32_SEED = re.compile(r"^[A-Z2-7]{16,64}=*$")
_PASSWORD_WORDS = frozenset({"password", "passwd", "pwd", "pass", "passphrase", "passcode"})
_OTP_WORDS = frozenset({"totp", "otp", "mfa", "2fa", "twofactor", "authenticator"})
_SEED_WORDS = frozenset({"secret", "seed", "key"})
# Words that make a key a checksum, an id or an attribute of a credential, never
# the credential itself.
_NOT_MATERIAL_WORDS = frozenset({
    "checksum", "etag", "integrity", "fingerprint", "id", "uuid", "guid", "hint", "policy",
    "type", "length", "len", "at", "expires", "expiry", "changed", "reset", "updated",
    "strength", "rule", "rules", "required", "format", "algorithm", "algo", "version",
    "count", "attempts", "enabled", "set", "url", "link"})


def _credential_material(key, value) -> str:
    """What credential material `value` under `key` is ("password hash",
    "password digest", "TOTP secret"), or "" when it is none."""
    if not isinstance(value, str) or isinstance(value, bool):
        return ""
    text = value.strip()
    words = _key_words(key)
    if not text or _NOT_MATERIAL_WORDS & set(words[-1:]) or not _secret_value(text):
        return ""
    if _CRYPT_HASH.match(text):
        return "password hash"
    flat = _field_key(key)
    password_named = bool(_PASSWORD_WORDS & set(words)) or flat in {"password", "passwordhash", "passwd"}
    if password_named and (_HEX_DIGEST.match(text) or (
            _B64_DIGEST.match(text) and re.search(r"[0-9+/]", text) and re.search(r"[A-Z]", text)
            and re.search(r"[a-z]", text))):
        return "password digest"
    if (_OTP_WORDS & set(words) or "totp" in flat or "twofactor" in flat) and (
            words[-1] in _SEED_WORDS) and _BASE32_SEED.match(text):
        return "TOTP secret"
    return ""


_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")


def _jwt_claims(value) -> dict | None:
    """The decoded payload of a JWT string (signature not checked: anyone who
    holds the token can read it), else None."""
    import base64
    if not isinstance(value, str):
        return None
    m = _JWT_RE.fullmatch(value.strip())
    if not m:
        return None
    payload = value.strip().split(".")[1]
    try:
        claims = jsonlib.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, TypeError):
        return None
    return claims if isinstance(claims, dict) else None


def _credential_jwts(headers) -> list[tuple[str, dict]]:
    """(header name, claims) of each JWT the request's identity credentials carry
    (an Authorization bearer, a token cookie, an API-token header)."""
    from harness.security import is_identity_credential_header
    out = []
    for name, value in (headers or {}).items():
        if not is_identity_credential_header(name) and str(name).lower() not in ("authorization", "cookie"):
            continue
        for token in _JWT_RE.findall(str(value or "")):
            claims = _jwt_claims(token)
            if claims is not None:
                out.append((str(name), claims))
    return out


def _claim_identity_keys(claims) -> set:
    """Account keys (the self_ownership forms) a token's claims name: its email
    and its user id, at the top level or one wrapper down ({"data": {...}})."""
    from harness.self_ownership import _email_key
    keys: set = set()
    if not isinstance(claims, dict):
        return keys
    # A wrapped account object's own "id" names the account; a top-level "id"
    # may be the token's own id, so only user-id claims count there.
    docs = [(claims, ("userid", "uid", "sub", "accountid"))] + [
        (v, ("id", "userid", "uid", "accountid")) for v in claims.values() if isinstance(v, dict)]
    for doc, id_keys in docs:
        for k, v in doc.items():
            if isinstance(v, bool) or not isinstance(v, (str, int)) or not str(v).strip():
                continue
            fk = _field_key(k)
            if fk in ("email", "mail") and "@" in str(v):
                keys.add(_email_key(v))
            elif fk in id_keys:
                keys.add("id:" + str(v).strip())
    return keys - {""}


def _claim_hits(name: str, claims: dict) -> list[tuple]:
    """(claim path, kind) of each credential secret in a token's own claims: a
    _SELF_SECRETS claim holding a value, or credential material by shape."""
    hits: list[tuple] = []

    def walk(value, path, depth):
        if depth > _MAX_WALK_DEPTH:
            return
        if isinstance(value, list):
            for i, item in enumerate(value[:_MAX_LIST_ITEMS]):
                walk(item, f"{path}[{i}]", depth + 1)
        elif isinstance(value, dict):
            for key, item in value.items():
                kind = _credential_material(key, item) or (
                    "credential secret" if _field_key(key) in _SELF_SECRETS and _secret_value(item) else "")
                if kind:
                    hits.append((f"{path}.{key}", kind))
                if isinstance(item, (dict, list)):
                    walk(item, f"{path}.{key}", depth + 1)

    walk(claims, f"request.{name}<jwt>", 0)
    return hits


def _owner_keys(value) -> set:
    from harness.self_ownership import _email_key
    text = str(value).strip()
    return {text, "id:" + text} | ({_email_key(value)} - {""})


_UNREGISTERED = "unregistered-account:"


# The owner an anonymous read's account object is attributed to when no
# registered session holds it (an anonymous caller owns no account).
_ANY_ACCOUNT = "an account no session holds"


def _exposure_hits(outcome, accounts: dict, caller_id: str, anonymous: bool = False) -> list[tuple]:
    """(field path, owner, object path, value digest) for each unmasked secret
    field on an object owned by exactly one identified account in `accounts`,
    that is either another account's or a _SELF_SECRETS field of the caller's.
    Credential material by shape (a password hash or digest under a password
    key, a TOTP seed: _credential_material) counts on any identified account's
    object, the caller's included, and on an account object whose email is
    shown to differ from the caller's (an account no session is registered
    for). A JWT value is read as its claims. Only a 2xx JSON answer is read.

    `anonymous`: the caller sent no credentials, so every account is
    another's: an account object (it carries an owner key) that no session holds
    counts too, for credential material and allowlisted secret fields only."""
    import hashlib
    if not 200 <= (outcome.status or 0) < 300:
        return []
    try:
        doc = jsonlib.loads(outcome.body or "")
    except ValueError:
        return []
    hits: list[tuple] = []

    def walk(value, path, owner, object_path, depth):
        if depth > _MAX_WALK_DEPTH:
            return
        if isinstance(value, list):
            for i, item in enumerate(value[:_MAX_LIST_ITEMS]):
                # A list member is its own object: it never inherits its wrapper's owner.
                walk(item, f"{path}[{i}]", "", "", depth + 1)
            return
        if not isinstance(value, dict):
            return
        ids = [v for k, v in value.items() if _field_key(k) in _OWNER_KEYS
               and isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()]
        if ids:
            keys = set().union(*(_owner_keys(v) for v in ids))
            owners = {pid for pid, account in accounts.items() if keys & account}
            # Ambiguous or unknown owner: this object and its children name nobody.
            owner = next(iter(owners)) if len(owners) == 1 else ""
            emails = {k for k in keys if k.startswith("email:")}
            mine = {k for k in accounts.get(caller_id, ()) if str(k).startswith("email:")}
            if not owners and emails and mine and not emails & mine:
                # An account object whose email is not the caller's: another
                # account, though no session is registered for it.
                owner = _UNREGISTERED + sorted(emails)[0].split(":", 1)[1]
            elif anonymous and not owner:
                owner = _ANY_ACCOUNT
            object_path = path
        for key, item in value.items():
            field = _field_key(key)
            claims = _jwt_claims(item)
            if claims is not None:
                walk(claims, f"{path}.{key}<jwt>", owner, object_path, depth + 1)
            material = bool(_credential_material(key, item))
            unregistered = owner.startswith(_UNREGISTERED)
            exact = (field in _SECRET_FIELDS and _secret_value(item)
                     and ((owner != caller_id and not unregistered) or field in _SELF_SECRETS))
            # A compound name counts only on a registered other account's object.
            if owner and (material or exact or (owner != caller_id and not unregistered
                                                and owner != _ANY_ACCOUNT
                                                and _compound_secret(key, item))):
                digest = hashlib.sha256(str(item).encode()).hexdigest()[:16]
                hits.append((f"{path}.{key}", owner, object_path, digest))
            if isinstance(item, (dict, list)):
                walk(item, f"{path}.{key}", owner, object_path, depth + 1)

    walk(doc, "$", "", "", 0)
    return hits


def _json_docs(text):
    """The JSON value in `text`: the whole text, else the first object or list
    embedded in it (an evidence excerpt with a prefix). None when there is none."""
    text = text or ""
    if not text.strip():
        return None
    try:
        return jsonlib.loads(text)
    except ValueError:
        pass
    starts = [i for i in (text.find("{"), text.find("[")) if i >= 0]
    if not starts:
        return None
    try:
        return jsonlib.JSONDecoder().raw_decode(text, min(starts))[0]
    except ValueError:
        return None


def exposure_fields(text) -> list[str]:
    """Paths of every allowlisted credential-secret field (_SECRET_FIELDS) that
    holds an unmasked value (_secret_value) in a JSON text. Ownership is not
    decided here -- this is the routing signal, never a confirmation."""
    doc = _json_docs(text)
    found: list[str] = []

    def walk(value, path, depth):
        if depth > _MAX_WALK_DEPTH or len(found) >= 50:
            return
        if isinstance(value, list):
            for i, item in enumerate(value[:_MAX_LIST_ITEMS]):
                walk(item, f"{path}[{i}]", depth + 1)
        elif isinstance(value, dict):
            for key, item in value.items():
                if ((_field_key(key) in _SECRET_FIELDS and _secret_value(item))
                        or _compound_secret(key, item) or _credential_material(key, item)):
                    found.append(f"{path}.{key}")
                claims = _jwt_claims(item)
                if claims is not None:
                    walk(claims, f"{path}.{key}<jwt>", depth + 1)
                if isinstance(item, (dict, list)):
                    walk(item, f"{path}.{key}", depth + 1)

    if isinstance(doc, (dict, list)):
        walk(doc, "$", 0)
    return found


def exposure_evidence(finding, exchange) -> list[str]:
    """Allowlisted secret fields a finding's captured GET carries in a 2xx (or
    unrecorded-status) response body or in the finding's own evidence body.
    Empty for any other method: the exposure check replays a GET only."""
    if exchange is None or (getattr(exchange, "method", "") or "GET").upper() != "GET":
        return []
    status = getattr(exchange, "response_status", None)
    found = []
    if status is None or 200 <= status < 300:
        found = exposure_fields(getattr(exchange, "response_body", "") or "")
    return found or exposure_fields(getattr(finding, "evidence", "") or "")
