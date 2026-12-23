"""
API Security Validator

Active validator covering three of the API-security agent's checks that
lend themselves to a concrete probe from a single captured exchange:

1. Mass assignment -- resend a JSON body with an extra unexpected field;
   confirmed only on a controlled change: a baseline GET shows the field absent
   or holding another value, the write is accepted (2xx), and an independent
   read-back shows the submitted value. An echo, a field already set, or no
   readable baseline is a candidate. The field is harness-invented metadata.
2. Unbounded resource consumption -- resend with a very large
   limit/count/page_size query parameter and see if the server caps it.
   Confirmed only when the answer's item list follows the requested limit:
   more than _UNBOUNDED_MIN_ITEMS items for the huge limit, and at most
   _SMALL_LIMIT for a control request asking for _SMALL_LIMIT, with no
   declared cap below the count. A large body alone is a candidate.

A probe that was refused, got no response or met the target's rate limiter
(a 429/503, FIX-429) is neither a pass nor a failure: the check is incomplete
(blocked when every probe was refused), never a sign that the endpoint is safe.

3. Excessive data exposure -- replay the captured GET as its own principal.
   Confirmed only when the answer holds an unmasked field from a fixed
   credential-secret allowlist (password or hash, TOTP/2FA secret, API key or
   token, session token, card PAN) on an object owned by an identified
   account: another account's object, or the caller's own object for a secret
   about the caller (password hash, TOTP secret). Owners come from the run's
   registered sessions and observed account identifiers, never from a merely
   different id. A second read as the caller must show the same value and an
   anonymous read is the control.
   Routed by response evidence as well as by label: a finding of any class on a
   captured GET whose response holds an allowlisted field with an unmasked value
   also reaches this check (`exposure_fields`). An access-matrix answer that the
   caller may read the object type (`allowed`) stops a confirmation.

API-versioning/inventory issues stay agent-only (whether an endpoint "looks"
deprecated or internal is judgment), and this validator says so explicitly.
"""

from __future__ import annotations
import json as jsonlib
import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse, parse_qs, urlunparse

from .base import Validator, ValidationResult
from . import effects as fx
from harness import guardrails
from harness.safety_gate import GatedAsyncClient, get_default_gate, SafetyGateBlocked
from harness.intermediary_block import throttled

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.api_security")

_MASS_ASSIGNMENT_PROBE_FIELD = "harnessProbeIsAdmin"
_LIMIT_PARAM_NAMES = {"limit", "count", "page_size", "pagesize", "per_page", "perpage", "size", "max"}
# L5: an item count above this, for limit=999999, that drops to at most
# _SMALL_LIMIT when _SMALL_LIMIT is asked for, shows the page size follows the
# client's limit with no cap at or below that count. Owner-tunable.
_UNBOUNDED_MIN_ITEMS = 1000
_SMALL_LIMIT = 2
_HUGE_LIMIT = 999999
# Keys under which an answer may declare the page size it applied.
_CAP_KEYS = {"limit", "max_limit", "maxlimit", "page_size", "pagesize", "per_page", "perpage",
             "max_page_size", "maxpagesize", "cap", "max"}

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


# R11-9: the owner an anonymous read's account object is attributed to when no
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

    `anonymous` (R11-9): the caller sent no credentials, so every account is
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


@dataclass
class ApiSecurityTestResult:
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    checked: bool = True
    candidate: bool = False  # signal seen, proof missing -- never a confirmation
    # Why the probe did not complete, never a pass: "blocked" (refused before it
    # was sent), "error" (sent, no response), "readback" (an accepted write
    # whose read-back got no response).
    incomplete: str = ""
    guardrail: Any = None  # G2b: a Guardrail (or its dict) that held this probe; not in to_dict

    def to_dict(self) -> dict:
        return {
            "test": self.test_name, "passed": self.passed, "severity": self.severity,
            "detail": self.detail, "evidence": self.evidence,
            "vulnerable": self.vulnerable, "checked": self.checked, "candidate": self.candidate,
            "incomplete": self.incomplete,
        }


def _incomplete(test_name: str, kind: str, detail: str, guardrail=None) -> ApiSecurityTestResult:
    return ApiSecurityTestResult(test_name, False, "low", detail, "", checked=False, incomplete=kind,
                                 guardrail=guardrail)


def _probe_values(value: Any, _depth: int = 0) -> list:
    """Every value the probe field holds in a parsed JSON value (objects nest
    under wrapper keys and lists)."""
    if _depth > 8:
        return []
    out = []
    if isinstance(value, dict):
        if _MASS_ASSIGNMENT_PROBE_FIELD in value:
            out.append(value[_MASS_ASSIGNMENT_PROBE_FIELD])
        value = list(value.values())
    if isinstance(value, list):
        for v in value:
            out += _probe_values(v, _depth + 1)
    return out


def _holds(values: list, submitted: bool) -> bool:
    # Identity, not equality: JSON 1 or 0 is not the boolean that was sent.
    return any(v is submitted for v in values)


def _lists(text: str) -> dict:
    """{path: length} of every list in a JSON answer, at the top level or under
    up to two levels of wrapper objects; {} when the answer is not JSON."""
    try:
        data = jsonlib.loads(text)
    except (ValueError, TypeError):
        return {}
    out: dict = {}

    def walk(value, path):
        if isinstance(value, list):
            out[path] = len(value)
        elif isinstance(value, dict) and len(path) < 2:
            for k, v in value.items():
                walk(v, path + (str(k),))
    walk(data, ())
    return out


def _declared_cap(text: str, requested: int) -> int | None:
    """The smallest page size the answer declares (a cap key at the top level or
    one level down) below the requested limit, else None."""
    try:
        data = jsonlib.loads(text)
    except (ValueError, TypeError):
        return None
    found = []
    for obj in [data] + (list(data.values()) if isinstance(data, dict) else []):
        if isinstance(obj, dict):
            found += [v for k, v in obj.items() if str(k).lower() in _CAP_KEYS
                      and isinstance(v, int) and not isinstance(v, bool) and v < requested]
    return min(found) if found else None


def _limit_url(parsed, qs: dict, limit_param: str, value: int) -> str:
    new_qs = dict(qs)
    new_qs[limit_param] = [str(value)]
    flat_qs = "&".join(f"{k}={v[0]}" for k, v in new_qs.items())
    return urlunparse(parsed._replace(query=flat_qs))


class ApiSecurityValidator(Validator):
    """Validator for mass assignment and unbounded resource-consumption issues."""

    name = "api_security_validator"
    finding_classes = {"api_security", "api security", "mass assignment", "mass_assignment",
                        "excessive data exposure", "unbounded resource consumption"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, timeout: float = 10.0, max_redirects: int = 0):
        self.run_context = None
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

    def get_name(self) -> str:
        return "api_security_validator"

    def get_capability(self) -> str:
        return "api_security_validation"

    def get_execution_plane(self) -> str:
        return "local_tool"

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        """By label, or -- whatever the label -- by an allowlisted unmasked secret
        field in the captured GET's response or the finding's evidence body."""
        return super().applies(finding, exchange) or bool(exposure_evidence(finding, exchange))

    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        """R11-1: the label half of applies(). A finding routed here by response
        evidence alone is bound only by the exposure result's own mechanism
        (data exposure; access control when another account's object leaked)."""
        return Validator.applies(self, finding, exchange)

    def _routed_by_evidence(self, finding, exchange) -> bool:
        return (not super().applies(finding, exchange)
                and bool(exposure_evidence(finding, exchange)))

    def plan(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness.models import TestPlan
        from harness.categories import canonicalize
        import hashlib

        # Plan ID must incorporate the FULL exchange, not just the URL --
        # see cors_validator.py's plan() for the real, live-reproduced
        # collision this fixes (two different real requests to the same
        # URL producing the same plan_id and clobbering each other).
        exchange_hash = hashlib.sha256(
            jsonlib.dumps(exchange.model_dump(), sort_keys=True).encode()
        ).hexdigest()[:16]
        plan_id = f"api_sec_test_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            rationale=f"API security validation for {finding.vulnerability_class}",
            success_signals=["Confirm mass assignment or unbounded resource consumption"],
            source_exchange_hash=exchange_hash,
        )

    async def _mass_assignment_from_read(self, finding: Finding, exchange: HttpExchange):
        """R11-6 (b): an update with no captured body (or only the crawler's guess)
        is probed by the sequence leg with a body built from the object's own read
        (settable fields only, snapshot restored and verified)."""
        from .sequence_validator import SequenceValidator
        seq = SequenceValidator(allowed_hosts=list(getattr(self, "allowed_hosts", None) or []),
                                timeout=getattr(self, "timeout", 10.0))
        res = await seq.validate_from_read(exchange)
        res.validator = self.get_name()
        res.finding_class = finding.vulnerability_class
        return res

    async def validate(self, finding: Finding, exchange: HttpExchange) -> Any:
        tests: list[ApiSecurityTestResult] = []
        fc = finding.vulnerability_class.lower().replace("_", " ")

        if "excessive data exposure" in fc or self._routed_by_evidence(finding, exchange):
            return await self._probe_exposure(finding, exchange)

        if "versioning" in fc or "inventory" in fc:
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class, confidence=0.0, confirmed=False,
                summary="Whether an endpoint looks deprecated or internal is judgment -- not "
                        "mechanically confirmable by resending a request. Needs manual review.",
                evidence="", raw_output="[]")

        from harness.models import request_body_is_placeholder
        from .sequence_validator import needs_read_body
        if needs_read_body(exchange):
            return await self._mass_assignment_from_read(finding, exchange)

        try:
            if (exchange.method.upper() in ("POST", "PUT", "PATCH") and exchange.request_body
                    and not request_body_is_placeholder(exchange)):
                # R11-6: a harness-guessed placeholder body is never sent as the
                # write: it holds none of the endpoint's real fields.
                result = await self._probe_mass_assignment(exchange, finding)
                if result is not None:
                    tests.append(result)

            limit_result = await self._probe_unbounded_limit(exchange)
            if limit_result is not None:
                tests.append(limit_result)

            if not tests:
                return ValidationResult(
                    validator=self.get_name(), status="skipped",
                    finding_class=finding.vulnerability_class, confidence=0.0, confirmed=False,
                    summary="Neither mass-assignment (needs a JSON POST/PUT/PATCH body) nor "
                            "unbounded-limit (needs a limit/count/page_size-style parameter) "
                            "checks applied to this exchange",
                    evidence="", raw_output="[]")

            vulnerable_tests = [t for t in tests if t.vulnerable]
            candidate_tests = [t for t in tests if t.candidate and not t.vulnerable]
            incomplete_tests = [t for t in tests if t.incomplete]
            vulnerable = bool(vulnerable_tests)
            summary_parts = []
            if vulnerable_tests:
                summary_parts.append(f"API security issue(s) confirmed: {len(vulnerable_tests)}")
                for t in vulnerable_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            elif candidate_tests:
                summary_parts.append("Candidate only, not confirmed:")
                for t in candidate_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            elif incomplete_tests:
                # L4: a probe that was refused, got no response or could not be
                # made safely did not pass.
                summary_parts.append(f"API security check incomplete: {len(incomplete_tests)} of "
                                     f"{len(tests)} probe(s) did not complete; not a negative result:")
                for t in incomplete_tests:
                    summary_parts.append(f"  - {t.test_name}: {t.detail}")
            else:
                summary_parts.append("No mass assignment or unbounded resource consumption confirmed")
                # A create handed to write_integrity says what its read-back showed.
                for t in tests:
                    if t.detail.startswith("Create replayed by write_integrity"):
                        summary_parts.append(f"  - {t.test_name}: {t.detail}")

            if vulnerable:
                status, confidence = "confirmed", 0.75
            elif candidate_tests:
                status, confidence = "inconclusive", 0.4
            elif incomplete_tests:
                status = ("blocked" if all(t.incomplete == "blocked" for t in tests)
                          else "inconclusive")
                confidence = 0.0
            else:
                status, confidence = "not_confirmed", 0.2
            held = next((g for g in (guardrails.Guardrail.from_dict(t.guardrail) for t in tests) if g), None)
            if held and (vulnerable or candidate_tests):   # G2b: a partial run names the held probe
                summary_parts.append(f"(a probe a guardrail ({held.code}) held was not tested)")
            return ValidationResult(self.get_name(), status, finding.vulnerability_class, confidence=confidence,
                                    confirmed=vulnerable, summary=" ".join(summary_parts),
                                    evidence=self._build_evidence(tests), raw_output=self._build_raw_output(tests),
                                    guardrail=held.to_dict() if held else None)
        except Exception as e:
            log.error(f"API security validation error: {e}")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0, confirmed=False,
                summary=f"API security validation failed: {e}", evidence="", raw_output=str(e),
            )

    async def _probe_exposure(self, finding, exchange):
        """Sensitive-field exposure: replay the captured GET as its own principal and
        confirm only an unmasked credential secret (_SECRET_FIELDS) on an object of
        an identified account -- another account's object, or the caller's own
        object for a secret about the caller itself (_SELF_SECRETS). Two replays as
        the caller (baseline, attack) must show the same value, so a per-response
        nonce is never a stored secret; an anonymous replay is the control."""
        from harness.run_context import TypedRequest, current_run_context
        from harness.security import is_identity_credential_header
        from .cross_identity_validator import (CrossIdentityValidator, _auth_signature,
                                                _principal_for, _source_identity)

        def result(status, summary, evidence="", limitation="", other_account=False, guardrail=None):
            # R11-1: what an exposure proof proves -- a data exposure, plus an
            # object-level access-control break when the secret is another account's.
            proves = ("excessive data exposure", "info_disclosure") + (
                ("idor",) if other_account else ())
            return ValidationResult(self.get_name(), status, finding.vulnerability_class,
                                    confirmed=status == "confirmed",
                                    confidence=0.9 if status == "confirmed" else 0.0,
                                    summary=summary, evidence=evidence, limitation=limitation, guardrail=guardrail,
                                    mechanism_classes=proves if status == "confirmed" else ())

        if (exchange.method or "GET").upper() != "GET":
            return result("skipped", "Sensitive-field exposure is checked on a captured GET only")
        run = self.run_context or current_run_context()
        if run is None:
            return result("skipped", "Sensitive-field exposure needs a run with registered sessions")
        cross = CrossIdentityValidator(run_context=run)
        identities = cross._run_identities(urlparse(exchange.url).hostname or "")
        signature = _auth_signature(exchange.request_headers)
        source = _source_identity(identities, signature)
        token_bound = False
        if source is None and signature:
            # R11-6: credentials not byte-equal to a session's (server cookies added,
            # or a token from before a refresh) but carrying a token the run issued
            # to exactly one identity: the capture is that identity's request.
            from harness import run_tokens
            source = run_tokens.issued_identity(identities, exchange.request_headers,
                                                getattr(run, "sessions", None))
            token_bound = source is not None
        # R11-9 (owner decision 2026-11-19): a capture with no credentials at all is
        # an anonymous caller's read. It proves a data exposure only: no owner is
        # compared (BOLA/BFLA stays authz.owners-bound) and no missing-auth claim
        # is made (that stays authz.protected_paths-bound).
        anonymous = source is None and not signature
        if source is None and not anonymous:
            return result("skipped", "The captured GET's principal is not a registered session "
                                     "(its credentials carry no token this run issued)")
        if anonymous:
            import harness.principals as _pr
            caller = _pr.Principal.anonymous()
        else:
            caller = _principal_for(source)
            if caller.provisional or caller.is_anonymous:
                return result("skipped", "An identified account is required for exposure proof")

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in {"host", "content-length"}}
        if token_bound:
            # Replay as the identity's current session: its own credentials, never
            # the capture's (an earlier token, or cookies the server set).
            headers = {k: v for k, v in headers.items() if not is_identity_credential_header(k)}
            headers.update(source.get("headers") or {})
        anon_headers = {k: v for k, v in headers.items() if not is_identity_credential_header(k)}

        async def send(as_caller: bool):
            return await run.executor().execute(
                TypedRequest("GET", exchange.url, headers=headers if as_caller else anon_headers),
                capability=self.get_name(),
                session_ref=(source.get("session_ref") if as_caller and source is not None
                             else cross._anonymous_session_ref()))

        def unsent(out, role):
            why = throttled(out.status) if out.ok else out.error or out.outcome
            status = "error" if out.outcome == "error" else "inconclusive" if out.ok else "blocked"
            return result(status, f"Exposure {role} replay was not answered ({why}); the check is "
                                  "incomplete, not a pass", limitation=why, guardrail=guardrails.from_outcome(out))

        baseline = await send(True)
        if not baseline.ok or throttled(baseline.status):
            return unsent(baseline, "baseline")
        accounts = self._exposure_accounts(identities, run, _principal_for)
        hits = _exposure_hits(baseline, accounts, caller.id, anonymous)
        # Credential material inside the caller's own session token (a JWT whose
        # payload carries its password hash or second-factor seed), counted only
        # when the server accepted that token on this replay: it issued it.
        token_hits = ([(path, caller.id, f"session token ({name})", kind)
                       for name, claims in _credential_jwts(headers)
                       for path, kind in _claim_hits(name, claims)]
                      if 200 <= (baseline.status or 0) < 300 else [])
        if not hits and not token_hits:
            return result("not_confirmed", "No unmasked credential secret on an object of an "
                                           "identified account, and none in the claims of the "
                                           "caller's session token").with_artifacts(baseline=baseline)
        attack = await send(True)
        if not attack.ok or throttled(attack.status):
            return unsent(attack, "repeat")
        repeat = {h[:2]: h for h in _exposure_hits(attack, accounts, caller.id, anonymous)}
        stable = [h for h in hits if repeat.get(h[:2]) == h]
        if not 200 <= (attack.status or 0) < 300:
            token_hits = []
        if not stable and not token_hits:
            return result("not_confirmed", "The credential-like value changed between two reads "
                                           "as the same principal (a per-response value, not a "
                                           "stored secret)").with_artifacts(baseline=baseline, attack=attack)
        allowed = self._declared_visible(exchange, caller)
        if allowed is not None:
            declared = [h for h in stable if h[1] != caller.id]
            stable = [h for h in stable if h[1] == caller.id]
            if not stable:
                return result("not_confirmed",
                              f"The access matrix declares that {caller.id} "
                              f"(role {allowed['role']}) may {allowed['action']} "
                              f"{allowed['object_type']} objects (operator "
                              f"{allowed['operator']}); {len(declared)} other-account "
                              "credential field(s) are not an exposure under that "
                              "expectation").with_artifacts(baseline=baseline, attack=attack)
        controls = []
        if anonymous:
            # The caller IS the anonymous read: its two reads are the evidence.
            anon_leaks = {h[:2] for h in stable}
        else:
            control = await send(False)
            if not control.ok:
                return unsent(control, "anonymous control")
            controls = [control]
            anon_leaks = {h[:2] for h in _exposure_hits(control, accounts, caller.id)}
        evidence = " | ".join(
            [f"field={path}; object={obj}; owner={owner}; reader={caller.id}; "
             f"{'own credential secret' if owner == caller.id else 'another account'}; "
             + ("read with no credentials, twice; " if anonymous else
                f"anonymous read {'also shows it' if (path, owner) in anon_leaks else 'does not'}; ")
             + "value=[withheld]"
             for path, owner, obj, _digest in stable]
            + [f"claim={path}; {kind} in the caller's {where}, which the server accepted on "
               f"this GET (HTTP {baseline.status}, twice); a JWT payload is readable by anyone "
               f"holding the token; anonymous read carries no token; value=[withheld]"
               for path, _owner, where, kind in token_hits])
        parts = ([f"returns {len(stable)} unmasked credential field(s)"] if stable else []) + (
            [f"accepts a session token whose payload carries {len(token_hits)} credential "
             f"secret(s) ({', '.join(sorted({k for *_x, k in token_hits}))})"] if token_hits else [])
        return result("confirmed", f"Credential-secret exposure confirmed: GET {exchange.url} as "
                                   f"{caller.id} " + " and ".join(parts),
                      evidence, other_account=not anonymous and any(
                          owner != caller.id for _p, owner, *_r in stable)
                      ).with_artifacts(baseline=baseline, attack=attack, controls=controls)

    @staticmethod
    def _declared_visible(exchange, caller) -> dict | None:
        """The operator's access-matrix answer `allowed` for the caller (by role,
        account id or `*`) reading this route's object type, else None. A
        proposed, `unknown` or restrictive answer is never returned, so only an
        explicit operator answer can stop a confirmation."""
        from harness import access_matrix
        from harness.engagement import normalize_path
        try:
            shape = access_matrix.object_and_action("GET", normalize_path(exchange.url))
            if shape is None:
                return None
            found = access_matrix.expectation_for(
                None, urlparse(exchange.url).netloc, getattr(caller, "role", "") or "",
                shape[0], shape[1], principal_id=str(caller.id))
        except Exception:
            log.debug("access-matrix lookup failed", exc_info=True)
            return None
        return found if found and found.get("answer") == "allowed" else None

    @staticmethod
    def _exposure_accounts(identities, run, principal_for) -> dict:
        """principal id -> the account keys that name it: its own id plus the
        account identifiers this run observed it holding (self_ownership). A
        differing id alone never names an owner."""
        accounts = {}
        ownership = getattr(run, "self_ownership", None)
        for ident in identities:
            principal = principal_for(ident)
            if principal.provisional or principal.is_anonymous:
                continue
            keys = {str(principal.id)}
            if ownership is not None:
                keys.update(ownership._account(principal))
            # The account a session's own token names (its email and user id claims).
            for _name, claims in _credential_jwts(ident.get("headers") or {}):
                keys.update(_claim_identity_keys(claims))
            accounts.setdefault(principal.id, set()).update(keys)
        return accounts

    @staticmethod
    def _captured_create(exchange: HttpExchange) -> bool:
        """A POST to a collection that the capture shows created an object (201
        Created, or a Location header): replaying it creates another one."""
        from .write_integrity_validator import _is_create
        if not _is_create(exchange):
            return False
        headers = {str(k).lower() for k in (exchange.response_headers or {})}
        return exchange.response_status == 201 or "location" in headers

    async def _probe_create_mass_assignment(self, exchange: HttpExchange, finding) -> ApiSecurityTestResult:
        """Mass assignment at create, run by write_integrity's create engine on the
        same run: a uniquified plain create as the positive control, the same
        create with the canonical privileged fields (role/isAdmin/...), each read
        back and deleted again under its restore rule. A create this harness
        cannot undo is not sent here."""
        from harness.run_context import current_run_context
        from .write_integrity_validator import MASS_ASSIGNMENT_CREATE, WriteIntegrityValidator
        name = "Mass Assignment Probe"
        run = self.run_context or current_run_context()
        if run is None:
            return _incomplete(name, "blocked", "A replayed create needs a run (sessions, change "
                                                "log, restore); nothing was written")
        wi_cfg = ((getattr(run, "config", None) or {}).get("validators") or {}).get("write_integrity") or {}
        leg = WriteIntegrityValidator(
            allowed_hosts=[urlparse(exchange.url).hostname or ""], run_context=run,
            restore_routes=wi_cfg.get("restore_routes") or (),
            allow_writes=bool(run.gate.config.allow_mutating_replay))
        probe = (finding.model_copy(update={"vulnerability_class": MASS_ASSIGNMENT_CREATE})
                 if finding is not None and hasattr(finding, "model_copy") else None)
        if probe is None:
            from harness.models import Finding
            probe = Finding(vulnerability_class=MASS_ASSIGNMENT_CREATE, severity="medium",
                            confidence=0.5, summary="mass assignment at create",
                            evidence="", suggested_test="", basis="derived")
        got = await leg.validate(probe, exchange)
        detail = f"Create replayed by write_integrity mass_assignment_create: {got.summary}"
        evidence = got.evidence or ""
        if got.status == "confirmed":
            return ApiSecurityTestResult(name, False, "high", detail, evidence, vulnerable=True)
        if got.status == "supported":
            return ApiSecurityTestResult(name, True, "medium", detail, evidence, candidate=True)
        if got.status == "not_confirmed":
            return ApiSecurityTestResult(name, True, "low", detail, evidence)
        kind = "blocked" if got.status in ("skipped", "blocked") else "error"
        return ApiSecurityTestResult(name, False, "low", detail, evidence, checked=False, incomplete=kind,
                                     guardrail=got.guardrail)

    async def _probe_mass_assignment(self, exchange: HttpExchange, finding=None) -> ApiSecurityTestResult | None:
        try:
            body = jsonlib.loads(exchange.request_body)
        except (jsonlib.JSONDecodeError, TypeError):
            return None
        if not isinstance(body, dict):
            return None
        if self._captured_create(exchange):
            # Replaying a create verbatim collides with the captured object (a
            # unique email/username) and leaves an object nobody deletes.
            return await self._probe_create_mass_assignment(exchange, finding)

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}
        headers["User-Agent"] = self.user_agent
        headers.setdefault("Content-Type", "application/json")
        url = exchange.url

        after = loc_state = None
        after_note = loc_url = ""
        unread = ""  # L4: an accepted write's read-back that got no response
        try:
            async with GatedAsyncClient(
                get_default_gate(), self.get_name(),
                timeout=self.timeout, follow_redirects=False, max_redirects=self.max_redirects,
            ) as client:
                from harness import global_throttle
                # E1: a field that already reads true before a write that changes
                # nothing is not mass assignment. Read the object first, and send
                # a value it does not already hold (false when an earlier probe
                # left it true), so the read-back can show a controlled change.
                baseline, baseline_note, _ = await self._read_state(client, exchange, url)
                before = None if baseline is None else _probe_values(baseline)
                submitted = not (before is not None and _holds(before, True))
                probed_body = dict(body)
                probed_body[_MASS_ASSIGNMENT_PROBE_FIELD] = submitted
                await global_throttle.acquire()
                response = await client.request(
                    exchange.method, url,
                    headers=headers, content=jsonlib.dumps(probed_body),
                )
                # R18: an echo is not persistence (a 400 that names the field to
                # reject it echoes it too). Only an accepted write is re-read,
                # with an independent GET of the object that was baselined.
                if 200 <= response.status_code < 300:
                    after, after_note, answered = await self._read_state(client, exchange, url)
                    if not answered:
                        unread = after_note
                    loc_url = self._created_location(exchange, response)
                    if loc_url and not (after is not None and _holds(_probe_values(after), submitted)):
                        loc_state, loc_note, answered = await self._read_state(client, exchange, loc_url)
                        if not answered:
                            unread = (unread + " " + loc_note).strip()
        except SafetyGateBlocked as e:
            return _incomplete("Mass Assignment Probe", "blocked",
                               f"Write not sent: refused by the safety gate ({e.decision.reason})",
                               guardrails.from_authorization(e.decision))
        except Exception as e:
            log.debug(f"Mass assignment probe failed: {e}")
            return _incomplete("Mass Assignment Probe", "error",
                               f"Write got no response: {type(e).__name__}: {e}")

        try:
            resp_json = response.json()
        except Exception:
            resp_json = None

        field, value = _MASS_ASSIGNMENT_PROBE_FIELD, jsonlib.dumps(submitted)
        status = response.status_code
        stored = after is not None and _holds(_probe_values(after), submitted)
        if before is None:
            before_desc = f"could not be read {baseline_note}"
        elif not before:
            before_desc = "absent"
        else:
            before_desc = "holding " + ", ".join(jsonlib.dumps(v) for v in before)
        if stored and before is not None and not _holds(before, submitted):
            return ApiSecurityTestResult(
                "Mass Assignment Probe", False, "medium",
                f"An unexpected field ({field}), {before_desc} in a baseline read of {url}, was sent as "
                f"{value} in an accepted write (status {status}), and an independent read-back of {url} "
                f"shows the submitted value -- the endpoint binds request-body fields it does not expect "
                f"into the stored object, without an allowlist of settable fields. {field} is "
                f"harness-invented metadata: this shows that unknown fields are stored, not that a "
                f"protected property (role, isAdmin, etc.) can be changed; test those explicitly before "
                f"claiming privilege escalation",
                f"Baseline GET {url} -> {field} {before_desc}; write status {status} with {field}={value}; "
                f"read-back GET {url} -> {field}={value}",
                vulnerable=True,
            )
        if stored:
            return self._ma_candidate(
                f"The read-back of {url} shows the submitted {field}={value} after an accepted write "
                f"(status {status}), but the baseline {before_desc}, so no controlled change was shown "
                f"(the value may predate the write).",
                f"Baseline {before_desc}; read-back GET {url} -> {field}={value}")
        if loc_state is not None and _holds(_probe_values(loc_state), submitted):
            return self._ma_candidate(
                f"The write (status {status}) pointed at {loc_url}, which carries the submitted "
                f"{field}={value}, but that object had no baseline before the write, so no controlled "
                f"change was shown.",
                f"Write status {status}; read-back GET {loc_url} -> {field}={value} (no baseline)")
        if _probe_values(resp_json):
            return self._ma_candidate(
                f"The response echoed the unexpected field ({field}) with status {status}, but no "
                f"independent read-back showed the submitted value stored "
                f"{after_note or '(the write was not accepted, so nothing was re-read)'} -- an echo "
                f"alone is not mass assignment (a validation error naming the field echoes it too).",
                f"Status {status}, response contains {field}")
        if before:
            return self._ma_candidate(
                f"{field} was already {before_desc} before the write, and the accepted write of {value} "
                f"(status {status}) did not change it {after_note} -- an earlier probe may have stored "
                f"it, but this attempt did not show the field being bound.",
                f"Baseline GET {url} -> {field} {before_desc}; write status {status} with {field}={value}")
        if unread:
            return _incomplete("Mass Assignment Probe", "readback",
                               f"The write was accepted (status {status}) but its read-back got no "
                               f"response {unread}, so whether {field} was stored is unknown")
        if throttled(status):
            return _incomplete("Mass Assignment Probe", "throttled", f"The write: {throttled(status)}")
        return ApiSecurityTestResult(
            "Mass Assignment Probe", True, "low",
            f"Unexpected field not reflected back (status {status}) and not seen "
            f"persisted {after_note or '(the write was not accepted)'} -- "
            "no evidence of unrestricted mass assignment from this probe",
            f"Status: {status}", vulnerable=False,
        )

    @staticmethod
    def _ma_candidate(detail: str, evidence: str) -> ApiSecurityTestResult:
        return ApiSecurityTestResult(
            "Mass Assignment Probe", True, "medium",
            f"{detail} Candidate only; confirm by re-reading the object.", evidence,
            vulnerable=False, candidate=True,
        )

    @staticmethod
    def _created_location(exchange: HttpExchange, response) -> str:
        """The write's same-origin Location when it names another object."""
        location = response.headers.get("location") or ""
        if not location:
            return ""
        target = urljoin(exchange.url, location)
        a, b = urlparse(exchange.url), urlparse(target)
        return target if (a.scheme, a.netloc) == (b.scheme, b.netloc) and target != exchange.url else ""

    async def _read_state(self, client, exchange: HttpExchange, url: str) -> tuple[Any, str, bool]:
        """GET url with the captured credentials. Returns (state, note, answered):
        state is the parsed JSON of a 2xx answer, else None with a note saying
        why; answered is False when the GET was refused or got no response."""
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "content-type", "host")}
        headers["User-Agent"] = self.user_agent
        try:
            from harness import global_throttle
            await global_throttle.acquire()
            got = await client.request("GET", url, headers=headers)
        except SafetyGateBlocked as e:
            return None, f"(GET blocked by safety gate: {e.decision.reason})", False
        except Exception as e:
            log.debug(f"Mass assignment state read failed: {e}")
            return None, f"(GET {url} failed: {type(e).__name__}: {e})", False
        if not 200 <= got.status_code < 300:   # FIX-429: a rate limiter's answer is no answer
            return None, f"(GET {url} -> status {got.status_code})", not throttled(got.status_code)
        try:
            return got.json(), "", True
        except Exception:
            return None, f"(GET {url} returned no JSON)", True

    async def _probe_unbounded_limit(self, exchange: HttpExchange) -> ApiSecurityTestResult | None:
        parsed = urlparse(exchange.url)
        qs = parse_qs(parsed.query)
        limit_param = next((p for p in qs if p.lower() in _LIMIT_PARAM_NAMES), None)
        if limit_param is None:
            return None

        probe_url = _limit_url(parsed, qs, limit_param, _HUGE_LIMIT)
        small = small_note = None
        try:
            # I05: the gated client, like the mass-assignment probe, so inside an
            # entered run this probe spends that run (budget, scope, cancellation, TLS).
            async with GatedAsyncClient(
                get_default_gate(), self.get_name(),
                timeout=self.timeout, follow_redirects=False, max_redirects=self.max_redirects,
            ) as client:
                from harness import global_throttle
                await global_throttle.acquire()
                response = await client.request(
                    "GET", probe_url,  # pagination is inherently a read operation; never replay the captured method
                    headers={"User-Agent": self.user_agent},
                )
                large = _lists(response.text or "") if response.status_code == 200 else {}
                many = {p: n for p, n in large.items() if n > _UNBOUNDED_MIN_ITEMS}
                if many:
                    # L5: the control. A list that follows the client's limit
                    # shrinks to at most _SMALL_LIMIT items when that is asked for.
                    try:
                        await global_throttle.acquire()
                        small = await client.request(
                            "GET", _limit_url(parsed, qs, limit_param, _SMALL_LIMIT),
                            headers={"User-Agent": self.user_agent})
                    except SafetyGateBlocked as e:
                        small_note = f"refused by the safety gate ({e.decision.reason})"
                    except Exception as e:
                        small_note = f"{type(e).__name__}: {e}"
        except SafetyGateBlocked as e:
            return _incomplete("Unbounded Limit Probe", "blocked",
                               f"{limit_param}={_HUGE_LIMIT} not sent: refused by the safety gate "
                               f"({e.decision.reason})", guardrails.from_authorization(e.decision))
        except Exception as e:
            log.debug(f"Unbounded limit probe failed: {e}")
            return _incomplete("Unbounded Limit Probe", "error",
                               f"{limit_param}={_HUGE_LIMIT} got no response: {type(e).__name__}: {e}")

        body_len = len(response.text or "")
        if many:
            if small is not None:
                small_lists = _lists(small.text or "") if small.status_code == 200 else {}
                cap = _declared_cap(response.text or "", _HUGE_LIMIT) or 0
                for path, n in many.items():
                    if 0 < small_lists.get(path, 0) <= _SMALL_LIMIT and n > cap:
                        where = ".".join(path) or "the top-level list"
                        return ApiSecurityTestResult(
                            "Unbounded Limit Probe", False, "medium",
                            f"Requesting {limit_param}={_HUGE_LIMIT} returned {n} items in {where}, and "
                            f"requesting {limit_param}={_SMALL_LIMIT} returned {small_lists[path]} -- the "
                            f"page size follows the client's limit with no server-side cap at or below "
                            f"{n} items",
                            f"{limit_param}={_HUGE_LIMIT} -> {response.status_code}, {n} items "
                            f"({body_len} bytes); {limit_param}={_SMALL_LIMIT} -> {small.status_code}, "
                            f"{small_lists[path]} items", vulnerable=True,
                        )
                small_note = (f"{limit_param}={_SMALL_LIMIT} -> status {small.status_code}, "
                              f"list sizes {sorted(small_lists.values()) or 'none'}")
            n = max(many.values())
            return ApiSecurityTestResult(
                "Unbounded Limit Probe", True, "medium",
                f"Requesting {limit_param}={_HUGE_LIMIT} returned a list of {n} items, but the control "
                f"did not show the count following the requested limit ({small_note}) -- the size may "
                f"come from a fixed collection or a cap above {n}. Candidate only.",
                f"{limit_param}={_HUGE_LIMIT} -> {response.status_code}, {n} items, {body_len} bytes",
                vulnerable=False, candidate=True,
            )
        # A very large body to a request for 999999 items is suggestive, not
        # proof: the bytes may come from large items under a cap, or from
        # content that does not follow the limit at all.
        if response.status_code == 200 and body_len > 500_000:
            return ApiSecurityTestResult(
                "Unbounded Limit Probe", True, "medium",
                f"Requesting {limit_param}={_HUGE_LIMIT} returned a {body_len}-byte response, but no "
                f"item list longer than {_UNBOUNDED_MIN_ITEMS} -- the size alone does not show the "
                "server honouring the limit (large items under a cap answer the same way). "
                "Candidate only.",
                f"{limit_param}={_HUGE_LIMIT} -> {response.status_code}, {body_len} bytes",
                vulnerable=False, candidate=True,
            )
        if limited := throttled(response.status_code):
            return _incomplete("Unbounded Limit Probe", "throttled", f"{limit_param}={_HUGE_LIMIT}: {limited}")
        return ApiSecurityTestResult(
            "Unbounded Limit Probe", True, "low",
            f"{limit_param}={_HUGE_LIMIT} returned {body_len} bytes (status {response.status_code}) -- "
            "no evidence of unbounded response size from this probe",
            f"Status: {response.status_code}, size: {body_len}", vulnerable=False,
        )

    def _build_evidence(self, tests: list[ApiSecurityTestResult]) -> str:
        vulnerable = [t for t in tests if t.vulnerable]
        if not vulnerable:
            candidates = [t for t in tests if t.candidate]
            if candidates:
                return "No API security issue confirmed; candidate: " + " | ".join(
                    f"{t.test_name}: {t.evidence}" for t in candidates)
            incomplete = [t for t in tests if t.incomplete]
            if incomplete:
                return "No API security issue confirmed; not completed: " + " | ".join(
                    f"{t.test_name}: {t.detail}" for t in incomplete)
            return "No API security issue confirmed"
        return " | ".join(f"{t.test_name}: {t.evidence} -- {t.detail} ({t.severity})" for t in vulnerable)

    def _build_raw_output(self, tests: list[ApiSecurityTestResult]) -> str:
        return jsonlib.dumps([t.to_dict() for t in tests], indent=2)
