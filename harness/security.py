"""
Shared security helpers for the harness.

This module centralizes security-sensitive policies (e.g., which headers
contain secrets that must never reach LLM prompts) so they can be
consistently applied across all prompt-construction code paths.
"""
from __future__ import annotations
import base64
import hashlib
import json
import logging
import re
import os
import subprocess
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, unquote_plus, quote

from harness import one_time_values
from harness.model_key_env import without_model_keys
from harness.placeholder_values import is_placeholder


# Header names whose VALUES are session-identifying secrets (bearer
# tokens, session cookies, API keys) and must never reach the model --
# only the fact that such a header is present matters for an agent's
# reasoning (e.g. "this request is authenticated"), never the value
# itself. Names only, matched case-insensitively; kept as a module-level
# constant so it's one reviewable list, not scattered inline logic.
SECRET_HEADER_NAMES: set[str] = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "proxy-authorization",
}

# Header names withheld besides those, by what the name says: a token, key, secret or
# assertion that names or authorises the caller, or an anti-CSRF token. Apart from the set
# above because store_layout keys a captured identity on that set, and an anti-CSRF token
# changes on every page. Sec-* and Access-Control-* never carry a credential.
_SECRET_HEADER_RE = re.compile(
    r"(?:^|[-_])(?:[a-z]*token|jwt|jwt-assertion|bearer|authorization|password|passwd|passphrase|secret"
    r"|session|session-?id|sid|x?csrf|xsrf|credentials?"
    r"|(?:api|access|secret|private|subscription|functions?|auth|admin|master|account|app|license)[-_]?key)$")


def is_secret_header_name(name) -> bool:
    """True when the value of a header called `name` is withheld from a model."""
    if not isinstance(name, str):
        return False
    lowered = name.strip().lower()
    return lowered in SECRET_HEADER_NAMES or (
        not lowered.startswith(("sec-", "access-control-")) and _SECRET_HEADER_RE.search(lowered) is not None)


# The redaction placeholder text. Kept as a constant so it's the same
# string everywhere, making it easier to search for in logs or model
# context dumps if needed.
REDACTED_PLACEHOLDER = "[REDACTED -- header present, value withheld from model]"
_SAFE_JWT_ALGORITHMS = {"none", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
                        "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}


def _decode_jwt_header_only(token: str) -> dict | None:
    """Best-effort decode of ONLY a JWT's first segment (the algorithm/
    type header) -- never touches the second segment (claims/payload,
    which can carry user-identifying data) or the third (signature).

    Returns the decoded header dict if `token` is JWT-shaped (three
    dot-separated base64url segments) and the first segment decodes to
    JSON containing an "alg" key. Returns None for anything else --
    opaque API keys, non-JWT bearer tokens, or malformed input -- so
    callers fall back to full redaction by default, never partial
    disclosure on a guess.

    Why this exists: full redaction of Authorization made an entire
    vulnerability class (alg=none / algorithm-confusion JWT forgery)
    structurally invisible to every agent, since the evidence needed to
    catch it is the token's own header field -- see
    DISCOVERY_RUN_RESULTS.md, architecture finding #4. The algorithm
    name is metadata about how the token is supposed to be verified, not
    a credential; the payload (who the token is for) and signature (the
    actual secret-derived material) are the parts that must stay hidden,
    and this function never looks at either.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[0] + "=" * (-len(parts[0]) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        header = json.loads(decoded)
    except Exception:  # boundary: an undecodable token is unknown (None), never trusted
        return None
    if isinstance(header, dict) and "alg" in header:
        # A JWT header is untrusted and may itself contain credentials/PII.
        # Preserve only recognized algorithm/type metadata, never kid/jwk or
        # arbitrary extension fields (and never arbitrary strings as alg).
        algorithm = header["alg"]
        result = {"alg": algorithm if isinstance(algorithm, str) and algorithm in _SAFE_JWT_ALGORITHMS else "unrecognized"}
        if isinstance(header.get("typ"), str) and header.get("typ") in {"JWT", "at+jwt"}:
            result["typ"] = header["typ"]
        return result
    return None


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Redact the values of any headers whose names is_secret_header_name matches.
    
    Returns a new dict with the same keys. Values for secret-bearing
    header names are replaced with REDACTED_PLACEHOLDER; all other
    headers are copied unchanged.

    One narrow exception: an `Authorization: Bearer <jwt>` value whose
    token is JWT-shaped gets its header segment (only) disclosed
    alongside the redaction notice -- e.g. `{"alg": "none"}` or
    `{"alg": "HS256", "typ": "JWT"}`. This never exposes the payload
    (claims) or signature. Anything that isn't JWT-shaped -- opaque API
    keys, Basic/Digest auth, malformed tokens -- gets the original full
    redaction with no exception.
    
    Matching is case-insensitive on the header name.
    """
    result = {}
    for k, v in headers.items():
        if k.lower() == "authorization" and v.lower().startswith("bearer "):
            jwt_header = _decode_jwt_header_only(v[len("Bearer "):].strip())
            if jwt_header is not None:
                result[k] = (
                    f"Bearer [REDACTED -- payload and signature withheld from model; "
                    f"JWT header only: {json.dumps(jwt_header, sort_keys=True)}]"
                )
                continue
        if is_secret_header_name(k):
            result[k] = REDACTED_PLACEHOLDER
        else:
            result[k] = redact_secrets_in_url(v) if k.lower() in _ADDRESS_HEADERS else v
    return result


# The header path above withholds secrets carried in HEADERS
# (Authorization, Cookie, ...). It does nothing for a secret carried in a
# URL query param (?token=...) or a JSON/form request or response BODY
# field (e.g. {"password": "..."}, including nested inside another
# object/list) -- both reach the model raw today. The functions below
# close that gap with the SAME philosophy as redact_headers: redaction is
# driven by the FIELD/PARAM NAME, never by scanning values, so it never
# touches an injection payload sitting in a non-secret field (e.g.
# ?q=1' OR '1'='1 or a <script> in a "search" field) -- the detector must
# still see those to do its job. This is deliberately SCHEMA-AWARE (key
# name), not content-aware: it is a best-effort secret-NAME redactor, not
# a guarantee that no secret of any shape ever reaches the model.
SECRET_FIELD_NAMES: set[str] = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "session",
    "sessionid",
    "authorization",
    "auth",
    "client_secret",
    "private_key",
    "cookie", "set_cookie", "proxy_authorization", "x_auth_token", "x_api_key",
    "id_token", "csrf", "csrf_token", "xsrf_token", "jsessionid", "session_id", "sid", "xsrf", "bearer",
    # identity-drift-20261130: the repeat / confirm / change spellings of a password field
    # (a registration or password change carries the same secret under these names).
    "passwordrepeat", "password_repeat", "repeat_password", "password_confirmation",
    "password_confirm", "confirm_password", "password2", "new_password", "newpassword",
    "current_password", "currentpassword", "old_password", "oldpassword",
}

# Placeholder used by the secret-NAME redactors below. Deliberately a
# different string than REDACTED_PLACEHOLDER (header redaction) so it's
# obvious from a prompt/log dump which code path withheld a given value.
SECRET_VALUE_PLACEHOLDER = "[REDACTED-SECRET]"
# The same for a value that stood for "not shown" already (placeholder_values): withheld
# too, but a reader can tell that no secret was there.
SECRET_STAND_IN = "[REDACTED-SECRET: placeholder value]"


def withheld_value(name: str, value):
    """What replaces `value` of the secret-named field `name`. None and "" hold no secret and
    stay; a placeholder ("hidden", "****") becomes SECRET_STAND_IN."""
    if value is None or value == "" or value in (SECRET_VALUE_PLACEHOLDER, SECRET_STAND_IN):
        return value
    if isinstance(value, bool) or (isinstance(value, str) and is_placeholder(name, value)
                                   and value not in ("<REDACTED>", REDACTED_PLACEHOLDER)):
        return SECRET_STAND_IN
    return SECRET_VALUE_PLACEHOLDER


def _is_secret_field_name(name: str) -> bool:
    """Case/punctuation-insensitive EXACT match against SECRET_FIELD_NAMES.

    Normalizes '-' and ' ' to '_' so "api-key" / "API Key" match
    "api_key" the same as "api_key" itself. Deliberately EXACT match, not
    substring: a substring test would also catch "username" (contains no
    secret substring, fine) but could catch task-relevant fields like a
    "search" or "q" param that happens to contain injected text -- exact
    match on the whole (normalized) name is what keeps every non-secret
    field, and any injection payload it carries, intact.
    """
    if not isinstance(name, str):
        return False
    normalized = name.strip().lower().replace("-", "_").replace(" ", "_")
    return normalized in SECRET_FIELD_NAMES


# H1: the one answer to "does this REQUEST header carry a credential?", shared by
# session binding, the Executor's credential-needs-a-session rule and redirect
# stripping. The three names every client sends, plus anything redact_headers or the
# field redactor already treats as secret, plus any Proxy-* header, plus a name
# pattern for the custom schemes targets invent (X-API-Key, Ocp-Apim-Subscription-Key,
# X-CSRF-Token, X-JWT-Assertion, X-Password ...). It errs towards "credential": the
# cost of a false positive is a send that needs a session reference, the cost of a
# miss is a credential that rides along unscoped. "pass" must not start inside a word
# (X-Bypass-*); Sec-* headers are set by the browser or the handshake (Fetch
# metadata, Sec-WebSocket-Key), never by a login, so they are not credentials.
_ALWAYS_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
_CREDENTIAL_HEADER_PATTERN = re.compile(
    r"auth|token|api[-_]?key|key$|secret|session|sid$|csrf|xsrf|jwt|bearer"
    r"|(?<![a-z])pass(?:word|wd|phrase)?|credential")


def is_credential_header(name) -> bool:
    """True when a request header called `name` carries a credential. Pure; case
    insensitive; non-strings and blank names are not credentials."""
    if not isinstance(name, str):
        return False
    lowered = name.strip().lower()
    if not lowered:
        return False
    if lowered == "proxy-connection":      # hop-by-hop connection control, no secret
        return False
    if (lowered in _ALWAYS_CREDENTIAL_HEADERS or lowered in SECRET_HEADER_NAMES
            or _is_secret_field_name(lowered) or lowered.startswith("proxy-")):
        return True
    if lowered.startswith("sec-"):
        return False
    return _CREDENTIAL_HEADER_PATTERN.search(lowered) is not None


# Credential-classed headers that bind a request rather than name who sends it:
# anti-CSRF tokens and idempotency keys travel WITH a session's identity
# credential but are not one, and change per page or per request.
_REQUEST_BINDING_HEADER_PATTERN = re.compile(r"csrf|xsrf|idempotency")


def is_identity_credential_header(name) -> bool:
    """True for a credential header that says WHO is calling (Authorization,
    Cookie, X-API-Key ...): `is_credential_header` minus the request-binding
    tokens (CSRF/XSRF, Idempotency-Key). Session binding and the Executor's
    credential-needs-a-session rule key on these; redirect stripping still drops
    every credential header."""
    return (is_credential_header(name)
            and _REQUEST_BINDING_HEADER_PATTERN.search(name.strip().lower()) is None)


# Headers whose value is an address.
_ADDRESS_HEADERS = frozenset({"location", "content-location", "referer", "refresh"})

def redact_secrets_in_url(url: str) -> str:
    """Redact the VALUES of secret-named query params in a URL.

    Splits the query string on '&' and, for each "key=value" pair, only
    REPLACES THE VALUE SUBSTRING when the key is secret-shaped (see
    _is_secret_field_name) -- it never fully re-parses/re-encodes the
    query string. This matters as much as the redaction itself: a naive
    parse-then-urlencode round trip would percent-re-encode every OTHER
    param too (e.g. turning a raw `?q=1' OR '1'='1` injection payload
    into `q=1%27+OR+%271%27%3D%271`), which would be just as damaging to
    detection as redacting it outright. Here, every param this function
    does not redact -- key, value, and original raw encoding -- is
    reproduced byte-for-byte, and if the URL has no secret-shaped param
    at all the URL is returned completely unchanged. Param order is
    preserved either way. Malformed input is returned unchanged rather
    than raising -- this is a best-effort prompt-hygiene helper, not a
    URL validator.
    """
    if not url or not isinstance(url, str):
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url
    def redact_pairs(query):
        result = []
        answer = one_time_values.is_answer(unquote_plus(p.partition("=")[0]) for p in query.split("&"))
        for pair in query.split("&"):
            key, separator, value = pair.partition("=")
            if separator and value and _is_secret_field_name(unquote_plus(key)) and unquote_plus(value) not in {
                    SECRET_VALUE_PLACEHOLDER, "<REDACTED>"}:
                pair = f"{key}={SECRET_VALUE_PLACEHOLDER}"
            elif separator and one_time_values.is_one_time(unquote_plus(key), unquote_plus(value), answer=answer):
                pair = f"{key}={SECRET_VALUE_PLACEHOLDER}"
            elif separator and value:
                # Report API query parameters can contain an encoded captured
                # URL. Withhold its recognized secrets in diagnostic logs too.
                decoded = unquote_plus(value)
                if decoded.lower().startswith(("https://", "http://")):
                    clean = redact_secrets_in_url(decoded)
                    if clean != decoded:
                        pair = f"{key}={quote(clean, safe='')}"
            result.append(pair)
        return "&".join(result)

    netloc = parsed.netloc
    if "@" in netloc:
        netloc = SECRET_VALUE_PLACEHOLDER + "@" + netloc.rsplit("@", 1)[1]
    query, fragment = redact_pairs(parsed.query), redact_pairs(parsed.fragment)
    path = one_time_values.without_path_ticket(parsed.path, SECRET_VALUE_PLACEHOLDER)
    if (netloc, path, query, fragment) == (parsed.netloc, parsed.path, parsed.query, parsed.fragment):
        return url
    return urlunsplit((parsed.scheme, netloc, path, query, fragment))


# The session-id URL parameter names (fixation-20261201): the session-shaped names of
# SECRET_FIELD_NAMES (jsessionid, session_id, sessionid, sid, session) plus the two cookie
# spellings engagement._SESSION_COOKIE already replays that the field list lacks.
_URL_SESSION_ID_EXTRA = frozenset({"phpsessid", "connect.sid"})
_URL_PARAM = re.compile(r"([;?&])([^=;?&#/\s]+)=([^;&#/?\s]*)")


def is_session_id_param(name) -> bool:
    """True when a URL query or path parameter called `name` carries a session id."""
    if not isinstance(name, str):
        return False
    n = name.strip().lower().replace("-", "_").replace(" ", "_")
    return (n in SECRET_FIELD_NAMES and ("sess" in n or "sid" in n)) or n in _URL_SESSION_ID_EXTRA


def redact_session_ids_in_url(url: str) -> str:
    """Mask the value of every session-id parameter in a URL (`;jsessionid=` path
    parameters and `?sid=`-style query parameters); everything else byte-for-byte."""
    if not url or not isinstance(url, str):
        return url

    def sub(m):
        if m.group(3) and is_session_id_param(unquote_plus(m.group(2))):
            return f"{m.group(1)}{m.group(2)}={SECRET_VALUE_PLACEHOLDER}"
        return m.group(0)
    return _URL_PARAM.sub(sub, url)


def _redact_json_value(value):
    """Recursively redact secret-named keys in a parsed JSON value (dict
    or list), preserving every non-secret key and value -- including
    nested structures -- exactly. Only VALUES of secret-shaped keys are
    replaced; the key name itself is always kept, so the model still
    sees the field existed."""
    if isinstance(value, dict):
        exchange = "grant_type" in value        # a token request
        return {
            k: (withheld_value(str(k), v) if _is_secret_field_name(str(k))
                or exchange and isinstance(v, str) and one_time_values.is_one_time(str(k), v, answer=True)
                else _redact_json_value(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_json_value(v) for v in value]
    return value


# Conservative fallback for a non-JSON body: matches a single "key=value"
# or "key: value" pair that spans an entire line, capturing the key, the
# separator, and the value. Anything that doesn't fit that shape on a
# line (prose, multi-pair lines without '&', etc.) is left completely
# untouched rather than guessed at.
_KV_LINE_RE = re.compile(r"^(?P<key>[^:=\r\n]+?)(?P<sep>[:=])\s?(?P<value>.*)$")


def _redact_kv_line(line: str) -> str:
    # application/x-www-form-urlencoded-shaped line: several "key=value"
    # pairs joined by '&' on one line, and no ':' (which would suggest a
    # header-style "key: value" line instead). A line with no secret-shaped
    # key at all is returned completely untouched -- byte for byte.
    if "&" in line and "=" in line:
        segments = line.split("&")
        if not any(
            "=" in seg and _is_secret_field_name(unquote_plus(seg.partition("=")[0].strip()))
            for seg in segments
        ):
            return line
        out = []
        for seg in segments:
            if "=" in seg:
                k, _, v = seg.partition("=")
                name = unquote_plus(k.strip())
                out.append(f"{k}={withheld_value(name, unquote_plus(v))}" if _is_secret_field_name(name) else seg)
            else:
                out.append(seg)
        return "&".join(out)

    m = _KV_LINE_RE.match(line)
    if not m or not _is_secret_field_name(m.group("key").strip()):
        return line
    key, sep = m.group("key"), m.group("sep")
    pad = " " if sep == ":" else ""
    if not m.group("value").strip():
        return line
    return f"{key}{sep}{pad}{withheld_value(key.strip(), m.group('value').strip())}"


_MULTIPART_NAME_RE = re.compile(
    r"content-disposition:[ \t]*form-data\b[^;]*;(?:[^\r\n]*?;)??[ \t]*name=(?:\"([^\"\r\n]*)\"|([^;\s]+))",
    re.IGNORECASE)


def _redact_multipart(body: str) -> str:
    """Withhold the content of every multipart/form-data part with a secret name.

    One forward pass over the lines, because a target controls the text: a line that starts
    with "--" may open a part, its headers run to the first empty line, and the content of a
    secret-named part runs to the next line that starts with the same boundary."""
    if "form-data" not in body.lower():
        return body
    out: list[str] = []
    copied = position = 0
    boundary = name = ""
    while position < len(body):
        newline = body.find("\n", position)
        if newline < 0:
            break
        line = body[position:newline].rstrip("\r")
        position = newline + 1
        if line.startswith("--"):
            boundary, name = line, ""
        elif boundary and line:
            named = _MULTIPART_NAME_RE.match(line)
            if named:
                name = named[1] if named[1] is not None else named[2]
        elif boundary:
            if _is_secret_field_name(name) or is_secret_header_name(name):
                # From the newline before the content, so that an empty content is found too.
                end = body.find("\n" + boundary, newline)
                stop = len(body) if end < 0 else max(position, end - (body[end - 1] == "\r"))
                value = body[position:stop]
                # Already withheld: what follows belongs to the text around a cut-off body.
                if not value.startswith((SECRET_VALUE_PLACEHOLDER, SECRET_STAND_IN)):
                    out += [body[copied:position], withheld_value(name, value)]
                    copied = stop
                    position = len(body) if end < 0 else end + 1
            boundary = name = ""
    return "".join(out) + body[copied:]


def redact_secrets_in_body(body):
    """Redact secret-named fields from a request/response body before it
    reaches an LLM prompt.

    Accepts a JSON string, an already-parsed dict/list, or an arbitrary
    string body:
      - dict/list, or a string that parses as JSON -- recursively redact
        every secret-named key's VALUE (see _redact_json_value). If
        nothing was actually redacted (no secret-shaped key anywhere),
        a STRING input is returned completely unchanged, byte for byte,
        rather than a freshly re-serialized JSON string -- so formatting
        (whitespace, key order, number representation) is never altered
        when there is nothing to redact. Only when something WAS redacted
        is a fresh `json.dumps` of the result returned.
      - a multipart/form-data body -- the content of each secret-named part.
      - anything else -- a conservative, line-by-line "key=value" /
        "key: value" fallback (see _redact_kv_line) that only ever
        touches a line matching that exact shape with a secret-shaped
        key; everything else, including every injection payload in a
        non-secret field, is returned byte-for-byte unchanged.

    Best-effort only, same as redact_secrets_in_url: this recognizes
    secrets by FIELD NAME, not by scanning values for credential-shaped
    content, so it is not a guarantee that no secret of any form reaches
    the model
    """
    if body is None:
        return body
    if isinstance(body, (dict, list)):
        return json.dumps(_redact_json_value(body))
    if not isinstance(body, str):
        return body
    stripped = body.strip()
    if stripped[:1] in ("{", "["):
        try:
            parsed = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            pass
        else:
            redacted = _redact_json_value(parsed)
            if redacted == parsed:
                return body
            return json.dumps(redacted)
    return "\n".join(_redact_kv_line(_redact_token_request(line)) for line in _redact_multipart(body).split("\n"))


def _redact_token_request(line: str) -> str:
    """The code of a token request in a form; every other form keeps its `code`."""
    pairs = line.split("&")
    if not any(p.startswith("grant_type=") for p in pairs):
        return line
    return "&".join(f"{k}={SECRET_VALUE_PLACEHOLDER}" if eq and one_time_values.is_one_time(
        unquote_plus(k), unquote_plus(v), answer=True) else p for p in pairs for k, eq, v in [p.partition("=")])


_TEXT_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def stored_headers(headers: dict | None) -> dict:
    """An answer's headers as they are kept: the secret ones redacted, and the address it sends the
    browser to without its values, whatever their names."""
    from harness import private_sends
    return {k: private_sends.Keeper().url(v) if str(k).lower() == "location" and isinstance(v, str) else v
            for k, v in redact_headers(headers or {}).items()}


def redact_stored_body(body):
    """A body as evidence keeps it: its secret fields redacted, and the addresses in it too."""
    clean = redact_secrets_in_body(body)
    return (_TEXT_URL_RE.sub(lambda match: redact_secrets_in_url(match.group()), clean)
            if isinstance(clean, str) else clean)


_SECRET_TEXT_KEYS = "|".join(re.escape(name).replace("_", "[_ -]?") for name in
                             sorted(SECRET_FIELD_NAMES | SECRET_HEADER_NAMES, key=len, reverse=True))
_QUOTED_SECRET_RE = re.compile(
    rf"(?i)([\"']?(?:{_SECRET_TEXT_KEYS})[\"']?\s*[:=]\s*)([\"'])(.*?)(\2)")
_INLINE_SECRET_RE = re.compile(
    rf"(?i)(\b(?:{_SECRET_TEXT_KEYS})\s*=\s*)(\[REDACTED-SECRET\]|[^\s&;,\"'\]}}]+)")
_HEADER_LINE_RE = re.compile(
    r"(?m)^([ \t]*([A-Za-z][A-Za-z0-9_-]*)[ \t]*:[^\S\r\n]*)([^\r\n]*)")


def _redact_header_line(match) -> str:
    if (not is_secret_header_name(match[2]) or not match[3] or _safe_redacted_header(match[3])
            or match[3] == SECRET_STAND_IN):
        return match[0]
    return match[1] + SECRET_VALUE_PLACEHOLDER


def _safe_redacted_header(value):
    if value in {REDACTED_PLACEHOLDER, SECRET_VALUE_PLACEHOLDER}:
        return True
    prefix = "Bearer [REDACTED -- payload and signature withheld from model; JWT header only: "
    if not value.startswith(prefix) or not value.endswith("]"):
        return False
    try:
        metadata = json.loads(value[len(prefix):-1])
        return (isinstance(metadata, dict) and set(metadata) <= {"alg", "typ"}
                and metadata.get("alg") in _SAFE_JWT_ALGORITHMS | {"unrecognized"}
                and metadata.get("typ", "JWT") in {"JWT", "at+jwt"})
    except (ValueError, TypeError):
        return False


_ACCOUNT_TOKEN_RE = re.compile(r"avt_[A-Za-z0-9_-]{20,}")     # a token of this harness (team_accounts)


def sanitize_text(text, *, known_values=()):
    """Shared inference/export hygiene for recognized secret structures.

    Handles embedded JSON, URL userinfo/query/fragment, named quoted/inline
    assignments and header lines. Unknown unlabelled prose, binary encodings
    and application-specific secret names remain outside this contract.
    Explicit caller-supplied known_values can withhold opaque values; there is
    no global secret registry. Nonsecret text is preserved when untouched.
    """
    if not isinstance(text, str) or not text:
        return text
    result = redact_secrets_in_body(text)
    # Decode embedded JSON before matching inline forms, including nested
    # objects/lists whose secret-keyed values are not simple strings.
    decoder = json.JSONDecoder()
    replacements = []
    offset = 0
    while offset < len(result):
        brace = result.find("{", offset)
        if brace < 0:
            break
        try:
            # raw_decode(text, idx) parses in place: slicing result[brace:] copied the
            # whole remainder once per brace, O(n * braces) on a script or style body.
            parsed, end = decoder.raw_decode(result, brace)
        except ValueError:
            offset = brace + 1
            continue
        clean = sanitize_data(parsed, _keep_metrics=False)
        if clean != parsed:
            replacements.append((brace, end, json.dumps(clean)))
        offset = end
    for start, end, clean in reversed(replacements):
        result = result[:start] + clean + result[end:]
    result = _TEXT_URL_RE.sub(lambda match: redact_secrets_in_url(match.group()), result)
    result = _QUOTED_SECRET_RE.sub(
        lambda match: match[0] if match[3] in ("", SECRET_STAND_IN)
        else match[1] + match[2] + SECRET_VALUE_PLACEHOLDER + match[4], result)
    result = _INLINE_SECRET_RE.sub(lambda match: match[0] if match[2] == "<REDACTED>"
                                  else match[1] + SECRET_VALUE_PLACEHOLDER, result)
    # Idempotence retains the restricted JWT metadata already emitted above.
    result = _HEADER_LINE_RE.sub(_redact_header_line, result)
    if "avt_" in result:
        result = _ACCOUNT_TOKEN_RE.sub(SECRET_VALUE_PLACEHOLDER, result)
    for value in known_values:
        if isinstance(value, str) and value:
            result = result.replace(value, SECRET_VALUE_PLACEHOLDER)
    return result


# Secret names the harness also uses as check-family labels ({"csrf": 3} in a
# coverage summary). Under these keys only, a number or boolean in the harness's OWN
# structured data is a metric, not a credential; strings, containers and every other
# secret name stay withheld. JSON decoded from text (target data) gets no exemption.
_METRIC_LABEL_SECRET_NAMES = frozenset({"auth", "csrf"})


def _is_metric_value(key, value) -> bool:
    return (isinstance(value, (bool, int, float))
            and str(key).strip().lower().replace("-", "_").replace(" ", "_")
            in _METRIC_LABEL_SECRET_NAMES)


def sanitize_data(value, *, known_values=(), _keep_metrics=True):
    """Return a sanitized structural copy; never mutate authoritative input."""
    if isinstance(value, dict):
        return {key: (child if _keep_metrics and _is_metric_value(key, child)
                      else withheld_value(str(key), child))
                if _is_secret_field_name(str(key)) or ("-" in str(key) and is_secret_header_name(str(key)))
                else sanitize_data(child, known_values=known_values, _keep_metrics=_keep_metrics)
                for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_data(child, known_values=known_values, _keep_metrics=_keep_metrics)
                for child in value]
    return sanitize_text(value, known_values=known_values) if isinstance(value, str) else value


# One sanitised view per exchange. One exchange is routed to several agents
# (and the coordinator), and each used to sanitise the same bodies again from scratch;
# sanitising a large body dominates the cost of building a prompt. The view is a pure
# function of the exchange's text and of the redaction policy, so it is cached by a
# hash of that content (not by object identity: a mutated or re-parsed copy of the same
# exchange still hits, and an edited one never does) plus the secret-name sets the
# redactors read, so a changed policy cannot be served a stale view.
_VIEW_CACHE_SIZE = 16
_view_cache: "OrderedDict[tuple, object]" = OrderedDict()
_view_cache_lock = threading.Lock()


def exchange_fingerprint(exchange) -> str:
    """Content hash of everything the sanitised prompt view reads from `exchange`."""
    payload = json.dumps([exchange.url, exchange.request_headers, exchange.response_headers,
                          exchange.request_body, exchange.response_body, exchange.analyst_note],
                         sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode("utf-8", "surrogatepass")).hexdigest()


def cached_exchange_view(namespace: str, exchange, build):
    """`build()` once per (namespace, exchange content, redaction policy); later calls
    for the same content return that value. The value is shared: callers treat it as
    read-only. Bounded to the most recent _VIEW_CACHE_SIZE views."""
    key = (namespace, exchange_fingerprint(exchange),
           frozenset(SECRET_FIELD_NAMES), frozenset(SECRET_HEADER_NAMES))
    with _view_cache_lock:
        if key in _view_cache:
            _view_cache.move_to_end(key)
            return _view_cache[key]
    value = build()
    with _view_cache_lock:
        _view_cache[key] = value
        _view_cache.move_to_end(key)
        while len(_view_cache) > _VIEW_CACHE_SIZE:
            _view_cache.popitem(last=False)
    return value


def clear_exchange_views() -> None:
    """Drop every cached view (tests)."""
    with _view_cache_lock:
        _view_cache.clear()


def sanitized_exchange(exchange):
    """A prompt-only copy of captured traffic, retaining method/status/shape.

    The redaction is computed once per exchange content (see cached_exchange_view);
    each call still returns its own copy of `exchange` with the cached fields."""
    def build():
        return {
            "url": redact_secrets_in_url(exchange.url),
            "request_headers": redact_headers(exchange.request_headers),
            "response_headers": redact_headers(exchange.response_headers),
            "request_body": _for_model(exchange.request_body),
            "response_body": _for_model(exchange.response_body),
            "analyst_note": _for_model(exchange.analyst_note),
        }
    fields = cached_exchange_view("sanitized_exchange", exchange, build)
    return exchange.model_copy(update={k: (dict(v) if isinstance(v, dict) else v)
                                       for k, v in fields.items()})


def _for_model(text):
    """sanitize_text for a prompt: a model is not told that a withheld value looked like a
    placeholder ("password" is one, and a weak real password)."""
    clean = sanitize_text(text)
    return clean.replace(SECRET_STAND_IN, SECRET_VALUE_PLACEHOLDER) if isinstance(clean, str) else clean


def sanitize_for_inference(system_prompt, user_prompt):
    """Final provider boundary; same policy for local and opt-in cloud roles."""
    return _for_model(system_prompt), _for_model(user_prompt)


def safe_error_summary(error):
    """Retain error type without arbitrary upstream body/URL/credential text."""
    return f"{type(error).__name__}: operation failed; sensitive upstream detail withheld"


class PrivacyLogFilter(logging.Filter):
    """Sanitize formatted diagnostics before handlers can persist them."""
    def filter(self, record):
        from harness import private_sends   # that module knows what its own sends hide
        try:
            text = record.getMessage()
        except Exception:  # boundary: a log line that does not format must not end the caller's work
            text = f"{record.msg} [arguments withheld: they do not fit the message]"
        record.msg = private_sends.shown_text(sanitize_text(text))
        record.args = ()
        return True


# The HTTP and WebSocket clients, and every logger below them.
_WIRE_LOGGERS = ("httpx", "httpcore", "websockets")
# A header as those clients print it: a pair of (byte) strings, or a line with its direction.
_LOGGED_PAIR = re.compile(r"""(\(b?(['"])([A-Za-z0-9_-]+)\2, b?)(['"])((?:\\.|(?!\4)[^\\])*)\4\)""")
_LOGGED_LINE = re.compile(r"(?m)^([<>] ([A-Za-z0-9_-]+): )([^\r\n]*)")


def _wire_text(text: str) -> str:
    """A client's log message without the secrets of the message it describes."""
    from harness import private_sends

    def shown(name: str, value: str) -> str:
        if is_secret_header_name(name):
            return SECRET_VALUE_PLACEHOLDER
        return private_sends.Keeper().url(value) if name.lower() == "location" else value
    text = _LOGGED_PAIR.sub(lambda m: f"{m[1]}{m[4]}{shown(m[3], m[5])}{m[4]})", text)
    text = _LOGGED_LINE.sub(lambda m: m[1] + shown(m[2], m[3]), text)
    return private_sends.shown_text(sanitize_text(text))


def _guard_wire_records() -> None:
    """Clean the clients' records where they are made. A filter of a logger does not see the records
    of its children, and one of a handler only those of that handler; a record is made once, before
    anybody listens. No level changes, and other loggers' records are left alone."""
    make = logging.getLogRecordFactory()
    if getattr(make, "guards_wire_records", False):
        return

    def guarded(name, *args, **kwargs):
        record = make(name, *args, **kwargs)
        if isinstance(name, str) and name.split(".", 1)[0] in _WIRE_LOGGERS:
            try:
                record.msg, record.args = _wire_text(record.getMessage()), ()
            except (TypeError, ValueError, KeyError):    # logging itself reports a message that does not format
                pass
        elif name == "uvicorn.access" and isinstance(record.args, tuple):   # the server's own line: client, method, address, ...
            record.args = tuple(sanitize_text(a) if isinstance(a, str) else a for a in record.args)
        return record
    guarded.guards_wire_records = True      # type: ignore[attr-defined]
    logging.setLogRecordFactory(guarded)


def install_privacy_log_filters():
    """Protect HTTP and WebSocket diagnostics, and the harness server's existing handlers."""
    _guard_wire_records()
    for destination in [logging.getLogger("httpx"), logging.getLogger("httpcore"),
                        *logging.getLogger().handlers]:
        if not any(isinstance(item, PrivacyLogFilter) for item in destination.filters):
            destination.addFilter(PrivacyLogFilter())


# Provider-only use may not import the server or configure root handlers.
install_privacy_log_filters()


def _restrict_windows_file_acl(path: Path) -> None:
    """Protect an empty disposable file with the current user's explicit DACL.

    The subprocess receives a path only, never credential bytes. Permission
    errors fail publication; chmod on Windows is not a confidentiality boundary.
    Administrators/SYSTEM can take ownership; this does not provide encryption.
    """
    script = r"""
    $ErrorActionPreference = 'Stop'
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'Allow')
    $acl.AddAccessRule($rule)
    [System.IO.File]::SetAccessControl($env:AGENTIC_CREDENTIAL_TEMP_PATH, $acl)
    $actual = [System.IO.File]::GetAccessControl($env:AGENTIC_CREDENTIAL_TEMP_PATH)
    if (-not $actual.AreAccessRulesProtected) { throw 'DACL inheritance remains enabled' }
    $rules = @($actual.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $sid.Value -or
        $rules[0].AccessControlType -ne 'Allow' -or $rules[0].IsInherited) {
        throw 'Unexpected credential file DACL'
    }
    """
    environment = without_model_keys()
    # Use Windows PowerShell's built-in .NET Framework ACL methods; no module
    # dependency or inherited custom module lookup is needed.
    environment.pop("PSModulePath", None)
    environment["AGENTIC_CREDENTIAL_TEMP_PATH"] = str(path.resolve())
    try:        # a busy machine needs many seconds only to start it
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                       env=environment, capture_output=True, check=True, timeout=90,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as error:
        raise PermissionError("credential file DACL could not be established") from error


def write_private_credential_file(path: Path, value: str) -> None:
    """Publish a private credential atomically, restricting permissions first.

    Caller owns the containing directory. Existing file bytes are never read;
    replacement retains the newly protected file's permissions. On failure the
    old destination is untouched and the disposable file is removed. This is
    publication only, not token discovery, backup, retention or encryption.
    """
    path = Path(path)
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise PermissionError("credential publication through symlinks is refused")
    fd, temporary_name = tempfile.mkstemp(prefix=".credential-", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        if os.name == "nt":
            _restrict_windows_file_acl(temporary)
        else:
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            fd = None
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if fd is not None:
            os.close(fd)
        temporary.unlink(missing_ok=True)
