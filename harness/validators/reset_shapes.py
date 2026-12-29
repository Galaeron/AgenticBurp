"""The two requests of a password reset, and the token in a mail.

  ask: a captured POST that names an account and makes the application send a mail;
  set: a captured request that carries the token of that mail and a new password.

A shape builds a new request from the capture with values of the run in place of the captured ones.
No credential of the capture goes with it: a reset is what a visitor without a session does.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from harness.models import HttpExchange
from harness.run_context_requests import TypedRequest
from harness.security import is_identity_credential_header
from .auth_sequence_support import _encode, _find_key, _parse_body, _PASS_KEYS, _USER_KEYS
from .injection_targets import replay_headers
from .password_change_validator import _CURRENT_KEY, _REPEAT_KEY, query_carries_password

WRITING = ("POST", "PUT", "PATCH")
RESET_PATH = re.compile(r"forgot|reset|recover|lost[-_]?pass|remind", re.I)
_ACCOUNT_KEYS = (*_USER_KEYS, "user_email", "useremail", "email_address", "emailaddress", "mail", "account", "account_id", "accountid",
                 "user_id", "uid", "id", "identifier")
_NEW_PASSWORD = re.compile(r"^(?:(?:new|reset|user)[-_]?)?(?:password|passwd|pass|pwd)(?:[-_]?(?:new|1))?$", re.I)
_TOKEN = re.compile(r"^(?:(?:reset|recovery|recover|verification|verify|confirm|confirmation|password|pass|user|one[-_]?time)[-_]?)*"
                    r"(?:token|code|key|otp|hash|nonce|pin|secret|ticket|t)$", re.I)
_NOT_A_TOKEN = re.compile(r"csrf|xsrf|captcha|authenticity", re.I)
_OPAQUE = re.compile(r"^(?=[^/]*[0-9])[A-Za-z0-9._~\-]{16,}$")


def is_token_name(name: str) -> bool:
    return bool(_TOKEN.match(name)) and not _NOT_A_TOKEN.search(name)


def _headers(exchange: HttpExchange) -> dict[str, str]:
    return {k: v for k, v in replay_headers(exchange).items() if not is_identity_credential_header(k)}


@dataclass(frozen=True)
class Ask:
    exchange: HttpExchange
    key: str
    kind: str

    @property
    def account(self) -> str:
        """The account the capture names."""
        return str(_parse_body(self.exchange)[0].get(self.key) or "")

    def request(self, address: str, username: str, headers: dict[str, str] | None = None) -> TypedRequest:
        fields, _ = _parse_body(self.exchange)
        # The capture shows what the application takes here: a mail address, or a name.
        fields[self.key] = address if "@" in str(fields.get(self.key) or "") or "mail" in self.key.lower() else username
        own = {k: v for k, v in _headers(self.exchange).items() if k.lower() not in {h.lower() for h in headers or {}}}
        return TypedRequest((self.exchange.method or "POST").upper(), self.exchange.url, headers={**own, **(headers or {})},
                            body=_encode(fields, self.kind))


def ask_shape(exchange: HttpExchange) -> Ask | None:
    """The captured request that asks for a reset, else None."""
    if (exchange.method or "").upper() not in ("POST", "PUT") or not RESET_PATH.search(urlsplit(exchange.url).path):
        return None
    fields, kind = _parse_body(exchange)
    key = _find_key(fields, _ACCOUNT_KEYS)
    if key is None or not isinstance(fields.get(key), str) or _find_key(fields, _PASS_KEYS) \
            or any(_NEW_PASSWORD.match(str(k)) for k in fields):
        return None
    return Ask(exchange, key, kind)


@dataclass(frozen=True)
class SetPassword:
    """The captured request that sets the password. The token is where the capture has it: a body
    field, a query parameter or the last part of the path."""
    exchange: HttpExchange
    kind: str
    password_keys: tuple[str, ...]
    token_in: str               # "body", "query" or "path"
    token_key: str              # "" in a path
    token: str                  # the captured one: its form, never sent again
    account_in: str = ""        # "body", "query" or "" when the request names no account
    account_key: str = ""
    account: str = ""

    def request(self, token: str | None, password: str, account: str | None = None, restore_ref: str = "") -> TypedRequest:
        """`token` None leaves the token out; `account` replaces the one the capture names."""
        fields, _ = _parse_body(self.exchange)
        parts = urlsplit(self.exchange.url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        path = parts.path
        for key in self.password_keys:
            fields[key] = password
        if self.token_in == "body":
            fields.pop(self.token_key)
            if token is not None:
                fields[self.token_key] = token
        elif self.token_in == "query":
            pairs = [(k, token if k == self.token_key else v) for k, v in pairs if k != self.token_key or token is not None]  # type: ignore[misc]
        else:
            path = path.replace(quote(self.token, safe="~"), quote(token or "", safe="~"))
        # The captured token elsewhere in the request (a hidden copy) goes with it.
        if account is not None and self.account_in == "body":
            fields[self.account_key] = type(fields[self.account_key])(account) if isinstance(fields[self.account_key], int) else account
        elif account is not None and self.account_in == "query":
            pairs = [(k, account if k == self.account_key else v) for k, v in pairs]
        url = urlunsplit(parts._replace(path=path, query=urlencode(pairs)))
        return TypedRequest((self.exchange.method or "POST").upper(), url, headers=_headers(self.exchange),
                            body=_encode(fields, self.kind), restore_ref=restore_ref)

    def forged(self) -> str:
        """A made-up token of the captured one's form: the same length, and each kind of character
        where the captured token has it."""
        import secrets
        pools = ("0123456789", "abcdef" if re.fullmatch(r"[0-9a-f.\-]+", self.token) else "abcdefghijklmnopqrstuvwxyz",
                 "ABCDEF" if re.fullmatch(r"[0-9A-F.\-]+", self.token) else "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        return "".join(next((secrets.choice(pool) for pool, has in zip(pools, (str.isdigit, str.islower, str.isupper)) if has(c)), c)
                       for c in self.token)


def set_shape(exchange: HttpExchange) -> SetPassword | None:
    """The captured request that sets a new password with a token, else None. One that also asks for
    the current password is the account page's, and one with a password in its address is not replayed."""
    if (exchange.method or "").upper() not in WRITING or query_carries_password(exchange.url):
        return None
    fields, kind = _parse_body(exchange)
    new = [k for k in fields if _NEW_PASSWORD.match(str(k))]
    if not new or any(_CURRENT_KEY.match(str(k)) for k in fields):
        return None
    keys = tuple(new + [k for k in fields if k not in new and _REPEAT_KEY.search(str(k)) and re.search(r"pass|pwd", str(k), re.I)])
    parts = urlsplit(exchange.url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    token_in, token_key, token = "", "", ""
    for where, values in (("body", fields), ("query", query)):
        key = next((k for k in values if k not in keys and is_token_name(str(k)) and str(values[k] or "")), None)
        if key is not None:
            token_in, token_key, token = where, key, str(values[key])
            break
    if not token_in:
        last = unquote(parts.path.rstrip("/").rsplit("/", 1)[-1])
        if not _OPAQUE.match(last):
            return None
        token_in, token = "path", last
    for where, values in (("body", fields), ("query", query)):
        key = next((k for k in values if str(k).lower() in _ACCOUNT_KEYS and k != token_key and k not in keys
                    and isinstance(values[k], (str, int)) and not isinstance(values[k], bool) and str(values[k])), None)
        if key is not None:
            return SetPassword(exchange, kind, keys, token_in, token_key, token, where, key, str(values[key]))
    return SetPassword(exchange, kind, keys, token_in, token_key, token)


# -- the token in a mail ---------------------------------------------------------------------

def token_of(url: str, shape: SetPassword | None = None, *, nested: bool = True) -> str:
    """The reset token an address carries, or "": in its query, behind its `#`, or as the last part
    of its path."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    inner = parts.fragment.partition("?")
    pairs = parse_qsl(parts.query) + parse_qsl(inner[2] or (inner[0] if "=" in inner[0] else ""))
    named = [v for k, v in pairs if shape is not None and k == shape.token_key] or [v for k, v in pairs if is_token_name(k)]
    if named:
        return named[0]
    # An address inside the address, as a click-tracking host carries it.
    for _, value in pairs:
        if nested and re.match(r"https?://", value, re.I) and (inside := token_of(value, shape, nested=False)):
            return inside
    for path in (parts.path, inner[0]):
        last = unquote(path.rstrip("/").rsplit("/", 1)[-1])
        if _OPAQUE.match(last) and "=" not in last:
            return last
    return ""


def code_of(text: str, shape: SetPassword | None) -> str:
    """A short numeric code in the text of a mail, where the application takes one."""
    if shape is None or not re.fullmatch(r"\d{4,10}", shape.token):
        return ""
    found = re.findall(rf"(?<![\w.\-/#=]){'[0-9]' * len(shape.token)}(?![\w\-/])", text)
    return found[0] if len(set(found)) == 1 else ""


_LIFETIME = re.compile(r"(?:expire|valid|within|next|good for|use it in)\D{0,60}?(\d{1,4})\s*(second|minute|min|hour|hr|day)", re.I)
_SECONDS = {"second": 1, "minute": 60, "min": 60, "hour": 3600, "hr": 3600, "day": 86400}


def lifetime(text: str, token: str) -> float | None:
    """How long the token is said to work, in seconds: by a JWT's own claims, else by the mail's text."""
    from harness.token_text import jwt_claims
    claims: Any = jwt_claims(token) or {}
    start, end = claims.get("iat"), claims.get("exp")
    if isinstance(start, (int, float)) and isinstance(end, (int, float)) and end > start:
        return float(end - start)
    said = _LIFETIME.search(re.sub(r"\s+", " ", text))
    return float(int(said.group(1)) * _SECONDS[said.group(2).lower()]) if said else None


__all__ = ["Ask", "RESET_PATH", "SetPassword", "ask_shape", "code_of", "is_token_name", "lifetime", "set_shape", "token_of"]
