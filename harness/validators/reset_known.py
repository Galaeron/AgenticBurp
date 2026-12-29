"""What the captures say about a password-reset flow: the request that asks for the mail, the request that
sets the password with the mail's token, and the account page's own password change.

Only shapes are read here, nothing is sent. The captured token, address and password are never used: every
request is built anew for an account the run owns.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from harness.models import HttpExchange
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from .probe_inputs import json_object

_RESET_PATH = re.compile(r"reset|forgot|forgotten|recover|lost[-_]?pass", re.I)
_USER_KEY = re.compile(r"^(?:e[-_]?mail(?:[-_]?address)?|user(?:[-_]?name)?|login|account|identifier)$", re.I)
_ID_KEY = re.compile(r"^(?:user[-_]?id|account[-_]?id|uid|id)$", re.I)
_PASS_KEY = re.compile(r"pass|pwd", re.I)
_CURRENT_KEY = re.compile(r"current|old|existing|previous", re.I)
TOKEN_KEY = re.compile(r"^(?:.*[-_])?(?:token|code|key|otp|ticket|nonce|t|hash)$|token$", re.I)
_CSRF_KEY = re.compile(r"csrf|xsrf|authenticity|captcha", re.I)
CAPTCHA_KEY = re.compile(r"captcha|turnstile", re.I)
LEAST_TOKEN = 6         # a shorter one could not be kept out of texts (private_sends)


def fields_of(exchange: HttpExchange) -> tuple[dict, str]:
    """(fields, "json" or "form") of a request body."""
    doc = json_object(exchange.request_body)
    if doc is not None:
        return dict(doc), "json"
    return dict(parse_qsl(exchange.request_body or "", keep_blank_values=True)), "form"


def _key(fields: Iterable[str], pattern: re.Pattern[str]) -> str:
    return next((k for k in fields if pattern.search(k)), "")


def _headers(exchange: HttpExchange) -> dict[str, str]:
    return {k: v for k, v in (exchange.request_headers or {}).items()
            if not is_identity_credential_header(k) and k.lower() not in ("host", "content-length", "transfer-encoding")}


@dataclass
class Ask:
    """The request that makes the application send the mail."""
    method: str
    url: str
    headers: dict[str, str]
    fields: dict = field(repr=False)
    kind: str = "form"
    user_key: str = ""
    captcha: bool = False

    @property
    def by_address(self) -> bool:
        return "@" in str(self.fields.get(self.user_key) or "") or "mail" in self.user_key.lower()

    def body(self, who: str) -> str:
        return _write({**self.fields, self.user_key: who}, self.kind)


@dataclass
class Place:
    """Where a request or a link carries the token: a field of the body, a query parameter, or a path segment."""
    where: str                      # body | query | path
    name: str                       # the field or parameter; for a path, the segment's number


@dataclass
class Set:
    """The request that sets the new password."""
    method: str
    url: str
    headers: dict[str, str]
    fields: dict = field(repr=False)
    kind: str = "form"
    pass_keys: tuple[str, ...] = ()
    token: Place = field(default_factory=lambda: Place("body", "token"))
    user_key: str = ""              # the field that names the account, when there is one
    captcha: bool = False

    @property
    def captured_token(self) -> str:
        """The token of the capture, for its shape only (made_up); a random one where it was left out."""
        import secrets
        parts = urlsplit(self.url)
        found = (self.fields.get(self.token.name) if self.token.where == "body" else
                 dict(parse_qsl(parts.query)).get(self.token.name) if self.token.where == "query" else
                 parts.path.split("/")[int(self.token.name)])
        return str(found) if len(str(found or "")) >= LEAST_TOKEN else secrets.token_hex(16)

    def request(self, token: str | None, password: str, who: str = "") -> tuple[str, str]:
        """(address, body) with this token (None: the field is left out, not in a path), password and account."""
        fields = {**self.fields, **{k: password for k in self.pass_keys}}
        if who and self.user_key:
            fields[self.user_key] = who
        parts = urlsplit(self.url)
        if self.token.where == "body":
            fields.pop(self.token.name, None)
            if token is not None:
                fields[self.token.name] = token
        elif self.token.where == "query":
            pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != self.token.name]
            parts = parts._replace(query=urlencode(pairs + ([(self.token.name, token)] if token is not None else [])))
        else:
            segments = parts.path.split("/")
            segments[int(self.token.name)] = quote(token or "", safe="")
            parts = parts._replace(path="/".join(segments))
        return urlunsplit(parts), _write(fields, self.kind)


def _write(fields: dict, kind: str) -> str:
    return json.dumps(fields) if kind == "json" else urlencode(fields)


def ask_shape(exchange: HttpExchange) -> Ask | None:
    """A write to a reset address that names an account and carries no password."""
    method = (exchange.method or "GET").upper()
    if method not in ("POST", "PUT") or not _RESET_PATH.search(urlsplit(exchange.url).path):
        return None
    fields, kind = fields_of(exchange)
    user = _key(fields, _USER_KEY)
    if not user or not isinstance(fields[user], str) or _key(fields, _PASS_KEY):
        return None
    return Ask(method, exchange.url, _headers(exchange), fields, kind, user, bool(_key(fields, CAPTCHA_KEY)))


def set_shape(exchange: HttpExchange) -> Set | None:
    """A write with a new password and a token, and with no current password."""
    method = (exchange.method or "GET").upper()
    if method not in ("POST", "PUT", "PATCH"):
        return None
    fields, kind = fields_of(exchange)
    passes = tuple(k for k in fields if _PASS_KEY.search(k) and isinstance(fields[k], str))
    parts = urlsplit(exchange.url)
    if not re.search(r"pass|pwd", parts.path, re.I) and not _RESET_PATH.search(parts.path):
        return None
    if not passes or any(_CURRENT_KEY.search(k) for k in passes):
        return None
    place = None
    named = next((k for k in fields if TOKEN_KEY.search(k) and not _CSRF_KEY.search(k) and k not in passes), "")
    asked = next((k for k, _ in parse_qsl(parts.query, keep_blank_values=True)
                  if TOKEN_KEY.search(k) and not _CSRF_KEY.search(k)), "")
    if named:
        place = Place("body", named)
    elif asked:
        place = Place("query", asked)
    elif _RESET_PATH.search(parts.path):
        segments = parts.path.split("/")
        number = next((i for i in range(len(segments) - 1, 0, -1) if _token_like(segments[i])), 0)
        place = Place("path", str(number)) if number else None
    if place is None:
        return None
    user = _key([k for k in fields if k != place.name], _USER_KEY) or _key([k for k in fields if k != place.name], _ID_KEY)
    return Set(method, exchange.url, _headers(exchange), fields, kind, passes, place, user, bool(_key(fields, CAPTCHA_KEY)))


def _token_like(segment: str) -> bool:
    return bool(len(segment) >= 16 and re.search(r"\d", segment) and re.fullmatch(r"[\w.~%=-]+", segment))


def reset_shape(exchange: HttpExchange) -> str:
    """"ask", "set" or "": which step of a reset flow a capture is."""
    return "ask" if ask_shape(exchange) else "set" if set_shape(exchange) else ""


# -- the token in a mail -----------------------------------------------------------------------------------

@dataclass
class Link:
    """One link of a mail that carries a token."""
    url: str = field(repr=False)
    host: str = ""
    place: Place = field(default_factory=lambda: Place("query", "token"))
    token: str = field(default="", repr=False)


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def token_link(url: str) -> Link | None:
    """The token in this address: a parameter by its name, in the query or behind the '#', else a long path segment."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    for text in (parts.query, parts.fragment.partition("?")[2] or parts.fragment):
        for name, value in parse_qsl(text):
            if TOKEN_KEY.search(name) and len(value) >= LEAST_TOKEN:
                return Link(url, host_of(url), Place("query", name), value)
    segments = parts.path.split("/")
    for i in range(len(segments) - 1, 0, -1):
        if _token_like(segments[i]):
            return Link(url, host_of(url), Place("path", str(i)), unquote(segments[i]))
    return None


def token_links(links: Iterable[str]) -> list[Link]:
    """The links of a mail that carry a token; those with a word of the reset flow in their address first."""
    found = [got for got in map(token_link, links) if got is not None]
    return sorted(found, key=lambda got: not _RESET_PATH.search(got.url))


def code_in(text: str) -> str:
    """A code the mail spells out instead of a link: the only run of 6 to 10 digits in it, or ""."""
    found = set(re.findall(r"(?<![\w.:/=-])\d{6,10}(?![\w/=-])", text))
    return found.pop() if len(found) == 1 else ""


def made_up(token: str) -> str:
    """A token of the same shape that nobody issued: each character replaced by another one of its kind.
    The parts of a JWT keep their header, so that it is refused for its signature and not for its form."""
    import secrets
    import string

    def other(char: str) -> str:
        for kind in ((string.digits, "abcdef") if re.fullmatch(r"[0-9a-f-]+", token) else
                     (string.digits, string.ascii_lowercase, string.ascii_uppercase)):
            if char in kind:
                return secrets.choice(kind.replace(char, ""))
        return char
    kept, dot, rest = token.rpartition(".") if token.count(".") == 2 else ("", "", token)
    return kept + dot + "".join(map(other, rest))


_UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}
_EXPIRY = re.compile(r"(?:expir\w*|valid|works?|good)\b[^.\n]{0,40}?\b(\d{1,3}|an?|one)\s*(second|minute|hour|day)s?\b", re.I)


def stated_expiry(text: str, token: str) -> int | None:
    """The seconds after which the mail, or a JWT's own claims, say the token ends; None when neither does."""
    from harness.token_text import jwt_claims
    claims = jwt_claims(token) or {}
    end, begun = claims.get("exp"), claims.get("iat")
    if isinstance(end, (int, float)) and isinstance(begun, (int, float)) and end > begun:
        return int(end - begun)
    found = _EXPIRY.search(text)
    return (int(found[1]) if found[1].isdigit() else 1) * _UNITS[found[2].lower()] if found else None


# -- what one application offers ----------------------------------------------------------------------------

@dataclass
class Known:
    """The steps the captures show at one origin."""
    ask: Ask | None = None
    set: Set | None = None
    change: tuple | None = None         # (exchange, password_change_validator.change_shape of it)

    @classmethod
    def of(cls, origin: str, captures: Iterable[HttpExchange], first: HttpExchange) -> "Known":
        from .password_change_validator import change_shape, query_carries_password
        out = cls()
        for exchange in [first, *captures]:
            if ScopePolicy.origin_of(exchange.url) != origin or (exchange.method or "GET").upper() in ("GET", "HEAD", "OPTIONS"):
                continue
            out.ask = out.ask or ask_shape(exchange)
            if out.set is None and not query_carries_password(exchange.url):
                out.set = set_shape(exchange)
            if out.change is None and not query_carries_password(exchange.url):
                shape = change_shape(exchange)
                out.change = (exchange, shape) if shape is not None and shape[0] == "body" else None
        return out


__all__ = ["Ask", "Known", "LEAST_TOKEN", "Link", "Place", "Set", "ask_shape", "code_in", "host_of", "made_up", "reset_shape",
           "set_shape", "stated_expiry", "token_link", "token_links"]
