"""Sends whose secrets the harness's name-based redaction does not know.

An authorization code travels in a `Location` header and in a query, a code verifier in a form,
under names that mean something harmless elsewhere (`code`, `state`). A check that handles such
values sends inside `hiding(keeper)`: every text the transport, the gate, the ledger and the HTTP
client's log write down about those sends then goes through the keeper first. In an address and in
a form only the parameters in SHOWN keep their value, so a value nobody has seen yet is withheld
as well; the values the check named with `keep` are cut out of any other text.

The keeper holds the values in memory for as long as the check needs them, and `forget` drops
them. Outside a `hiding` block every function here returns its argument unchanged.
"""
from __future__ import annotations

import contextlib
import contextvars
import json
import re
from collections.abc import Iterator
from urllib.parse import quote, quote_plus, unquote_plus, urlsplit, urlunsplit

from harness import one_time_values

HIDDEN = "[withheld]"
# Parameters of an OAuth message that say what was asked, not who may have it.
SHOWN = frozenset({
    "response_type", "response_mode", "client_id", "redirect_uri", "scope", "grant_type", "prompt",
    "code_challenge_method", "token_type_hint", "error"})
_URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s\"'<>\\]+", re.I)
# An address without its host, and a cookie, as a client's debug log prints them.
_PATH_QUERY = re.compile(r"(?<![\w/:.\]])(/[^\s\"'<>\\?]*)\?([^\s\"'<>\\]+)")
_COOKIE = re.compile(r"((?:set-)?cookie[\"']?\s*[,:]\s*(?:b?[\"'])?)([^\"'\r\n]+)", re.I)
_ADDRESS_HEADERS = frozenset({"location", "referer", "content-location", "refresh", "link"})
# A parameter inside a path: "/login;jsessionid=...".
_PATH_PARAMETER = re.compile(r"(;[^;=/]+)=([^;/]+)")
_SHORTEST = 6       # a shorter value would be cut out of ordinary words


class Keeper:
    """The secret values of one check, and how a text is shown without them."""

    def __init__(self) -> None:
        self._values: set[str] = set()

    def keep(self, *values: object) -> None:
        for value in values:
            text = str(value or "")
            if len(text) >= _SHORTEST:
                self._values |= {text, quote(text, safe=""), quote_plus(text)}

    def forget(self) -> None:
        self._values.clear()

    def _cut(self, text: str) -> str:
        for value in sorted(self._values, key=len, reverse=True):
            text = text.replace(value, HIDDEN)
        return text

    def _pairs(self, text: str) -> str:
        out = []
        for pair in text.split("&"):
            name, sep, value = pair.partition("=")
            shown = not sep or not value or unquote_plus(name).lower() in SHOWN
            if not sep and len(name) >= _SHORTEST:      # "?<ticket>": a value without a name
                out.append(HIDDEN)
            else:
                out.append(self._cut(pair) if shown else f"{name}={HIDDEN}")
        return "&".join(out)

    def url(self, url: str) -> str:
        try:
            parts = urlsplit(url)
        except ValueError:
            return HIDDEN
        netloc = parts.netloc
        if "@" in netloc:
            netloc = HIDDEN + "@" + netloc.rsplit("@", 1)[1]
        return urlunsplit((parts.scheme, netloc, self._cut(
            one_time_values.without_path_ticket(_PATH_PARAMETER.sub(rf"\1={HIDDEN}", parts.path), HIDDEN)),
                           self._pairs(parts.query), self._pairs(parts.fragment)))

    def text(self, text: str) -> str:
        text = _URL.sub(lambda m: self.url(m.group()), text)
        text = _PATH_QUERY.sub(lambda m: f"{m[1]}?{self._pairs(m[2])}", text)
        return self._cut(_COOKIE.sub(lambda m: m[1] + HIDDEN, text))

    def headers(self, headers: dict) -> dict:
        return {k: self.url(str(v)) if str(k).lower() in _ADDRESS_HEADERS else self.text(str(v))
                for k, v in headers.items()}

    def body(self, body: str) -> str:
        """A form keeps its names, a JSON object too; anything else is withheld whole."""
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError):
            doc = None
        if isinstance(doc, dict):
            return json.dumps({k: self._cut(v) if isinstance(v, str) and k.lower() in SHOWN else HIDDEN
                               for k, v in doc.items()})
        return self._pairs(body) if re.fullmatch(r"[^\s=&]+=[^\s&]*(?:&[^\s=&]+=[^\s&]*)*", body) else HIDDEN


class AddressKeeper(Keeper):
    """For a check that needs no secret itself: pages stay readable, only the addresses in them and in
    the headers lose their values."""

    def body(self, body: str) -> str:
        return self.text(body)


_active: contextvars.ContextVar[Keeper | None] = contextvars.ContextVar("private_sends", default=None)


@contextlib.contextmanager
def hiding(keeper: Keeper) -> Iterator[Keeper]:
    """What is written down about the sends inside this block goes through `keeper`."""
    token = _active.set(keeper)
    try:
        yield keeper
    finally:
        _active.reset(token)


def shown_url(url: str) -> str:
    keeper = _active.get()
    return url if keeper is None or not url else keeper.url(url)


def shown_text(text: str) -> str:
    keeper = _active.get()
    return text if keeper is None or not text else keeper.text(text)


def shown_headers(headers: dict | None) -> dict | None:
    keeper = _active.get()
    return headers if keeper is None or not headers else keeper.headers(headers)


def shown_body(body: str | None) -> str | None:
    keeper = _active.get()
    return body if keeper is None or not body else keeper.body(body)


def without_values(body: str | None) -> str | None:
    """An answer's body with the values the check named cut out; the rest of it stays."""
    keeper = _active.get()
    return body if keeper is None or not body else keeper._cut(body)


__all__ = ["HIDDEN", "SHOWN", "AddressKeeper", "Keeper", "hiding", "shown_body", "shown_headers", "shown_text", "shown_url",
           "without_values"]
