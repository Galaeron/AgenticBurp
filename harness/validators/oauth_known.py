"""What a run knows about an OAuth or OpenID Connect flow before it sends anything: the clients its
captures show, how each one redeems a code, and the addresses of the authorization server.

A flow is known from a captured authorization request, or from a captured token request together
with the server's own discovery document. Nothing is guessed: a client's secret is the one its own
captured token request carries, and an address outside the scope is named and never used.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from harness import destructive_urls
from harness.models import HttpExchange
from harness.path_keys import is_self_read
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from .probe_inputs import json_object

DOCUMENTS = ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")
# Of a captured token request: what is made anew for each code, or belongs to the client.
_MADE_ANEW = frozenset({"grant_type", "code", "redirect_uri", "code_verifier", "client_id", "client_secret", "scope"})
_UNLINK = re.compile(r"(?:^|[/_-])(?:unlink|disconnect|unbind|detach)|(?:link|identit|connection|provider)[^/]*/[^?]*"
                     r"(?:remove|delete)", re.I)
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})
_SIGN_UP = re.compile(r"""(?:href|action)=["'][^"']*(?:sign-?up|register)|screen_hint=signup|prompt=create""", re.I)


def query_of(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))


def bare(url: str) -> str:
    """The address without its query and fragment."""
    return urlunsplit(urlsplit(url)._replace(query="", fragment=""))


def fields_of(exchange: HttpExchange) -> tuple[dict[str, str], str]:
    """(fields, "json" or "form") of a request body."""
    doc = json_object(exchange.request_body)
    if doc is not None:
        return {str(k): str(v) for k, v in doc.items() if isinstance(v, (str, int))}, "json"
    return dict(parse_qsl(exchange.request_body or "", keep_blank_values=True)), "form"


def is_authorization_request(url: str) -> bool:
    asked = query_of(url)
    return bool(asked.get("client_id") and asked.get("response_type"))


def is_token_request(exchange: HttpExchange) -> bool:
    return ((exchange.method or "GET").upper() == "POST"
            and fields_of(exchange)[0].get("grant_type") == "authorization_code")


def is_document(url: str) -> bool:
    return any(d in urlsplit(url).path for d in DOCUMENTS)


def oauth_shape(exchange: HttpExchange) -> str:
    """What this capture tells of a flow, or ""."""
    if is_authorization_request(exchange.url):
        return "an authorization request"
    if is_token_request(exchange):
        return "a token request"
    return "a discovery document" if is_document(exchange.url) else ""


@dataclass
class KnownClient:
    """One client of one authorization server, as the captures show it."""
    id: str
    authorize_url: str = ""
    asked: dict[str, str] = field(default_factory=dict)     # its own authorization request
    redirects: list[str] = field(default_factory=list)      # the addresses it was seen to use
    token_url: str = ""
    encoding: str = "form"
    secret: str = ""
    secret_in: str = ""                                     # "body", "basic", or "" for none seen
    extra: dict[str, str] = field(default_factory=dict)
    redeems: bool = False                                   # its token request was captured
    verifies: bool = False                                  # ... and carried a code_verifier
    revoke_url: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def redirect(self) -> str:
        return self.asked.get("redirect_uri") or (self.redirects[0] if self.redirects else "")

    @property
    def server(self) -> str:
        return ScopePolicy.origin_of(self.authorize_url or self.token_url)

    @property
    def bound(self) -> bool:
        """Whether the client sends anything that could tie the callback to who began the flow."""
        return self.verifies or any(self.asked.get(k) for k in ("state", "nonce", "code_challenge"))

    def headers(self) -> dict[str, str]:
        if self.secret_in != "basic":
            return {}
        pair = f"{urlencode({'': self.id})[1:]}:{urlencode({'': self.secret})[1:]}"
        return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}

    def body(self, **fields: str) -> tuple[str, str]:
        """(body, content type) of a request to the token or revocation address."""
        sent = {k: v for k, v in fields.items() if v}
        if self.secret_in != "basic":
            sent["client_id"] = self.id
        if self.secret_in == "body":
            sent["client_secret"] = self.secret
        if self.encoding == "json":
            return json.dumps(sent), "application/json"
        return urlencode(sent), "application/x-www-form-urlencoded"

    def registered(self, address: str) -> bool:
        """Whether an address is one this client was seen to use. A client on the loopback
        interface may listen on any port (RFC 8252, 7.3)."""
        def key(url: str) -> tuple:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            port = None if host in _LOOPBACK else parts.port or {"http": 80, "https": 443}.get(parts.scheme)
            return parts.scheme.lower(), "@" in parts.netloc, host, port, parts.path or "/"
        try:
            return key(address) in {key(r) for r in [*self.redirects, self.redirect] if r}
        except ValueError:
            return False


def _basic(headers: dict[str, str]) -> tuple[str, str]:
    value = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
    if value[:6].lower() != "basic ":
        return "", ""
    try:
        name, _, secret = base64.b64decode(value[6:]).decode().partition(":")
    except (binascii.Error, ValueError):
        return "", ""
    return unquote(name), unquote(secret)


class Known:
    """The clients, documents and reads of the exchanges a run holds."""

    def __init__(self, exchanges: Iterable[HttpExchange]):
        self.exchanges = list(exchanges)
        self.clients: list[KnownClient] = []
        self.documents: dict[str, dict[str, Any]] = {}      # origin -> discovery document
        for exchange in self.exchanges:
            if is_authorization_request(exchange.url):
                self._authorization(exchange)
        for exchange in self.exchanges:
            if is_token_request(exchange):
                self._token(exchange)
            if is_document(exchange.url):
                self.learn_document(exchange.url, exchange.response_status, exchange.response_body)

    def _client(self, name: str, origin: str) -> KnownClient:
        for client in self.clients:
            if client.id == name and (client.server == origin or not client.server):
                return client
        self.clients.append(KnownClient(name))
        return self.clients[-1]

    def _authorization(self, exchange: HttpExchange) -> None:
        asked = query_of(exchange.url)
        client = self._client(asked["client_id"], ScopePolicy.origin_of(exchange.url))
        if not client.asked:
            client.authorize_url, client.asked = bare(exchange.url), asked
        if asked.get("redirect_uri") and asked["redirect_uri"] not in client.redirects:
            client.redirects.append(asked["redirect_uri"])

    def _token(self, exchange: HttpExchange) -> None:
        fields, encoding = fields_of(exchange)
        name, secret = _basic(exchange.request_headers or {})
        name = name or fields.get("client_id", "")
        if not name:
            return
        # The token address may be on another host than the authorization request.
        client = next((c for c in self.clients if c.id == name), None) or self._client(name, "")
        if client.redeems:
            return
        client.redeems, client.token_url, client.encoding = True, bare(exchange.url), encoding
        client.verifies = bool(fields.get("code_verifier"))
        client.secret = secret or fields.get("client_secret", "")
        client.secret_in = "basic" if secret else "body" if client.secret else ""
        client.extra = {k: v for k, v in fields.items() if k not in _MADE_ANEW and not k.startswith("client_assertion")}
        if "client_assertion" in fields:
            client.notes.append("the client signs its token requests; the run has no key for that")
        if fields.get("redirect_uri") and fields["redirect_uri"] not in client.redirects:
            client.redirects.append(fields["redirect_uri"])

    def learn_document(self, url: str, status: int | None, body: str | None) -> dict[str, Any]:
        doc = json_object(body) if status == 200 else None
        if doc is None or not isinstance(doc.get("authorization_endpoint"), str):
            return {}
        return self.documents.setdefault(ScopePolicy.origin_of(url), doc)

    def complete(self, client: KnownClient, scope: ScopePolicy) -> None:
        """Fill in from the discovery document what the captures do not show. An address outside
        the scope is named in the client's notes and left out."""
        doc = self.document(client)
        for attribute, name in (("authorize_url", "authorization_endpoint"), ("token_url", "token_endpoint"),
                                ("revoke_url", "revocation_endpoint")):
            url = getattr(client, attribute) or (doc.get(name) if isinstance(doc.get(name), str) else "")
            if url and not scope.in_scope(url):
                client.notes.append(f"{name} is on {urlsplit(url).hostname}, which is not in the allowed hosts; "
                                    "nothing was sent there")
                url = ""
            setattr(client, attribute, url)
        if not client.asked and client.authorize_url and client.redirects:
            client.asked = {"response_type": "code", "client_id": client.id, "redirect_uri": client.redirects[0]}

    def document(self, client: KnownClient) -> dict[str, Any]:
        for url in (client.authorize_url, client.token_url):
            if url and (doc := self.documents.get(ScopePolicy.origin_of(url))):
                return doc
        return {}

    # -- requests of the application itself --------------------------------------------------

    def reads(self, scope: ScopePolicy, statuses: tuple[int, ...] = (200,)) -> list[HttpExchange]:
        """Captured GETs that carried a credential, those of the caller's own account first."""
        found: dict[str, HttpExchange] = {}
        for c in self.exchanges:
            if ((c.method or "GET").upper() == "GET" and c.response_status in statuses and scope.in_scope(c.url)
                    and not oauth_shape(c) and not destructive_urls.state_change(c.url)
                    and any(is_identity_credential_header(k) for k in c.request_headers or {})):
                found.setdefault(c.url, c)
        return sorted(found.values(), key=lambda c: not is_self_read(c.url))

    def unlink(self, origin: str) -> HttpExchange | None:
        """The captured request that takes a linked login off an account again."""
        return next((c for c in self.exchanges if (c.method or "GET").upper() in ("POST", "DELETE")
                     and ScopePolicy.origin_of(c.url) == origin and _UNLINK.search(urlsplit(c.url).path)), None)

    def observed(self, client: KnownClient) -> list[str]:
        """What the server's document and pages say about themselves. Facts to look at, no finding."""
        doc, out = self.document(client), []
        grants = doc.get("grant_types_supported")
        types = doc.get("response_types_supported")
        if isinstance(grants, list) and "password" in grants:
            out.append("the discovery document offers the password grant (RFC 9700 says it must not be used)")
        if (isinstance(grants, list) and "implicit" in grants) or (
                isinstance(types, list) and any("token" in str(t).split() for t in types)):
            out.append("the discovery document offers the implicit grant: tokens travel in the address")
        if isinstance(doc.get("registration_endpoint"), str):
            out.append("the discovery document names an address where clients register themselves")
        if any(ScopePolicy.origin_of(c.url) == client.server and _SIGN_UP.search(c.response_body or "")
               for c in self.exchanges):
            out.append("the server's own page offers a sign-up")
        return out


__all__ = ["DOCUMENTS", "KnownClient", "Known", "bare", "fields_of", "is_authorization_request", "is_document",
           "is_token_request", "oauth_shape", "query_of"]
