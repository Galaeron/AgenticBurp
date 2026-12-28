"""Whose session a login handed out, for a check that got one without the password.

An application may give a guest's session to anyone, with the same status and the same answer as a
real login. So before such a login counts, the session itself is asked: a JWT names its account in
`sub`; any other token or cookie is sent with a read the run already knows, which has to answer as the
right login's session does, and not as a visitor, nor as another account. Only a read whose answer
belongs to the account can tell that: it names the account, is a self-scoped address (`/me`), or
answers another identity of the run differently.

Reads only (GET). The token lives in a session of the run for one request and is in no text here.
"""
from __future__ import annotations

import json
import re
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

from harness import destructive_urls, read_bodies
from harness.access_shown import mask_volatile, refusal
from harness.path_keys import is_self_read
from harness.run_context_requests import TypedRequest
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from harness.token_text import cookie_pairs, jwt_claims
from .owned_login import OwnedLogin
from .probe_inputs import captured
from .probe_leg import Sender

MAX_READS = 2
MISSING = ("no read of the run shows whose session this is: name a page of the account in transport.session_probe.path, "
           "or give the run a captured GET of this identity that names the account")


@dataclass
class _Read:
    url: str
    headers: dict
    right: str = ""         # what the right login's session is shown, without what changes by itself


def subject(credential: dict) -> str:
    """The account a JWT among these headers names, or ""."""
    values = [str(v) for v in credential.values()]
    for value in values + [v for text in values for _, v in cookie_pairs(text)]:
        claims = jwt_claims(value.split(" ", 1)[1] if " " in value and "=" not in value.split(" ", 1)[0] else value)
        if claims and claims.get("sub") not in (None, ""):
            return str(claims["sub"])
    return ""


def _view(body: str) -> str:
    def stable(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: stable(v) for k, v in value.items() if not read_bodies._VOLATILE_KEY.match(read_bodies._norm(k))
                    and not read_bodies._TIMESTAMP_KEY.search(str(k))}
        return [stable(v) for v in value] if isinstance(value, list) else value
    try:
        return mask_volatile(json.dumps(stable(json.loads(body or "")), sort_keys=True))
    except (ValueError, RecursionError):
        return mask_volatile(body)


class SessionOwner:
    """Asks for one owned login. `learn` goes right after the right login, `same` after another one."""

    def __init__(self, sender: Sender, login: OwnedLogin):
        self.sender, self.login, self.run = sender, login, sender.run
        self.subject = ""
        self.read: _Read | None = None

    async def learn(self, credential: dict) -> None:
        self.subject = subject(credential)
        if self.subject:
            return
        for read in list(self._reads())[:MAX_READS]:
            if await self._tells(read, credential):
                self.read = read
                return

    async def same(self, credential: dict) -> bool | None:
        """Whether this credential is the account's; None when nothing the run knows can tell."""
        if self.subject:
            named = subject(credential)
            return named == self.subject if named else None
        if self.read is None:
            return None
        out = await self._ask(self.read, credential)
        return not refusal(out.status, out.body or "") and _view(out.body or "") == self.read.right

    def _reads(self) -> Iterator[_Read]:
        """The declared probe page, then this identity's own captured GETs, those of `/me` first."""
        session: Any = self.login.session
        origin = ScopePolicy.origin_of(self.login.url)
        declared = self.run.transport_settings().session_probe
        probe = session._probe.url if session._probe is not None and session._probe.method == "GET" else (
            urljoin(self.login.url, declared.path) if declared is not None and declared.path
            and (declared.method or "GET").upper() == "GET" else "")
        seen = set()
        if probe and ScopePolicy.origin_of(probe) == origin:
            seen.add(probe)
            yield _Read(probe, {})
        own = [c for c in captured(self.run) if (c.method or "GET").upper() == "GET" and c.response_status == 200
               and ScopePolicy.origin_of(c.url) == origin and not destructive_urls.state_change(c.url)
               and self.run.sessions.identity_principal(c.request_headers) == session.principal_id]
        for c in sorted(own, key=lambda c: (not is_self_read(c.url), not self._names(c.response_body or ""))):
            if c.url not in seen:
                seen.add(c.url)
                yield _Read(c.url, {k: v for k, v in (c.request_headers or {}).items()
                                    if not is_identity_credential_header(k) and k.lower() not in ("host", "content-length")})

    def _names(self, body: str) -> bool:
        """Whether an answer names the account, by its login name or the run's name for it."""
        session: Any = self.login.session
        names = {str(self.login.fields.get(self.login.user_key) or ""), session.name or "", session.principal_id or ""}
        return any(re.search(rf"(?<!\w){re.escape(n)}(?!\w)", body, re.I) for n in names if len(n) >= 3)

    async def _tells(self, read: _Read, credential: dict) -> bool:
        """Whether this read tells the account's session from a visitor's and from another account's."""
        first, again, visitor = [await self._ask(read, c) for c in (credential, credential, {})]
        read.right = _view(first.body or "")
        if refusal(first.status, first.body or "") or _view(again.body or "") != read.right:
            return False
        if not refusal(visitor.status, visitor.body or "") and _view(visitor.body or "") == read.right:
            return False
        if self._names(first.body or "") or is_self_read(read.url):
            return True
        other = next((s for s in self.run.sessions.identities() if s.headers
                      and s.principal_id not in ("anonymous", self.login.session.principal_id)), None)  # type: ignore[attr-defined]
        if other is None:
            return False
        theirs = await self._ask(read, {k: v for k, v in other.headers.items() if is_identity_credential_header(k)})
        return not refusal(theirs.status, theirs.body or "") and _view(theirs.body or "") != read.right

    async def _ask(self, read: _Read, credential: dict) -> Any:
        ref = None
        if credential:
            ref = f"{self.sender.leg}-{secrets.token_hex(4)}"
            self.run.sessions.register(ref, ref, headers=credential, allowed_origins=[read.url], ephemeral=True)
        try:
            return await self.sender.request(TypedRequest("GET", read.url, headers=dict(read.headers)), ref, counted=False)
        finally:
            if ref:
                await self.run.sessions.unregister(ref)


__all__ = ["MISSING", "SessionOwner", "subject"]
