"""Finishes a client's flow the right way and in ways the right client never would.

`Examination` tries each way once, within the client's few codes; `Proof` repeats the one the server
let through beside its controls, each flow with a code of its own; `LinkProof` does so with two
accounts and takes every link off again. oauth_flow_validator.py says what each class means.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from base64 import urlsafe_b64encode
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from harness import private_sends
from harness.access_shown import refusal
from harness.models import HttpExchange
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from .oauth_known import KnownClient, Known, bare
from .oauth_walk import OURS, Account, Landing, Walk, Wire
from .probe_leg import Stopped
from .random_order import follows, shuffled
from .session_owner import _view

REDIRECT, PKCE, REPLAY = "oauth_redirect_address", "oauth_pkce_bypass", "oauth_code_replay"
BINDING, LINK, SCOPE = "oauth_code_binding", "oauth_account_link", "oauth_scope_upgrade"
MAX_READS = 3

ACCEPTED, REFUSED, LEAD, OPEN = "accepted", "refused", "lead", "not tested"


@dataclass
class Settings:
    max_clients: int = 2
    max_flows: int = 4
    max_steps: int = 12
    max_requests: int = 150
    max_writes: int = 60
    proof_repeats: int = 3

    @classmethod
    def of(cls, section: Any) -> "Settings":
        """The numbers of validators.oauth; more than the shipped ones only where that is harmless."""
        out = cls()
        for name, most in (("max_clients", 2), ("max_flows", 8), ("max_steps", 20), ("max_requests", 300),
                           ("max_writes", 120),
                           ("proof_repeats", 4)):
            value = getattr(section, name, None)
            if value is not None:
                setattr(out, name, max(1, min(int(value), most)))
        out.proof_repeats = max(3, out.proof_repeats)
        return out


@dataclass
class Tried:
    """One way to finish a flow that the right client never would."""
    case: str                       # its class
    way: str                        # what was changed, in words
    verdict: str = OPEN
    reason: str = ""
    form: str = ""                  # REDIRECT: which changed address; SCOPE: the scope asked for

    def to_dict(self) -> dict:
        return {k: v for k, v in (("way", self.way), ("verdict", self.verdict), ("reason", self.reason)) if v}


@dataclass
class Token:
    access: str = field(repr=False)
    refresh: str = field(repr=False)
    until: float | None
    out: Any = field(repr=False)

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.access.encode()).hexdigest()


@dataclass
class Read:
    """A captured read that refuses a visitor and a made-up token and takes the account's own."""
    url: str
    headers: dict[str, str]


@dataclass
class Examined:
    """What one client's examination found; kept on the run for the other classes."""
    client: KnownClient
    account: Account
    tried: list[Tried] = field(default_factory=list)
    flows: int = 0
    unused_codes: int = 0
    read: Read | None = None
    target: Read | None = None      # SCOPE: a read the ordinary token is refused
    right: bool = False             # the right client got a token with the right values
    why_not: str = ""
    observed: list[str] = field(default_factory=list)
    revoked: int = 0
    left: int = 0
    until: float | None = None
    until_unknown: bool = False
    closed: set[str] = field(default_factory=set)       # classes that have their verdict
    guardrail: Any = None

    def of(self, case: str) -> list[Tried]:
        return [t for t in self.tried if t.case == case]


def challenge_of(verifier: str) -> str:
    return urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


class Undecided(Exception):
    """The server gave no answer that says yes or no."""


class Flow:
    """One client's flows as one account: codes, redemptions, tokens and their end."""

    def __init__(self, wire: Wire, known: Known, seen: Examined, keeper: private_sends.Keeper, settings: Settings):
        self.wire, self.known, self.seen, self.keeper, self.settings = wire, known, seen, keeper, settings
        self.client = seen.client
        self.walk = Walk(wire, seen.client, seen.account, keeper, settings.max_steps)
        self.tokens: list[Token] = []
        self.codes: set[str] = set()            # digests of the codes seen
        self.open_codes = 0
        self.refusal: Any = None                # the last answer that refused a code
        self.key = wire.case_ref

    # -- codes ---------------------------------------------------------------------------------

    @property
    def uses_pkce(self) -> bool:
        return bool(self.client.asked.get("code_challenge")) or self.client.verifies

    async def land(self, *, challenge: str | None = "", redirects: list[str] | None = None) -> tuple[Landing | None, str]:
        """(where a new flow ended, its verifier). `challenge`: "" as the client does, None to
        leave it out, "plain" to lower it."""
        verifier = secrets.token_urlsafe(48) if self.uses_pkce else ""
        self.keeper.keep(verifier)
        changed: dict[str, str | None] = {}
        if self.uses_pkce:
            changed = {"code_challenge": challenge_of(verifier), "code_challenge_method": "S256"}
            if challenge is None:
                changed = {"code_challenge": None, "code_challenge_method": None}
            elif challenge == "plain":
                changed = {"code_challenge": verifier, "code_challenge_method": "plain"}
        landing = await self.walk.authorize(changed, redirects)
        if landing is not None and landing.code:
            self.open_codes += 1
        return landing, verifier

    def is_new(self, landing: Landing) -> bool:
        """Whether the code or token was not handed out before: a fixed word is none."""
        digest = hashlib.sha256((landing.code or landing.token).encode()).hexdigest()
        new = digest not in self.codes
        self.codes.add(digest)
        return new and len(landing.code or landing.token) >= 8

    async def code(self, **changed: Any) -> tuple[str, str]:
        """(a new code for the client's own address, its verifier)."""
        landing, verifier = await self.land(**changed)
        if landing is None or not landing.code or not self.client.registered(landing.address):
            said = f" ({landing.error})" if landing is not None and landing.error else ""
            raise Undecided(f"the server gave no code to the client's own address{said}")
        if not self.is_new(landing):
            raise Undecided("the server gave the same code twice")
        return landing.code, verifier

    async def redeem(self, code: str, verifier: str, *, client: KnownClient | None = None, redirect: str = "",
                     scope: str = "") -> Token | str:
        """The token a code gives, or the reason it was refused."""
        asker = client or self.client
        body, kind = asker.body(**{**asker.extra, "grant_type": "authorization_code", "code": code,
                                   "redirect_uri": redirect or self.client.redirect, "code_verifier": verifier,
                                   "scope": scope})
        at = time.time()
        out = await self.wire.send_as("POST", self.client.token_url, asker.headers(),
                                      headers={"Content-Type": kind, "Accept": "application/json"}, body=body)
        doc = _object(out.body)
        said = str(doc.get("error") or "")
        said = said if re.fullmatch(r"[a-z_]{3,40}", said) else ""
        access = doc.get("access_token")
        if 200 <= out.status < 300 and isinstance(access, str) and len(access) >= 8 and not doc.get("error"):
            lasts, refresh = doc.get("expires_in"), doc.get("refresh_token")
            token = Token(access, refresh if isinstance(refresh, str) else "",
                          at + float(lasts) if isinstance(lasts, (int, float)) and not isinstance(lasts, bool) else None,
                          out)
            self.keeper.keep(token.access, token.refresh, doc.get("id_token"))
            self.tokens.append(token)
            self.open_codes = max(0, self.open_codes - 1)
            return token
        self.refusal = out
        if out.status >= 500 or not (said or 400 <= out.status < 500):
            raise Undecided(f"the token address answered HTTP {out.status} without a token or an error")
        return said or f"HTTP {out.status}"

    # -- reads -------------------------------------------------------------------------------------

    async def ask(self, read: Read, token: str) -> bool:
        """Whether the read is granted to this bearer token ("" for a visitor)."""
        out = await self.wire.send_as("GET", read.url, {"Authorization": f"Bearer {token}"} if token else {},
                                      headers=read.headers)
        if out.status >= 500:
            raise Undecided(f"a captured read answered HTTP {out.status}")
        return not refusal(out.status, out.body or "")

    async def find_read(self, token: Token, *, refused: bool = False) -> Read | None:
        """The first captured read that tells this token from a visitor and a made-up token; with
        `refused`, one that refuses this token as well."""
        for exchange in self.known.reads(self.wire.run.scope, (200, 401, 403) if refused else (200,))[:MAX_READS]:
            read = Read(exchange.url, {k: v for k, v in (exchange.request_headers or {}).items()
                                       if not is_identity_credential_header(k)
                                       and k.lower() not in ("host", "content-length")})
            if await self.ask(read, token.access) is refused:
                continue
            if not await self.ask(read, "") and not await self.ask(read, secrets.token_urlsafe(32)):
                return read
        return None

    # -- the end --------------------------------------------------------------------------------------

    async def end(self) -> None:
        """Revoke what was issued, under a write budget of its own; count what stays valid."""
        self.seen.unused_codes += self.open_codes
        self.wire.case_ref, self.wire.cap = f"{self.key}:revoke", self.wire.sent + 2 * len(self.tokens)
        works = bool(self.client.revoke_url)
        self.wire.revoking = self.client.revoke_url, {t.digest: 2 for t in self.tokens}
        for token in self.tokens:
            gone = works
            for value, hint in ((token.refresh, "refresh_token"), (token.access, "access_token")):
                if value and works:
                    body, kind = self.client.body(token=value, token_type_hint=hint)
                    try:
                        out = await self.wire.send_as("POST", self.client.revoke_url, self.client.headers(),
                                                      headers={"Content-Type": kind}, body=body,
                                                      restore="oauth_flow: revoke the token", revoked=token.digest)
                        gone = gone and out.status == 200
                    except Stopped:
                        gone = works = False
            if gone:
                self.seen.revoked += 1
                continue
            self.seen.left += 1
            self.seen.until_unknown |= token.until is None
            self.seen.until = max(filter(None, (self.seen.until, token.until)), default=None)
        self.tokens, self.open_codes = [], 0
        self.wire.revoking = None
        self.wire.case_ref = self.key


def _object(text: str | None) -> dict:
    try:
        doc = json.loads(text or "")
    except (ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


# -- which addresses and scopes are tried ------------------------------------------------------------

def changed_addresses(client: KnownClient, open_redirects: list[tuple[str, str, str]]) -> dict[str, tuple[str, list[str], str]]:
    """form -> (in words, the redirect_uri values to send, the address a flaw sends the code to)."""
    own, mark = client.redirect, "hx" + secrets.token_hex(5)
    parts, ours = urlsplit(own), f"https://{mark}{OURS}/cb"
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return {"other_host": ("another host", [ours], ours)}
    path = parts.path or "/"
    host_after = f"{parts.scheme}://{parts.hostname}.{mark}{OURS}{path}"
    behind = f"{parts.scheme}://{parts.netloc}@{mark}{OURS}{path}"
    out = {"other_host": ("another host", [ours], ours),
           "host_suffix": ("the registered host with a suffix", [host_after], host_after),
           "user_info": ("the registered host as user info before another host", [behind], behind),
           "second_last": ("a second redirect_uri after the registered one", [own, ours], ours),
           "second_first": ("a second redirect_uri before the registered one", [ours, own], ours)}
    for form, words, longer in (("path_suffix", "the registered path with a suffix", path + mark),
                                ("path_below", "a path below the registered one", path.rstrip("/") + "/" + mark)):
        address = urlunsplit(parts._replace(path=longer, query="", fragment=""))
        out[form] = (words, [address], address)
    for origin, at, name in open_redirects:
        if origin == ScopePolicy.origin_of(own):
            address = f"{origin}{at}"
            out["open_redirect"] = ("the client's own open redirect, confirmed in this run",
                                    [f"{address}?{name}={ours}"], address)
            break
    return out


def wider_scope(client: KnownClient, known: Known) -> str:
    """The captured scope and what the server's document or another client's request adds to it."""
    own = client.asked.get("scope", "").split()
    offered = known.document(client).get("scopes_supported")
    more = [s for s in offered if isinstance(s, str)] if isinstance(offered, list) else []
    more += [s for c in known.clients for s in c.asked.get("scope", "").split()]
    added = [s for s in dict.fromkeys(more) if s not in own and s != "offline_access"][:10]
    return " ".join([*own, *added]) if added else ""


# -- the examination --------------------------------------------------------------------------------------

class Examination:
    """Everything that is tried once, within `max_flows` codes."""

    def __init__(self, flow: Flow, other: KnownClient | None, open_redirects: list[tuple[str, str, str]]):
        self.flow, self.other, self.open_redirects = flow, other, open_redirects
        self.seen, self.client = flow.seen, flow.client

    def left(self) -> bool:
        return self.seen.flows < self.flow.settings.max_flows

    async def run(self) -> None:
        if self.client.asked.get("response_type") != "code" or not self.client.token_url:
            self.seen.why_not = ("the client's flow hands out no code" if self.client.asked.get("response_type") != "code"
                                 else "no token address is known (no captured token request, no discovery document)")
            await self._redirects()
            return
        spoiled = self._spoiled()
        self.seen.tried += [t for t, _ in spoiled]
        waiting = await self._redemptions(spoiled)
        await self._redirects()
        await self._left_out()
        await self._scope()
        # A class nothing is known about yet comes first.
        for item in sorted(waiting, key=lambda i: any(t.verdict != OPEN for t in self.seen.of(i[0].case))):
            if not self.left():
                break
            await self._one(item)
        for tried in self.seen.tried:
            if tried.verdict == OPEN and not tried.reason:
                tried.reason = f"the limit of {self.flow.settings.max_flows} flows a client was reached"

    # Each way to redeem a code: what is changed, and the arguments of Flow.redeem.
    def _spoiled(self) -> list[tuple[Tried, Callable[[str], dict]]]:
        out: list[tuple[Tried, Callable[[str], dict]]] = []
        if self.flow.uses_pkce:
            out += [(Tried(PKCE, WRONG_VERIFIER), lambda v: {"verifier": secrets.token_urlsafe(48)}),
                    (Tried(PKCE, NO_VERIFIER), lambda v: {"verifier": ""})]
        else:
            self.seen.tried.append(Tried(PKCE, "the flow's challenge", OPEN, "the captured flow has no challenge"))
        out.append((Tried(BINDING, OTHER_ADDRESS), lambda v: {
            "verifier": v, "redirect": f"https://hx{secrets.token_hex(5)}{OURS}/cb"}))
        if self.other is not None:
            other = self.other
            out.append((Tried(BINDING, OTHER_CLIENT), lambda v: {"verifier": v, "client": other}))
        else:
            self.seen.tried.append(Tried(BINDING, OTHER_CLIENT, OPEN, "the run knows one client of this server"))
        return out

    async def _code(self, **changed: Any) -> tuple[str, str]:
        found = await self.flow.code(**changed)
        self.seen.flows += 1        # an authorization request that gives no code is no flow
        return found

    async def _redemptions(self, spoiled: list) -> list:
        """The changed redemptions with one code while the server refuses them, then the right one.
        Returns those that need a code of their own, because a refusal ends the code there."""
        again = Tried(REPLAY, SECOND_TIME)
        self.seen.tried.append(again)
        code, verifier = await self._code()
        waiting = list(spoiled)
        refused: list[tuple[Any, str]] = []             # (item with its change, the server's word)
        accepted: tuple[Tried, Token] | None = None
        for item in spoiled:
            waiting.remove(item)
            got = await self.flow.redeem(code, **item[1](verifier))
            if isinstance(got, Token):
                accepted = item[0], got
                break
            refused.append((item, got))
        right = await self.flow.redeem(code, verifier) if accepted is None else ""
        if not isinstance(right, Token):
            # The code is gone: used by the accepted one, or ended by the first refusal. In the
            # second case only that first refusal tells anything.
            if accepted is None:
                waiting += [item for item, _ in refused[1:]]
                refused = refused[:1]
            if self.left():
                code, verifier = await self._code()
                right = await self.flow.redeem(code, verifier)
        if not isinstance(right, Token):
            self.seen.why_not = f"the right values were not accepted ({right or 'no flow was left to try them'})" + (
                "" if self.client.redeems else "; no token request of this client was captured, so the run knows no secret")
            for tried in [i[0] for i, _ in refused] + [again] + ([accepted[0]] if accepted else []):
                tried.reason = self.seen.why_not
            return waiting
        self.seen.right = True
        self.seen.read = await self.flow.find_read(right)
        # Asked now: a second redemption may end this token, and a dead one is refused everywhere.
        if wider_scope(self.client, self.flow.known):
            self.seen.target = await self.flow.find_read(right, refused=True)
        for item, said in refused:
            item[0].verdict, item[0].reason = REFUSED, said
        if accepted is not None:
            await self._judge(*accepted)
        await self._judge(again, await self.flow.redeem(code, verifier), first=right)
        return waiting

    async def _judge(self, item: Tried, got: Token | str, first: Token | None = None) -> None:
        if not isinstance(got, Token):
            item.verdict, item.reason = REFUSED, got
        elif first is not None and got.digest == first.digest:
            item.verdict, item.reason = LEAD, "the second redemption gave the same token again; some servers allow that on purpose"
        elif self.seen.read is None:
            item.verdict, item.reason = LEAD, _NO_READ
        elif await self.flow.ask(self.seen.read, got.access):
            item.verdict, item.reason = ACCEPTED, ""
        else:
            item.verdict, item.reason = LEAD, "a token was issued, and it works nowhere"

    async def _one(self, item: tuple[Tried, Callable[[str], dict]]) -> None:
        tried, change = item
        code, verifier = await self._code()
        await self._judge(tried, await self.flow.redeem(code, **change(verifier)))

    async def _redirects(self) -> None:
        for form, (words, sent, address) in changed_addresses(self.client, self.open_redirects).items():
            tried = Tried(REDIRECT, words, form=form)
            self.seen.tried.append(tried)
            if not self.left():
                continue
            landing, _ = await self.flow.land(redirects=sent)
            if landing is None:
                tried.verdict, tried.reason = REFUSED, "the server answered with a page of its own"
                continue
            given = bool(landing.code or landing.token)
            self.seen.flows += given
            if given and _at(landing, address) and not self.client.registered(landing.address) and self.flow.is_new(landing):
                tried.verdict = ACCEPTED
                if form in ("path_suffix", "path_below"):
                    self.seen.observed.append("the redirect address is matched by its beginning (a wildcard or a prefix)")
                break           # one is enough, and each costs a code
            tried.verdict = REFUSED
            tried.reason = landing.error or "the answer went to the registered address"

    async def _left_out(self) -> None:
        if not self.flow.uses_pkce:
            return
        methods = self.flow.known.document(self.client).get("code_challenge_methods_supported")
        for challenge, words in ((None, NO_CHALLENGE), ("plain", PLAIN)):
            tried = Tried(PKCE, words, form=challenge or "")
            self.seen.tried.append(tried)
            if not self.seen.right:
                tried.reason = self.seen.why_not
            elif self.left():
                try:
                    code, verifier = await self._code(challenge=challenge)
                except Undecided:
                    tried.verdict, tried.reason = REFUSED, "no code without the client's own challenge"
                    continue
                await self._judge(tried, await self.flow.redeem(code, verifier))
                if tried.verdict == ACCEPTED and challenge == "plain" and (
                        not isinstance(methods, list) or "plain" in methods):
                    tried.verdict, tried.reason = LEAD, ("plain is allowed by RFC 7636, and the server's document "
                                                        "does not rule it out")
                if tried.verdict == ACCEPTED:
                    return      # lowering it further shows nothing more

    async def _scope(self) -> None:
        tried = Tried(SCOPE, "more scope in the token request than was agreed to",
                      form=wider_scope(self.client, self.flow.known))
        self.seen.tried.append(tried)
        if not self.seen.right:
            tried.reason = self.seen.why_not
        elif not tried.form:
            tried.reason = "no scope beyond the client's own is known"
        elif self.seen.target is None:
            tried.reason = "no captured read is refused to the ordinary token"
        elif self.left():
            code, verifier = await self._code()
            got = await self.flow.redeem(code, verifier, scope=tried.form)
            if not isinstance(got, Token):
                tried.verdict, tried.reason = REFUSED, got
                return
            if await self.flow.ask(self.seen.target, got.access):
                tried.verdict, tried.reason = (ACCEPTED, "") if self.seen.read is not None else (LEAD, _NO_READ)
            else:
                tried.verdict, tried.reason = REFUSED, "the token opens nothing more"


WRONG_VERIFIER, NO_VERIFIER = "a wrong code_verifier", "no code_verifier"
NO_CHALLENGE = "a flow whose challenge was left out, redeemed with a verifier"
PLAIN = "a flow whose challenge was lowered to plain"
OTHER_ADDRESS, OTHER_CLIENT = "another redirect_uri in the token request", "another client's id"
SECOND_TIME = "the same code a second time"
_NO_READ = "a token was issued; no captured read of the run tells a working token from none"


def _at(landing: Landing, address: str) -> bool:
    return landing.address == bare(address)


# -- the proof ------------------------------------------------------------------------------------------------

Side = Callable[[], Awaitable[bool | None]]


class Proof:
    """The closing repeats of one class: attack and controls, each flow with a code of its own."""

    def __init__(self, flow: Flow, tried: Tried, other: KnownClient | None, open_redirects: list[tuple[str, str, str]]):
        self.flow, self.tried, self.other, self.open_redirects = flow, tried, other, open_redirects
        self.seen = flow.seen
        self.attacks: list[Any] = []
        self.controls: list[Any] = []
        self.rights: list[Any] = []

    async def holds(self) -> bool:
        attack, controls = self._sides()
        count = self.flow.settings.proof_repeats
        turns = iter(controls[i % len(controls)] for i in shuffled(count))

        async def attacked() -> bool | None:
            return await _decided(attack)

        async def controlled() -> bool | None:
            return await _decided(next(turns))
        return await follows(attacked, controlled, count) is True

    def _sides(self) -> tuple[Side, list[Side]]:
        if self.tried.case == REDIRECT:
            return self._redirected, [self._right_address]
        if self.tried.case == SCOPE:
            return self._widened, [self._ordinary]
        return self._redeemed, [self._made_up, self._right]

    async def _works(self, got: Token | str, kept: list[Any]) -> bool:
        if not isinstance(got, Token) or self.seen.read is None:
            return False
        kept.append(got.out)
        return await self.flow.ask(self.seen.read, got.access)

    def _change(self, verifier: str) -> dict:
        way = self.tried.way
        if way == WRONG_VERIFIER:
            return {"verifier": secrets.token_urlsafe(48)}
        if way == NO_VERIFIER:
            return {"verifier": ""}
        if way == OTHER_ADDRESS:
            return {"verifier": verifier, "redirect": f"https://hx{secrets.token_hex(5)}{OURS}/cb"}
        if way == OTHER_CLIENT:
            return {"verifier": verifier, "client": self.other}
        return {"verifier": verifier}

    async def _redeemed(self) -> bool:
        challenge = {NO_CHALLENGE: None, PLAIN: "plain"}.get(self.tried.way, "")
        code, verifier = await self.flow.code(challenge=challenge)
        if self.tried.way == SECOND_TIME:
            first = await self.flow.redeem(code, verifier)
            again = await self.flow.redeem(code, verifier)
            return (isinstance(first, Token) and isinstance(again, Token) and first.digest != again.digest
                    and await self._works(again, self.attacks))
        return await self._works(await self.flow.redeem(code, **self._change(verifier)), self.attacks)

    async def _made_up(self) -> bool:
        """The same request with a code nobody was given, refused twice in a row: a server that
        takes turns cannot do that, whatever the order."""
        for _ in range(2):
            got = await self.flow.redeem(secrets.token_urlsafe(32), **self._change(secrets.token_urlsafe(48)))
            if isinstance(got, Token):
                return False
        self.controls.append(self.flow.refusal)
        return True

    async def _right(self) -> bool:
        code, verifier = await self.flow.code()
        return await self._works(await self.flow.redeem(code, verifier), self.rights)

    async def _redirected(self) -> bool:
        _, sent, address = changed_addresses(self.flow.client, self.open_redirects)[self.tried.form]
        landing, _ = await self.flow.land(redirects=sent)
        self.attacks += [landing.out] if landing is not None else []
        return (landing is not None and bool(landing.code or landing.token) and _at(landing, address)
                and not self.flow.client.registered(landing.address) and self.flow.is_new(landing))

    async def _right_address(self) -> bool:
        landing, _ = await self.flow.land()
        if landing is None or not (landing.code or landing.token) or not self.flow.client.registered(landing.address):
            return False
        (self.controls if self.rights else self.rights).append(landing.out)
        return self.flow.is_new(landing)

    async def _widened(self) -> bool:
        code, verifier = await self.flow.code()
        got = await self.flow.redeem(code, verifier, scope=self.tried.form)
        if not isinstance(got, Token) or self.seen.target is None:
            return False
        self.attacks.append(got.out)
        return await self.flow.ask(self.seen.target, got.access)

    async def _ordinary(self) -> bool:
        """The client's own scope: a token that works, and not on the read that was refused."""
        code, verifier = await self.flow.code()
        got = await self.flow.redeem(code, verifier)
        if not isinstance(got, Token) or self.seen.target is None:
            return False
        (self.controls if self.rights else self.rights).append(got.out)
        works = self.seen.read is not None and await self.flow.ask(self.seen.read, got.access)
        return works and not await self.flow.ask(self.seen.target, got.access)


async def _decided(side: Side) -> bool | None:
    try:
        return await side()
    except Undecided:
        return None


# -- two accounts, one login ---------------------------------------------------------------------------------------

class LinkProof(Proof):
    """The first account's code finished in the second account's session. Each link is taken off
    again with the application's own captured request before anything else is sent."""

    def __init__(self, flow: Flow, tried: Tried, second: Account, page: HttpExchange, unlink: HttpExchange):
        super().__init__(flow, tried, None, [])
        self.second, self.page, self.undo = second, page, unlink
        self.changed = ""               # what is left behind, for the result
        self.before = ""
        self._shown: Any = None

    def _sides(self) -> tuple[Side, list[Side]]:
        return self._linked, [self._nothing]

    async def holds(self) -> bool:
        if await self.shown():
            self.tried.reason = "the second account's page shows the first one's login already"
            return False
        self.before = _view(self._shown.body or "")
        return await super().holds()

    async def shown(self) -> bool:
        """Whether the second account's own page names the first one's login."""
        out = await self.flow.wire.send_as("GET", self.page.url, self.second.credential(self.page.url))
        if why := refusal(out.status, out.body or ""):
            raise Undecided(f"the second account's page refused it ({why})")
        self._shown = out
        name = self.flow.seen.account.login_name
        return bool(re.search(rf"(?<!\w){re.escape(name)}(?!\w)", out.body or "", re.I))

    async def _finish(self, code: str) -> None:
        url = f"{bare(self.flow.client.redirect)}?code={code}"
        await self.flow.wire.send_as("GET", url, self.second.credential(url), changes=True)

    async def _linked(self) -> bool:
        code, _ = await self.flow.code()
        # Until the page is back as it was, whatever ends this proof says what may be left.
        self.changed = f"the login of {self.flow.seen.account.name} may still be linked to {self.second.name}'s account"
        await self._finish(code)
        self.flow.open_codes = max(0, self.flow.open_codes - 1)
        linked = await self.shown()
        if linked:      # only then: it could take off a link the account had before
            self.attacks.append(self._shown)
            await self._take_off()
        if _view(self._shown.body or "") != self.before:
            raise Stopped("the second account's page is not as it was before")
        self.changed = ""
        return linked

    async def _take_off(self) -> None:
        headers = {k: v for k, v in (self.undo.request_headers or {}).items()
                   if not is_identity_credential_header(k) and k.lower() not in ("host", "content-length")}
        await self.flow.wire.send_as(self.undo.method, self.undo.url, self.second.credential(self.undo.url),
                                     headers=headers, body=self.undo.request_body or None,
                                     restore="oauth_flow: take the linked login off again")
        if await self.shown():
            raise Stopped("the linked login did not come off again")

    async def _nothing(self) -> bool:
        made_up = secrets.token_urlsafe(32)
        self.flow.keeper.keep(made_up)
        await self._finish(made_up)
        shown = await self.shown()
        (self.controls if self.rights else self.rights).append(self._shown)
        return not shown


__all__ = ["ACCEPTED", "BINDING", "LEAD", "LINK", "OPEN", "PKCE", "REDIRECT", "REFUSED", "REPLAY", "SCOPE",
           "Examination", "Examined", "Flow", "LinkProof", "Proof", "Settings", "Token", "Tried", "Undecided",
           "challenge_of", "changed_addresses", "wider_scope"]
