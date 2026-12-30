"""A second account that looks like the first (validators.session_identity.lookalike_names; WSTG-IDNT-05).

`identity_drift` asks whether two spellings select one account. This check asks the opposite: does the
registration take a name that only looks like the name of an account the run owns, and does a page then
show it so that nobody can tell the two apart? Tried in turn until one is taken: a letter from another
alphabet, a zero-width character, a capital I for a small l, a trailing blank. Another letter case that a
reader can see is no look-alike and is not tried.

CWE-1007 (Insufficient Visual Distinction of Homoglyphs Presented to User).

Confirmed when both accounts exist, each with its own password, and the captured page of the account shows
each session its own code points, whose displayed forms are the same. READ_REPEATS reads a side in a secret
random order: by chance or by turns at most once in 12,870. It writes one account, which is removed with a
captured request that deletes the caller's own account, or named as left in place.
"""
from __future__ import annotations

import html
import json
import re
import secrets
import unicodedata
from typing import Any
from urllib.parse import urlsplit

from harness import private_sends
from harness.access_shown import refusal
from harness.models import Finding, HttpExchange
from harness.path_keys import is_self_read
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from .auth_sequence_accounts import weak_registration
from .auth_sequence_support import _encode, _PASS_KEYS, _find_key
from .base import ValidationResult, artifact_id_of
from .owned_login import OwnedLogin
from .probe_inputs import captured
from .probe_leg import Stopped
from .run_visitor import IdentityLeg, PlacedSender, Visitor, end_sign, logins_at, plain_headers, reads_follow
from .session_owner import MISSING, SessionOwner

_REGISTRATION = re.compile(r"regist|sign[-_]?up|create[-_]?account|/join\b|enrol", re.I)
_OWN_ACCOUNT = re.compile(r"/(?:account|profile|me|users?/me)/?$", re.I)
_TWINS = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440", "c": "\u0441", "x": "\u0445", "y": "\u0443", "i": "\u0456",
          "s": "\u0455", "j": "\u0458"}
_PLAIN = {v: k for k, v in _TWINS.items()} | {"I": "l", "1": "l", "0": "o"}
MOST_TRIES = 4


def lookalikes(name: str) -> list[tuple[str, str]]:
    """(what was changed, the name) for each look-alike of `name`, the least visible first."""
    out = []
    at = next((i for i, c in enumerate(name) if c in _TWINS), -1)
    if at >= 0:
        out.append(("one letter from another alphabet", name[:at] + _TWINS[name[at]] + name[at + 1:]))
    out.append(("a zero-width character", name[:1] + "\u200b" + name[1:]))
    if "l" in name:
        out.append(("a capital I for a small l", name.replace("l", "I", 1)))
    out.append(("a trailing blank", name + " "))
    return out[:MOST_TRIES]


def displayed(text: str) -> str:
    """What a reader sees of a name: invisible characters gone, blanks collapsed, twins made one."""
    text = unicodedata.normalize("NFKC", html.unescape(text))
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return " ".join("".join(_PLAIN.get(c, c) for c in text).split())


def readable(body: str) -> str:
    """An answer with its escapes read, so that code points can be compared."""
    try:
        return json.dumps(json.loads(body), ensure_ascii=False)
    except (ValueError, RecursionError):
        return html.unescape(body)


def is_registration(exchange: HttpExchange) -> bool:
    status, path = exchange.response_status, urlsplit(exchange.url).path
    if (exchange.method or "").upper() != "POST" or not _REGISTRATION.search(path) or status is None or not 200 <= status < 400:
        return False
    shape = weak_registration(exchange)
    return shape is not None and bool(shape[2]) and "@" not in str(shape[0].get(shape[2] or "", ""))


class LookalikeNameValidator(IdentityLeg):
    name = "lookalike_name"
    finding_class = "lookalike_account"
    finding_classes = {"lookalike_account", "lookalike account", "homoglyph username", "homoglyph_username"}
    cwe = "CWE-1007"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"
    least_writes = MOST_TRIES + 3       # the tries, two logins, one removal

    @classmethod
    def readiness(cls, q):
        from .readiness import Refusal
        if not is_registration(q.exchange):
            return Refusal("unsupported", "unsupported_boundary", "needs a captured registration with a name that is no address")
        return cls.writes_refusal(q)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        if not is_registration(exchange):
            return self._skip("the capture is no accepted registration with a name that is no e-mail address")
        if held := self._held_back(finding, exchange):
            return held
        login = next((x for x in logins_at(self.run_context, exchange) if "@" not in str(x.fields.get(x.user_key))
                      and len(str(x.fields.get(x.user_key))) >= 3), None)
        if login is None:
            return self._skip("no account of the run with a declared login here has a name to imitate")
        if not self._once(exchange.url):
            return self._skip("this registration already has its verdict in this run")
        sender, keeper = self._open(finding, exchange), private_sends.Keeper()
        password = f"Qa-{secrets.token_urlsafe(18)}9!"
        keeper.keep(password)
        with private_sends.hiding(keeper):
            second = Visitor(sender, keeper)
            taken: list[str] = []
            try:
                result = await self._try(sender, keeper, exchange, login, password, second, taken)
            except Stopped as stopped:
                result = self._not_tested(stopped.reason, stopped.guardrail)
            if taken:
                result.evidence += await self._take_away(second, exchange, taken[0])
            keeper.forget()
        return result

    async def _register(self, visitor: Visitor, exchange: HttpExchange, name: str, password: str) -> Any:
        shape = weak_registration(exchange)
        assert shape is not None
        fields, kind, name_key, _ = shape
        for key in [k for k in fields if k.lower() in _PASS_KEYS or re.search("pass", k, re.I)]:
            fields[key] = password
        fields[name_key or _find_key(fields, _PASS_KEYS)] = name
        out = await visitor.send("POST", exchange.url, headers=plain_headers(exchange), body=_encode(fields, kind))
        if why := end_sign(out):
            raise Stopped(why)
        return out

    async def _try(self, sender: PlacedSender, keeper: private_sends.Keeper, exchange: HttpExchange, login: OwnedLogin, password: str,
                   second: Visitor, taken: list[str]) -> ValidationResult:
        name, first = str(login.fields[login.user_key]), Visitor(sender, keeper)
        baseline = await first.sign_in(login)
        owner = SessionOwner(sender, login)
        await owner.learn(first.credential(login.url))
        if owner.read is None:
            return self._not_tested(MISSING)
        page = owner.read
        for what, twin in lookalikes(name):
            out = await self._register(Visitor(sender, keeper), exchange, twin, password)
            if out.status >= 400 or refusal(out.status, out.body or ""):
                continue
            taken.append(what)
            await second.sign_in(login, {login.user_key: twin, login.pass_key: password})
            break
        if not taken:
            return self._nothing("the registration refused each name that only looks like an existing one")

        async def shown(visitor: Visitor) -> tuple[bool, bool, Any]:
            """Whether this session is shown the name of the first account, and the look-alike."""
            got = await visitor.send("GET", page.url, headers=page.headers, counted=False, private=False)
            text = "" if refusal(got.status, got.body or "") else readable(got.body or "")
            return name in text.replace(twin, ""), twin in text, got
        new, attack = (await shown(second))[1], (await shown(second))[2]
        old_shown, old_twin, control = await shown(first)
        if not new or not old_shown or old_twin:
            return self._nothing(f"a name with {what} was registered, but no page shows it as a second account: it may be "
                                 "changed to one form, shown in another way, or need an activation")
        if displayed(twin) != displayed(name):
            return self._nothing(f"a name with {what} is shown so that it can be told apart")

        async def is_second() -> bool:
            plain, looks, _ = await shown(second)
            return looks and not plain

        async def is_first() -> bool:
            plain, looks, _ = await shown(first)
            return plain and not looks
        if not await reads_follow([is_second], [is_first]):
            return self._lead(f"a name with {what} was shown as a second account once, not every time")
        path = urlsplit(page.url).path
        return self._result(
            "confirmed", f"Look-alike account: a second account whose name differs from {login.label}'s only by {what} exists, and "
            f"{path} shows both the same way ({self.cwe})", confidence=0.9, raw={"change": what, "page": path},
            evidence=f"The registration at {urlsplit(exchange.url).path} took the name of {login.label} with {what}. Both accounts log "
                     f"in with their own passwords; {path} shows each session its own code points, whose displayed forms are the same "
                     "(8 reads each, in a random order)."
        ).with_artifacts(baseline=artifact_id_of(baseline), attack=artifact_id_of(attack), controls=(artifact_id_of(control),))

    async def _take_away(self, second: Visitor, exchange: HttpExchange, what: str) -> str:
        left = f" LEFT IN PLACE: one account whose name is the run account's with {what}."
        shape = next((c for c in captured(self.run_context) if (c.method or "").upper() == "DELETE"
                      and ScopePolicy.origin_of(c.url) == ScopePolicy.origin_of(exchange.url)
                      and (is_self_read(c.url) or _OWN_ACCOUNT.search(urlsplit(c.url).path))), None)
        if shape is None or not second.credential(shape.url):
            return left
        try:
            out = await second.send("DELETE", shape.url, headers=plain_headers(shape), body=shape.request_body or None, restore=what)
        except Stopped:
            return left
        return " The second account was deleted again." if out.status < 300 else left


__all__ = ["LookalikeNameValidator", "displayed", "is_registration", "lookalikes"]
