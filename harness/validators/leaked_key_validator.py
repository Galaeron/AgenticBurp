"""leaked_key (P37, D7, off by default): does a key the application shows to its visitors
still work?

The captured answers are searched for keys whose shape names their issuer. Only an issuer the
engagement terms name (`engagement_terms.key_issuers`) is asked: one read a key, at the fixed
address below, that says whose key it is and changes nothing, and once an issuer the same read
with a made-up key of that shape. A key is live only when its answer has the form of a holder's
and the made-up key was refused; an issuer that answers everybody alike proves nothing. A key
of a client's own GitLab or GitHub server is not shown to the public one: when the scope or a
capture names such a server, the key is not used.

Kept: the issuer, the kind of key, live or not, and the names of its rights. Never the key, a
part of it, or what the issuer said about the account. A live secret key of Stripe is money:
it is not used, and reported as found.
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import hashlib
import hmac
import json
import re
import secrets
import string
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import outside_lookup
from harness.models import Finding, HttpExchange
from harness.outside_lookup import Answer, LookupFailed
from harness.tool_artifacts import record_tool_exchange
from . import effects as fx
from .base import ValidationResult, Validator

LEG = "leaked_key"
FINDING_CLASS = "leaked_key"
ISSUERS = ("github", "gitlab", "slack", "stripe", "aws")
_SCOPE = re.compile(r"[a-z0-9_:.*-]{1,60}\Z", re.I)


@dataclass(frozen=True)
class Kind:
    issuer: str
    label: str
    pattern: re.Pattern[str]
    prefix: str
    length: int                  # of the made-up part
    usable: bool = True


def _kind(issuer: str, label: str, prefix: str, body: str, length: int, usable: bool = True) -> Kind:
    return Kind(issuer, label, re.compile(rf"(?<![A-Za-z0-9_-]){prefix}{body}(?![A-Za-z0-9_-])"), prefix, length, usable)


KINDS = (
    *(_kind("github", label, prefix, "[A-Za-z0-9]{36}", 36) for prefix, label in (
        ("ghp_", "personal access token"), ("gho_", "OAuth token"), ("ghu_", "app user token"))),
    _kind("github", "fine-grained token", "github_pat_", "[A-Za-z0-9]{22}_[A-Za-z0-9]{59}", 82),
    _kind("gitlab", "personal access token", "glpat-", "[A-Za-z0-9_-]{20,64}", 20),
    _kind("slack", "bot token", "xoxb-", "[0-9A-Za-z-]{20,120}", 40),
    _kind("slack", "user token", "xoxp-", "[0-9A-Za-z-]{20,120}", 40),
    _kind("stripe", "test secret key", "sk_test_", "[A-Za-z0-9]{16,120}", 24),
    _kind("stripe", "restricted key", "rk_live_", "[A-Za-z0-9]{16,120}", 24),
    _kind("stripe", "restricted test key", "rk_test_", "[A-Za-z0-9]{16,120}", 24),
    _kind("stripe", "live secret key", "sk_live_", "[A-Za-z0-9]{16,120}", 24, usable=False),
    _kind("aws", "access key", "AKIA", "[A-Z2-7]{16}", 16))
# Not 40 hexadecimal digits: that is a commit or a hash.
_AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+=])(?![0-9a-fA-F]{40}(?![A-Za-z0-9/+=]))[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")
_NEAR = 300
_SERVER = re.compile(r"(?:https?:)?//([a-z0-9.-]*(gitlab|github)[a-z0-9.-]*)", re.I)
_PUBLIC = re.compile(r"(?:.+\.)?(?:gitlab\.(?:com|io|net)|github\.(?:com|io|dev|blog)|github(?:usercontent|assets|copilot)\.com)\Z")


@dataclass(frozen=True)
class Found:
    kind: Kind
    key: str = field(repr=False)
    secret: str = field(repr=False)          # AWS: the secret that stands near it, else ""
    exchange: HttpExchange = field(repr=False)


def _secret_near(text: str, start: int, end: int) -> str:
    """The first secret behind an access key, else the last one in front of it."""
    if behind := _AWS_SECRET.search(text, end, end + _NEAR):
        return behind.group()
    return next((m.group() for m in reversed(list(_AWS_SECRET.finditer(text, max(0, start - _NEAR), start)))), "")


def own_servers(exchanges: Iterable[HttpExchange], scope_entries: Iterable[str]) -> dict[str, str]:
    """{issuer: host} of GitLab and GitHub servers that are not the public ones, in the scope,
    the captured addresses and the captured answers."""
    texts = [f"//{str(entry).removeprefix('*.')}" for entry in scope_entries]
    for item in exchanges:
        texts += [item.url, item.response_body or ""]
    found: dict[str, str] = {}
    for text in texts:
        for host, issuer in _SERVER.findall(text.replace("\\/", "/")):
            host = host.lower().strip(".")
            if not _PUBLIC.match(host):
                found.setdefault(issuer.lower(), host)
    return found


def find_keys(exchanges: Iterable[HttpExchange], limit: int) -> list[Found]:
    """The keys in the answers, each once."""
    found: dict[str, Found] = {}
    for item in exchanges:
        text = item.response_body or ""
        for kind in KINDS:
            if kind.prefix not in text:
                continue
            for hit in kind.pattern.finditer(text):
                if hit.group() in found:
                    continue
                near = _secret_near(text, hit.start(), hit.end()) if kind.issuer == "aws" else ""
                found[hit.group()] = Found(kind, hit.group(), near, item)
                if len(found) >= limit:
                    return list(found.values())
    return list(found.values())


def made_up(kind: Kind) -> str:
    letters = string.ascii_uppercase + "234567" if kind.issuer == "aws" else string.ascii_letters + string.digits
    text = "".join(secrets.choice(letters) for _ in range(kind.length))
    return kind.prefix + (text[:22] + "_" + text[23:] if kind.prefix == "github_pat_" else text)


def _json(answer: Answer) -> dict:
    try:
        value = json.loads(answer.text)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _scopes(text: str) -> tuple[str, ...]:
    return tuple(s for s in re.split(r"[,\s]+", text) if _SCOPE.match(s))[:30]


@dataclass(frozen=True)
class Verdict:
    state: str                    # live | refused | unclear
    scopes: tuple[str, ...] = ()
    reason: str = ""


def _github(a: Answer) -> Verdict:
    said = _json(a)
    if a.status == 200 and isinstance(said.get("login"), str) and isinstance(said.get("id"), int):
        return Verdict("live", _scopes(a.headers.get("x-oauth-scopes", "")))
    return Verdict("refused" if a.status == 401 else "unclear")


def _gitlab(a: Answer) -> Verdict:
    said = _json(a)
    if a.status == 200 and said.get("active") is True and said.get("revoked") is False:
        rights = said.get("scopes")
        return Verdict("live", _scopes(" ".join(map(str, rights)) if isinstance(rights, list) else ""))
    return Verdict("refused" if a.status == 401 or (a.status == 200 and said.get("revoked") is True) else "unclear")


def _slack(a: Answer) -> Verdict:
    said = _json(a)
    if a.status == 200 and said.get("ok") is True and isinstance(said.get("team_id"), str):
        return Verdict("live", _scopes(a.headers.get("x-oauth-scopes", "")))
    return Verdict("refused" if said.get("ok") is False and said.get("error") in (
        "invalid_auth", "account_inactive", "token_revoked", "token_expired", "not_authed") else "unclear")


def _stripe(a: Answer) -> Verdict:
    said = _json(a)
    error = said.get("error")
    if a.status == 200 and said.get("object") == "account":
        return Verdict("live")
    # A restricted key without the right to read the account is known, and says so.
    if a.status == 403 and isinstance(error, dict) and error.get("type") == "invalid_request_error":
        return Verdict("live")
    return Verdict("refused" if a.status == 401 else "unclear")


def _aws(a: Answer) -> Verdict:
    if a.status == 200 and "<GetCallerIdentityResult>" in a.text and "<Arn>arn:aws" in a.text:
        return Verdict("live")
    if a.status == 403 and "<Code>SignatureDoesNotMatch</Code>" in a.text:      # it knows the access key
        return Verdict("unclear", reason="the access key exists; the text near it is not its secret")
    return Verdict("refused" if a.status == 403 and "<Code>InvalidClientTokenId</Code>" in a.text else "unclear")


def _aws_headers(key: str, secret: str) -> dict[str, str]:
    """Signature Version 4 of GET /?Action=GetCallerIdentity at the global endpoint."""
    now = _dt.datetime.now(_dt.timezone.utc)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    scope = f"{day}/us-east-1/sts/aws4_request"
    asked = "\n".join(("GET", "/", "Action=GetCallerIdentity&Version=2011-06-15", "host:sts.amazonaws.com",
                       f"x-amz-date:{stamp}", "", "host;x-amz-date", hashlib.sha256(b"").hexdigest()))
    signed = "\n".join(("AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(asked.encode()).hexdigest()))
    step = f"AWS4{secret}".encode()
    for part in (day, "us-east-1", "sts", "aws4_request", signed):
        step = hmac.new(step, part.encode(), hashlib.sha256).digest()
    return {"X-Amz-Date": stamp, "Authorization": f"AWS4-HMAC-SHA256 Credential={key}/{scope}, "
                                                  f"SignedHeaders=host;x-amz-date, Signature={step.hex()}"}


def _bearer(key: str, _secret: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


# The one address asked at each issuer. A test replaces them; nothing in a config or capture can.
ADDRESSES = {
    "github": "https://api.github.com/user",
    "gitlab": "https://gitlab.com/api/v4/personal_access_tokens/self",
    "slack": "https://slack.com/api/auth.test",
    "stripe": "https://api.stripe.com/v1/account",
    "aws": "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"}
_READERS: dict[str, tuple[Callable[[str, str], dict[str, str]], Callable[[Answer], Verdict]]] = {
    "github": (_bearer, _github), "gitlab": (_bearer, _gitlab), "slack": (_bearer, _slack),
    "stripe": (_bearer, _stripe), "aws": (_aws_headers, _aws)}


@dataclass
class KeyReport:
    issuer: str
    kind: str
    where: str
    state: str                    # live | refused | unclear | not_asked
    reason: str = ""
    scopes: tuple[str, ...] = ()
    exchange: HttpExchange | None = field(default=None, repr=False)
    artifacts: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"issuer": self.issuer, "kind": self.kind, "url": self.where, "state": self.state,
                "reason": self.reason, "scopes": list(self.scopes)}


async def _ask(issuer: str, key: str, secret: str) -> Verdict:
    sign, judge = _READERS[issuer]
    return judge(await outside_lookup.read(ADDRESSES[issuer], headers=sign(key, secret), max_bytes=256 * 1024))


async def check_keys(ctx: Any, exchanges: list[HttpExchange], issuers: Iterable[str], *, lookups: bool, max_keys: int,
                     pause_seconds: float, case_for: Callable[[HttpExchange], str]) -> list[KeyReport]:
    named, controls, reports = frozenset(issuers), {}, []
    own = own_servers(exchanges, ctx.scope.allowed_hosts)
    for found in find_keys(exchanges, max_keys):
        kind = found.kind
        parts = urlsplit(found.exchange.url)
        report = KeyReport(kind.issuer, kind.label, f"{parts.scheme}://{parts.netloc}{parts.path}", "not_asked",
                           exchange=found.exchange)
        reports.append(report)
        terms = ctx.target_policy.terms
        if not kind.usable:
            report.reason = "a live secret key is not used; found is enough"
        elif kind.issuer not in named:
            report.reason = "its issuer is not named in engagement_terms.key_issuers"
        elif not lookups:
            report.reason = "privacy.external_lookups is off"
        elif kind.issuer in own:
            report.reason = f"it may belong to the client's own server ({own[kind.issuer]})"
        elif kind.issuer == "aws" and not found.secret:
            report.reason = "no secret stands near the access key"
        elif ctx.cancel.cancelled or (terms is not None and terms.window_denial()):
            report.reason = "the run or the engagement window is over"
        if report.reason:
            continue
        case = case_for(found.exchange)
        try:
            if kind.issuer not in controls:
                fake = secrets.token_urlsafe(30)[:40].replace("-", "a").replace("_", "b")
                controls[kind.issuer] = await _ask(kind.issuer, made_up(kind), fake)
                await asyncio.sleep(pause_seconds)
            control = controls[kind.issuer]
            if control.state != "refused":      # not kept: the next key asks it again
                del controls[kind.issuer]
                report.state = "unclear"
                report.reason = "the control was not clear: the issuer did not plainly refuse a made-up key"
                continue
            verdict = await _ask(kind.issuer, found.key, found.secret)
            await asyncio.sleep(pause_seconds)
        except LookupFailed as exc:
            report.state, report.reason = "unclear", str(exc)
            continue
        report.state, report.scopes, report.reason = verdict.state, verdict.scopes, verdict.reason
        if verdict.state == "refused" and kind.issuer in ("github", "gitlab"):
            report.reason = f"{kind.issuer}.com does not know it; it may belong to another server"

        def keep(what: str, state: str, case: str = case, issuer: str = kind.issuer) -> str:
            return record_tool_exchange(ctx, case, tool=LEG, url=ADDRESSES[issuer].partition("?")[0],
                                        request={"key": what}, response={"state": state}, complete=True)
        report.artifacts = (keep("the found key (not kept)", verdict.state), keep("a made-up key", control.state))
    return reports


def finding_records(reports: list[KeyReport]):
    """(finding, ValidationResult or None, exchange) for every key found."""
    for r in reports:
        live = r.state == "live"
        rights = f" Its rights: {', '.join(r.scopes)}." if r.scopes else ""
        summary = (f"{'A working' if live else 'Observation: a'} {r.issuer} {r.kind} stands in an answer of the "
                   f"application{'' if live else f' ({r.state.replace(chr(95), chr(32))})'} (CWE-522)")
        evidence = (f"{r.where} shows it to whoever may read that page. " + (
            f"Its issuer knew it when asked once, and refused a made-up one.{rights} The key was not kept."
            if live else f"{r.reason or 'Its issuer refused it.'} The key was not kept."))
        severity = "high" if live or r.kind == "live secret key" else "info"
        finding = {"vulnerability_class": FINDING_CLASS, "severity": severity, "confidence": 0.95 if live else 0.3,
                   "confirmed": False, "basis": "derived", "validator": LEG, "method": "GET", "url": r.where,
                   "summary": summary, "evidence": evidence,
                   "suggested_test": "Revoke the key at its issuer, take it out of the answer, and read the issuer's log."}
        exchange = HttpExchange(url=r.where, method="GET")
        if not live:
            yield finding, None, exchange
            continue
        yield finding, ValidationResult(
            LEG, "confirmed", FINDING_CLASS, confidence=0.95, severity="high", summary=summary, evidence=evidence,
            mechanism_classes=(FINDING_CLASS,)).with_artifacts(attack=r.artifacts[0], controls=[r.artifacts[1]]), exchange


class LeakedKeyValidator(Validator):
    """Registry entry. The check runs once per engagement (engagement_extras), never on a captured exchange."""
    name = LEG
    finding_classes = {FINDING_CLASS}
    active = True
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, max_keys: int = 10, pause_seconds: float = 1.0, run_context=None):
        self.allowed_hosts, self.run_context = list(allowed_hosts or []), run_context
        self.max_keys, self.pause_seconds = max_keys, pause_seconds

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return False

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        why = f"{LEG}: runs once per engagement, not on a captured request; nothing was sent"
        return ValidationResult(LEG, "skipped", finding.vulnerability_class, summary=why, limitation=why)
