"""Known platforms and what is wrong with their settings (validators.platform_packs, off).

One engine; the packs (harness/platform_packs/*.yaml) only add data. It runs once per engagement on the
tested application's own origin, as a visitor without a login, and only reads (GET).

A pack sends nothing until its platform is recognised: two kinds of signs in the run's captures, or one
and a fixed harmless address that answers as only this platform does while a random address does not.

An item is confirmed when, in a secret random order (random_order.follows, READ_REPEATS each), the item's
answer has every marker each time and its control never has:
- page, setting, version, dump: a random address beside it, and a page of the application known not to be it;
- echo: that known page (our random word, a new one each time, must stand where the debug page puts it);
- signed: a made-up key against the signature of the cookie just made for us; no key is sent anywhere;
- shown: the same address without the header, or an object that does not exist (access_shown decides).

No answer is stored: evidence keeps the kind, the count and the names of keys, never a value
(TypedRequest.answer_note). A console or an installer is seen, never used.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

from harness.access_shown import absent_url, access_shown, refusal
from harness.advisory_snapshot import AdvisorySnapshot, known_flaws
from harness.intermediary_block import intermediary_block, throttled
from harness.models import Finding, HttpExchange
from harness.platform_packs import Item, Pack
from . import effects as fx
from .base import ValidationResult, Validator, artifact_id_of
from .random_order import READ_REPEATS, follows

LEG = "platform_packs"
FINDING_CLASS = "platform_exposure"
CLASSES = frozenset({FINDING_CLASS, "auth", "crypto"})
FIRST_BYTES = 64            # of a dump
MAX_SCAN = 1_000_000        # characters of an answer that are looked at
MAX_NAMES = 20
MAX_SEEN = 2                # addresses {seen} stands for, and pages `shown` tries
_PASSWORD_FIELD = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password", re.I)
_LINK = re.compile(r"""(?:src|href)\s*=\s*["']([^"'\s>]+)""", re.I)


class PackEnded(Exception):
    """Nothing more is sent for this pack; the message says why."""

    def __init__(self, why: str, guardrail: dict | None = None):
        super().__init__(why)
        self.guardrail = guardrail


@dataclass(frozen=True)
class Limits:
    per_pack: int = 160
    per_run: int = 240


@dataclass
class Tried:
    """What came of one item."""
    item: Item
    status: str                 # confirmed | observed | not_seen | not_held | asked_before | nothing_to_ask
    url: str = ""
    facts: str = ""
    note: str = ""
    baseline: str = ""
    attack: str = ""
    controls: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        shown = {"item": self.item.id, "status": self.status, "path": urlsplit(self.url).path, "facts": self.facts,
                 "note": self.note}
        return {k: v for k, v in shown.items() if v}


@dataclass
class PackReport:
    pack: Pack
    recognised: str = ""        # why, "" when it was not
    reason: str = ""
    requests: int = 0
    tried: list[Tried] = field(default_factory=list)
    guardrail: dict | None = None

    def to_dict(self) -> dict:
        out = {"platform": self.pack.label, "recognised": self.recognised, "reason": self.reason,
               "requests": self.requests, "items": [t.to_dict() for t in self.tried], "guardrail": self.guardrail}
        return {k: v for k, v in out.items() if v not in ("", [], None)}


@dataclass
class Report:
    packs: list[PackReport] = field(default_factory=list)
    requests: int = 0
    reason: str = ""
    answers_everything: bool = False

    def to_dict(self) -> dict:
        return {"requests": self.requests, "packs": [p.to_dict() for p in self.packs],
                **({"reason": self.reason} if self.reason else {}),
                **({"answers_everything": True} if self.answers_everything else {})}


# -- reading ----------------------------------------------------------------------------------------

def _cookies(headers: dict | None) -> dict[str, str]:
    from harness.run_context_requests import split_set_cookie
    lines = [line for k, v in (headers or {}).items() if k.lower() == "set-cookie" for line in split_set_cookie(v)]
    pairs = (line.split(";", 1)[0].split("=", 1) for line in lines)
    return {p[0].strip(): p[1].strip() for p in pairs if len(p) == 2}


def _all(patterns: Iterable[str], body: str, token: str = "") -> bool:
    return all(re.search(p.replace("{token}", re.escape(token)), body) for p in patterns)


def _at(doc: Any, path: str) -> Any:
    for key in path.split("/"):
        if not isinstance(doc, dict) or key not in doc:
            return None
        doc = doc[key]
    return doc


def signs_of(pack: Pack, exchanges: Iterable[HttpExchange]) -> dict[str, str]:
    """{kind: what was seen} for the signs of this pack in the run's captures."""
    found: dict[str, str] = {}
    for ex in exchanges:
        body = (ex.response_body or "")[:MAX_SCAN]
        headers = {str(k).lower(): str(v) for k, v in (ex.response_headers or {}).items()}
        cookies = _cookies(ex.response_headers)
        links = [urlsplit(urljoin(ex.url, link)) for link in _LINK.findall(body)]
        own = urlsplit(ex.url)
        paths = [link.path for link in links if link.netloc == own.netloc]
        if ex.response_status != 404:
            paths.append(own.path)
        for sign in pack.signs:
            if sign.kind in found:
                continue
            hit: object
            if sign.kind == "header":
                hit = sign.name in headers and re.search(sign.pattern, headers[sign.name], re.I)
                what = f"the header {sign.name}"
            elif sign.kind == "cookie":
                name = next((n for n, v in cookies.items() if (n == sign.name and re.search(sign.pattern, v))
                             or (not sign.name and re.search(sign.pattern, n))), None)
                hit, what = name, f"the cookie {name}"
            elif sign.kind == "path":
                hit, what = any(re.search(sign.pattern, p) for p in paths), "the form of an address"
            else:
                hit, what = re.search(sign.pattern, body), "the text of a page"
            if hit:
                found[sign.kind] = what
    return found


def signed_with(scheme: str, cookie: str, key: str) -> bool:
    """Whether `cookie` carries the signature this key makes. Offline."""
    secret, value = key.encode("latin-1"), unquote(cookie)
    if scheme == "itsdangerous_session":                # Flask: payload.time.signature, HMAC-SHA1
        payload, _, signature = value.rpartition(".")
        derived = hmac.new(secret, b"cookie-session", hashlib.sha1).digest()
        mac = base64.urlsafe_b64encode(hmac.new(derived, payload.encode(), hashlib.sha1).digest())
    else:                                               # Express: s:value.signature, HMAC-SHA256
        if not value.startswith("s:"):
            return False
        payload, _, signature = value[2:].rpartition(".")
        mac = base64.b64encode(hmac.new(secret, payload.encode(), hashlib.sha256).digest())
    return bool(payload) and hmac.compare_digest(mac.rstrip(b"="), signature.rstrip("=").encode("utf-8", "replace"))


def _version(item: Item, body: str, headers: dict | None) -> str:
    """The number `setting` captures from the page, else from the headers, several groups joined with a dot; "" when
    a marker stands in neither. A login page may tell its version, so a password field does not matter here."""
    lines = "".join(f"{str(k).lower()}: {v}\n" for k, v in (headers or {}).items())
    if not all(re.search(m, body) or re.search(m, lines) for m in item.markers):
        return ""
    found = re.search(item.setting, body, re.M) or re.search(item.setting, lines, re.M)
    number = ".".join(g for g in found.groups() if g) if found else ""
    return number if re.fullmatch(r"\d+(\.\d+)+", number) else ""


def read_page(item: Item, status: int | None, body: str, token: str = "", headers: dict | None = None) -> str | None:
    """What the evidence says of an answer that is this item's page; None when it is not."""
    body = (body or "")[:MAX_SCAN]
    if status not in item.status and not (item.proof == "dump" and status == 206):
        return None
    version = _version(item, body, headers) if item.proof == "version" else ""
    if item.proof == "version":
        if not version:
            return None
    elif (_PASSWORD_FIELD.search(body) and not item.password_page) or not _all(item.markers, body, token):
        return None
    if any(re.search(p, body) for p in item.forbid):
        return None
    doc = None
    if item.json or item.count:
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError):
            return None
        if any(_at(doc, path) is None for path in item.json):
            return None
    facts = []
    if version:
        facts.append(f"version {version}")
    elif item.setting:
        value = re.search(item.setting, body)
        if value is None or value.group(1) not in item.values:
            return None
        facts.append(f"the setting reads {value.group(1)}")
    if item.count and isinstance(counted := _at(doc, item.count) if item.count != "/" else doc, (list, dict)):
        facts.append(f"{len(counted)} entries under {item.count}" if item.count != "/" else f"{len(counted)} entries")
    if item.names:
        if names := list(dict.fromkeys(re.findall(item.names, body)))[:MAX_NAMES]:
            facts.append("names of keys, values left out: " + ", ".join(names))
    return "; ".join(facts) or f"all {len(item.markers) + len(item.json)} markers"


# -- sending ----------------------------------------------------------------------------------------

class Visitor:
    """The only way out of this check: GETs without a login, counted for the pack and the run."""

    def __init__(self, run, origin: str, limits: Limits, case_for: Callable[[HttpExchange], str]):
        self.run, self.origin, self.limits, self.case_for = run, origin, limits, case_for
        self.spent = self.in_pack = 0
        self.own_503 = ""                   # of the pack that is running
        self.absent: set[str] = set()       # addresses this check found to be missing
        self.ref = self._new_visitor()
        self.case_ref = case_for(HttpExchange(url=origin + "/", method="GET"))

    def _new_visitor(self) -> str:
        ref = f"{LEG}-{secrets.token_hex(4)}"
        self.run.sessions.register(ref, "anonymous", headers={}, allowed_origins=[self.origin], principal=None, ephemeral=True)
        return ref

    async def close(self) -> None:
        await self.run.sessions.unregister(self.ref)

    async def ask_as_new(self, url: str, note: Callable[[int, str], str]):
        """One read by a visitor who was never here and brings no cookie: a server sets one only for such a visitor."""
        await self.close()
        self.ref = self._new_visitor()
        return await self.ask(url, note)

    async def ask(self, url: str, note: Callable[[int, str], str], headers: dict | None = None, first_bytes: int | None = None):
        from harness.run_context import TypedRequest
        if self.in_pack >= self.limits.per_pack or self.spent >= self.limits.per_run:
            raise PackEnded("the limit of requests for one pack or one run was reached")
        self.spent, self.in_pack = self.spent + 1, self.in_pack + 1
        out = await self.run.target_transport().execute(
            TypedRequest("GET", url, headers=dict(headers or {}), answer_note=note, first_bytes=first_bytes),
            capability=LEG, session_ref=self.ref, case_ref=self.case_ref, max_redirects=0)
        if not out.executed:
            self.spent, self.in_pack = self.spent - 1, self.in_pack - 1
            raise PackEnded(f"a request was not sent ({out.error or out.outcome})", out.guardrail)
        if not out.ok or out.status is None:
            raise PackEnded("the target did not answer a request")
        own = out.status == 503 and self.own_503 and re.search(self.own_503, out.body or "")
        if not own and (why := throttled(out.status)):
            raise PackEnded(why)
        if vendor := intermediary_block(out.body or ""):
            raise PackEnded(f"a {vendor} page answered, not the application")
        if out.status in (404, 410):
            self.absent.add(url)
        return out


class _PackCheck:
    def __init__(self, visitor: Visitor, pack: Pack, exchanges: list[HttpExchange], asked: Callable[[str], int | None],
                 advisories: AdvisorySnapshot | None = None):
        self.advisories = advisories        # the operator's own file, read before the run; nothing is asked outside
        self.visitor, self.pack, self.exchanges, self.asked = visitor, pack, exchanges, asked
        self.origin = visitor.origin

    async def recognise(self) -> str:
        found = signs_of(self.pack, self.exchanges)
        if len(found) >= 2:
            return "seen in the captures: " + ", ".join(found.values())
        if not found:
            return ""
        for path, markers in self.pack.fixed:
            url = self.origin + path
            if self.asked(url) in (404, 410):
                continue

            def is_it(out, markers=markers) -> bool:
                return out.status == 200 and _all(markers, (out.body or "")[:MAX_SCAN])

            def note(status: int, body: str, markers=markers) -> str:
                return f"{sum(bool(re.search(m, body[:MAX_SCAN])) for m in markers)} of {len(markers)} signs"
            if is_it(await self.visitor.ask(url, note)) and not is_it(await self.visitor.ask(beside(url), note)):
                return f"seen in the captures: {', '.join(found.values())}; {path} answers as only {self.pack.label} does"
        return ""

    def _urls(self, item: Item) -> list[tuple[str, str]]:
        """(address, the random word in it) for each path of an item."""
        seen: list[str] = []
        if item.seen:
            for ex in self.exchanges:
                texts = [ex.url, (ex.response_body or "")[:MAX_SCAN]]
                seen += [m.group(0) for text in texts for m in re.finditer(item.seen, text) if ".." not in m.group(0)]
            seen = list(dict.fromkeys(seen))[:MAX_SEEN]
        out = []
        for path in item.paths:
            token = word() if "{token}" in path else ""
            paths = [path.replace("{seen}", s) for s in seen] if "{seen}" in path else [path]
            out += [(self.origin + p.replace("{token}", token), token) for p in paths]
        return out

    async def item(self, item: Item) -> Tried:
        if item.proof == "shown":
            return await self._shown(item)
        if item.proof == "signed":
            return await self._signed(item)
        last = Tried(item, "nothing_to_ask")
        for url, token in self._urls(item):
            if self.asked(url) in (404, 410):
                last = Tried(item, "asked_before", url)
                continue
            last = await self._page(item, url, token)
            if last.status in ("confirmed", "observed"):
                break
        return last

    async def _page(self, item: Item, url: str, token: str) -> Tried:
        facts: list[str] = []

        async def read(at: str, expected: str = "") -> tuple[bool, str]:
            out = await self.visitor.ask(at, lambda s, b: "its version was looked for" if item.proof == "version" else
                                         read_page(item, s, b, expected) or "not this page",
                                         headers={"Range": f"bytes=0-{FIRST_BYTES - 1}"} if item.proof == "dump" else None,
                                         first_bytes=FIRST_BYTES if item.proof == "dump" else None)
            found = read_page(item, out.status, out.body, expected, out.headers)
            if found is not None:
                facts[:] = [found]
            return found is not None, artifact_id_of(out)
        first, baseline = await read(url, token)
        if not first:
            return Tried(item, "not_seen", url)
        said = facts[0]
        refs: dict[bool, list[str]] = {True: [], False: []}
        template = [p for p in item.paths if "{token}" in p]
        turns = iter(range(READ_REPEATS))

        async def attack() -> bool:
            at, expected = url, token
            if template:
                expected = word()
                at = url.replace(token, expected)
            is_it, ref = await read(at, expected)
            refs[True].append(ref)
            return is_it

        async def control() -> bool:
            expected = word()
            known = f"{self.known_page(url)}?hx={expected}"
            at = known if item.proof == "echo" or next(turns) % 2 else beside(url)
            is_it, ref = await read(at, expected)
            refs[False].append(ref)
            return not is_it
        if not await follows(attack, control):
            return Tried(item, "not_held", url, note="a control answered like it, or its answer changed")
        if item.proof == "version":
            said += "; " + known_flaws(self.advisories, item.ecosystem, item.package, said.removeprefix("version "))
        return self._proven(item, url, said, baseline, refs)

    @staticmethod
    def _proven(item: Item, url: str, facts: str, baseline: str, refs: dict[bool, list[str]]) -> Tried:
        return Tried(item, "observed" if item.observation else "confirmed", url, facts, "", baseline, refs[True][-1],
                     tuple(refs[False][-2:]))

    def known_page(self, url: str) -> str:
        """A page of the application that is not the asked one: a captured one, else the root."""
        for ex in self.exchanges:
            at = ex.url.split("?", 1)[0].split("#", 1)[0]
            if (ex.method or "GET").upper() == "GET" and ex.response_status == 200 and at != url:
                return at
        return self.origin + "/"

    # -- a cookie signed with a published key ---------------------------------------------------------
    async def _signed(self, item: Item) -> Tried:
        last = Tried(item, "nothing_to_ask")
        for path in item.paths:
            url = self.origin + path
            if self.asked(url) in (404, 410):
                continue

            async def cookie(at: str = url) -> tuple[str, str]:
                out = await self.visitor.ask_as_new(at, lambda _s, _b: "only its cookie was looked at")
                return _cookies(out.headers).get(item.cookie, ""), artifact_id_of(out)
            made, baseline = await cookie()
            if not made:
                continue
            last = Tried(item, "not_seen", url)
            fits = next(((what, key) for what, key in item.keys if signed_with(item.scheme, made, key)), None)
            if fits is None:
                continue
            refs: dict[bool, list[str]] = {True: [], False: []}

            async def side(attacking: bool, key: str = fits[1]) -> bool:
                value, ref = await cookie()
                refs[attacking].append(ref)
                return bool(value) and signed_with(item.scheme, value, key if attacking else word()) is attacking
            if await follows(lambda: side(True), lambda: side(False)):
                return self._proven(item, url, f"the cookie {item.cookie} made for us is signed with {fits[0]}", baseline, refs)
            last = Tried(item, "not_held", url, note="a later cookie was not signed with that key")
        return last

    # -- a page of the run that a visitor is refused ----------------------------------------------------
    async def _shown(self, item: Item) -> Tried:
        last, tried = Tried(item, "nothing_to_ask"), 0
        for ex in self.exchanges:
            logged_in = {str(k).lower() for k in ex.request_headers or {}} & {"cookie", "authorization"}
            if tried >= MAX_SEEN or not logged_in or (ex.method or "GET").upper() != "GET" or not ex.response_body \
                    or refusal(ex.response_status, ex.response_body) or not re.search(item.address, urlsplit(ex.url).path) \
                    or not _all(item.markers, ex.response_body):
                continue
            tried += 1
            granted = (ex.response_status, ex.response_body)

            async def ask(url: str, headers: dict | None = None):
                return await self.visitor.ask(url, lambda s, _b: f"HTTP {s}, compared with the captured answer", headers)
            refused_url = ex.url if item.header else absent_url(ex.url, None)
            refused = await ask(refused_url)
            if access_shown((refused.status, refused.body), granted):
                last = Tried(item, "not_seen", ex.url, note="a visitor gets this page anyway")
                continue
            last = Tried(item, "not_seen", ex.url)
            for value in item.values or ("",):
                headers = {item.header: value} if item.header else None
                baseline: list[str] = []

                def shows(out, refused=refused, granted=granted) -> bool:
                    return _all(item.markers, out.body or "") and bool(
                        access_shown((out.status, out.body), granted, [(refused.status, refused.body)]))
                first = await ask(ex.url, headers)
                if not shows(first):
                    continue
                baseline.append(artifact_id_of(first))
                refs: dict[bool, list[str]] = {True: [], False: []}

                async def attack(url: str = ex.url, headers: dict | None = headers, shows=shows) -> bool:
                    out = await ask(url, headers)
                    refs[True].append(artifact_id_of(out))
                    return shows(out)

                async def control(url: str = refused_url, granted=granted) -> bool:
                    out = await ask(url, {item.header: word()} if item.header else None)
                    refs[False].append(artifact_id_of(out))
                    return not access_shown((out.status, out.body), granted)
                if await follows(attack, control):
                    how = f"with the header {item.header}" if item.header else "without a login"
                    return self._proven(item, ex.url, f"the page of a logged-in user came {how}", baseline[0], refs)
                last = Tried(item, "not_held", ex.url, note="its answer changed")
        return last


def word() -> str:
    return "hx" + secrets.token_hex(6)


def beside(url: str) -> str:
    """A random address in the same folder, with the same ending."""
    folder, _, name = url.split("?", 1)[0].rstrip("/").rpartition("/")
    ending = "/" if url.endswith("/") else "." + name.rsplit(".", 1)[1] if "." in name else ""
    return f"{folder}/{word()}{ending}"


async def check_origin(run, origin: str, packs: Iterable[Pack], exchanges: Iterable[HttpExchange], limits: Limits,
                       case_for: Callable[[HttpExchange], str], advisories: AdvisorySnapshot | None = None) -> Report:
    """Every pack that is switched on, on the application's own origin."""
    report, own = Report(), [e for e in exchanges if "{0.scheme}://{0.netloc}".format(urlsplit(e.url)) == origin]
    observations = getattr(run, "observations", None)
    before: dict[str, int | None] = {}

    def asked(url: str) -> int | None:
        if url in visitor.absent:
            return 404
        if url not in before:       # as other checks left it: our own reads do not count
            before[url] = observations.asked_status(url) if observations is not None else None
        return before[url]
    visitor = Visitor(run, origin, limits, case_for)
    calibrated = False
    try:
        for pack in packs:
            entry = PackReport(pack)
            report.packs.append(entry)
            visitor.in_pack, visitor.own_503 = 0, pack.own_503
            try:
                check = _PackCheck(visitor, pack, own, asked, advisories)
                entry.recognised = await check.recognise()
                if not entry.recognised:
                    entry.reason = "the platform was not recognised"
                    continue
                if not calibrated:
                    calibrated = True
                    out = await visitor.ask(f"{origin}/{word()}", lambda s, _b: f"HTTP {s} for a random address")
                    report.answers_everything = out.status == 200
                for item in pack.items:
                    entry.tried.append(await check.item(item))
            except PackEnded as ended:
                entry.reason, entry.guardrail = str(ended), ended.guardrail
            finally:
                entry.requests = visitor.in_pack
    finally:
        report.requests = visitor.spent
        await visitor.close()
    return report


def finding_records(report: Report):
    """(finding, ValidationResult or None, exchange) for everything to report."""
    for entry in report.packs:
        for t in entry.tried:
            if t.status not in ("confirmed", "observed"):
                continue
            item, confirmed = t.item, t.status == "confirmed"
            summary = f"{'' if confirmed else 'Observation: '}{entry.pack.label}: {item.title} ({item.cwe})"
            evidence = (f"{t.url}: {t.facts}. {entry.pack.label} was recognised, {entry.recognised}. Read "
                        f"{READ_REPEATS} times in a random order with as many controls ({item.control.replace('_', ' ')}), "
                        f"which never answered so. No answer was stored. Source: {item.source}")
            exchange = HttpExchange(url=t.url, method="GET")
            finding = {"vulnerability_class": item.cls, "severity": item.severity if confirmed else "info",
                       "confidence": 0.93 if confirmed else 0.3, "confirmed": False, "summary": summary, "evidence": evidence,
                       "basis": "derived", "validator": LEG, "method": "GET", "url": t.url, "suggested_test": item.fix,
                       "platform_item": item.id}
            if not confirmed:
                yield finding, None, exchange
                continue
            yield finding, ValidationResult(
                LEG, "confirmed", item.cls, confidence=0.93, severity=item.severity, summary=summary, evidence=evidence,
                mechanism_classes=(item.cls,)).with_artifacts(baseline=t.baseline, attack=t.attack, controls=t.controls), exchange


class PlatformPacksValidator(Validator):
    """Registry entry. The check runs once per engagement (platform_pack_run.py), never on a captured exchange."""
    name = LEG
    finding_classes = set(CLASSES)
    active = True
    effects = frozenset({fx.READS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, packs=(), limits: Limits | None = None, run_context=None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.packs, self.limits = tuple(packs), limits or Limits()
        self.run_context = run_context

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return False

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        why = f"{LEG}: runs once per engagement, not on a captured request; nothing was sent"
        return ValidationResult(LEG, "skipped", finding.vulnerability_class, summary=why, limitation=why)


__all__ = ["CLASSES", "FINDING_CLASS", "LEG", "Limits", "PlatformPacksValidator", "Report", "check_origin",
           "finding_records", "read_page", "signed_with", "signs_of"]
