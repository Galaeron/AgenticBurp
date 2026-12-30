"""
Excessive-trust-in-client-side-controls confirmation leg (business logic).

A price/amount/total that the SERVER should own is instead taken from a
client-supplied request field (a hidden form input, a JSON value). The bug is
confirmed by TAMPERING that field to a distinctive sentinel value and observing
the server REFLECT it back on an independent read (the cart/order summary), i.e.
the server stored the attacker-chosen amount rather than its own authoritative
price. A server that ignores the client value and re-derives its own price shows
the real amount instead, so the sentinel is absent and this stays un-confirmed.

Safe + non-destructive: the tamper is a normal add-to-cart/update write (gated by
validators.allow_mutating_replay); NO checkout/purchase is performed -- the proof
is that the amount was trusted, read back from the cart, not an order placed.

Beyond a price, the same flaw class covers any field whose value the server
should own or constrain (recognised by key semantics and value shape, never a
per-application key list), each tampered with adversarial values:

  payment   a payment mode/method/source/instrument id -> empty, "none", a
            nonexistent value (or null)
  plan      a plan/tier/membership/subscription name -> a higher tier
  quantity  a quantity/count -> a negative, a zero and a huge value
  currency  a currency code -> another currency (a mismatch)
  coupon    a coupon/voucher/promo code -> a code that does not exist
  authority a role, an approval/verified/paid flag, a lifecycle status -> the
            privileged value

Each runs the untampered request first as a control. A tamper is confirmed only
when the server accepts it AND shows the effect took hold: a read-back of the
created or updated object storing the tampered value, a reissued token whose
role/tier claims changed, a state read that changed, or a changed total. A
payment tamper also needs the untampered control to be refused (the legitimate
payment fails, the unpaid one succeeds); a captured payment that succeeded is
never replayed, so nothing is paid twice. Every object a probe creates is
deleted and its removal verified; an update is written back to its untampered
value. A state change with no undo route (a granted membership) is named in the
result.
"""
from __future__ import annotations
from harness import scope_lock

import base64
import json
import re
import secrets
from dataclasses import dataclass, field as dc_field
from typing import Any
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import httpx

from harness import global_throttle
from harness.intermediary_block import throttled
from harness.models import Finding, HttpExchange
from harness import guardrails
from harness.private_sends import Keeper
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .routing import LabelRule
from .base import Validator, ValidationResult
from harness.access_shown import refusal, visible_text
from .readiness import Refusal, needs_writes
from .injection_targets import replay_headers
from . import effects as fx
from . import body_encoding, encoding_parity
from .client_trust_writes import PARITY_RETRY_DEFAULT_WRITES, _Obs, _same, _with  # noqa: F401
from .send_failures import attach_guardrail, refusal_guardrail, write_shortfall
from harness.trust_fields import (
    _CSRF_KEYS,
    _Field,
    _flat,
    _json,
    _numeric,
    _parse,
    _value_field,
    trust_fields,
)

# Re-read targets that commonly render a stored cart/order amount.
_SUMMARY_PATHS = ("/cart", "/basket", "/checkout", "/order", "/orders",
                  "/cart/summary", "/my-account")


def _encode(fields: dict, kind: str) -> str:
    return body_encoding.encode(fields, kind).body


def _formats(cents: int) -> list[str]:
    """Distinctive renderings of a cents amount to look for in a summary page."""
    dollars = f"{cents // 100}.{cents % 100:02d}"
    return [dollars, str(cents)]


# Flattened keys that name a sum the user may be meant to choose.
_USER_CHOSEN = frozenset({"amount", "value"})


def _smaller_amount(original: str, shown: str) -> int:
    """A positive amount below the captured one whose rendering is not in `shown`; 0
    when there is none. The upper nine tenths of the range, so it stays distinctive."""
    top = _numeric(original) or 0
    low = max(1, top // 10)
    for _ in range(50 if top > 1 else 0):
        pick = low + secrets.randbelow(top - low)
        if not _shows_amount(shown, _formats(pick)[0]):
            return pick
    return 0


def _shows_amount(text: str, amount: str) -> bool:
    return re.search(rf"(?<![\d.,]){re.escape(amount)}(?!\d|[.,]\d)", text or "") is not None


_TURNED_DOWN = re.compile(
    r"\b(?:cannot|can't|can not|could not|couldn't|unable|not (?:valid|allowed|accepted|possible|available|correct)|"
    r"invalid|incorrect|wrong|reject\w*|refus\w*|declin\w*|denied|mismatch|does not match|error|failed)\b", re.I)


# A value named as what is to be paid, with its amount right after it.
_PAYABLE = r"(?:total|amount[ _]?(?:due|charged|payable)|(?:you|to) pay|balance[ _]?due|charged)"
_NOT_PAYABLE = r"(?:saving|saved|discount|off\b|before|was\b|offer|request|suggest|propos)"


def _payable(body: str, amount: str) -> bool:
    """Whether the page names `amount` as its total, amount due or amount charged."""
    return re.search(rf"\b\w*{_PAYABLE}\b(?:(?!{_NOT_PAYABLE})[^\d]){{0,30}}{re.escape(amount)}(?!\d|[.,]\d)",
                     visible_text(body), re.I) is not None


def _refused_price(body: str, amount: str) -> str:
    """Why a page that shows the smaller amount turns it down, or ""."""
    for piece in re.split(r"<[^>]+>|\n", body or ""):
        if _shows_amount(piece, amount) and _TURNED_DOWN.search(piece):
            return "the page names it in a refusal"
    return "the page is a refusal" if refusal(200, body or "") else ""


def _unclear_price(body: str, amount: str, case: "_ValueCase", *, own_answer: bool) -> str:
    """Why a page that shows the smaller amount does not settle whether it was
    accepted, or "". On a later read, a total that carries it settles it, unless the
    page names the captured amount as payable too (a line total and an order total)."""
    original = _formats(_numeric(case.original) or 0)[0]
    if not own_answer and _payable(body, amount) and not _payable(body, original):
        return ""
    if _shows_amount(body, original):
        return f"the captured amount ${original} is still shown beside it"
    captured = case.exchange.response_body or ""
    if own_answer and captured and not _shows_amount(captured, original):
        return "only the answer to the write repeats it, where the captured answer showed no amount"
    return ""


def exchange_path(exchange: HttpExchange) -> str:
    return f"{(exchange.method or 'POST').upper()} {urlsplit(exchange.url).path}"


# Claims and state fields that carry a principal's privilege, tier or standing.
_AUTHORITY_CLAIM = re.compile(
    r"^(?:role|roles|tier|plan|membership|membershiptype|membershiplevel|subscription|"
    r"subscriptiontype|subscriptiontier|accounttype|usertype|accesslevel|group|groups|permission|"
    r"permissions|scope|scopes|entitlement|entitlements|privilege|privileges|isadmin|admin|"
    r"premium|ispremium|vip|isvip|paid|ispaid|verified|isverified|status)$")
_MONEY_FIELD = re.compile(r"^(?:total|subtotal|grandtotal|ordertotal|amount|totalamount|price|"
                          r"totalprice|cost|totalcost|balance|due|amountdue)$")
_DISCOUNT_FIELD = re.compile(r"^(?:discount|discountamount|discounttotal|savings|saved|reduction|"
                             r"couponvalue|vouchervalue|promovalue)$")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{4,})$")
_ID_KEYS = frozenset({"id", "uuid", "guid"})   # flattened: "_id" is "id"
# Families whose accepted tamper changes a principal's standing: one is enough.
_STATEFUL = frozenset({"payment", "plan", "authority"})
_LABEL = {"payment": "payment source", "plan": "plan/tier", "quantity": "quantity",
          "currency": "currency", "coupon": "discount code", "authority": "privilege/status"}


def has_trust_shape(exchange: HttpExchange) -> bool:
    """The leg's targeting predicate: a POST/PUT/PATCH whose body carries an integer
    price/amount/total or another server-owned field (payment source, plan/tier,
    quantity, currency, coupon, role/status/verified flag)."""
    if (exchange.method or "").upper() not in ("POST", "PUT", "PATCH"):
        return False
    fields, kind = _parse(exchange.request_body or "")
    return _value_field(fields) is not None or bool(trust_fields(fields, kind))


def _unwrap(doc):
    """The object a JSON answer is about: `data` when it wraps one, else the answer."""
    if isinstance(doc, dict) and isinstance(doc.get("data"), dict):
        return doc["data"]
    return doc if isinstance(doc, dict) else None


def _leaf(obj, path: tuple):
    """`obj` at `path`, each key matched case- and separator-insensitively; also the
    leaf name at the top level (a nested field may come back flat). (found, value)."""
    def get(o, key):
        if not isinstance(o, dict):
            return False, None
        if key in o:
            return True, o[key]
        want = _flat(key)
        for k, v in o.items():
            if _flat(k) == want:
                return True, v
        return False, None
    cur, ok = obj, True
    for p in path:
        ok, cur = get(cur, p)
        if not ok:
            break
    if ok:
        return True, cur
    return get(obj, path[-1]) if len(path) > 1 else (False, None)


def _flatten(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}{k}.")
    elif prefix:
        yield prefix[:-1], obj


def _authority_state(obj) -> dict:
    """{dotted path: value} of the privilege/tier fields in `obj`."""
    out = {}
    for path, value in _flatten(obj if isinstance(obj, dict) else {}):
        if not _AUTHORITY_CLAIM.match(_flat(path.rsplit(".", 1)[-1])):
            continue
        if isinstance(value, str) and value.strip().lower() in _ENVELOPE:
            continue   # a response envelope ("status": "success"), not a standing
        out[path] = json.dumps(value, sort_keys=True) if isinstance(value, list) else value
    return out


_ENVELOPE = frozenset({"success", "ok", "error", "fail", "failed", "failure"})


def _by_leaf(state: dict, path: str):
    """`state` at `path`, or at the one entry with the same leaf name: a token claim
    "data.role" and a response field "role" describe the same standing."""
    if path in state:
        return True, state[path]
    leaf = _flat(path.rsplit(".", 1)[-1])
    hits = [v for p, v in state.items() if _flat(p.rsplit(".", 1)[-1]) == leaf]
    return (True, hits[0]) if len(hits) == 1 else (False, None)


def _jwt_claims(token: str) -> dict:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        payload = json.loads(base64.urlsafe_b64decode(part.encode()))
    except (ValueError, IndexError, TypeError):
        return {}
    return _authority_state(payload) if isinstance(payload, dict) else {}


def _claims_in(texts) -> dict:
    """The privilege/tier claims of the first decodable JWT among `texts`."""
    for text in texts:
        for token in _JWT.findall(str(text or "")):
            claims = _jwt_claims(token)
            if claims:
                return claims
    return {}


def _elevations(before: dict, after: dict) -> list[str]:
    """Privilege/tier values that changed from `before` to `after` (a new truthy flag
    or an "admin" value also counts). Values only, never a token."""
    out = []
    for path, value in after.items():
        known, prior = _by_leaf(before, path)
        if known:
            if not _same(prior, value):
                out.append(f"{path}: {prior!r} -> {value!r}")
        elif value is True or str(value).lower() == "admin":
            out.append(f"{path}: (absent) -> {value!r}")
    return out


def _money(obj) -> dict:
    return {p: v for p, v in _flatten(obj if isinstance(obj, dict) else {})
            if _MONEY_FIELD.match(_flat(p.rsplit(".", 1)[-1]))
            and isinstance(v, (int, float)) and not isinstance(v, bool)}


def _discounts(obj) -> dict:
    return {p: v for p, v in _flatten(obj if isinstance(obj, dict) else {})
            if _DISCOUNT_FIELD.match(_flat(p.rsplit(".", 1)[-1]))
            and isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0}


def response_doc(text):
    """The object a write's JSON response is about (the leg's echo), or None."""
    return _unwrap(_json(text))


def negative_amount(doc) -> str | None:
    """Strong evidence that a quantity tamper took hold: the server computed a
    negative amount (total, price, ...) in `doc`. Pure; the Burp plane's
    workflow_replay_compare judge shares it with the leg."""
    neg = {p: v for p, v in _money(doc).items() if v < 0}
    if not neg:
        return None
    p, v = next(iter(neg.items()))
    return f"the server computed a negative amount ({p}={v})"


def echoed(echo, path: tuple, key: str, value) -> str | None:
    """Weak evidence: the write's own response echoed the tampered value (no
    independent read showed it stored). Pure; shared with the Burp plane's judge."""
    found, got = _leaf(echo, path)
    if found and _same(got, value):
        return f"the response echoed {key}={got!r}, but no independent read showed it stored"
    return None


def _created_id(obj) -> str:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _flat(k) in _ID_KEYS and isinstance(v, (int, str)) and not isinstance(v, bool) and str(v):
                return str(v)
    return ""


def _ends_with_id(url: str) -> bool:
    segments = [s for s in urlsplit(url or "").path.split("/") if s]
    return bool(segments) and bool(_ID_SEGMENT.match(segments[-1]))


def _item_url(collection_url: str, oid: str) -> str:
    parts = urlsplit(collection_url)
    return urlunsplit((parts.scheme, parts.netloc,
                       parts.path.rstrip("/") + "/" + quote(str(oid), safe=""), "", ""))


def _gone(resp) -> bool:
    """A verification read shows the object is gone."""
    if resp is None:
        return False
    if resp.status_code in (404, 410):
        return True
    if 200 <= resp.status_code < 300:
        text = (resp.text or "").strip()
        if text in ("", "null", "{}", "[]"):
            return True
        doc = _json(text)
        return isinstance(doc, dict) and "data" in doc and doc["data"] in (None, {}, [])
    return False


@dataclass
class _ValueCase:
    """One price/amount tamper: the captured write, its value field and the
    sentinel amount (set by _value_case), then the write's answer, the pages read
    back and the reads that got no response. One per call."""
    exchange: HttpExchange
    fields: dict
    kind: str
    vkey: str
    original: str
    sentinel: int
    method: str
    origin: str
    refresh_failures: list[str] = dc_field(default_factory=list)
    resp: Any = None
    wanted: list[str] = dc_field(default_factory=list)
    pages: list[str] = dc_field(default_factory=list)
    read_from: list[str] = dc_field(default_factory=list)   # the address of each page, "" for the write's answer
    before: dict[str, str] = dc_field(default_factory=dict)  # address -> its text before the write
    targets: list[str] = dc_field(default_factory=list)
    refused: str = ""
    held: Any = None                 # the guardrail behind `refused`
    errors: list[str] = dc_field(default_factory=list)


@dataclass
class _StateRun:
    """One server-owned-field check: the captured write and the field to tamper,
    then the control and tamper writes, the state reads around them, the
    write-back, and what was left behind or never answered. One per call."""
    exchange: HttpExchange
    fields: dict
    kind: str
    cand: _Field
    method: str
    url: str
    headers: dict
    read_headers: dict
    label: str
    stateful: bool
    on_item: bool
    session: dict
    ckey: str | None
    ctl: _Obs
    refresh_failures: list[str] = dc_field(default_factory=list)
    errors: list[str] = dc_field(default_factory=list)
    leftovers: list[str] = dc_field(default_factory=list)   # created objects whose removal was not verified
    tries: list[_Obs] = dc_field(default_factory=list)
    before: Any = None
    after: Any = None
    restored: bool | None = None
    refused_by_gate: str = ""
    held: Any = None                 # the guardrail behind `refused_by_gate`
    case_ref: str = ""               # the finding its writes are charged to
    alt: Any = None                  # encoding_parity.Retry, when other encodings were tried


@dataclass
class _StateReport:
    """What a server-owned-field verdict reports whatever its status: the writes
    sent (evidence), the cleanup line, the artifacts, and the first tamper that
    took hold. One per verdict."""
    name: str
    cleanup: str
    evidence: str
    artifacts: dict
    hit: _Obs | None

    def result(self, status, summary, confidence=0.0, extra="", attack=None):
        return ValidationResult(
            self.name, status, "business_logic", confidence=confidence,
            summary=summary + self.cleanup, evidence=self.evidence + (" " + extra if extra else "")
        ).with_artifacts(attack=attack.resp if attack is not None else None, **self.artifacts)


class ClientTrustValidator(Validator):
    name = "client_trust"

    @classmethod
    def readiness(cls, q):
        # The tamper is a write and a granted plan/membership may
        # have no undo, so the drive needs explicit mutating permission too.
        if q.method not in {"POST", "PUT", "PATCH"}:
            return Refusal("unsupported", "unsupported_method",
                           "client-trust tampers a captured POST/PUT/PATCH write")
        if not has_trust_shape(q.exchange):
            return Refusal("unsupported", "no_trust_field",
                           "the captured body has no server-owned field to tamper")
        refusal = needs_writes(q, "client-trust tampers require explicit mutating replay permission")
        if refusal is not None:
            return refusal
        q.mechanism = "client_trust.tamper"
        return None
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("client_trust", "business", "client-side", "price",
                                           "excessive trust", "logic_flaw"))
    finding_classes = {
        "business_logic", "business logic", "business logic vulnerability",
        "client_side_controls", "client-side controls", "excessive trust",
        "price_manipulation", "price manipulation", "logic_flaw", "logic flaw",
    }
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 encoding_parity: bool = False):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.encoding_parity = encoding_parity is True   # validators.encoding_parity.enabled

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "business_logic", summary=why,
                                guardrail=guardrail.to_dict() if guardrail else None)

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        if not super().applies(finding, exchange):
            return False
        return has_trust_shape(exchange)

    async def _send(self, client, method, url, headers, body, restore_ref: str = ""):
        await global_throttle.acquire(self.run_context)
        return await client.request(method, url, headers=headers or None, content=body or None,
                                    **({"restore_ref": restore_ref} if restore_ref else {}))

    def _headers(self, exchange) -> dict:
        return {k: v for k, v in (exchange.request_headers or {}).items()
                if k.lower() not in ("content-length", "host")}

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope", guardrails.make("scope"))
        if not self.run_context.gate.config.allow_mutating_replay:
            return self._skip("client-trust tamper is a mutating write; needs validators.allow_mutating_replay",
                              guardrails.make("mutating_replay_off"))
        fields, kind = _parse(exchange.request_body or "")
        if _value_field(fields) is not None:
            return await self._validate_value(finding, exchange)
        found = trust_fields(fields, kind)
        status = exchange.response_status
        if status is not None and 200 <= status < 300:
            # A captured payment that went through is never replayed: it would pay again.
            paid = [f for f in found if f.family == "payment"]
            found = [f for f in found if f.family != "payment"]
            if paid and not found:
                return self._skip(
                    f"the captured {(exchange.method or 'POST').upper()} with {paid[0].key}="
                    f"{paid[0].original!r} succeeded (HTTP {status}); replaying a payment that went "
                    f"through would pay again, so no payment-source tamper was sent")
        if not found:
            return self._skip("no server-owned field (price/amount/total, payment source, plan/tier, "
                              "quantity, currency, coupon, role/status flag) in the request body")
        return await self._validate_state(exchange, fields, kind, found[0], finding.finding_id or "")

    async def _validate_value(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        """The price/amount path: a sentinel amount reflected on a summary read.
        A driver over _value_case, _value_write, _value_reads and _value_verdict."""
        case, case_ref = self._value_case(exchange), finding.finding_id or ""
        if isinstance(case, ValidationResult):
            return case
        short = write_shortfall(self.run_context, self.name, case_ref, case.method, 1, "the tampered write")
        if short is not None:
            return self._skip(*short)
        try:
            async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context, case_ref=case_ref, timeout=self.timeout,
                                        follow_redirects=True, verify=False) as client:
                await self._value_before(case, client)
                rejected = await self._value_write(case, client)
                if rejected is not None:
                    return rejected
                await self._value_reads(case, client)
        except SafetyGateBlocked as e:
            return ValidationResult(
                self.name, "blocked", "business_logic", confidence=0.0,
                summary=f"Client-trust check incomplete: the tampered write was refused by the "
                        f"safety gate ({e.decision.reason}); not a negative result",
                evidence=f"No tampered {case.vkey} write reached {exchange.url}.",
                guardrail=refusal_guardrail(e.decision))
        except httpx.HTTPError as e:
            return ValidationResult(self.name, "error", "business_logic",
                                    summary=f"request failed: {e.__class__.__name__}")
        return self._value_verdict(case)

    def _value_case(self, exchange: HttpExchange) -> "ValidationResult | _ValueCase":
        """Scope, permission, the value field and the sentinel amount; a skip when
        the write cannot be tampered."""
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope", guardrails.make("scope"))
        if not self.run_context.gate.config.allow_mutating_replay:
            return self._skip("client-trust tamper is a mutating write; needs validators.allow_mutating_replay",
                              guardrails.make("mutating_replay_off"))

        fields, kind = _parse(exchange.request_body or "")
        vkey = _value_field(fields)
        if vkey is None:
            return self._skip("no server-owned value field (price/amount/total) in the request body")
        if _flat(vkey) in _USER_CHOSEN:
            other = next((k for k in fields if _flat(k) not in _USER_CHOSEN
                          and _value_field({k: fields[k]}) is not None), None)
            if other is None:
                return self._skip(f"{vkey!r} alone may be a sum the user is meant to choose (a transfer, a "
                                  f"donation), so a changed one shows nothing; no write was sent")
            vkey = other
        original = str(fields.get(vkey))
        # Always below the captured amount: the check never moves more than the user did.
        sentinel = _smaller_amount(original, exchange.response_body or "")
        if not sentinel:
            return self._skip(f"no smaller positive amount than the captured {vkey}={original} to try")
        method = (exchange.method or "POST").upper()
        p = urlsplit(exchange.url)
        return _ValueCase(exchange, fields, kind, vkey, original, sentinel, method, f"{p.scheme}://{p.netloc}")

    async def _value_before(self, case: "_ValueCase", client) -> None:
        """The summary pages before the write, when the run can afford them: a page may
        show the smaller amount already. The amount is then picked to be on none."""
        remaining = getattr(self.run_context.budget, "remaining", None)
        targets = list(dict.fromkeys([case.exchange.url] + [case.origin + sp for sp in _SUMMARY_PATHS]))
        if remaining is not None and remaining < 2 * len(targets) + 2:
            return
        headers = {k: v for k, v in self._headers(case.exchange).items() if k.lower() != "content-type"}
        for t in targets:
            try:
                rr = await self._send(client, "GET", t, headers, None)
            except httpx.HTTPError:
                continue
            if not throttled(rr.status_code):
                case.before[t] = rr.text or ""
        case.sentinel = _smaller_amount(
            case.original, " ".join([case.exchange.response_body or "", *case.before.values()])) or case.sentinel

    async def _value_write(self, case: "_ValueCase", client) -> ValidationResult | None:
        """The write with the sentinel amount (on a refreshed CSRF token when the
        write is token-bound); a result when it was rejected, else None."""
        exchange, fields, kind, vkey, sentinel = case.exchange, case.fields, case.kind, case.vkey, case.sentinel
        refresh_failures = case.refresh_failures
        tampered = dict(fields)
        tampered[vkey] = str(sentinel)
        # Refresh an in-session CSRF token if the write is token-bound.
        ckey = next((k for k in fields if _CSRF_KEYS.search(str(k))), None)
        if ckey is not None:
            tampered = await self._refresh_csrf(client, exchange, tampered, ckey, kind,
                                                refresh_failures)
        resp = case.resp = await self._send(client, case.method, exchange.url,
                                            self._headers(exchange), _encode(tampered, kind))
        if resp.status_code >= 400 and refresh_failures:
            return ValidationResult(
                self.name, "inconclusive", "business_logic", confidence=0.0,
                summary=f"Client-trust check incomplete: the in-session CSRF token could not be "
                        f"refreshed ({'; '.join(refresh_failures[:3])}), so the rejected write "
                        f"(HTTP {resp.status_code}) may be the stale token; not a negative result",
                evidence=f"POST {exchange.url} with {vkey}={sentinel} and the captured {ckey} "
                         f"→ {resp.status_code}; the source page that mints a fresh {ckey} "
                         f"never answered.")
        if throttled(resp.status_code):
            return ValidationResult(
                self.name, "inconclusive", "business_logic", confidence=0.0,
                summary=f"Client-trust check incomplete: the tampered {vkey} write: "
                        f"{throttled(resp.status_code)}; not a negative result")
        if resp.status_code >= 400:
            return ValidationResult(
                self.name, "not_confirmed", "business_logic", confidence=0.0,
                summary=f"Tampered {vkey} write rejected (HTTP {resp.status_code}).",
                evidence=f"POST {exchange.url} with {vkey}={sentinel} → {resp.status_code}.")
        return None

    async def _value_reads(self, case: "_ValueCase", client) -> None:
        """Read the write's own answer page and each summary page; a read that got no
        response is recorded (a gate refusal ends the reads)."""
        resp = case.resp
        case.wanted = _formats(case.sentinel)
        read_headers = {k: v for k, v in self._headers(case.exchange).items()
                        if k.lower() != "content-type"}
        case.pages, case.read_from = [resp.text or ""], [""]
        case.targets = list(dict.fromkeys([str(resp.url)] + [case.origin + sp for sp in _SUMMARY_PATHS]))
        for t in case.targets:
            try:
                rr = await self._send(client, "GET", t, read_headers, None)
                if throttled(rr.status_code):
                    case.errors.append(f"GET {t}: {throttled(rr.status_code)}")
                    continue
                case.pages.append(rr.text or "")
                case.read_from.append(t)
            except SafetyGateBlocked as e:
                # Nothing more can send once the gate refuses (budget, scope).
                case.refused, case.held = e.decision.reason, guardrails.from_authorization(e.decision)
                break
            except httpx.HTTPError as e:
                case.errors.append(f"GET {t}: {e.__class__.__name__}")
                continue

    def _value_verdict(self, case: "_ValueCase") -> ValidationResult:
        """Confirmed when a page shows the sentinel amount and did not before the write."""
        vkey, sentinel, wanted, pages, refused, errors = (
            case.vkey, case.sentinel, case.wanted, case.pages, case.refused, case.errors)
        turned_down = unclear = ""
        for where, body in zip(case.read_from, pages):
            if _shows_amount(body, wanted[0]):  # the $DDD.CC rendering of the sentinel
                if where and where not in case.before:
                    errors = errors + [f"{where} shows ${wanted[0]}, but was not read before the write"]
                    continue
                if _shows_amount(case.before.get(where) or case.exchange.response_body or "", wanted[0]):
                    continue   # it was there before the write
                if why := _refused_price(body, wanted[0]):
                    turned_down = why
                    continue
                if why := _unclear_price(body, wanted[0], case, own_answer=not where):
                    unclear = f"{where or 'the answer to the write'}: {why}"
                    continue
                page = (f"{where}, which did not show it before the write," if where
                        else "the answer to that write")
                return ValidationResult(
                    self.name, "confirmed", "business_logic", confidence=0.9,
                    summary=(f"Excessive trust in client-side controls confirmed: the server accepted a "
                             f"client-supplied {vkey} and shows it in {'a separate read' if where else 'its answer'}."),
                    evidence=(f"The captured request set {vkey}={case.original}; replaying it with "
                              f"the smaller {vkey}={sentinel} made {page} show ${wanted[0]}. The server trusts the "
                              f"client value instead of its own authoritative price. One such write was "
                              f"sent to {exchange_path(case.exchange)}, and no other write: if that "
                              f"request itself places an order or a payment, one was made for the smaller "
                              f"amount. It was not undone."))
        if unclear and not turned_down:
            return ValidationResult(
                self.name, "inconclusive", "business_logic", confidence=0.3,
                summary=f"LEAD (not confirmed): the smaller {vkey} appeared after the write, but it is not clear "
                        f"that it is what would be paid ({unclear}); not a negative result",
                evidence=f"The captured request set {vkey}={case.original}; with {vkey}={sentinel}, "
                         f"${wanted[0]} was newly shown. {unclear}.",
                manual_verification=f"Open the cart or order after {exchange_path(case.exchange)} and check "
                                    f"which amount is due: ${wanted[0]} means the client's price is trusted.")
        if turned_down:
            return ValidationResult(
                self.name, "not_confirmed", "business_logic", confidence=0.0,
                summary=f"The tampered {vkey} was named but not accepted: {turned_down}.",
                evidence=f"Set {vkey}={sentinel}; ${wanted[0]} was shown, and {turned_down}.")
        answered = len(pages) - 1
        if refused or errors:
            why = "; ".join(([f"refused by the safety gate ({refused})"] if refused else []) + errors[:3])
            return ValidationResult(
                self.name, "inconclusive", "business_logic", confidence=0.0,
                summary=f"Client-trust check incomplete: {len(case.targets) - answered} of {len(case.targets)} "
                        f"read-back(s) got no response ({why}); not a negative result",
                evidence=f"The write with {vkey}={sentinel} was accepted (HTTP {case.resp.status_code}); "
                         f"{answered} answered read-back(s) did not show ${wanted[0]}, but a page "
                         f"that never answered cannot show it.",
                guardrail=case.held.to_dict() if case.held else None)
        return ValidationResult(
            self.name, "not_confirmed", "business_logic", confidence=0.0,
            summary=f"Server did not reflect the tampered {vkey}; it appears to own the value.",
            evidence=f"Set {vkey}={sentinel} but ${wanted[0]} was not shown on re-read -- the server "
                     f"likely re-derives its own authoritative amount.")

    # -- server-owned fields beyond a price ------------------------------------------

    async def _validate_state(self, exchange: HttpExchange, fields: dict, kind: str,
                              cand: _Field, case_ref: str = "") -> ValidationResult:
        """Control, then tamper `cand` with each adversarial value; confirm only on
        an accepted tamper whose effect an independent read or a reissued token shows.
        A driver over _state_write, _state_tampers and _state_verdict."""
        method = (exchange.method or "POST").upper()
        url = exchange.url
        headers = self._headers(exchange)
        run = _StateRun(
            exchange, fields, kind, cand, method, url, headers,
            read_headers={k: v for k, v in headers.items() if k.lower() != "content-type"},
            label=_LABEL[cand.family], stateful=cand.family in _STATEFUL,
            on_item=method in ("PUT", "PATCH") or _ends_with_id(url),
            session=_claims_in(v for k, v in headers.items() if k.lower() in ("authorization", "cookie")),
            ckey=next((k for k in fields if _CSRF_KEYS.search(str(k))), None),
            ctl=_Obs("control", cand.original), case_ref=case_ref)
        # The control and every tamper; then the write-back, or the removal of what each created.
        writes = 1 + len(cand.tampers)
        need = writes + 1 if run.on_item else 2 * writes
        short = write_shortfall(self.run_context, self.name, case_ref, method, need,
                                f"the control, {len(cand.tampers)} tampered write(s) and their undoing")
        if short is not None:
            return self._skip(*short)
        try:
            async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context, case_ref=case_ref, timeout=self.timeout,
                                        follow_redirects=True, verify=False) as client:
                await self._state_write(run, client, dict(fields), run.ctl)
                # A usable baseline: a payment control the server refuses (the legitimate
                # payment fails), any other control it accepts, and nothing left behind
                # that a tamper could collide with. Anything else is reported below.
                ctl = run.ctl
                usable = (not ctl.error and ctl.status is not None
                          and (ctl.refused if cand.family == "payment" else ctl.ok)
                          and not (ctl.created and not ctl.removed))
                if usable:
                    await self._state_tampers(run, client)
        except SafetyGateBlocked as e:
            run.refused_by_gate, run.held = e.decision.reason, guardrails.from_authorization(e.decision)
        except httpx.HTTPError as e:
            run.errors.append(f"{e.__class__.__name__}")
        return attach_guardrail(encoding_parity.state_result(self, run), run.held)

    async def _state_tampers(self, run: "_StateRun", client) -> None:
        """Each tamper in turn (a state read before and after for a stateful field
        written to a collection), then the write-back of an updated object."""
        cand, fields, ctl = run.cand, run.fields, run.ctl
        if run.stateful and not run.on_item:
            run.before = await self._state_snapshot(run, client)
        for value in cand.tampers:
            obs = _Obs("tamper", value)
            await self._state_write(run, client, _with(fields, cand.path, value), obs)
            run.tries.append(obs)
            if obs.created and not obs.removed:
                break
            obs.strong, obs.weak = self._evidence(cand, obs, ctl, run.session, None, None)
            if obs.ok and (run.stateful or obs.strong):
                break
        accepted = [t for t in run.tries if t.ok]
        if run.stateful and accepted and not run.on_item and run.before is not None:
            run.after = await self._state_snapshot(run, client)
            last = accepted[-1]
            last.strong, last.weak = self._evidence(cand, last, ctl, run.session, run.before, run.after)
        if encoding_parity.state_retry_applies(self, run):
            run.alt = await encoding_parity.retry_state(self, client, run)
        if run.on_item and (accepted or (run.alt is not None and run.alt.wrote)):
            run.restored = await self._write_back(run, client)

    async def _state_read(self, run: "_StateRun", client, target):
        try:
            rr = await self._send(client, "GET", target, run.read_headers, None)
        except httpx.HTTPError as e:
            run.errors.append(f"GET {target}: {e.__class__.__name__}")
            return None, None
        return rr, (_unwrap(_json(rr.text)) if 200 <= rr.status_code < 300 else None)

    async def _state_remove(self, run: "_StateRun", client, target) -> bool:
        try:
            rd = await self._send(client, "DELETE", target, run.read_headers, None, f"{self.name}_remove:{target}")
        except httpx.HTTPError as e:
            run.errors.append(f"DELETE {target}: {e.__class__.__name__}")
            return False
        if rd.status_code >= 400 and rd.status_code not in (404, 410):
            return False
        check, _ = await self._state_read(run, client, target)
        return _gone(check)

    async def _state_write(self, run: "_StateRun", client, body_fields: dict, obs: _Obs,
                           enc_kind: str | None = None, restore_ref: str = ""):
        """One write of `body_fields`, recorded on `obs`: its answer, the object it
        created or updated and that object's read-back; a created object is removed.
        `enc_kind` sends it in another body encoding than the captured one."""
        method, url = run.method, run.url
        if run.ckey is not None:
            body_fields = await self._refresh_csrf(client, run.exchange, body_fields, run.ckey, run.kind,
                                                   run.refresh_failures)
        try:
            enc = body_encoding.encode(body_fields, enc_kind or run.kind)
            resp = await self._send(client, method, url, run.headers if enc_kind is None else
                                    body_encoding.with_content_type(run.headers, enc), enc.body, restore_ref)
        except httpx.HTTPError as e:
            obs.error = f"{method} {url}: {e.__class__.__name__}"
            run.errors.append(obs.error)
            return
        if throttled(resp.status_code):   # the rate limiter answered, not the application
            obs.error = f"{method} {url}: {throttled(resp.status_code)}"
            run.errors.append(obs.error)
            return
        obs.resp, obs.status = resp, resp.status_code
        obs.echo = response_doc(resp.text)
        obs.claims = _claims_in([resp.text or ""] + [v for k, v in resp.headers.multi_items()
                                                     if k.lower() in ("set-cookie", "authorization")])
        if not obs.ok:
            return
        if run.on_item:
            obs.item = url
        elif method == "POST":
            loc, oid = resp.headers.get("location"), _created_id(obs.echo)
            obs.item = urljoin(url, loc) if loc else _item_url(url, oid) if oid else ""
            obs.created = bool(obs.item)
            if not obs.item and resp.status_code == 201:
                run.leftovers.append(f"{url} (HTTP 201 named no id to delete it by)")
        if obs.item:
            obs.read, obs.obj = await self._state_read(run, client, obs.item)
        if obs.created:
            obs.removed = await self._state_remove(run, client, obs.item)
            if not obs.removed:
                run.leftovers.append(Keeper().url(obs.item))

    async def _state_snapshot(self, run: "_StateRun", client):
        _, obj = await self._state_read(run, client, run.url)
        return _authority_state(obj) if isinstance(obj, dict) else None

    async def _write_back(self, run: "_StateRun", client) -> bool | None:
        """Re-send the untampered body to an updated object; True when the read-back
        shows the original value again, None when nothing could read it."""
        cand = run.cand
        obs = _Obs("restore", cand.original)
        await self._state_write(run, client, dict(run.fields), obs, restore_ref=f"{self.name}_restore:{run.url}")
        _, obj = await self._state_read(run, client, run.url)
        if obj is None:
            return None
        found, stored = _leaf(obj, cand.path)
        return bool(found and _same(stored, cand.original))

    def _evidence(self, cand: _Field, t: _Obs, ctl: _Obs, session: dict, before, after):
        """(strong, weak) evidence that an accepted tamper took hold. Values only."""
        strong: list[str] = []
        weak: list[str] = []
        if not t.ok:
            return strong, weak
        value, key = t.value, cand.key
        leaf = _flat(cand.path[-1])
        own = lambda p: _flat(p.split(":", 1)[0].rsplit(".", 1)[-1]) == leaf   # the tampered key itself
        # A token reissued with changed privilege/tier claims.
        if t.claims:
            el = [e for e in _elevations(ctl.claims or session, t.claims)
                  if e not in _elevations(session, ctl.claims)]
            if el:
                strong.append(f"the response carried a reissued token whose claims changed "
                              f"({'; '.join(el[:3])})")
        # A state read of the write target that changed.
        if before is not None and after is not None:
            el = _elevations(before, after)
            if el:
                strong.append(f"a read of the target changed ({'; '.join(el[:3])})")
        # The response itself showing a privileged state the session did not have.
        if cand.family in _STATEFUL and t.echo is not None:
            base = _authority_state(ctl.echo) if ctl.ok and ctl.echo else session
            el = [e for e in _elevations(base, _authority_state(t.echo)) if not own(e)]
            if el and base:
                strong.append(f"the response shows a changed standing ({'; '.join(el[:3])})")
        # The read-back of the created or updated object.
        if t.obj is not None and cand.family != "payment":
            found, stored = _leaf(t.obj, cand.path)
            c_found, c_stored = _leaf(ctl.obj, cand.path) if ctl.obj is not None else (False, None)
            if found and _same(stored, value) and not (c_found and _same(c_stored, value)):
                said = f"the read-back stores {key}={stored!r} (the control stored {c_stored!r})" \
                    if c_found else f"the read-back stores {key}={stored!r}"
                n = _numeric(value)
                if cand.family == "quantity":
                    (strong if n is not None and n <= 0 else weak).append(said)
                elif cand.family == "currency":
                    m_t, m_c = _money(t.obj), _money(ctl.obj)
                    same = [p for p in m_t if p in m_c and m_t[p] == m_c[p]]
                    if same:
                        strong.append(f"{said} with the same amount(s) as the control "
                                      f"({', '.join(f'{p}={m_t[p]}' for p in same[:3])}): no conversion")
                    elif not m_t:
                        weak.append(said + " (no amount was shown to tell a conversion)")
                elif cand.family == "coupon":
                    weak.append(said)
                else:
                    strong.append(said)
            if cand.family in _STATEFUL and ctl.obj is not None:
                el = [e for e in _elevations(_authority_state(ctl.obj), _authority_state(t.obj))
                      if not own(e)]
                if el:
                    strong.append(f"the read-back shows a changed standing ({'; '.join(el[:3])})")
        # A changed total: a negative amount after a quantity tamper.
        if cand.family == "quantity":
            neg = negative_amount(t.obj) or negative_amount(t.echo)
            if neg:
                strong.append(neg)
        # A discount for a code that does not exist, or a total below the control's.
        if cand.family == "coupon":
            disc = _discounts(t.obj) or _discounts(t.echo)
            if disc and not (_discounts(ctl.obj) or _discounts(ctl.echo)):
                p, v = next(iter(disc.items()))
                strong.append(f"a nonexistent code earned a discount ({p}={v})")
            m_t, m_c = _money(t.obj or t.echo), _money(ctl.obj or ctl.echo)
            lower = [p for p in m_t if p in m_c and m_t[p] < m_c[p]]
            if lower:
                strong.append(f"the total fell below the control's ({lower[0]}: "
                              f"{m_c[lower[0]]} -> {m_t[lower[0]]})")
        if not strong and not weak and cand.family != "payment" and t.echo is not None:
            echo = echoed(t.echo, cand.path, key, value)
            if echo:
                weak.append(echo)
        return list(dict.fromkeys(strong)), list(dict.fromkeys(weak))

    def _state_verdict(self, run: "_StateRun") -> ValidationResult:
        """The server-owned-field verdict: a driver over _state_report (what was sent
        and left behind), _state_decided (a confirmation, a refused or unusable
        control) and _state_undecided (a lead, an incomplete or a held result)."""
        report = self._state_report(run)
        decided = self._state_decided(run, report)
        return decided if decided is not None else self._state_undecided(run, report)

    def _state_report(self, run: "_StateRun") -> "_StateReport":
        """The writes sent, the cleanup line, the first tamper that took hold and the artifacts."""
        exchange, cand, ctl, tries, leftovers, restored = (
            run.exchange, run.cand, run.ctl, run.tries, run.leftovers, run.restored)
        method = (exchange.method or "POST").upper()
        path = urlsplit(exchange.url).path or "/"
        key = cand.key
        sent = [f"control {key}={cand.original!r} -> " + (f"HTTP {ctl.status}" if ctl.status is not None
                                                          else ctl.error or "not sent")]
        sent += [f"{key}={t.value!r} -> " + (f"HTTP {t.status}" if t.status is not None else t.error or "no answer")
                 for t in tries]
        # Cleanup: what the probe left behind, never a token.
        made = [o for o in [ctl] + tries if o.created]
        if leftovers:
            cleanup = (f" RESTORE FAILED: {len(leftovers)} object(s) the probe created could not be "
                       f"removed and verified ({'; '.join(leftovers[:3])}).")
        elif made:
            cleanup = f" Every created object ({len(made)}) was deleted and its removal verified."
        else:
            cleanup = ""
        if restored is True:
            cleanup += f" The object was written back to {key}={cand.original!r} and the read-back verified it."
        elif restored is False:
            cleanup += f" RESTORE FAILED: the write-back of {key}={cand.original!r} did not read back."
        elif run.on_item and any(t.ok for t in tries):
            cleanup += f" The write-back of {key}={cand.original!r} was sent but no read could verify it."
        hit = next((t for t in tries if t.strong), None)
        if hit is not None and run.stateful and not run.on_item:
            cleanup += (" The accepted tamper changed the principal's standing and this leg knows no "
                        "route to undo it; an operator must revert it.")
        evidence = f"{method} {path}: " + "; ".join(sent) + "."
        artifacts = dict(baseline=ctl.resp, controls=[o.read for o in [ctl] + tries if o.read is not None])
        return _StateReport(self.name, cleanup, evidence, artifacts, hit)

    def _state_decided(self, run: "_StateRun", report: "_StateReport") -> ValidationResult | None:
        """A gate refusal before any tamper, a tamper that took hold, or a control
        that leaves the tampers undecidable; else None."""
        cand, ctl, tries, refused_by_gate = run.cand, run.ctl, run.tries, run.refused_by_gate
        key, label, hit, result = cand.key, run.label, report.hit, report.result
        if refused_by_gate and not tries:
            return result("blocked", f"Client-trust check incomplete: the safety gate refused a write "
                                     f"({refused_by_gate}); not a negative result")
        if hit is not None:
            how = "; ".join(hit.strong[:3])
            if cand.family == "payment":
                return result("confirmed",
                              f"Excessive trust in client-side controls: the legitimate {key}="
                              f"{cand.original!r} was refused (HTTP {ctl.status}) but {key}={hit.value!r} "
                              f"was accepted (HTTP {hit.status}) and took effect: {how}.",
                              0.9, attack=hit)
            return result("confirmed",
                          f"Excessive trust in client-side controls: the server accepted a client-chosen "
                          f"{label} field {key}={hit.value!r} (HTTP {hit.status}; the control {key}="
                          f"{cand.original!r} was accepted) and it took effect: {how}.", 0.9, attack=hit)
        if ctl.error or (ctl.status is None and not refused_by_gate):
            return result("inconclusive", f"Client-trust check incomplete: the untampered control got no "
                                          f"response ({ctl.error or 'not sent'}); not a negative result")
        if ctl.created and not ctl.removed:
            return result("inconclusive", "Client-trust check stopped: the untampered control created an "
                                          "object that could not be removed and verified, so a tamper "
                                          "could collide with it; no tamper was sent")
        if cand.family == "payment" and ctl.ok:
            return result("inconclusive",
                          f"Client-trust check not decided: the untampered {key}={cand.original!r} was "
                          f"accepted (HTTP {ctl.status}), so an accepted unpaid {key} would prove nothing; "
                          f"no payment-source tamper was sent")
        if cand.family != "payment" and not ctl.ok:
            refresh_failures = run.refresh_failures
            why = (f" (the in-session CSRF token could not be refreshed: {'; '.join(refresh_failures[:2])})"
                   if refresh_failures else "")
            return result("inconclusive",
                          f"Client-trust check not decided: the untampered control was refused "
                          f"(HTTP {ctl.status}){why}, so a refused tamper would prove nothing; no tamper "
                          f"was sent")
        if not tries:
            return result("inconclusive", f"Client-trust check not decided: the untampered control "
                                          f"returned HTTP {ctl.status}; no tamper was sent")
        return None

    def _state_undecided(self, run: "_StateRun", report: "_StateReport") -> ValidationResult:
        """Tampers were sent and none took hold: a lead, an incomplete check, or the
        server holding its own value."""
        cand, tries, errors, refresh_failures, refused_by_gate = (
            run.cand, run.tries, run.errors, run.refresh_failures, run.refused_by_gate)
        key, label, on_item, result = cand.key, run.label, run.on_item, report.result
        lead = next((t for t in tries if t.weak), None)
        if lead is not None:
            return result("supported",
                          f"LEAD: the server accepted {label} {key}={lead.value!r} (HTTP {lead.status}) "
                          f"but did not show the effect took hold: {'; '.join(lead.weak[:2])}.", 0.4,
                          attack=lead)
        accepted = [t for t in tries if t.ok]
        if refused_by_gate or errors or any(t.status is None for t in tries):
            why = "; ".join(([f"refused by the safety gate ({refused_by_gate})"] if refused_by_gate else [])
                            + errors[:3])
            return result("inconclusive", f"Client-trust check incomplete: {why}; not a negative result")
        if tries and not accepted:
            if refresh_failures:
                return result("inconclusive",
                              f"Client-trust check incomplete: every tamper was refused, but the in-session "
                              f"CSRF token could not be refreshed ({'; '.join(refresh_failures[:2])}); "
                              f"not a negative result")
            held = (f"the legitimate {key}={cand.original!r} and every unpaid value were refused"
                    if cand.family == "payment" else
                    f"the control {key}={cand.original!r} was accepted and every tampered value was refused")
            return result("not_confirmed", f"The server enforces its own {label}: {held}.")
        if accepted and all(t.obj is None and not t.claims for t in accepted) and not on_item and \
                not any(t.created for t in accepted):
            return result("inconclusive",
                          f"Client-trust check not decided: the server accepted {label} "
                          f"{key}={accepted[0].value!r} (HTTP {accepted[0].status}) but no independent read "
                          f"or reissued token could show what it stored; not a negative result")
        return result("not_confirmed",
                      f"The server accepted the tampered {label} but stored or applied its own value: no "
                      f"read-back, token or total showed {key} take effect.")

    async def _refresh_csrf(self, client, exchange, fields: dict, ckey: str, kind: str,
                            failures: list[str]) -> dict:
        """Mint a fresh CSRF token in THIS session from the write's source page.
        A source page that never answered is recorded in `failures`."""
        from harness.validators.source_form import fetch_source_form

        def select(forms):
            for f in forms:
                tok = next((fld.value for fld in f.fields
                            if _CSRF_KEYS.search(fld.name or "") and fld.value), None)
                if tok:
                    return f
            return None

        try:
            found = await fetch_source_form(client, [exchange.url], self._headers(exchange), select,
                                            failures=failures, run=self.run_context)
            if found is not None:
                tok = next((fld.value for fld in found.form.fields
                            if _CSRF_KEYS.search(fld.name or "") and fld.value), None)
                if tok:
                    out = dict(fields); out[ckey] = tok
                    return out
        except SafetyGateBlocked as e:
            failures.append(f"GET {exchange.url}: refused ({e.decision.reason})")
        except Exception as e:  # boundary: error recorded in failures
            failures.append(f"GET {exchange.url}: {e.__class__.__name__}")
        return fields
