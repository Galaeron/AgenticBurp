"""Business-flow constants, request/response readers, tamper and effect records, flow
classification: moved verbatim out of business_flow_validator.py. Nothing here sends.
`kind_for` stays in the validator module: it reads the captured request's method."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct
import time
from dataclasses import dataclass, field as dc_field
from typing import Any
from urllib.parse import urlencode, urlsplit

from .client_trust_validator import (
    _authority_state,
    _discounts,
    _elevations,
    _flatten,
    _money,
)
from .base import class_key
from harness.trust_fields import _flat, _json
from harness.models import Finding, HttpExchange
from harness.flow_kinds import (
    COUPON_MISUSE,
    MFA_DISABLE,
    PAYMENT_TAMPER,
    _COUPON_FIELD,
    _MFA_STATUS,
)


KINDS = (MFA_DISABLE, COUPON_MISUSE, PAYMENT_TAMPER)

_CLASS_TOKENS = {
    PAYMENT_TAMPER: ("payment_tamper", "payment tamper", "payment_tampering", "payment tampering",
                     "checkout_tamper", "checkout tampering", "settlement_tamper", "payment_bypass",
                     "payment bypass", "payment_skip", "order_total_tamper", "wallet_payment_skip"),
    COUPON_MISUSE: ("coupon_misuse", "coupon misuse", "coupon_forgery", "coupon forgery",
                    "coupon_reuse", "expired_coupon", "voucher_misuse", "promo_code_abuse",
                    "discount_code_abuse", "cross_user_coupon"),
    MFA_DISABLE: ("mfa_disable_stepup", "mfa disable stepup", "2fa_disable", "2fa disable",
                  "mfa_disable", "two_factor_disable", "mfa_step_up_bypass",
                  "2fa_disable_without_password"),
}
# A business-logic finding reaches this leg too, but only on a shape the
# client_trust leg (single-request tamper) does not already own.
_GENERIC_CLASSES = ("business_logic", "business logic", "logic_flaw", "logic flaw")
FINDING_CLASSES = {t for toks in _CLASS_TOKENS.values() for t in toks} | set(_GENERIC_CLASSES)
# The same classes under class_key, the form a label is matched in ("Payment
# Tampering", "payment-tampering" and "payment_tampering" are one class).
_KIND_KEYS = {kind: frozenset(class_key(t) for t in toks) for kind, toks in _CLASS_TOKENS.items()}
_GENERIC_KEYS = frozenset(class_key(t) for t in _GENERIC_CLASSES)
_CLASS_KEYS = frozenset().union(*_KIND_KEYS.values()) | _GENERIC_KEYS

_CART_PATH = re.compile(r"(?:^|/)(?:carts?|baskets?|bags?|basket[-_]?items?|cart[-_]?items?|"
                        r"line[-_]?items?|items?)(?:/|$)", re.I)
_MFA_ON_PATH = re.compile(r"setup|set[-_]?up|enable|activate|turn[-_]?on|verify|(?:^|/)on(?:/|$)", re.I)
_TOTAL_ORDER = ("grandtotal", "ordertotal", "totalprice", "totalamount", "total", "amountdue", "due",
                "amount", "price", "cost", "subtotal", "balance")
_ID_KEYS = frozenset({"id", "uuid", "guid", "orderid", "ordernumber", "number", "reference"})
_MAX_PREREQS = 3
_MAX_READS = 4
_MAX_AMOUNT_VARIANTS = 2          # the default of validators.business_flow.max_variants
_MAX_VARIANTS_HARD = 4
_MAX_RACE_COPIES = 5
_MAX_CAPTURED = 600
# A one-time-code field in a captured 2FA enable/setup body (its value is 6-8 digits).
_OTP_FIELD = re.compile(r"^(?:totp|otp|code|token|totptoken|otptoken|totpcode|otpcode|verificationcode|"
                        r"mfacode|2facode|twofactorcode|initialtoken|inittoken|onetimecode|"
                        r"onetimepassword|pin)$")
_TOTP_SECRET_KEYS = ("totp_secret", "totpSecret", "mfa_secret", "otp_secret")


def totp_code(secret: str, at: float | None = None, *, digits: int = 6, step: int = 30) -> str:
    """RFC 6238 TOTP (HMAC-SHA1) for a base32 secret. Never logged by callers."""
    clean = re.sub(r"[\s=-]", "", str(secret)).upper()
    key = base64.b32decode(clean + "=" * (-len(clean) % 8))
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(value).zfill(digits)


# -- body and capture helpers ------------------------------------------------------


def _encode(fields: dict, kind: str) -> str:
    return json.dumps(fields) if kind == "json" else urlencode(fields)


def _with(fields: dict, path: tuple, value, *, drop: bool = False) -> dict:
    out = json.loads(json.dumps(fields))
    target = out
    for p in path[:-1]:
        target = target[p]
    if drop:
        target.pop(path[-1], None)
    else:
        target[path[-1]] = value
    return out


def _get(item, key):
    return item.get(key) if isinstance(item, dict) else getattr(item, key, None)


def _origin(url: str) -> str:
    p = urlsplit(url or "")
    return f"{p.scheme}://{p.netloc}".lower()


def _path(url: str) -> str:
    return (urlsplit(url or "").path or "/").rstrip("/") or "/"


def _norm(path: str) -> str:
    """A path with id-like segments folded, so a captured URL matches a template."""
    segs = [("{id}" if re.fullmatch(r"\d+|[0-9a-fA-F-]{8,}", s) else s.lower())
            for s in (path or "/").split("/") if s]
    return "/" + "/".join(segs)


def _ok(outcome) -> bool:
    return outcome is not None and getattr(outcome, "ok", False) and \
        outcome.status is not None and 200 <= outcome.status < 300


def _refused(outcome) -> bool:
    """The application refused the write (a 4xx); a 429 is the rate limiter's (FIX-429)."""
    from harness.intermediary_block import throttled
    return outcome is not None and getattr(outcome, "ok", False) and \
        outcome.status is not None and 400 <= outcome.status < 500 and not throttled(outcome.status)


def _doc(outcome):
    return _json(outcome.body) if _ok(outcome) else None


def _top(doc):
    if isinstance(doc, dict) and "data" in doc and len(doc) <= 4:
        return doc["data"]
    return doc


# -- shapes ----------------------------------------------------------------------------


def _claimed_kind(vulnerability_class: str) -> str | None:
    cls = class_key(vulnerability_class)
    for kind, keys in _KIND_KEYS.items():
        if cls in keys:
            return kind
    return None


# -- read-back state ---------------------------------------------------------------------

def _sig(rec: dict) -> str:
    for k, v in rec.items():
        if _flat(k) in _ID_KEYS and isinstance(v, (int, str)) and not isinstance(v, bool) and str(v):
            return f"{_flat(k)}={v}"
    return json.dumps(rec, sort_keys=True, default=str)


def _record_amount(rec: dict):
    best = None
    for path, v in _flatten(rec):
        leaf = _flat(path.rsplit(".", 1)[-1])
        if leaf in _TOTAL_ORDER and isinstance(v, (int, float)) and not isinstance(v, bool):
            rank = (_TOTAL_ORDER.index(leaf), path.count("."))
            if best is None or rank < best[0]:
                best = (rank, v, path)
    return (best[1], best[2]) if best else None


@dataclass
class _ReadState:
    records: dict = dc_field(default_factory=dict)
    scalars: dict = dc_field(default_factory=dict)
    standing: dict = dc_field(default_factory=dict)
    discounts: dict = dc_field(default_factory=dict)
    codes: dict = dc_field(default_factory=dict)
    mfa: object = None


def _read_state(doc) -> _ReadState | None:
    if doc is None:
        return None
    top = _top(doc)
    state = _ReadState()
    lists = [top] if isinstance(top, list) else (
        [v for v in top.values() if isinstance(v, list)] if isinstance(top, dict) else [])
    for lst in lists:
        for rec in lst:
            if isinstance(rec, dict):
                state.records[_sig(rec)] = rec
    if isinstance(top, (int, float)) and not isinstance(top, bool):
        state.scalars["data"] = top
    elif isinstance(top, dict):
        state.scalars = dict(_money(top))
        state.standing = _authority_state(top)
        state.discounts = dict(_discounts(top))
        state.codes = {p: v for p, v in _flatten(top)
                       if _COUPON_FIELD.match(_flat(p.rsplit(".", 1)[-1])) and v not in (None, "")}
        state.mfa = _mfa_flag(top)
    return state


def _mfa_flag(obj):
    for path, v in _flatten(obj if isinstance(obj, dict) else {}):
        if not _MFA_STATUS.match(_flat(path.rsplit(".", 1)[-1])):
            continue
        if isinstance(v, bool):
            return v
        if isinstance(v, str) and v.strip().lower() in ("enabled", "on", "active", "true"):
            return True
        if isinstance(v, str) and v.strip().lower() in ("disabled", "off", "inactive", "false"):
            return False
    return None


@dataclass
class _Effect:
    """What one flow changed in the read-backs."""
    new: list = dc_field(default_factory=list)       # (read url, amount, field path)
    deltas: dict = dc_field(default_factory=dict)    # "url field" -> after - before
    elevated: list = dc_field(default_factory=list)
    unread: list = dc_field(default_factory=list)

    @property
    def traced(self) -> bool:
        return bool(self.new or self.deltas or self.elevated)

    def amounts(self) -> dict:
        out = {}
        for url, amount, path in self.new:
            out.setdefault((url, path), []).append(amount)
        return {k: min(v) for k, v in out.items()}


def _effect(before: dict, after: dict) -> _Effect:
    eff = _Effect()
    for url, b in before.items():
        a = after.get(url)
        if b is None or a is None:
            eff.unread.append(url)
            continue
        for key, rec in a.records.items():
            if key not in b.records:
                got = _record_amount(rec)
                if got is not None:
                    eff.new.append((url, got[0], got[1]))
                else:
                    eff.new.append((url, None, ""))
        for path, v in a.scalars.items():
            if path in b.scalars and v != b.scalars[path]:
                eff.deltas[f"{url} {path}"] = v - b.scalars[path]
        eff.elevated += [f"{_path(url)} {e}" for e in _elevations(b.standing, a.standing)]
    return eff


# -- the leg ------------------------------------------------------------------------------

@dataclass
class _Case:
    finding: Finding
    exchange: HttpExchange
    kind: str
    case_ref: str
    actor: object                     # the run's ManagedSession
    headers: dict
    fields: dict
    body_kind: str
    prereqs: list = dc_field(default_factory=list)   # (method, url, headers, fields, kind)
    reads: list = dc_field(default_factory=list)     # read-back urls
    sent: list = dc_field(default_factory=list)      # every write outcome, for the change log
    left: list = dc_field(default_factory=list)      # residue the leg could not restore
    notes: list = dc_field(default_factory=list)
    held: list = dc_field(default_factory=list)      # (guardrail, held part) of a partial run
    # The finding's foreign-object cap (run_changes.FindingObjects): another
    # identity's coupon code is one object that identity owns.
    objects: object = None


# -- the settlement race ------------------------------------------------------------------

@dataclass
class _RaceRun:
    """One settlement race: the settling request, the burst size, and what the sequential
    control and the burst showed."""
    method: str
    url: str
    body: str | None
    copies: int
    first: Any = None                                 # the control's settlement
    second: Any = None                                # its repeat in sequence
    seq: dict = dc_field(default_factory=dict)        # read-backs after the control
    ledgers: list = dc_field(default_factory=list)    # reads that gained exactly one entry
    debits: dict = dc_field(default_factory=dict)     # balances one settlement spent
    outs: list = dc_field(default_factory=list)       # the burst's answers (None: an error)
    sync_note: str = ""                               # how a synchronised burst was released
    race_eff: _Effect = dc_field(default_factory=_Effect)   # what the burst changed


def _race_excess(run: _RaceRun, race_counts: dict) -> str:
    """What the burst settled beyond the sequential control, else ""."""
    excess = ""
    for u in run.ledgers:
        if race_counts.get(u, 0) >= 2:
            excess = (f"{_path(u)} shows {race_counts[u]} new entries from one filled basket, where "
                      f"the sequential control added 1 and refused the repeat")
            break
    for key, v in run.race_eff.deltas.items():
        c = run.debits.get(key)
        if not excess and c is not None and v < c - 1e-6:
            u, where = key.split(" ", 1)
            excess = (f"{_path(u)} {where} moved by {v:+} where one settlement of the same basket "
                      f"moved it by {c:+}")
    return excess


def _race_evidence(run: _RaceRun, reads: list, prereqs: int, statuses: str) -> str:
    return (f"{run.method} {_path(run.url)} after {prereqs} captured cart step(s); read back from "
            f"{', '.join(_path(u) for u in reads)}: sequential control HTTP "
            f"{run.first.status} then HTTP {getattr(run.second, 'status', None)}; refilled once, then "
            f"{run.copies} concurrent settlements (burst authorized by the safety gate) answered "
            f"{statuses}.")
