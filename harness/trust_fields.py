"""The server-owned fields of a write request body: the client-trust leg's field recognizer.

Parses a urlencoded or JSON request body and finds the fields a client should not
be trusted with (payment source, plan/tier, quantity, currency, coupon, a
role/status/verified flag), each with the tampered values the leg tries. Pure
functions over the body text, so the coverage model's applicability rows read the
same recognizer the leg (validators/client_trust_validator) targets with.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qsl


_CSRF_KEYS = re.compile(r"csrf|xsrf|authenticity|_token|nonce", re.I)


def _parse(body: str):
    """(fields, kind) for a urlencoded or JSON body; kind in {'form','json'}."""
    s = (body or "").strip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return obj, "json"
        except ValueError:
            pass
    return dict(parse_qsl(body or "", keep_blank_values=True)), "form"


# -- server-owned and server-constrained fields beyond a price -------------------
# Matched on the key flattened to lowercase letters and digits, and on the value's
# shape, so "payment_mode", "paymentMode" and {"payment": {"mode": ...}} all match.
_PAYMENT = re.compile(r"^(?:payment|pay|billing|funding|charge)(?:mode|method|type|source|option|"
                      r"instrument|provider|channel|gateway|id|token|with|via)?$"
                      r"|^(?:card|wallet|instrument)(?:id|token)$")
_PLAN = re.compile(r"^(?:plan|tier|membership|subscription|package|edition|accounttype|"
                   r"membershiptype|membershiplevel|membershiptier|subscriptiontype|subscriptiontier|"
                   r"subscriptionplan|plantype|planname|tiername|servicelevel)$")
_QUANTITY = re.compile(r"^(?:qty|quantity|quantities|count|units|pieces|itemcount|numitems|nights|"
                       r"seats|tickets|licenses|licences|copies)$")
_CURRENCY = re.compile(r"^(?:currency|currencycode|curr|ccy|currencyiso)$")
_COUPON = re.compile(r"^(?:coupon|couponcode|voucher|vouchercode|promo|promocode|promotion|"
                     r"promotioncode|discountcode|giftcard|giftcode|giftcardcode|redeemcode|"
                     r"redemptioncode|referralcode)$")
_ROLE = re.compile(r"^(?:role|roles|usertype|accesslevel|usergroup|permission|permissions)$")
_FLAG = re.compile(r"^(?:is)?(?:admin|superuser|staff|verified|emailverified|approved|paid|premium|"
                   r"vip|trusted|confirmed)$")
_STATUS = re.compile(r"^(?:status|orderstatus|paymentstatus|accountstatus|approvalstatus|"
                     r"verificationstatus|kycstatus|state)$")
# A status worth promoting: an early lifecycle value, never a free-form one.
_LIFECYCLE = re.compile(r"^(?:new|pending|unpaid|draft|open|created|submitted|unverified|inactive|"
                        r"trial|awaiting[\w-]*|on[_-]?hold|requested|initiated)$", re.I)
_TOP_TIERS = ("enterprise", "premium", "unlimited")
_CHEAP_CURRENCIES = ("IDR", "VND", "JPY", "USD")
_CARD_NUMBER = re.compile(r"^\d[\d \-]{11,}$")
_FAMILY_ORDER = ("payment", "plan", "quantity", "currency", "coupon", "authority")


def _flat(key) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


@dataclass
class _Field:
    """One server-owned field of the captured body and the values to try."""
    path: tuple
    family: str
    original: object
    tampers: list

    @property
    def key(self) -> str:
        return ".".join(str(p) for p in self.path)


def _numeric(value):
    """`value` as an int when it is an integer number or numeric string, else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,9}", value.strip()):
        return int(value)
    return None


def _like(original, number: int):
    """`number` in the captured value's type (a numeric string stays a string)."""
    return str(number) if isinstance(original, str) else number


def _tampers_for(family: str, flat: str, value, kind: str) -> list:
    """The adversarial values for one field, or [] when its value has the wrong shape."""
    if family == "payment":
        if isinstance(value, str) and len(value) <= 64 and not _CARD_NUMBER.match(value):
            out = ["", "none", "x" + secrets.token_hex(4)]
            return [v for v in out if v != value] + ([None] if kind == "json" else [])
        if _numeric(value) is not None and flat.endswith("id"):
            return [_like(value, n) for n in (0, -1, 987654321) if n != _numeric(value)]
        return []
    if family == "plan":
        if isinstance(value, str) and value and len(value) <= 40:
            return [t for t in _TOP_TIERS if t != value.strip().lower()][:2]
        return []
    if family == "quantity":
        n = _numeric(value)
        if n is None or n <= 0:
            return []
        negative = -(secrets.randbelow(80) + 17)
        return [_like(value, v) for v in (negative, 0, 99999) if v != n]
    if family == "currency":
        if isinstance(value, str) and re.fullmatch(r"[A-Za-z]{3}", value):
            pick = next(c for c in _CHEAP_CURRENCIES if c != value.upper())
            return [pick if value.isupper() else pick.lower()]
        return []
    if family == "coupon":
        if isinstance(value, str) and len(value) <= 64:
            return ["WI" + secrets.token_hex(4).upper()]
        return []
    if family == "authority":
        if _ROLE.match(flat):
            if isinstance(value, list):
                return [["admin"]] if "admin" not in [str(v).lower() for v in value] else []
            if isinstance(value, str) and value and value.lower() != "admin":
                return ["admin"]
            return []
        if _FLAG.match(flat):
            if value is False:
                return [True]
            if isinstance(value, str) and value.lower() in ("false", "0", "no", "off"):
                return ["true" if value.lower() == "false" else "1"]
            return []
        if isinstance(value, str) and _LIFECYCLE.match(value):
            return ["paid" if "pay" in flat else "approved", "completed"]
        return []
    return []


def _family_of(flats: tuple) -> str:
    for name, regex in (("payment", _PAYMENT), ("plan", _PLAN), ("quantity", _QUANTITY),
                        ("currency", _CURRENCY), ("coupon", _COUPON)):
        if any(regex.match(f) for f in flats):
            return name
    if any(_ROLE.match(f) or _FLAG.match(f) or _STATUS.match(f) for f in flats):
        return "authority"
    return ""


def _leaves(fields: dict, kind: str):
    """(path, flat names, value) for each top-level field and, in a JSON body, each
    field of a nested object (matched on its own name and on parent+child)."""
    for k, v in fields.items():
        if isinstance(v, dict) and kind == "json":
            for k2, v2 in v.items():
                if not isinstance(v2, dict):
                    yield (k, k2), (_flat(k2), _flat(k) + _flat(k2)), v2
        else:
            yield (k,), (_flat(k),), v


def trust_fields(fields: dict, kind: str = "json") -> list[_Field]:
    """Every server-owned field (beyond an integer price/amount) this leg can
    tamper with, best first: payment, plan, quantity, currency, coupon, authority."""
    found = []
    for path, flats, value in _leaves(fields or {}, kind):
        if _CSRF_KEYS.search(str(path[-1])):
            continue
        family = _family_of(flats)
        if not family:
            continue
        flat = next((f for f in flats if _family_of((f,)) == family), flats[0])
        tampers = _tampers_for(family, flat, value, kind)
        if tampers:
            found.append(_Field(path, family, value, tampers))
    found.sort(key=lambda f: _FAMILY_ORDER.index(f.family))
    return found


def body_trust_fields(body: str) -> list[_Field]:
    """trust_fields of a raw urlencoded or JSON request body (the coverage row's
    applicability test reads a captured template body with it)."""
    return trust_fields(*_parse(body or ""))


def _json(text):
    try:
        return json.loads(text) if isinstance(text, str) and text.strip() else None
    except ValueError:
        return None


# Fields whose value the SERVER should own; a client-supplied one is the bug.
_VALUE_KEYS = re.compile(
    r"^(price|amount|cost|total|subtotal|unit[_-]?price|fee|balance|discount|"
    r"pay(?:ment)?_?amount|value)$", re.I)


def _value_field(fields: dict) -> str | None:
    for k, v in fields.items():
        if _VALUE_KEYS.match(str(k)) and re.fullmatch(r"-?\d+", str(v) or ""):
            return k
    return None
