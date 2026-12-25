"""Duplicated and retyped object ids on reads (authz-reads-20261201, check 3).

The object a server's access check looked at must be the object it returns. A
handler that authorises `req.query.id` as the first value and loads the last
(or loads `id[]` / `id[0]` as an array the check compares as a string) hands any
caller an object the plain id swap is refused. These are extra GET variants of
an id swap the existing legs already make, judged by THEIR verdict rules:

  idor_read        the variant read, as the captured principal, must be a
                   substantive object that differs from the own object and the
                   absent-id control; its anonymous replay must be a healthy
                   denial; the ownership ledger must place the object (its plain
                   URL) with a different account.
  cross_identity   the variant read, as the other identity, must match the
                   captured owner response while the anonymous replay of the
                   variant is denied, and the ledger must say that identity is
                   not entitled to the object (its plain URL).

A variant that returns the own object is a negative for that variant only. Query
ids only (a path id cannot be duplicated). Variants, in order:

  duplicated id, foreign first  id=<foreign>&id=<own>   (only with an own value)
  duplicated id, own first      id=<own>&id=<foreign>   (only with an own value)
  array id                      id[]=<foreign>
  indexed id                    id[0]=<foreign>
  retyped JSON string/number/array, only when the captured value is JSON-ish
                                (starts with '"' or '[').

Off unless `validators.authz_reads.enabled` and `.id_variants` (the shipped
default is off); `validators.active_enabled` still gates the legs that call this.
Every variant send counts against `max_sends_per_endpoint`, shared with the
authz_reads leg's checks on the same endpoint in the run.
"""
from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import ValidationResult

DEFAULTS = {
    "enabled": False, "header_identity": True, "owner_filters": True, "id_variants": True,
    "expansion": True, "max_sends_per_endpoint": 24, "timeout": 10.0, "account_ids": {},
}
# Query keys whose value is an ACCOUNT id, so the other identity's own account id is
# its "own" value in a duplicated-id variant (cross_identity).
_ACCOUNT_KEYS = frozenset({"user", "user_id", "userid", "uid", "account", "account_id",
                           "accountid", "customer", "customer_id", "customerid", "owner",
                           "owner_id", "ownerid", "profile", "member", "member_id"})


def settings(validators_cfg: dict | None) -> dict:
    """`validators.authz_reads` merged over the defaults."""
    raw = (validators_cfg or {}).get("authz_reads", {}) or {}
    out: dict = dict(DEFAULTS)
    if isinstance(raw, dict):
        out.update(raw)
    out["max_sends_per_endpoint"] = max(0, int(out.get("max_sends_per_endpoint") or 0))
    if not isinstance(out.get("account_ids"), dict):
        out["account_ids"] = {}
    return out


def variants_settings(validators_cfg: dict | None) -> dict | None:
    """The settings when id variants are on (enabled AND id_variants), else None."""
    s = settings(validators_cfg)
    return s if s.get("enabled") is True and s.get("id_variants") is True else None


class SendBudget:
    """Sends left for one endpoint in a run (`max_sends_per_endpoint`)."""

    def __init__(self, cap: int):
        self.cap, self.used = int(cap), 0

    def take(self, n: int = 1) -> bool:
        if self.used + n > self.cap:
            return False
        self.used += n
        return True

    @property
    def left(self) -> int:
        return self.cap - self.used


def endpoint_budget(run_context, url: str, cap: int, method: str = "GET") -> SendBudget:
    """The run's shared budget for one endpoint (origin, method, templated path);
    a fresh one outside a run."""
    if run_context is None:
        return SendBudget(cap)
    from harness.engagement import template_object_ids
    parts = urlsplit(url or "")
    key = (f"{parts.scheme}://{parts.netloc}", method.upper(),
           template_object_ids(parts.path or "/"))
    table = getattr(run_context, "_authz_reads_budgets", None)
    if table is None:
        table = {}
        try:
            run_context._authz_reads_budgets = table
        except Exception:  # boundary: a run view that keeps no attribute gets its own budget
            return SendBudget(cap)
    if key not in table:
        table[key] = SendBudget(cap)
    return table[key]


def _json_ish(value: str) -> bool:
    return (value or "").strip()[:1] in ('"', "[")


def _json_scalar(value: str):
    return int(value) if value.isdigit() else value


def variant_urls(url: str, key: str, own: str | None, foreign: str) -> list[tuple[str, str]]:
    """(label, url) for each id variant of the query key `key` carrying `foreign`."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    at = next((i for i, (k, _v) in enumerate(pairs) if k == key), None)
    if at is None or not foreign:
        return []
    captured = pairs[at][1]
    before = [p for p in pairs[:at] if p[0] != key]
    after = [p for p in pairs[at + 1:] if p[0] != key]

    def build(extra):
        return urlunsplit(parts._replace(query=urlencode(before + extra + after)))

    out = []
    if own and own != foreign:
        out.append(("duplicated id, foreign first", build([(key, foreign), (key, own)])))
        out.append(("duplicated id, own first", build([(key, own), (key, foreign)])))
    out.append(("array id", build([(key + "[]", foreign)])))
    out.append(("indexed id", build([(key + "[0]", foreign)])))
    if _json_ish(captured):
        out.append(("retyped JSON string", build([(key, json.dumps(str(foreign)))])))
        if foreign.isdigit():
            out.append(("retyped JSON number", build([(key, foreign)])))
        out.append(("retyped JSON array", build([(key, json.dumps([_json_scalar(foreign)]))])))
    return out


def account_ids(run_context, principal_id: str, name: str, cfg: dict) -> list[str]:
    """An identity's own account ids: an operator declaration
    (`validators.authz_reads.account_ids`, by identity name or principal id) first,
    then what self_ownership observed it bound to. Never a model's claim."""
    declared = (cfg or {}).get("account_ids") or {}
    for k in (name, principal_id):
        if k and declared.get(k) not in (None, ""):
            return [str(declared[k])]
    so = getattr(run_context, "self_ownership", None)
    if so is not None and principal_id:
        try:
            return list(so.account_ids(principal_id))
        except Exception:  # boundary: no readable ownership record names no account
            return []
    return []


async def cross_identity(validator, fc, exchange, ident, candidate, plain):
    """Id variants of a cross-identity GET whose plain replay as `ident` was refused
    (`plain`, a non-2xx answer; called only after it did not confirm). Returns a
    confirmed ValidationResult, or None (no variant crossed; the plain verdict stands)."""
    cfg = getattr(validator, "authz_variants", None)
    run = getattr(validator, "run_context", None)
    if not cfg or run is None or 200 <= (getattr(plain, "status", 0) or 0) < 300:
        return None
    from harness import identity_compare
    from harness.principals import AuthzDecision
    from .cross_identity_fields import _not_reached, _principal_for
    from .object_id_location import _locate_id
    loc = _locate_id(exchange)
    if loc is None or loc[0] != "query":
        return None
    _kind, key, value = loc
    own = None
    if key.lower() in _ACCOUNT_KEYS:
        mine = account_ids(run, ident.get("principal_id") or "", ident.get("name") or "", cfg)
        own = mine[0] if mine else None
    budget = endpoint_budget(run, exchange.url, cfg["max_sends_per_endpoint"])
    anon_ref = validator._anonymous_session_ref()
    for label, url in variant_urls(exchange.url, key, own, value):
        if not budget.take(2):
            break
        try:
            attempt = await validator._probe_identity(url, ident)
            if _not_reached(attempt):
                continue
            anon = await validator._probe(url, {}, anon_ref)
        except Exception:  # boundary: one identity's failed probe is no evidence; the next is tried
            continue
        if _not_reached(anon):
            continue
        ev = identity_compare.evaluate("authorization_boundary_compare", False, candidate,
                                       candidate, attempt, anon, [plain])
        if ev.verdict != identity_compare.Verdict.CONFIRMED:
            continue   # the own object, a denial or no match: negative for this variant
        accessor = _principal_for(ident)
        if validator._ownership_decision(accessor, exchange.url) != AuthzDecision.UNAUTHORIZED:
            continue
        return ValidationResult(
            validator=validator.name, status="confirmed", finding_class=fc,
            confidence=ev.confidence, 
            summary=(f"Cross-identity ({ident['name']}): {ev.summary} (id variant: {label} on "
                     f"the query id {key!r}; the plain id was refused)"),
            evidence=(f"{validator._ownership_kind(exchange)} ownership of "
                      f"{validator._object_ref(exchange.url)!r} does not entitle {accessor.id!r} "
                      f"to it. {validator._ownership_provenance(exchange)}. The plain read as "
                      f"{ident['name']!r} was refused; the {label} variant of {key!r} returned "
                      f"the owner's object and its anonymous replay was denied. {ev.detail}"),
        ).with_artifacts(attack=attempt, controls=[anon])
    return None
