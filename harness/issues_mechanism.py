"""issues_mechanism.py -- which flaw a confirmed finding proves, where its class is too wide.

issues.issue_key names an issue by host, route, method, class and input. A proven finding
that names no input still says which flaw it proved: a forged coupon and a skipped payment
are both business_logic on one checkout route, and two issues. `flaw_token` reads that
from the proof, never from model text:

1. the opening words of the confirming leg's own proof text (`_PROOFS`), with the field or
   operation it names;
2. else the leg, when it proves something other than the class's usual flaw;
3. else, for a row that records no leg, the mechanism its label names (mechanism_labels).

"" is the class's usual flaw (another account's object read, a missing CSRF token): legs
that prove it in different ways found one flaw. Values that change from run to run (ids,
statuses, counts, account names) are never part of a token, so a retest keeps its issue.
"""
from __future__ import annotations

import re

from harness.mechanism_labels import mechanism_of

FLAW_PREFIX = "flaw\x1f"
_INPUT = "input"

_PROOFS: tuple[tuple[re.Pattern, str], ...] = tuple((re.compile(pattern), token) for pattern, token in (
    # write_integrity
    (r"Cross-identity write by parameter pollution\b", "cross_identity_write_pollution"),
    (r"Cross-identity write:", "cross_identity_write"),
    (r"Broken object-level write authorization:", "cross_identity_write"),
    (r"Forged authorship\b", "forged_authorship"),
    (r"Business-rule tampering: (?:an update|the server) stored ([\w.\[\]-]+)=", "business_rule_tamper"),
    (r"Mass assignment at create:", "mass_assignment_create"),
    (r"Weak create validation:", "weak_create_validation"),
    (r"Unauthorized update:", "unauthorized_update"),
    # client_trust
    (r"Excessive trust in client-side controls(?: confirmed)?: (?:the server accepted a client-supplied |"
     r"the legitimate |the server accepted a client-chosen .{0,60}? field )([\w.\[\]-]+)", "client_trust"),
    # business_flow
    (r"Settlement race confirmed:", "settlement_race"), (r"Checkout tamper confirmed:", "checkout_tamper"),
    (r"Payment skip confirmed:", "payment_skip"), (r"Coupon misuse confirmed:", "coupon_misuse"),
    (r"2FA disabled without the step-up secret:", "mfa_disable"),
    # auth_sequence
    (r"Two-factor authentication bypass confirmed:", "mfa_bypass"),
    (r"Username enumeration confirmed:", "username_enumeration"),
    (r"Weak password policy confirmed:", "weak_password_policy"),
    (r"Logout invalidation missing:", "logout_invalidation"),
    (r"Session token never expires:", "session_never_expires"),
    # access control
    (r"Broken function-level authorization via a role header:", "role_header"),
    (r"IDOR confirmed \(hidden owner filter\): the query parameter '([^']+)'", "owner_filter"),
    (r"IDOR confirmed \(expansion parameter\): ([\w.\[\]-]+)=", "expansion_parameter"),
    (r"Excessive data exposure via an expansion parameter: .*? with ([\w.\[\]-]+)=", "expansion_exposure"),
    (r"IDOR confirmed \(GraphQL cross-identity replay\): .* and data\.(\w+) returned", "graphql"),
    (r"IDOR confirmed \(GraphQL (?:id swap|alias batch)\): .*?(?:argument of|request asking) (\w+)", "graphql"),
    (r"IDOR confirmed: changing the (?!path)(\w+ id '[^']+')", _INPUT),
    # api_security: the names of its probes that found something
    (r"API security issue\(s\) confirmed: \d+\s+- ([A-Za-z][\w /-]*?):", "api_security"),
))

# Legs that prove another flaw than their class's usual one, whatever they confirm.
_OTHER_FLAW_LEGS = frozenset({
    "access_bypass", "stored_xss", "uniqueness_race", "filter_bypass_validator",
    "listing_exposure_validator", "client_trust", "business_flow", "write_integrity"})


def flaw_token(finding: dict, cls: str, usual_legs: frozenset[str]) -> str:
    """The flaw the confirmed `finding` of class `cls` proves, or "" for the class's usual
    one and for any unconfirmed finding. `usual_legs`: the legs that prove `cls`."""
    if not finding.get("confirmed"):
        return ""
    observed = " ".join(str(finding.get("proof_observed_result") or finding.get("observed_result") or "").split())
    for pattern, token in _PROOFS:
        match = pattern.match(observed)
        if match:
            return ":".join((token, *(g.lower() if token == "graphql" else g for g in match.groups())))
    leg = next((str(finding[k]).strip().lower() for k in ("validator", "confirmed_by_leg", "confirmation_method")
                if isinstance(finding.get(k), str) and finding[k].strip()), "")
    if not leg:
        return mechanism_of(finding.get("vulnerability_class"))
    return "" if leg in usual_legs and leg not in _OTHER_FLAW_LEGS else leg


def base_key(key: tuple) -> tuple:
    """`key` without its flaw: the class's usual issue on that route."""
    return (*key[:-1], "") if has_flaw(key) else key


def has_flaw(key: tuple) -> bool:
    return str(key[-1]).startswith(FLAW_PREFIX)


def settle(keys: list[tuple], confirmed: list[bool]) -> list[tuple]:
    """The issue key of each row, given all of them: an unproven row joins the only issue
    proven on its route and class, never one of several. So does a proof of the usual
    flaw that names no input, when the only other proof of it names one."""
    proven: dict[tuple, set[tuple]] = {}
    for key, is_confirmed in zip(keys, confirmed):
        if is_confirmed:
            proven.setdefault(base_key(key), set()).add(key)
    out = []
    for key, is_confirmed in zip(keys, confirmed):
        others = proven.get(key, set()) - ({key} if is_confirmed else set())
        only = next(iter(others)) if len(others) == 1 else None
        joins = only is not None and (not is_confirmed or only[-1].startswith(FLAW_PREFIX + _INPUT + ":"))
        out.append(only if joins and only is not None else key)
    return out
