"""Which engagement confirmation leg a finding label goes to.

The engagement path (orchestrator_chain_legs._confirm) dispatches a finding by its
free-text label. The first three routes are decided by rules that read the
capture too (missing-auth replay, write integrity, access control); after them
the leg is the first validator class, in ENGAGEMENT_ORDER, whose
`engagement_labels` declaration matches the label.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class LabelRule:
    """A validator's declaration of the free-text labels it confirms on the
    engagement path. A lower-cased label matches when it contains any `phrases`
    entry, contains every word of some `together` group, equals one of `exact`,
    or matches `pattern`; and contains none of `excludes`."""
    phrases: tuple[str, ...] = ()
    together: tuple[tuple[str, ...], ...] = ()
    exact: frozenset[str] = frozenset()
    pattern: re.Pattern | None = None
    excludes: tuple[str, ...] = ()
    extra: object = field(default=None, compare=False)   # callable(low) -> bool

    def matches(self, low: str) -> bool:
        if any(x in low for x in self.excludes):
            return False
        return (any(p in low for p in self.phrases)
                or any(all(w in low for w in group) for group in self.together)
                or low in self.exact
                or (self.pattern is not None and bool(self.pattern.search(low)))
                or (self.extra is not None and bool(self.extra(low))))


# Engagement legs by the factory name of the validator that runs them, in match
# order: an earlier leg wins (dom_xss before browser_xss, toctou before sequence).
ENGAGEMENT_ORDER: tuple[str, ...] = (
    "dom_xss", "browser_xss", "jwt_forge", "ssrf", "xxe", "sqlmap", "nosql",
    "race_condition", "command_injection", "ssti", "path_traversal", "open_redirect",
    "toctou", "sequence", "deserialization_oob", "auth_sequence", "client_trust",
    "rate_limit", "csrf", "reset_token",
)

# The leg keys the shape rules route to before any label declaration is read.
MISSING_AUTH, WRITE_INTEGRITY, ACCESS_CONTROL, NO_LEG = (
    "missing_auth", "write_integrity", "access_control", "")


def label_leg(label: str) -> str:
    """The engagement leg whose declaration matches `label`, else NO_LEG."""
    from .factory import validator_class
    low = (label or "").lower()
    for name in ENGAGEMENT_ORDER:
        rule = getattr(validator_class(name), "engagement_labels", None)
        if rule is not None and rule.matches(low):
            return name
    return NO_LEG


# A broken-authentication label is the auth-sequence leg's unless it also names an
# authorization marker (the shape rules below).
_AUTHN_ONLY_MARKERS = ("broken authentication", "broken_authentication")


def authentication_only_class(vc: str) -> bool:
    """A broken-AUTHENTICATION claim with no authorization marker: the auth-sequence
    leg's, not the cross-identity replay's (the access-control gate lists the
    phrase only to cap denied claims)."""
    from harness import access_control_gate
    low = (vc or "").lower()
    if not any(m in low for m in _AUTHN_ONLY_MARKERS):
        return False
    return not any(m in low for m in access_control_gate._ACCESS_CONTROL_MARKERS
                   if m not in _AUTHN_ONLY_MARKERS)


def missing_auth_class(vc: str, method: str) -> bool:
    """Classes the credential-stripped replay (missing_auth_probe) tests: the explicit
    missing-auth labels, and an unauthenticated / exposed-admin read claim that is
    not itself an access-control (second identity) claim."""
    from harness import access_control_gate
    low = (vc or "").strip().lower()
    if low in ("auth_bypass", "missing_authentication", "missing authentication"):
        return True
    if (method or "GET").upper() != "GET" or access_control_gate._is_access_control_class(vc):
        return False
    return "unauthenticated" in low or (("expos" in low or "disclos" in low) and "admin" in low)


def engagement_leg(label: str, method: str, exchange, *, write_integrity_enabled: bool) -> str:
    """The leg _confirm dispatches `label` on `exchange` to."""
    from harness import access_control_gate
    from .write_integrity_validator import chain_routes
    vc = label or ""
    if missing_auth_class(vc, method):
        return MISSING_AUTH
    if chain_routes(vc, exchange) and write_integrity_enabled:
        return WRITE_INTEGRITY
    if access_control_gate._is_access_control_class(vc) and not authentication_only_class(vc):
        return ACCESS_CONTROL
    return label_leg(vc)
