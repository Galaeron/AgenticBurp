"""
Category-attribution reliability -- Phase 3.5.

Detection breadth is one axis; whether a finding's CLASS label is correct is a
separate one, and agents mislabel: on one endpoint an agent emitted several
mutually-exclusive classes (none the real bug) while the correct class landed on
a different, structurally-similar endpoint. Three defenses, each a pure function:

(a) relabel_confirmed_finding -- when a deterministic leg CONFIRMS a finding, the
    class is authoritative from the leg (which actually proved that class),
    overriding a wrong/variant agent label.
(b) shape_consistent -- the endpoint's own shape is a prior. A class that needs a
    specific shape (xxe needs an XML body, sqli needs an injectable param, jwt
    needs a token, idor needs an object id) is flagged inconsistent on an
    endpoint that lacks it, so a shape-contradicting label doesn't stand
    unchallenged. Classes with no strong shape requirement are never flagged.
(c) chain_input_speculative -- a chain composed from an unconfirmed input whose
    basis is 'assumed'/'recalled' (not directly observed) is built on a premise
    that may itself be a mislabel; such chains are tagged speculative.
"""
from __future__ import annotations

import re

from harness import categories

# "|| cross-identity CONFIRMED: ..." is how a leg stamps its own confirmation into
# a finding's evidence (orchestrator._apply). Recover the leg name from that.
_LEG_RX = re.compile(r"\b([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\s+CONFIRMED\b")
# hyphenated evidence names -> the underscored leg/class tokens used elsewhere.
_LEG_ALIASES = {
    "cross-identity": "cross_identity", "browser-xss": "browser_xss",
    "jwt-forge": "jwt_forge", "command-injection": "command_injection",
    "path-traversal": "path_traversal", "open-redirect": "open_redirect",
}


def confirmation_leg_of(f: dict) -> str:
    """The confirmation leg that proved a finding (moved here from the deleted
    recall_benchmark scorer, refactor item 14).

    Prefers the STRUCTURED `confirmed_by_leg` field (2026-09-17 coverage-
    recovery plan, Step 4), stamped by _validate_findings/
    coverage_confirmation_finding at the same moment as proof_id -- reliable
    regardless of how a leg happened to phrase its evidence text. Falls back,
    for legacy findings with no structured stamp, to the evidence stamp
    ("... || cross-identity CONFIRMED: ..."), an explicit proactive_leg field,
    or a validation_hints prefix. Empty when nothing names a leg. Normalised
    to the underscored token form (cross_identity, jwt_forge)."""
    structured = f.get("confirmed_by_leg")
    if structured:
        leg = str(structured).strip().lower()
        return _LEG_ALIASES.get(leg, leg)
    ev = f.get("evidence") or ""
    m = _LEG_RX.search(ev)
    if m:
        leg = m.group(1).lower()
        return _LEG_ALIASES.get(leg, leg)
    pl = f.get("proactive_leg")
    if pl:
        return str(pl).strip().lower()
    for h in f.get("validation_hints", []) or []:
        if isinstance(h, str) and ":" in h:
            return h.split(":", 1)[0].strip().lower()
    return ""


# The class each confirmation leg is authoritative for -- the leg proved THIS
# class, whatever the agent had labelled the finding.
_LEG_CLASS = {
    "cross_identity": "idor",
    "browser_xss": "xss",
    "jwt_forge": "jwt",
    "ssrf": "ssrf",
    "xxe": "xxe",
    "command_injection": "command_injection",
    "ssti": "ssti",
    "path_traversal": "path_traversal",
    "open_redirect": "open_redirect",
    "sqlmap": "sqli",
    "confidential_info": "info_disclosure",
}

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]+")
_OBJECT_ID_RE = re.compile(r"/(?:\d+|\{[^/]+\})(?:/|$)")


def _canon(raw) -> str:
    return categories.canonicalize(raw) or (raw or "").strip().lower()


def _get(finding, key):
    return getattr(finding, key, None) if not isinstance(finding, dict) else finding.get(key)


def _set(finding, key, value) -> None:
    if isinstance(finding, dict):
        finding[key] = value
    else:
        setattr(finding, key, value)


# --- (a) validator-authoritative relabel -------------------------------------

def relabel_confirmed_finding(finding) -> bool:
    """If a finding was CONFIRMED by a deterministic leg, set its class from the
    leg (the authoritative source for what was actually proven), overriding a
    wrong or variant agent label. No-op unless the finding is confirmed, names a
    known executed leg (confirmed_by_leg, an evidence stamp or proactive_leg --
    never a validation hint), and that leg's class differs from the current one.
    Accepts a Finding object or a dict. Returns whether it relabelled."""
    if not _get(finding, "confirmed"):
        return False
    # R33: the class comes from the leg that EXECUTED the confirmation -- the
    # structured confirmed_by_leg stamp first, then a legacy evidence stamp or
    # proactive_leg. validation_hints are the model's unexecuted suggestions, so
    # they never relabel a proven finding (a sqlmap-confirmed sqli with an
    # "ssrf:url" hint stays sqli).
    probe = {"confirmed_by_leg": _get(finding, "confirmed_by_leg"),
             "evidence": _get(finding, "evidence") or "",
             "proactive_leg": _get(finding, "proactive_leg")}
    canon = _LEG_CLASS.get(confirmation_leg_of(probe))
    if not canon:
        return False
    if _canon(_get(finding, "vulnerability_class")) == canon:
        return False
    _set(finding, "original_vulnerability_class", _get(finding, "vulnerability_class"))
    _set(finding, "vulnerability_class", canon)
    return True


def relabel_confirmed_findings(findings) -> int:
    return sum(1 for f in (findings or []) if relabel_confirmed_finding(f))


# --- (b) shape-based label sanity --------------------------------------------

def _has_jwt(exchange) -> bool:
    blob = " ".join([
        " ".join((exchange.request_headers or {}).values()),
        exchange.request_body or "", exchange.response_body or "",
        " ".join((exchange.response_headers or {}).values()),
    ])
    return bool(_JWT_RE.search(blob))


def _has_object_id(url: str) -> bool:
    from urllib.parse import urlsplit
    return bool(_OBJECT_ID_RE.search(urlsplit(url or "").path))


def shape_consistent(finding_class, exchange) -> bool:
    """False only when `finding_class` has a shape requirement the exchange
    clearly does not meet (an xxe label on a non-XML endpoint, a jwt label where
    no token appears, an injection label with no injectable param). Classes with
    no strong shape requirement return True -- this flags contradictions, it does
    not require every class to justify its shape."""
    canon = _canon(finding_class)
    # Reuse the orchestrator's own shape predicates so routing and this sanity
    # check never drift. Lazy import: orchestrator is already loaded at call time
    # and importing it at module top would be circular.
    from harness.orchestrator import (_accepts_xml, _has_url_param, _has_injectable_param,
                              _has_file_shape, _has_redirect_param)
    if canon in ("sqli", "command_injection", "ssti", "nosql", "xss"):
        return _has_injectable_param(exchange)
    if canon == "xxe":
        return _accepts_xml(exchange)
    if canon == "ssrf":
        return _has_url_param(exchange)
    if canon == "open_redirect":
        return _has_redirect_param(exchange)
    if canon == "path_traversal":
        return _has_file_shape(exchange)
    if canon == "jwt":
        return _has_jwt(exchange)
    if canon == "idor":
        return _has_object_id(exchange.url)
    return True


def annotate_shape_inconsistent(findings, exchange) -> int:
    """Flag each UNCONFIRMED finding whose class contradicts the endpoint shape
    (a confirmed finding needs no shape prior -- it was proven). Non-destructive:
    records review_note + a marker, leaving severity to the confirmation gate.
    Returns the number flagged."""
    n = 0
    for f in findings or []:
        if _get(f, "confirmed"):
            continue
        if not shape_consistent(_get(f, "vulnerability_class"), exchange):
            note = (f"shape-inconsistent label: {_get(f, 'vulnerability_class')} on an endpoint "
                    f"whose shape does not support that class")
            _set(f, "review_note", ((_get(f, "review_note") or "") + " || " + note).strip(" |"))
            _set(f, "shape_inconsistent", True)
            n += 1
    return n


# --- (c) chain-input gating --------------------------------------------------

def chain_input_speculative(finding: dict) -> bool:
    """A chain input is speculative when it was neither confirmed nor directly
    observed -- basis 'assumed'/'recalled'. Composing a chain on such an input
    risks building a plausible story on a mislabel (improvement-note #5)."""
    if finding.get("confirmed"):
        return False
    return (finding.get("basis") or "").strip().lower() in ("assumed", "recalled")
