"""
Capability detection and human hand-offs for engagement findings.

What new access a finding grants (a replayable credential, a reachable area),
which findings go to a human (business logic, classes with no automated leg),
and the blocked chain-hypothesis proposal task. harness.engagement re-exports
every name.
"""
from __future__ import annotations
import re

from harness.categories import canonicalize as _canon
from harness.path_keys import normalize_path

# --- capability detection (slice 2: the closed loop) ------------------------
# Access-control finding classes that, once real, mean a new part of the surface
# just became reachable and is worth re-testing (possibly as a new identity).
_REACHABLE_CLASSES = {"idor", "auth", "missing_authentication", "broken_access_control",
                      "access_control", "session_fixation"}

# A JWT anywhere in a response is a directly-usable bearer credential.
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b")
# Session-ish cookie names worth replaying as an identity.
_SESSION_COOKIE = re.compile(
    r"\b(session|sess|sid|sessionid|jsessionid|phpsessid|connect\.sid|auth|token|jwt)=([^;,\s]+)",
    re.IGNORECASE)
# Token fields in a JSON body.
_JSON_TOKEN = re.compile(
    r"""["'](?:access_?token|auth_?token|id_?token|jwt|token)["']\s*:\s*["']([^"']{12,})["']""",
    re.IGNORECASE)


def _extract_credential(resp_headers: dict | None, resp_body: str | None) -> dict | None:
    """A directly-replayable credential the harness just observed in a response,
    as {"kind","headers"} -- an Authorization bearer or a Cookie header a
    re-crawl can send as a new identity. None when nothing usable is present.

    This is the ONE place the harness holds a learned credential; it is passed to
    an in-process re-crawl and never persisted (see EngagementState -- the queue
    stores the fact 'a credential was learned here', never the value)."""
    body = resp_body or ""
    headers = resp_headers or {}
    set_cookie = " ; ".join(v for k, v in headers.items() if k.lower() == "set-cookie")
    # 1. JWT (in a Set-Cookie, an Authorization echo, or the body) -> bearer.
    for source in (set_cookie, body):
        m = _JWT_RE.search(source or "")
        if m:
            return {"kind": "bearer", "headers": {"Authorization": f"Bearer {m.group(0)}"}}
    # 2. JSON token field -> bearer.
    m = _JSON_TOKEN.search(body)
    if m:
        return {"kind": "bearer", "headers": {"Authorization": f"Bearer {m.group(1)}"}}
    # 3. Session cookie -> Cookie header.
    m = _SESSION_COOKIE.search(set_cookie)
    if m:
        return {"kind": "cookie", "headers": {"Cookie": f"{m.group(1)}={m.group(2)}"}}
    return None


# Business-logic hand-off (AppSecSanta 2026: ~70% of critical web vulns are
# business logic, and no autonomous agent detects them reliably -- it requires
# understanding what the app is SUPPOSED to do. So instead of letting an agent
# fake-confirm these, we flag the surface for a human and stop there.
_BUSINESS_LOGIC_CLASSES = {"business_logic", "business_logic_enhanced", "workflow",
                          "race_condition"}
_BUSINESS_LOGIC_PATH = re.compile(
    r"/(checkout|cart|basket|order|orders|payment|pay|purchase|transfer|coupon|discount|promo|"
    r"voucher|balance|refund|reward|loyalty|subscription|plan|quantity|qty|price|amount|wallet|"
    r"credit|invoice|withdraw|deposit)(s)?(/|$)",
    re.IGNORECASE)


def business_logic_review(finding_class: str, url: str) -> dict | None:
    """Whether an endpoint warrants human business-logic review -- either the
    finding's class is a business-logic one, or the path shape is (checkout,
    transfer, coupon, ...). Returns a review-task spec (blocked on human
    judgment) or None. This is deliberately a HAND-OFF, not a confirmation: the
    harness flags it and lets the tester reason about intent."""
    canon = _canon(finding_class or "") or (finding_class or "").lower()
    path = normalize_path(url)
    is_bl_class = canon in _BUSINESS_LOGIC_CLASSES
    is_bl_path = bool(_BUSINESS_LOGIC_PATH.search(path))
    if not (is_bl_class or is_bl_path):
        return None
    why = ("finding class is business-logic" if is_bl_class
           else "endpoint shape suggests a business-logic flow (value/quantity/workflow)")
    return {"target": path, "reason": f"needs human business-logic review -- {why}. "
                                      f"Automated agents don't reliably detect intent-level flaws "
                                      f"(price/quantity tampering, workflow bypass, race conditions).",
            "needs": "human judgment (business logic)"}


def needs_human_review(finding_class: str, url: str) -> dict | None:
    """Whether a finding's class has NO automated confirmation leg at all, so the
    only honest disposition is a HUMAN verification hand-off -- never a fabricated
    confirmation. This is the general guard the operator asked for on the classes
    with no leg (V2/V37 and any other no-leg class): the harness must flag them for
    a tester, not let an agent's guess masquerade as confirmed and not silently
    drop them. Business-logic classes are handled by their own richer hand-off
    (business_logic_review), so this defers to that and covers everything else.

    Returns a review-task spec (blocked on human judgment) or None. Deterministic;
    keyed off the leg-tier table (confirmation_gate), not free text."""
    # business logic has its own, more specific hand-off -- don't double-flag.
    if business_logic_review(finding_class, url) is not None:
        return None
    try:
        from harness.finding_triage import leg_tier
        tier = leg_tier(finding_class)
    except Exception:  # boundary: fails closed: unknown tier = no leg  # pragma: no cover
        tier = "none"
    if tier != "none":
        return None  # a leg exists (live or provisional) -> confirmation path owns it
    path = normalize_path(url)
    return {"target": path,
            "reason": (f"finding class {finding_class!r} has no automated confirmation leg in this "
                       f"harness -- it is reported UNCONFIRMED and flagged for human verification. "
                       f"The harness never fabricates confirmation for a class it cannot actually test."),
            "needs": "human verification (no automated leg for this class)"}


def detect_capabilities(finding: dict, resp_headers: dict | None, resp_body: str | None,
                        url: str) -> list[dict]:
    """What new access, if any, a finding grants -- the trigger for the closed
    loop. Two kinds:

      - "credential": a directly-replayable token/cookie was observed. Carries
        `headers` (ephemeral -- used by an in-process re-crawl, never persisted).
      - "reachable_area": an access-control finding means this area is reachable
        (perhaps as a role we should re-crawl as); persisted as a queued action.

    Deterministic; keyed off the finding's class + the raw response, no LLM."""
    caps: list[dict] = []
    canon = _canon(finding.get("vulnerability_class", "")) or (finding.get("vulnerability_class", "") or "").lower()
    confirmed = bool(finding.get("confirmed"))
    conf = float(finding.get("confidence", 0.0) or 0.0)

    # A credential is only interesting from an auth-relevant or confirmed finding
    # (a token echoed in some unrelated benign response isn't a capability gain).
    if canon in ("auth", "jwt", "session_fixation", "missing_authentication") or confirmed or conf >= 0.7:
        cred = _extract_credential(resp_headers, resp_body)
        if cred:
            caps.append({"type": "credential", "kind": cred["kind"], "headers": cred["headers"],
                         "source_url": url,
                         "reason": f"a replayable {cred['kind']} credential was observed in the response"})

    if canon in _REACHABLE_CLASSES and (confirmed or conf >= 0.5):
        caps.append({"type": "reachable_area", "area": normalize_path(url), "source_url": url,
                     "finding_class": finding.get("vulnerability_class", ""),
                     "reason": f"{finding.get('vulnerability_class', 'access-control')} makes this area "
                               f"reachable -- re-crawl/re-test it, possibly as a new identity"})
    return caps


def add_chain_hypothesis_task(graph, hyp, *, needs="operator review (proposed chain -- not confirmed)",
                              depends_on=None, extra_meta=None):
    """The BLOCKED `chain-hypothesis` proposal task for one ChainingHypothesis. By
    default it waits on the operator; the experiment cycle (experiment.py) instead
    gates it on an experiment task. Either way it is a PROPOSAL: never auto-run,
    never marked confirmed, and it selects no URL for a validator."""
    meta = {"auto_runnable": False,
            "rank": getattr(hyp, "rank", 0.0),
            "classes": list(getattr(hyp, "classes", []) or []),
            "proposed_only": True}
    meta.update(extra_meta or {})
    return graph.add(
        "chain-hypothesis", getattr(hyp, "id", "") or "hypothesis",
        reason=(getattr(hyp, "rationale", "") or
                f"{getattr(hyp, 'source', '?')} -> {getattr(hyp, 'target', '?')}"),
        needs=needs, depends_on=depends_on,
        source=",".join(getattr(hyp, "endpoints", []) or [])[:200], meta=meta)
