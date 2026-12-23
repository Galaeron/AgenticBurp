"""
Header-policy identity of an issue, read from the policy a finding recorded.

The class an issue groups on, the host-wide and header-policy class sets, the
policy fingerprint a confirmation was decided under, and the HeaderPolicy key a
csp, missing_headers or security-header-audit row groups under. harness.issues
re-exports every name.
"""
from __future__ import annotations

import hashlib
import re
from typing import NamedTuple

from harness.categories import canonicalize, distinctive_token, finding_class

def _short(*parts: object) -> str:
    joined = "\x1f".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


# The `vulnerability_class` prefixes orchestrator_detect.py's
# `_resolve_known_vulnerabilities`/`_check_registry_ages` stamp onto a
# dependency/banner advisory (`known-vulnerable-dependency:<component>`,
# `recently-published-dependency:<component>`). A finding in this family is a
# HOST-level fact about the running software (e.g. "this host runs a
# vulnerable Werkzeug version"), observed passively from a response header/
# manifest -- not an endpoint- or method-scoped claim, and it never carries a
# parameter_location/parameter_name (so `_affected_input` above is always "").
_DEPENDENCY_CLASS_PREFIXES = ("known-vulnerable-dependency:", "recently-published-dependency:")


def _is_dependency_class(vulnerability_class: str) -> bool:
    return (vulnerability_class or "").strip().lower().startswith(_DEPENDENCY_CLASS_PREFIXES)


# E2: a header-policy finding (a missing or weak CSP, a CORS grant) is a fact about
# the response-header policy a host serves, which one header set repeats on every
# route. These canonical classes group by host + class + the policy's fingerprint
# (Finding.header_fingerprint), not by endpoint family, so 30 routes serving one
# policy are one issue listing 30 routes; routes with different policies stay apart.
#
# Finding dedup (juice-shop-8h, 2026-11-03): insecure transport and missing security
# headers are host-wide facts the model files once per endpoint (28 transport rows over
# 15 routes in one run). They join this set and, unlike csp/cors, group by host even
# when no policy fingerprint is known: transport is decided by the scheme, which the
# host key already carries, and a model finding never has a fingerprint. A known
# fingerprint still splits different policies.
_HOST_WIDE_CLASSES = frozenset({"insecure_transport", "missing_headers"})
_HEADER_POLICY_CLASSES = frozenset({"csp", "cors"}) | _HOST_WIDE_CLASSES


def _policy_of(finding: dict) -> str:
    """The policy fingerprint a confirmation was decided under: the one persisted
    with its proof (surfaced by store.all_host_findings) wins over the
    in-run Finding.header_fingerprint. "" (unknown) never merges routes."""
    return finding.get("policy_fingerprint") or finding.get("header_fingerprint") or ""


def issue_class(vulnerability_class: str) -> str:
    """The class an issue groups on: categories.finding_class, the one reading the
    confirmation class gate and proof binding also use, so an issue groups on the
    class its proof was bound by. The stored finding fingerprint keeps
    categories.legacy_canonicalize so suppressions stay valid."""
    return finding_class(vulnerability_class)


# --------------------------------------------------------------------------- #
# Header-policy identity from the recorded policy (r10 report noise, 2026-11-13)
# --------------------------------------------------------------------------- #
# r10 reported one csp issue per route (101 confirmed rows over 45 routes, one absent
# CSP) and one misconfig issue per route for one missing X-Content-Type-Options. Stored
# rows carry no fingerprint (a coverage or passive proof names no artifact), so E2 fell
# back to the endpoint key. A header-policy row now keys on origin + class + header
# name + the observed policy, read from what the row recorded, strongest first:
#   1. the persisted or in-run policy fingerprint: E2's key, unchanged;
#   2. the csp validator's observed values (CSP, report-only CSP, X-Frame-Options) in
#      its own evidence: the same fingerprint E2 computes in-run, so issue ids agree;
#   3. the security-header audit's failure lines (header name, absent or bad value);
#   4. the csp validator's failing-test lines when no value is recorded (a proof bound
#      to a model row): a partial record, the values themselves unknown;
#   5. nothing recorded: origin + class + header name, and the issue says so.
# The identity is the recorded value, so two routes whose recorded values differ never
# share a key. 4 and 5, and a value the validator recorded cut short, are "not
# recorded": the export and the report say the routes may differ.
#
# Classes (categories.py): csp -- a missing or weak CSP, and framing protection, which
# the taxonomy files as csp ("clickjacking", "missing x frame options"); missing_headers
# -- missing security headers, HSTS among them; and a misconfig row whose record is the
# security-header audit (security_headers_validator files WSTG-CONF-14 as misconfig;
# any other misconfig row keeps its endpoint key). A label the taxonomy does not map
# that names a policy header and its absence ("Missing Strict-Transport-Security
# Header", "csp_missing") is read as that header's class, for issue grouping only.
# cors and insecure_transport keep E2: a CORS grant depends on the request Origin and
# the route, and transport is the scheme the origin already carries.

class HeaderPolicy(NamedTuple):
    vulnerability_class: str          # the issue's class
    headers: tuple[str, ...]          # lower-case response header names
    identity: str                     # the observed policy: the issue key's last element
    recorded: bool                    # False: the value is not recorded; routes may differ
    observed: tuple[tuple[str, str], ...] = ()   # (header, value as recorded) for display


_CSP_VALIDATOR = "csp_validator"
_AUDIT_VALIDATOR = "security_headers_validator"
_CSP_HEADERS = ("content-security-policy", "content-security-policy-report-only", "x-frame-options")
# Validator write limits: csp_validator cuts a value at 300 characters and appends
# "...", security_headers_validator quotes the first 60 characters of a bad value.
_CSP_VALUE_LIMIT = 300
_AUDIT_VALUE_LIMIT = 60
# csp and missing_headers key on the record while E2 groups them (_HEADER_POLICY_CLASSES).
_RECORDED_POLICY_CLASSES = frozenset({"csp", "missing_headers"})

# Policy header -> (class, label phrases that name it, read as words).
_POLICY_HEADERS: dict[str, tuple[str, tuple[str, ...]]] = {
    "content-security-policy": ("csp", ("content security policy", "csp")),
    "x-frame-options": ("csp", ("x frame options", "clickjacking", "frame ancestors")),
    "strict-transport-security": ("missing_headers", ("strict transport security", "hsts")),
    "x-content-type-options": ("missing_headers", ("x content type options", "nosniff")),
    "referrer-policy": ("missing_headers", ("referrer policy",)),
    "permissions-policy": ("missing_headers", ("permissions policy", "feature policy")),
}
_ABSENCE_RE = re.compile(r"\b(?:missing|absent|lacks?|lacking|no|without|weak|not set)\b")

_CSP_OBSERVED_RE = re.compile(
    r"Content-Security-Policy: (?P<csp>.*?) \| Content-Security-Policy-Report-Only: (?P<ro>.*?)"
    r" \| X-Frame-Options: (?P<xfo>.*?)(?= \| |$)", re.S)
_CSP_TEST_RE = re.compile(r"(CSP Presence|CSP Directive Analysis|Framing Protection): ")
_CSP_TEST_HEADER = {"CSP Presence": "content-security-policy",
                    "CSP Directive Analysis": "content-security-policy",
                    "Framing Protection": "x-frame-options"}
_AUDIT_RE = re.compile(
    r"(?P<nosniff>X-Content-Type-Options) is (?:missing|(?P<q>['\"])(?P<value>.*?)(?P=q), not 'nosniff')"
    r"|(?P<referrer>Referrer-Policy) resolves to '(?P<policy>[^']*)'")


def _label_words(text: str) -> str:
    return " ".join(re.sub(r"[-_‐-―]", " ", (text or "").lower()).split())


def _named_headers(label: str) -> tuple[str, ...]:
    words = _label_words(label)
    return tuple(h for h, (_, phrases) in _POLICY_HEADERS.items()
                 if any(re.search(rf"\b{re.escape(p)}\b", words) for p in phrases))


def _header_label_class(label: str) -> str:
    """The header-policy class a label names, else "". Grouping only: a label the
    taxonomy recognises keeps its own class, and categories.canonicalize (which routes
    validators) is not changed."""
    if canonicalize(label) or distinctive_token(label):
        return ""
    words = _label_words(label)
    found = canonicalize(re.sub(r"\s+headers?$", "", words))
    if found in _RECORDED_POLICY_CLASSES:
        return found
    classes = {_POLICY_HEADERS[h][0] for h in _named_headers(label)}
    return next(iter(classes)) if len(classes) == 1 and _ABSENCE_RE.search(words) else ""


def _recorded_texts(finding: dict, owner: str) -> list[str]:
    """What the owning validator recorded for this row: the evidence when it wrote the
    row, and, when the row's linked proof is its own, that proof's observed result and
    the proof note the binding appended (`<validator> CONFIRMED: ...`,
    store.bind_confirmation_proof). A model's own wording is never read."""
    head, *notes = (finding.get("evidence") or "").split(" || ")
    texts = [head] if (finding.get("agent") or "") == owner else []
    if (finding.get("validator") or "") == owner:
        marker = f"{owner} CONFIRMED: "
        texts.append(finding.get("proof_observed_result") or "")
        texts += [note[len(marker):] for note in notes if note.startswith(marker)]
    return [t for t in texts if t]


def _policy_identity(headers: tuple[str, ...], values: tuple) -> str:
    from harness.validators.base import header_fingerprint
    return "hdr:" + ",".join(headers) + "=" + header_fingerprint(*values)


def _shown(value) -> str:
    return "absent" if value is None else (value or "(empty)")


def _csp_policy(finding: dict, label: str) -> HeaderPolicy:
    from harness.validators.base import header_fingerprint
    fingerprint = _policy_of(finding)
    if fingerprint:
        return HeaderPolicy("csp", _CSP_HEADERS, fingerprint, True)
    texts = _recorded_texts(finding, _CSP_VALIDATOR)
    for text in texts:
        m = _CSP_OBSERVED_RE.search(text)
        if not m:
            continue
        raw = (m.group("csp"), m.group("ro"), m.group("xfo"))
        values = tuple(None if v == "absent" else ("" if v == "(empty)" else v) for v in raw)
        cut = any(v and len(v) > _CSP_VALUE_LIMIT and v.endswith("...") for v in values)
        observed = tuple(zip(_CSP_HEADERS, (_shown(v) for v in values)))
        if cut:   # only a prefix is recorded: equal prefixes may still differ
            return HeaderPolicy("csp", _CSP_HEADERS, "hdr~" + header_fingerprint(*values),
                                False, observed)
        return HeaderPolicy("csp", _CSP_HEADERS, header_fingerprint(*values), True, observed)
    tests: dict[str, str] = {}
    for text in texts:
        marks = list(_CSP_TEST_RE.finditer(text))
        for here, after in zip(marks, marks[1:] + [None]):
            detail = text[here.end():after.start() if after else len(text)]
            detail = re.sub(r"\s*(?:\((?:critical|high|medium|low|info)\))?\s*[|-]?\s*$", "", detail)
            tests.setdefault(here.group(1), " ".join(detail.split()).lower())
    if tests:
        headers = tuple(sorted({_CSP_TEST_HEADER[t] for t in tests}))
        return HeaderPolicy("csp", headers, "tests:" + _short(*sorted(f"{t}: {d}" for t, d in tests.items())),
                            False)
    headers = tuple(h for h in _named_headers(label) if _POLICY_HEADERS[h][0] == "csp") \
        or ("content-security-policy",)
    return HeaderPolicy("csp", headers, "hdr:" + ",".join(headers) + "=?", False)


def _audit_policy(finding: dict, cls: str) -> HeaderPolicy | None:
    """The security-header audit's recorded failures (WSTG-CONF-14), or None."""
    for text in _recorded_texts(finding, _AUDIT_VALIDATOR):
        states: dict[str, str | None] = {}
        for m in _AUDIT_RE.finditer(text):
            if m.group("nosniff"):
                states.setdefault("x-content-type-options", m.group("value"))
            else:
                states.setdefault("referrer-policy", m.group("policy"))
        if states:
            headers = tuple(sorted(states))
            values = tuple(states[h] for h in headers)
            cut = any(v is not None and len(v) >= _AUDIT_VALUE_LIMIT for v in values)
            observed = tuple(zip(headers, (_shown(v) for v in values)))
            return HeaderPolicy(cls, headers, ("hdr~" if cut else "") + _policy_identity(headers, values),
                                not cut, observed)
    return None


def header_policy(finding: dict) -> HeaderPolicy | None:
    """The response-header policy a finding is about, read from its record (see the
    block comment above), or None when it is not a header-policy finding."""
    vc = finding.get("vulnerability_class", "") or ""
    if _is_dependency_class(vc):
        return None
    canon = issue_class(vc)
    if canon == "misconfig":
        return _audit_policy(finding, "misconfig")
    if canon not in _RECORDED_POLICY_CLASSES:
        canon = _header_label_class(vc)
    if canon not in _RECORDED_POLICY_CLASSES or canon not in _HEADER_POLICY_CLASSES:
        return None
    if canon == "csp":
        return _csp_policy(finding, vc)
    fingerprint = _policy_of(finding)
    headers = _named_headers(vc)
    if fingerprint:
        return HeaderPolicy(canon, headers, fingerprint, True)
    audited = _audit_policy(finding, canon)
    if audited:
        return audited
    # Unnamed headers keep E2's host-wide key ("") and issue id.
    return HeaderPolicy(canon, headers, ("hdr:" + ",".join(headers) + "=?") if headers else "", False)
