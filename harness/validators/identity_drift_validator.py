"""Email and account identity drift on run-owned accounts (WSTG-IDNT-02, CWE-289).

Question: can two non-identical email addresses select the same account, when one
component (registration uniqueness) treats them as different and another (the login
lookup, the session binding) treats them as the same? Causes include case folding,
Unicode compatibility normalisation, IDNA A-/U-label forms, a trailing dot on the
domain and a case- or accent-insensitive collation. The leg reports the equivalence it
OBSERVES; it never names a normaliser or a collation the evidence does not show.

Inputs, all the run's own:
  - a run-owned identity: a declared login (validators/owned_login) whose user field is
    an email address. Its password comes from the declaration and stays in memory;
  - for phase B, a registration request the run itself captured for that identity:
    POST/PUT, a registration-like path (regist, signup, sign-up, create-account, join,
    enrol, or a POST to a users/accounts/members collection), a body whose email field
    equals the identity's address (case-insensitively) plus a password field, and a 2xx.

Variants (`validators.identity_drift.max_variants`, default 4, hard cap 8), always on
the identity's own domain: the IDNA A-label or U-label (only for an IDN), upper-case
local part, one compatibility / case-fold character that normalises back (U+212A KELVIN
SIGN for k, U+017F LONG S for s, else a fullwidth letter), a trailing dot, upper-case
domain, a capitalised local part, the whole address upper-cased.

Which principal a session is: the account `id` its self-read (whoami-style, the same
rule self_ownership.py binds principals with) names, read with the login's credential
headers; without an id, the exact stored address that read names (hashed, never folded:
folding is the question). A 2xx alone proves nothing.

Phase A (login lookup, no registration): the declared login with each variant in place
of the address and the identity's own password; records which variants select the
identity's own principal. An equivalence alone is an observation, never a finding. A
login that may fail is a failed login: their number is bounded by the gate's
authorize_burst (`validators.max_burst_size`) for the whole leg, every send is paced by
the transport, and a throttle signal (429/503, Retry-After, lockout wording) stops it.
The declared login is a POST, which the gate admits only with allow_mutating_replay.

Phase B (registration collision, writes): needs active_enabled, allow_mutating_replay,
an explicit `validators.mutating_ceiling_by_check.identity_drift` (>= 2: the positive
control and one variant; one more is reserved for a restore when the run captured a
change-password request) and the identity's domain in
`validators.identity_drift.mail_domains` (registration can send mail; empty = phase B
unavailable). Held controls: positive, a fresh unique address on the identity's domain
registers and logs in as a new, different principal (else phase B is unavailable);
baseline, the original login selects the original principal before and after. Each
variant is registered with a fresh random password Pv, then:
  (ii)  the original address + original password no longer selects the original;
  (i)   the variant + Pv logs in as the original principal;
  (iii) the original address + Pv selects the original principal.
Any of them confirms `account_identity_confusion`. A registration that accepted a
variant phase A showed selecting the original, with none of (i)-(iii), is a labelled
LEAD (duplicate account by equivalence). Accounts cannot be deleted (no DELETE): every
created account is named LEFT IN PLACE. A password changed by (ii)/(iii) is restored
through the run's captured change-password request (password_change_validator's
change_shape) when there is one with the passwords in its body (one that carries them
in its URL is not used: the gate and the HTTP client log URLs), else the identity is
named LEFT CHANGED with what that means for the run's later use of it.

Owner answers 2026-12-02: (46) a declared login, registration or change-password capture
that carries a password in its query string is never sent (guardrail policy_other: the URL
would reach the gate's audit log and httpx's INFO log); (47) the CWE follows the cause:
CWE-178 when the only difference that logged in is letter case, else CWE-289; (48) a
variant that logs in as a DIFFERENT existing account in phase A is a LEAD of its own (both
accounts named masked), unless the check confirms.

Not covered: password recovery, magic links and invitations need a mail sink (not
available here); the result records them as needs_follow_up, never as a negative. Addresses,
passwords and tokens never appear in a finding or a log line: variants are named by
their transformation, identities by their run label.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import idna

from harness import guardrails, scope_lock
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import Validator, ValidationResult
from .send_failures import ceiling_guardrail
from .readiness import Ready, Refusal

log = logging.getLogger(__name__)

FINDING_CLASS = "account_identity_confusion"
CWE = "CWE-289"
CWE_CASE = "CWE-178"
CWE_NAMES = {CWE: "Authentication Bypass by Alternate Name",
             CWE_CASE: "Improper Handling of Case Sensitivity"}
MAX_VARIANTS_DEFAULT = 4
MAX_VARIANTS_HARD = 8
MIN_CEILING = 2                       # the positive control plus one variant registration
NEEDS_FOLLOW_UP = ("password recovery", "magic links", "invitations")
_MAX_READS = 6

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")
_REG_PATH = re.compile(r"regist|sign[-_]?up|create[-_]?account|/join\b|enrol", re.I)
_COLLECTION = re.compile(r"/(users?|accounts?|members?)/?$", re.I)
_NOT_REG_PATH = re.compile(r"log[-_]?in|sign[-_]?in|session|token|password|reset|forgot", re.I)
_PASS_FIELD = re.compile(r"^(pass(word|wd)?|pwd)|pass(word|wd)", re.I)
_EMAIL_FIELD = re.compile(r"e[-_]?mail|^login$|^user(name)?$", re.I)
_UNIQUE_NAME = ("username", "user_name", "handle", "nickname", "nick", "screen_name")
_REG_REJECTED = re.compile(r"\b(already|exists|taken|in use|duplicate|not allowed|invalid)\b", re.I)


# -- addresses and variants -----------------------------------------------------------

def split_email(address: str):
    if not isinstance(address, str) or not _EMAIL.match(address.strip()):
        return None
    local, _, domain = address.strip().rpartition("@")
    return local, domain


def canonical_domain(domain: str) -> str:
    """The domain as a mail-routing comparison key: no trailing dot, lower case, A-label."""
    d = (domain or "").strip().rstrip(".").lower()
    try:
        return d if d.isascii() else idna.encode(d).decode("ascii")
    except UnicodeError:
        return d


def is_idn(domain: str) -> bool:
    d = (domain or "").rstrip(".")
    return any(ord(c) > 127 for c in d) or any(p.lower().startswith("xn--") for p in d.split("."))


@dataclass(frozen=True)
class Variant:
    label: str        # the transformation, never the address
    address: str


def _compat_form(local: str):
    """(label, local) with one character replaced by a compatibility / case-fold form
    whose NFKC + casefold is the original letter, else None."""
    low = local.lower()
    for letter, char, label in (("k", "K", "U+212A KELVIN SIGN for a k"),
                                ("s", "ſ", "U+017F LATIN SMALL LETTER LONG S for an s")):
        i = low.find(letter)
        if i >= 0:
            return label, local[:i] + char + local[i + 1:]
    for i, c in enumerate(local):
        if "a" <= c.lower() <= "z":
            full = chr(0xFF41 + ord(c.lower()) - ord("a"))
            return "a fullwidth (compatibility) form of one letter", local[:i] + full + local[i + 1:]
    return None


def derive_variants(address: str, limit: int = MAX_VARIANTS_DEFAULT) -> list[Variant]:
    """A bounded set of non-identical forms of `address`, all on its own domain."""
    parts = split_email(address)
    if parts is None:
        return []
    local, domain = parts
    home = canonical_domain(domain)
    out: list[Variant] = []
    seen = {address}

    def add(label, candidate):
        got = split_email(candidate)
        if candidate in seen or got is None or canonical_domain(got[1]) != home:
            return
        if label.startswith("U+") or "compatibility" in label:
            if unicodedata.normalize("NFKC", got[0]).casefold() != local.casefold():
                return
        seen.add(candidate)
        out.append(Variant(label, candidate))

    if is_idn(domain):
        try:
            if any(ord(c) > 127 for c in domain):
                add("the domain's IDNA A-label", f"{local}@{idna.encode(domain.lower()).decode('ascii')}")
            else:
                add("the domain's IDNA U-label", f"{local}@{idna.decode(domain.lower())}")
        except UnicodeError:
            pass
    add("upper-case local part", f"{local.upper()}@{domain}")
    compat = _compat_form(local)
    if compat:
        add(compat[0], f"{compat[1]}@{domain}")
    add("a trailing dot on the domain", f"{local}@{domain}.")
    add("upper-case domain", f"{local}@{domain.upper()}")
    add("capitalised local part", f"{local[:1].upper()}{local[1:]}@{domain}")
    add("the whole address upper-cased", address.upper())
    return out[:max(1, min(int(limit or MAX_VARIANTS_DEFAULT), MAX_VARIANTS_HARD))]


def cwe_for(original: str, addresses) -> str:
    """CWE-178 when every address differs from `original` by ASCII letter case alone,
    else CWE-289 (Unicode, whitespace, a trailing dot and other alternate spellings)."""
    def case_only(a):
        return a != original and a.isascii() and original.isascii() and a.lower() == original.lower()
    addresses = list(addresses)
    return CWE_CASE if addresses and all(case_only(a) for a in addresses) else CWE


def masked_account(key: str) -> str:
    """An account key (id or address hash) as the leg names it: a short hash, never the id."""
    return "account #" + hashlib.sha256((key or "").encode()).hexdigest()[:8]


# -- captures ----------------------------------------------------------------------------

def _get(item, key):
    return item.get(key) if isinstance(item, dict) else getattr(item, key, None)


def _fields(body, headers):
    text = body if isinstance(body, str) else ("" if body is None else json.dumps(body))
    ctype = " ".join(str(v) for k, v in (headers or {}).items() if str(k).lower() == "content-type")
    if "json" in ctype.lower() or text.strip().startswith("{"):
        try:
            doc = json.loads(text)
            if isinstance(doc, dict):
                return dict(doc), "json"
        except ValueError:
            pass
    if "=" in text:
        return dict(parse_qsl(text, keep_blank_values=True)), "form"
    return {}, "form"


@dataclass
class RegistrationShape:
    method: str
    url: str
    headers: dict
    fields: dict
    kind: str
    email_key: str
    pass_keys: tuple
    unique_keys: tuple
    how: str          # how it was recognised

    @property
    def address(self) -> str:
        return str(self.fields.get(self.email_key) or "")

    def body(self, address: str, password: str) -> str:
        fields = dict(self.fields)
        fields[self.email_key] = address
        for key in self.pass_keys:
            fields[key] = password
        for key in self.unique_keys:
            fields[key] = "agb" + secrets.token_hex(5)
        return json.dumps(fields) if self.kind == "json" else urlencode(fields)


def registration_shape(item) -> RegistrationShape | None:
    """The registration request a capture (an HttpExchange or a captured dict) is, else None."""
    method = str(_get(item, "method") or "GET").upper()
    url = str(_get(item, "url") or "")
    status = _get(item, "response_status")
    path = urlsplit(url).path or "/"
    if method not in ("POST", "PUT") or not isinstance(status, int) or not 200 <= status < 300:
        return None
    if _NOT_REG_PATH.search(path):
        return None
    if _REG_PATH.search(path):
        how = "a registration-like path"
    elif method == "POST" and _COLLECTION.search(path):
        how = "a POST to a users/accounts collection"
    else:
        return None
    headers = dict(_get(item, "request_headers") or {})
    fields, kind = _fields(_get(item, "request_body"), headers)
    email_key = next((k for k, v in fields.items() if _EMAIL_FIELD.search(str(k))
                      and isinstance(v, str) and split_email(v)), None)
    pass_keys = tuple(k for k, v in fields.items() if _PASS_FIELD.search(str(k))
                      and isinstance(v, str) and v)
    if not email_key or not pass_keys:
        return None
    unique = tuple(k for k, v in fields.items() if str(k).lower() in _UNIQUE_NAME
                   and k != email_key and isinstance(v, str) and not split_email(v))
    from harness.security import is_identity_credential_header
    keep = {k: v for k, v in headers.items() if not is_identity_credential_header(k)
            and k.lower() not in ("host", "content-length", "transfer-encoding", "connection")}
    return RegistrationShape(method, url, keep, fields, kind, email_key, pass_keys, unique,
                             f"{how}, an email and a password field in the body, and HTTP {status}")


def email_logins(run, origin: str):
    """The run-owned declared logins at `origin` whose user field is an email address."""
    from harness.run_context import ScopePolicy
    from .owned_login import owned_logins
    return [l for l in owned_logins(run) if ScopePolicy.origin_of(l.url) == origin
            and split_email(str(l.fields.get(l.user_key) or ""))]


def _captured(run) -> list:
    context = getattr(run, "experiment_context", None)
    return list(((context.get("captured") if isinstance(context, dict) else None) or ()))[:500]


def find_registration(run, exchange, address: str) -> RegistrationShape | None:
    """The run's own captured registration for `address` (case-insensitive)."""
    from harness.run_context import ScopePolicy
    origin = ScopePolicy.origin_of(exchange.url)
    for item in [exchange] + _captured(run):
        shape = registration_shape(item)
        if (shape is not None and ScopePolicy.origin_of(shape.url) == origin
                and shape.address.casefold() == address.casefold()):
            return shape
    return None


def _change_capture(run, origin: str) -> tuple | None:
    from harness.run_context import ScopePolicy
    from .password_change_validator import change_shape
    for item in _captured(run):
        url = str(_get(item, "url") or "")
        if ScopePolicy.origin_of(url) != origin:
            continue
        ex: Any = SimpleNamespace(url=url, method=str(_get(item, "method") or "POST"),
                             request_body=_get(item, "request_body") or "",
                             request_headers=dict(_get(item, "request_headers") or {}))
        shape = change_shape(ex)
        if shape is not None:
            return ex, shape
    return None


def mail_allowed(domain: str, mail_domains) -> bool:
    return canonical_domain(domain) in {canonical_domain(str(d)) for d in (mail_domains or ()) if d}


def readiness(exchange, run_context, mail_domains) -> tuple[str, str, str]:
    """(status, reason_code, reason) for the coverage drive; sends nothing."""
    from harness.run_context import ScopePolicy
    shape = registration_shape(exchange)
    if shape is None:
        return ("unsupported", "unsupported_boundary",
                "needs the run's own captured registration (email and password body, 2xx)")
    gate = getattr(run_context, "gate", None)
    cfg = getattr(gate, "config", None)
    if gate is None or cfg is None or not cfg.allow_mutating_replay or \
            "identity_drift" not in (cfg.mutating_ceiling_by_check or {}) or \
            gate.mutating_headroom(None, "identity_drift")[2] < MIN_CEILING:
        return ("policy_denied", "mutating_policy_denied",
                "registrations need allow_mutating_replay and an explicit "
                f"mutating_ceiling_by_check.identity_drift >= {MIN_CEILING}")
    logins = email_logins(run_context, ScopePolicy.origin_of(exchange.url))
    address = shape.address
    if not any(str(l.fields.get(l.user_key)).casefold() == address.casefold() for l in logins):
        return ("needs_prerequisite", "missing_credentials",
                "the registration is not a run-owned identity's (no declared email login for it)")
    if not mail_allowed(split_email(address)[1], mail_domains):
        return ("needs_prerequisite", "mail_domain_not_allowed",
                "the identity's mail domain is not in validators.identity_drift.mail_domains")
    return "ready", "ready", "registration collision on a run-owned identity"


def _throttled(outcome) -> bool:
    from .rate_limit_validator import _THROTTLE_MARKERS
    headers = {str(k).lower(): v for k, v in (outcome.headers or {}).items()}
    # Wording counts only on a refusal: a 2xx body can carry a token that contains "429".
    return (outcome.status in (429, 503) or "retry-after" in headers
            or (outcome.status >= 400 and bool(_THROTTLE_MARKERS.search(outcome.body or ""))))


def account_key(body: str) -> str:
    """The account a self-read names: "id:<id>", else a hash of the exact stored address."""
    from harness.self_ownership import _EMAIL_KEYS, _find
    try:
        doc = json.loads(body or "")
    except (TypeError, ValueError):
        return ""
    uid = _find(doc, ("id",))
    if uid:
        return "id:" + uid
    email = _find(doc, _EMAIL_KEYS)
    return "address:" + hashlib.sha256(email.encode()).hexdigest()[:16] if "@" in email else ""


class _Stop(Exception):
    """A throttle or a refused send: the leg stops sending. `guardrail` (G2a): the
    guardrail that stopped it, when one did."""

    def __init__(self, why, guardrail=None):
        super().__init__(why)
        self.guardrail = guardrail


@dataclass
class _Case:
    login: object
    address: str
    password: str
    case_ref: str
    failures_left: int
    read_url: str = ""
    original_key: str = ""
    observations: dict = field(default_factory=dict)   # variant label -> phase A result
    others: dict = field(default_factory=dict)         # variant label -> (other account key, address)
    created: list = field(default_factory=list)          # labels of accounts LEFT IN PLACE
    writes: list = field(default_factory=list)           # artifact ids of the writes
    sends: int = 0
    shape: object = None                                 # the captured RegistrationShape
    changed: str = ""                                    # a LEFT CHANGED note, if any


class IdentityDriftValidator(Validator):
    name = "identity_drift"
    mechanism_class = FINDING_CLASS
    finding_classes = {FINDING_CLASS, "account identity confusion", "email identity drift",
                       "identity drift", "email normalization", "email normalisation",
                       "duplicate account registration", "account takeover via email normalization"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    @classmethod
    def readiness(cls, q):
        from .factory import setting
        status, code, reason = readiness(q.exchange, q.run_context,
                                         setting(q.settings, "mail_domains", ()))
        if status != "ready":
            return Refusal(status, code, reason)
        q.mechanism = "identity_drift.registration_collision"
        return Ready(reason)

    def __init__(self, *, allowed_hosts: list[str] | None = None, run_context=None,
                 mail_domains=(), max_variants: int = MAX_VARIANTS_DEFAULT):
        self.allowed_hosts = list(allowed_hosts or [])
        self.run_context = run_context
        self.mail_domains = tuple(str(d) for d in (mail_domains or ()) if d)
        self.max_variants = max(1, min(int(max_variants or MAX_VARIANTS_DEFAULT), MAX_VARIANTS_HARD))

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and registration_shape(exchange) is not None

    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        from harness.categories import canonicalize
        return canonicalize(finding.vulnerability_class or "") == FINDING_CLASS or \
            (finding.vulnerability_class or "").strip().lower() in self.finding_classes

    # -- results ---------------------------------------------------------------------

    def _result(self, status, summary, evidence="", *, raw=None, confidence=0.0, limitation="",
                control="", manual="", guardrail=None, cwe=CWE):
        follow = ("Not covered, needs_follow_up (a mail sink): "
                  + ", ".join(NEEDS_FOLLOW_UP) + ".")
        raw = dict(raw or {}) | {"needs_follow_up": list(NEEDS_FOLLOW_UP), "cwe": cwe}
        return ValidationResult(
            self.name, status, FINDING_CLASS, confidence=confidence,
            summary=summary,
            evidence=(evidence + " " if evidence else "") + follow,
            raw_output=json.dumps(raw), limitation=limitation or (
                summary[:400] if status not in ("confirmed", "not_confirmed") else ""),
            control_outcome=control, manual_verification=manual,
            mechanism_classes=(FINDING_CLASS,) if status == "confirmed" else (),
            guardrail=guardrail.to_dict() if isinstance(guardrail, guardrails.Guardrail) else guardrail)

    def _skip(self, why, guardrail=None):
        return self._result("skipped", f"identity_drift: {why}; nothing was sent", guardrail=guardrail)

    # -- entry -----------------------------------------------------------------------

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        from harness.run_context import ScopePolicy
        run = self.run_context
        if run is None:
            return self._skip("it needs the run's transport and run-owned identities")
        cfg = run.gate.config
        if not cfg.active_enabled:
            return self._skip("it runs only with validators.active_enabled", guardrails.make("active_disabled"))
        if not run.scope.in_scope(exchange.url) or (
                self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts)):
            return self._skip("the target is out of scope", guardrails.make("scope"))
        origin = ScopePolicy.origin_of(exchange.url)
        logins = email_logins(run, origin)
        captured = registration_shape(exchange)
        login = next((l for l in logins if captured is not None and
                      str(l.fields.get(l.user_key)).casefold() == captured.address.casefold()),
                     logins[0] if logins else None)
        if login is None:
            return self._skip("acts only on a run-owned identity with a declared login whose user "
                              "field is an email address; none is configured at this origin")
        if login.method not in ("GET", "HEAD") and not cfg.allow_mutating_replay:
            return self._skip(f"the declared login is a {login.method}, which the gate admits only "
                              "with validators.allow_mutating_replay", guardrails.make("mutating_replay_off"))
        from .password_change_validator import query_carries_password, query_password_skip
        if query_carries_password(login.url):
            return query_password_skip(self.name, FINDING_CLASS)
        address = str(login.fields.get(login.user_key))
        variants = derive_variants(address, self.max_variants)
        if not variants:
            return self._skip("no variant of the identity's address could be derived")
        budget = run.gate.authorize_burst(validator_name=self.name, method=login.method,
                                          url=login.url, requested_burst_size=len(variants) * 4)
        if not budget.allowed:
            return self._skip(f"failed logins not authorized by the safety gate: {budget.reason}",
                              guardrails.from_authorization(budget))
        case = _Case(login, address, login.password, f"{self.name}:{secrets.token_hex(6)}",
                     budget.allowed_burst_size)
        try:
            result = await self._run(case, exchange, variants)
        except _Stop as stop:
            left = self._left_note(case)
            result = self._result(
                "inconclusive", f"Identity-drift check stopped for run identity {login.label!r}: "
                f"{stop}." + (f" {left}" if left else ""), raw=self._raw(case),
                limitation=f"{stop}. {left}".strip(), guardrail=stop.guardrail)
        finally:
            self._record_residue(case)
        return self._other_account_lead(case, result)

    def _other_account_lead(self, case, result) -> ValidationResult:
        """Owner answer 48: a variant that logged in as a different existing account in
        phase A is a LEAD of its own, unless the check confirmed. The rest of the check's
        verdict stays in the summary and evidence; it is never a negative."""
        if not case.others or result.confirmed:
            return result
        label = case.login.label
        cwe = cwe_for(case.address, [address for _key, address in case.others.values()])
        pairs = "; ".join(f"{l} selects {masked_account(k)}" for l, (k, _a) in case.others.items())
        try:
            raw = json.loads(result.raw_output or "{}")
        except ValueError:
            raw = {}
        return self._result(
            "supported", f"LEAD (not confirmed): logging in with {len(case.others)} address "
            f"variant(s) of run identity {label!r} and its own password selected a different "
            f"existing account ({pairs}; the identity's own principal is "
            f"{masked_account(case.original_key)}): an alternate name ({cwe}) that reaches "
            f"another account. Rest of the check: {result.summary}",
            f"{result.evidence} Accounts are named by a hash of their key; addresses, passwords "
            f"and tokens redacted.",
            raw=raw | {"different_account_lead": {l: masked_account(k)
                                                  for l, (k, _a) in case.others.items()}},
            confidence=0.5, limitation=result.limitation, cwe=cwe, guardrail=result.guardrail,
            manual="Check whether the variant address is a separate account that shares the "
                   "identity's password, or whether the login lookup resolves the variant to "
                   "another account (an alternate-name login into someone else's account).")


    # -- sends -----------------------------------------------------------------------

    async def _send(self, case, method, url, headers=None, body=None, *, write=False):
        outcome = await self.run_context.target_transport().send_creds(
            method, url, capability=self.name, headers=dict(headers or {}), body=body,
            case_ref=case.case_ref if write else "")
        if not getattr(outcome, "executed", False) or not outcome.ok or outcome.status is None:
            raise _Stop(f"a send was refused or failed ({outcome.outcome or outcome.error or 'not sent'})",
                        guardrails.from_outcome(outcome))
        case.sends += 1
        if _throttled(outcome):
            raise _Stop(f"HTTP {outcome.status} with a throttle or lockout signal; nothing more was sent")
        if write and getattr(outcome, "artifact_id", ""):
            case.writes.append(outcome.artifact_id)
        return outcome

    async def _select(self, case, address, password, *, may_fail=True) -> str:
        """The account key the login (address, password) selects, "" when it selects none."""
        if may_fail:
            if case.failures_left <= 0:
                raise _Stop("the failed-login budget (validators.max_burst_size) is spent",
                            guardrails.make("burst_limit", reason="the failed-login budget is spent"))
        login = case.login
        fields = dict(login.fields)
        fields[login.user_key], fields[login.pass_key] = address, password
        body = json.dumps(fields) if login.kind == "json" else urlencode(fields)
        outcome = await self._send(case, login.method, login.url,
                                   {"Content-Type": login.content_type}, body)
        creds = login.credential_headers(outcome.status, outcome.body, outcome.headers)
        if not creds:
            case.failures_left -= 1
            return ""
        return await self._whoami(case, creds)

    async def _whoami(self, case, creds) -> str:
        if case.read_url:
            outcome = await self._send(case, "GET", case.read_url, creds)
            return account_key(outcome.body) if 200 <= outcome.status < 300 else ""
        from .auth_sequence_validator import _self_read_urls
        for url in _self_read_urls(SimpleNamespace(url=case.login.url), self.run_context)[:_MAX_READS]:
            outcome = await self._send(case, "GET", url, creds)
            key = account_key(outcome.body) if 200 <= outcome.status < 300 else ""
            if key:
                case.read_url = url
                return key
        return ""

    def _raw(self, case) -> dict:
        return {"check": self.name, "identity": case.login.label, "phase_a": case.observations,
                "left_in_place": list(case.created), "sends": case.sends,
                "read": urlsplit(case.read_url).path if case.read_url else ""}

    # -- the leg ---------------------------------------------------------------------

    async def _run(self, case, exchange, variants) -> ValidationResult:
        label = case.login.label
        case.original_key = await self._select(case, case.address, case.password, may_fail=False)
        if not case.original_key:
            return self._result(
                "inconclusive", f"Identity-drift check not run: run identity {label!r}'s declared "
                f"login did not select a principal a self-read names. Nothing was registered.",
                raw=self._raw(case))
        read = urlsplit(case.read_url).path
        # Phase A: which variants select the identity's own principal.
        for v in variants:
            key = await self._select(case, v.address, case.password)
            if key and key != case.original_key:
                case.others[v.label] = (key, v.address)
            case.observations[v.label] = ("selects the identity's own principal"
                                          if key == case.original_key else
                                          "selects a different account" if key else "selects no account")
        if await self._select(case, case.address, case.password, may_fail=False) != case.original_key:
            return self._result(
                "inconclusive", f"Identity-drift check stopped: run identity {label!r}'s own login "
                f"no longer selects its principal after the login lookups (no registration was sent).",
                raw=self._raw(case), limitation=f"run identity {label!r} may be locked")
        equivalent = [l for l, o in case.observations.items() if o.startswith("selects the identity")]
        phase_a = ("; ".join(f"{l}: {o}" for l, o in case.observations.items())
                   or "no variant was tried")
        evidence_a = (f"Phase A (login lookup with the identity's own password, account read at "
                      f"GET {read}): {phase_a}.")
        why_b = self._phase_b_refusal(case, exchange)
        if why_b:
            from .password_change_validator import QUERY_PASSWORD_REASON
            return self._result(
                "inconclusive", f"Identity-drift phase B unavailable for run identity {label!r}: "
                f"{why_b}; no registration was sent. Phase A observed {len(equivalent)} of "
                f"{len(case.observations)} variant(s) selecting the identity's own principal "
                f"(an observation, not a finding).", evidence_a, raw=self._raw(case),
                guardrail=guardrails.make("policy_other", reason=QUERY_PASSWORD_REASON)
                if QUERY_PASSWORD_REASON in why_b else self._phase_b_guardrail(case))
        return await self._phase_b(case, exchange, variants, evidence_a)

    def _phase_b_guardrail(self, case):
        """G2a: the guardrail behind a phase-B refusal (None for a non-guardrail reason)."""
        cfg = self.run_context.gate.config
        if not cfg.allow_mutating_replay:
            return guardrails.make("mutating_replay_off", reason="registration is a write")
        if (self.name not in (cfg.mutating_ceiling_by_check or {}) or
                self.run_context.gate.mutating_headroom(case.case_ref, self.name)[0] < MIN_CEILING):
            return ceiling_guardrail(self.run_context.gate, case.case_ref, self.name, MIN_CEILING)
        return None

    def _phase_b_refusal(self, case, exchange) -> str:
        cfg = self.run_context.gate.config
        if not cfg.allow_mutating_replay:
            return "registration is a write and needs validators.allow_mutating_replay"
        if self.name not in (cfg.mutating_ceiling_by_check or {}):
            return "it needs an explicit validators.mutating_ceiling_by_check.identity_drift entry"
        if self.run_context.gate.mutating_headroom(case.case_ref, self.name)[0] < MIN_CEILING:
            return (f"the ceiling does not pay for the positive control and one variant "
                    f"(identity_drift >= {MIN_CEILING})")
        if not self.mail_domains:
            return ("validators.identity_drift.mail_domains is empty, so no domain may receive a "
                    "registration mail")
        if not mail_allowed(split_email(case.address)[1], self.mail_domains):
            return "the identity's mail domain is not in validators.identity_drift.mail_domains"
        case.shape = find_registration(self.run_context, exchange, case.address)
        if case.shape is None:
            return "the run captured no registration of this identity (email and password body, 2xx)"
        from .password_change_validator import QUERY_PASSWORD_REASON, query_carries_password
        if query_carries_password(case.shape.url):
            return f"the captured registration's URL names a password: {QUERY_PASSWORD_REASON}"
        return ""

    async def _register(self, case, address, password) -> bool:
        shape = case.shape
        outcome = await self._send(case, shape.method, shape.url, shape.headers,
                                   shape.body(address, password), write=True)
        return 200 <= outcome.status < 300 and not _REG_REJECTED.search(outcome.body or "")

    async def _phase_b(self, case, exchange, variants, evidence_a) -> ValidationResult:
        from harness.run_context import ScopePolicy
        label = case.login.label
        local, domain = split_email(case.address)
        change = _change_capture(self.run_context, ScopePolicy.origin_of(exchange.url))
        remaining = self.run_context.gate.mutating_headroom(case.case_ref, self.name)[0]
        room = remaining - 1 - (1 if change else 0)
        tried = [v for v in variants
                 if case.observations.get(v.label) != "selects a different account"
                 and mail_allowed(split_email(v.address)[1], self.mail_domains)][:max(room, 0)]
        if not tried:
            return self._result(
                "inconclusive", f"Identity-drift phase B unavailable for run identity {label!r}: "
                f"the ceiling leaves no write for a variant after the positive control"
                + (" and the reserved restore" if change else "") + "; no registration was sent.",
                evidence_a, raw=self._raw(case),
                guardrail=ceiling_guardrail(self.run_context.gate, case.case_ref, self.name,
                                            2 + (1 if change else 0))
                if room < 1 else None)
        how = case.shape.how
        # Positive control: a fresh unique address registers and logs in as a new principal.
        fresh = f"agb{secrets.token_hex(5)}@{domain}"
        fresh_pw = "Av9!" + secrets.token_urlsafe(12)
        accepted = await self._register(case, fresh, fresh_pw)
        if accepted:
            case.created.append("a fresh unique address (positive control)")
        fresh_key = await self._select(case, fresh, fresh_pw) if accepted else ""
        if not fresh_key or fresh_key == case.original_key:
            return self._result(
                "inconclusive", "Identity-drift phase B unavailable: the positive control (a "
                "fresh address on the identity's domain) did not register and log in as a new, "
                "different principal, so the replayed registration is not shown to work.",
                evidence_a, raw=self._raw(case) | {"positive_control": False},
                limitation=self._left_note(case))
        results, confirmed, leads = {}, None, []
        for v in tried:
            pv = "Av9!" + secrets.token_urlsafe(12)
            took = await self._register(case, v.address, pv)
            if took:
                case.created.append(v.label)
            original_now = await self._select(case, case.address, case.password)
            held = {"ii": original_now != case.original_key}
            held["i"] = took and await self._select(case, v.address, pv) == case.original_key
            held["iii"] = (took or held["ii"]) and \
                await self._select(case, case.address, pv) == case.original_key
            results[v.label] = {"registered": took, **held}
            if any(held.values()):
                confirmed = (v, pv, held)
                break
            if took and case.observations.get(v.label, "").startswith("selects the identity"):
                leads.append(v.label)
        raw = self._raw(case) | {"positive_control": True, "phase_b": results,
                                 "registration_capture": how}
        evidence_b = (f"Phase B replayed the run's captured registration (recognised by {how}) "
                      f"with a fresh password per address; positive control: a fresh address on "
                      f"the identity's domain registered and logged in as a new principal. "
                      + "; ".join(f"{l}: " + ("accepted" if r["registered"] else "refused")
                                  + "".join(f", ({k}) holds" for k in ("i", "ii", "iii") if r[k])
                                  for l, r in results.items()) + ".")
        if confirmed:
            return await self._confirmed(case, change, confirmed, evidence_a, evidence_b, raw)
        after = await self._select(case, case.address, case.password, may_fail=False)
        left = self._left_note(case)
        if after != case.original_key:
            return self._result(
                "inconclusive", f"Identity-drift check incomplete: run identity {label!r}'s own "
                f"login stopped selecting its principal at the final baseline.",
                f"{evidence_a} {evidence_b} {left}", raw=raw, limitation=left)
        if leads:
            return self._result(
                "supported", f"LEAD (not confirmed): registration accepted {len(leads)} address "
                f"variant(s) of run identity {label!r} that the login lookup resolves to its own "
                f"principal ({', '.join(leads)}): a duplicate account by equivalence. None of the "
                f"takeover conditions (i)-(iii) held, and the original login still selects its "
                f"principal.", f"{evidence_a} {evidence_b} {left}", raw=raw | {"lead": leads},
                confidence=0.5, limitation=left,
                cwe=cwe_for(case.address, [v.address for v in tried if v.label in leads]),
                manual="Check which account a password reset or a session for the variant "
                       "address binds to (needs a mail sink).")
        return self._result(
            "not_confirmed", f"No identity drift through registration for run identity {label!r}: "
            f"{len(results)} variant registration(s) neither took over nor shadowed the original "
            f"account, whose own login still selects its principal.",
            f"{evidence_a} {evidence_b} {left}", raw=raw, control="control_held", limitation=left)

    async def _confirmed(self, case, change, confirmed, evidence_a, evidence_b, raw):
        v, pv, held = confirmed
        label = case.login.label
        which = ", ".join(f"({k})" for k in ("i", "ii", "iii") if held[k])
        restore = await self._restore(case, change, pv) if held["iii"] else (
            "LEFT CHANGED: the original address and password no longer select run identity "
            f"{label!r}'s principal, and no restore is possible without deleting the variant "
            f"account; later use of this identity in the run will fail to log in or act as "
            f"another account")
        left = self._left_note(case)
        restored = restore.startswith("Restored")
        case.changed = "" if restored else restore
        cwe = cwe_for(case.address, [v.address])
        meaning = {"i": "the variant address with its new password logs in as the original "
                        "principal",
                   "ii": "the original address and password no longer select the original "
                         "principal",
                   "iii": "the original address with the variant's new password selects the "
                          "original principal"}
        return self._result(
            "confirmed",
            f"Account identity confusion ({cwe}): registering run identity {label!r}'s address "
            f"as {v.label} was accepted and then {which} held -- "
            + "; ".join(meaning[k] for k in ("i", "ii", "iii") if held[k])
            + f". The observed equivalence is reported as observed; no normaliser or collation is "
              f"named. {restore}.",
            f"{evidence_a} {evidence_b} {restore}. {left} {cwe} ({CWE_NAMES[cwe]}): "
            + ("the only difference that logged in is letter case. " if cwe == CWE_CASE else
               "the address that logged in differs by more than letter case. ")
            + "Addresses, passwords and tokens redacted.",
            raw=raw | {"confirmed_by": which, "restored": restored},
            confidence=0.85, limitation="" if restored else f"{restore}. {left}", cwe=cwe)

    async def _restore(self, case, change, pv) -> str:
        label = case.login.label
        if change is None:
            return (f"LEFT CHANGED: run identity {label!r}'s password is now a random value this "
                    f"leg does not keep (the run captured no change-password request to restore "
                    f"it with); later logins of this identity in the run will fail, so reset it "
                    f"by hand")
        ex, (where, kind, fields, ckey, nkey, rkey) = change
        from .password_change_validator import query_carries_password
        if where == "query" or query_carries_password(ex.url):
            return (f"LEFT CHANGED: the run's captured change-password request carries the "
                    f"passwords in its URL, which the gate and the HTTP client log, so it is not "
                    f"used to restore run identity {label!r}'s password; later logins of this "
                    f"identity in the run will fail, so reset it by hand")
        creds = await self._creds(case, case.address, pv)
        if creds:
            fields = dict(fields)
            fields[ckey], fields[nkey] = pv, case.password
            if rkey:
                fields[rkey] = case.password
            from harness.security import is_identity_credential_header
            headers = {k: v for k, v in ex.request_headers.items()
                       if not is_identity_credential_header(k)
                       and k.lower() not in ("host", "content-length")} | creds
            body = json.dumps(fields) if kind == "json" else urlencode(fields)
            await self._send(case, ex.method.upper(), ex.url, headers, body, write=True)
            if await self._select(case, case.address, case.password, may_fail=False) == case.original_key:
                return (f"Restored: run identity {label!r}'s original password was set back "
                        f"through the run's captured change-password request and verified to "
                        f"select its principal")
        return (f"LEFT CHANGED: restoring run identity {label!r}'s password through the captured "
                f"change-password request failed; later logins of this identity in the run will "
                f"fail, so reset it by hand")

    async def _creds(self, case, address, password):
        login = case.login
        fields = dict(login.fields)
        fields[login.user_key], fields[login.pass_key] = address, password
        body = json.dumps(fields) if login.kind == "json" else urlencode(fields)
        outcome = await self._send(case, login.method, login.url,
                                   {"Content-Type": login.content_type}, body)
        return login.credential_headers(outcome.status, outcome.body, outcome.headers)

    @staticmethod
    def _left_note(case) -> str:
        if not case.created:
            return ""
        return ("LEFT IN PLACE (accounts cannot be deleted; no DELETE is sent): "
                + ", ".join(f"the account registered with {c}" for c in case.created) + ".")

    def _record_residue(self, case) -> None:
        """Name every account the leg created (and a password it could not restore) in
        the run's change log."""
        if not case.writes:
            return
        from harness import run_changes
        try:
            run_changes.mark_restore(self.run_context, case.writes, ok=False,
                                     detail=("identity_drift " + self._left_note(case) + " "
                                             + case.changed).strip())
        except Exception:  # boundary: handoff bookkeeping; never decides a result
            log.debug("identity_drift: mark_restore failed", exc_info=True)
