"""
IDOR / BOLA read-differential validator (single principal, read-only, safe).

The cross-identity validator proves broken access control when the tester supplies
a SECOND identity's session (the Autorize move). Many real IDORs need no second
account at all: as ONE authenticated principal you change the object reference in
the request (`?id=wiener` -> `?id=carlos`, `/orders/123` -> `/orders/124`) and the
server hands you another object it should not.

This validator proves exactly that with a THREE-WAY read differential, all as the
captured principal's own session, GET-only (never a write, never a delete):

  R_own       the id in the captured request        (the principal's own object)
  R_foreign   a different, real id                   (numeric neighbour / supplied)
  R_missing   a syntactically-valid but absent id    (control)

If R_foreign is a substantive 2xx that DIFFERS from BOTH R_own and R_missing, the
endpoint is serving per-id objects to whoever asks -- broken object-level
authorization. Requiring a difference from R_missing rules out endpoints that
return the same page for every id (no real object behind the parameter), the main
false positive. The other object's contents are never dumped into the finding.

A different object alone is not an IDOR: public records at sequential ids differ
too. So the foreign read is replayed once more with every credential header
removed (R_anon). The object counts as protected only when R_anon is a healthy,
interpretable denial (`_denial`): 401/403, a redirect to a login page, or a login
page. A 5xx, a transport failure or any other answer proves nothing about
authorization, and neither does an absent-id control that failed.

On its own this validator never confirms. One principal reading a
protected object at another id cannot show the object belongs to someone else:
alice may own orders 1 and 2. Its best result is an "inconclusive" candidate that
names the missing evidence -- a second identity's session, so cross_identity can
show the object's owner reads it and this principal should not, or a manual check.
A capture with no credentials, a foreign object served to anyone, or a failed
control is a weaker candidate. The one exception is an ownership ledger that
establishes the protected foreign object belongs to a DIFFERENT account: an
operator declaration, or -- only when nothing is declared for it -- ownership the
harness observed for its own test principals (self_ownership.py). The anonymous
control still runs first, so an object also served without credentials is never
confirmed whatever the ledger says.

Off by default with the rest of the active validators (validators.active_enabled),
scope-gated, GET-only.
"""
from __future__ import annotations
from harness import scope_lock

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import httpx

from harness import access_control_gate, global_throttle, guardrails, run_changes
from harness.intermediary_block import intermediary_block, throttled
from harness.missing_auth_probe import _AUTH_HEADERS
from harness.models import Finding, HttpExchange
from harness.private_sends import Keeper
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .base import Validator, ValidationResult, artifact_id_of
from . import effects as fx
from .impact_count import ImpactCount, counting_enabled
from .object_id_location import _locate_id
from .send_failures import SendFailures

_DENIAL = ("not found", "no such", "forbidden", "unauthor", "access denied",
           "sign in", "log in", "login", "please authenticate", "error")
# What an unauthenticated control must look like to count as an authorization
# denial (V1): wording of a login wall, and the path of a login page.
_LOGIN_WALL = ("sign in", "log in", "login", "please authenticate", "unauthor",
               "access denied", "forbidden", "not authorized", "not authorised")
_LOGIN_SEGMENT = re.compile(r"^(log[-_]?[io]n|sign[-_]?(in|on)|o?auth2?|authenticate|authorize"
                            r"|sso|sessions?|cas)(\.\w+)?$", re.IGNORECASE)
_REDIRECT = (301, 302, 303, 307, 308)
# The measured impact of a confirmation: of the foreign ids read, those that
# returned another account's protected object the same way the confirming one did.
IMPACT_UNIT = "foreign ids returned another account's protected object"



def _with_id(exchange: HttpExchange, kind, key, new_value: str) -> str:
    parts = urlsplit(exchange.url)
    if kind == "query":
        pairs = [(k, new_value if k == key else v)
                 for k, v in parse_qsl(parts.query, keep_blank_values=True)]
        return urlunsplit((parts.scheme, parts.netloc, parts.path,
                           urlencode(pairs), parts.fragment))
    segs = (parts.path or "").split("/")
    segs[key] = new_value
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segs), parts.query, parts.fragment))


def _missing_id(value: str) -> str:
    return "999999987654321" if value.isdigit() else "idor-absent-zzq9x7"


def _foreign_ids(value: str, supplied) -> list[str]:
    out: list[str] = []
    if value.isdigit():
        n = int(value)
        for cand in (n + 1, n - 1, n + 2):
            if cand >= 0 and str(cand) != value:
                out.append(str(cand))
    for s in (supplied or []):
        s = str(s)
        if s and s != value and s not in out:
            out.append(s)
    # Keep the probe bounded.
    return out[:4]


def _is_object(status, body: str) -> bool:
    if status is None or not (200 <= status < 300):
        return False
    if len(body.strip()) < 32:
        return False
    low = body.lower()
    # A denial/login/not-found page is not "an object returned".
    return not any(tok in low[:400] for tok in _DENIAL)


def _tokens(body: str) -> set[str]:
    return set(re.findall(r"[a-z0-9][a-z0-9_.@$-]*", (body or "").lower()))


def _object_markers(b_foreign: str, b_own: str, b_missing: str) -> set[str]:
    """Tokens only the foreign object's response carries: the part of the page
    that is that object, not the template shared with our own object or the
    absent-id page."""
    return _tokens(b_foreign) - _tokens(b_own) - _tokens(b_missing)


def _exposes_object(markers: set[str], status, body: str) -> bool:
    """Whether a response shows the foreign object. With no markers to look for,
    a 2xx is assumed to show it, so an unbound read can never confirm."""
    if status is None or not (200 <= status < 300):
        return False
    if not markers:
        return True
    return 2 * len(_tokens(body) & markers) >= len(markers)


def _denial(status, body: str, location: str) -> str:
    """Describe the unauthenticated control as an authorization denial, or ""
    when it is not one (V1). Only an answer that says "log in first" counts:
    401/403, a redirect to a login page, or a 2xx login page. A 5xx, a 404, a
    rate limit or a page that is neither the object nor a login wall says
    nothing about who may read the object."""
    if intermediary_block(body):
        return ""   # VG-1: a WAF/CDN page, not the application's answer
    if status in (401, 403):
        return f"HTTP {status}"
    if status in _REDIRECT:
        path = urlsplit(location or "").path or ""
        if any(_LOGIN_SEGMENT.match(seg) for seg in path.split("/") if seg):
            return f"HTTP {status} redirect to the login page {Keeper().url(location)}"
        return ""
    if status is not None and 200 <= status < 300:
        if any(tok in (body or "").lower()[:400] for tok in _LOGIN_WALL):
            return f"HTTP {status} login page"
    return ""


# --- two-principal ownership (authz.self_observed_ownership) -------------------
# A field an object names its owning account with.
_OWNER_FIELD = re.compile(
    r"^(?:user_?id|owner(?:_?id)?|owned_?by|customer_?id|account_?id|created_?by(?:_?id)?|"
    r"author_?id|member_?id|user_?email|owner_?email|email)$", re.IGNORECASE)
# JWT claims that name the caller's account, read at the top level or in one
# user object ({"data": {...}}, {"user": {...}}).
_ID_CLAIMS = ("id", "sub", "uid", "user_id", "userid", "account_id", "accountid")
_EMAIL_CLAIMS = ("email", "mail", "upn", "user_email")
_CLAIM_OBJECTS = ("data", "user", "account", "profile", "principal")


def _json_doc(body: str):
    import json
    try:
        return json.loads(body or "")
    except (ValueError, TypeError):
        return None


def _owner_fields(body: str) -> dict[str, tuple[str, str]]:
    """{json path: (kind, value)} of owner-naming scalar fields in a JSON object,
    kind "email" or "id". Values are compared, never reported."""
    out: dict[str, tuple[str, str]] = {}

    def walk(node, path, depth):
        if depth > 4 or len(out) >= 20:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                p = f"{path}/{k}"
                if isinstance(v, (dict, list)):
                    walk(v, p, depth + 1)
                elif (_OWNER_FIELD.match(str(k)) and isinstance(v, (str, int))
                      and not isinstance(v, bool) and str(v).strip()):
                    value = str(v).strip().lower()
                    out[p] = ("email" if "@" in value else "id", value)
        elif isinstance(node, list):
            for i, v in enumerate(node[:20]):
                walk(v, f"{path}/{i}", depth + 1)

    walk(_json_doc(body), "", 0)
    return out


def _session_accounts(session, self_owned) -> dict[str, set[str]]:
    """{"id": {...}, "email": {...}}: the account keys a run identity's own
    credentials name (its JWT claims) plus the account ids the run observed it
    bound to (self_ownership, from its own whoami reads)."""
    from harness.security import is_identity_credential_header
    from .jwt_forge_validator import _JWT_RE, _decode
    keys: dict[str, set[str]] = {"id": set(), "email": set()}

    def take(claims: dict):
        for name in _ID_CLAIMS:
            v = claims.get(name)
            if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
                value = str(v).strip().lower()
                keys["email" if "@" in value else "id"].add(value)
        for name in _EMAIL_CLAIMS:
            v = claims.get(name)
            if isinstance(v, str) and "@" in v:
                keys["email"].add(v.strip().lower())

    for name, value in (getattr(session, "headers", None) or {}).items():
        if not is_identity_credential_header(name):
            continue
        for match in _JWT_RE.finditer(value or ""):
            decoded = _decode(match.group(1))
            if not decoded:
                continue
            payload = decoded[1]
            take(payload)
            for obj in _CLAIM_OBJECTS:
                if isinstance(payload.get(obj), dict):
                    take(payload[obj])
    if self_owned is not None:
        try:
            keys["id"] |= {str(i).lower() for i in self_owned.account_ids(session.principal_id)}
        except Exception:  # boundary: own ids unknown: nothing excluded as self-owned
            pass
    return keys


def _under_cap(objects, url: str) -> bool:
    """Whether reading `url` fits this finding's foreign-object cap, without claiming it."""
    tracker = getattr(objects, "tracker", None)
    if tracker is None:
        return True
    object_id = run_changes.foreign_object_id(url)
    touched = tracker.touched(objects.key)
    return not object_id or object_id in touched or len(touched) < tracker.cap


def _distinct(sa, ba: str, sb, bb: str) -> bool:
    if sa != sb:
        return True
    if ba == bb:
        return False
    # Substantive body difference: meaningful size delta or different content.
    if abs(len(ba) - len(bb)) >= 16:
        return True
    return ba.strip() != bb.strip()


@dataclass
class _IdorRead:
    """One IDOR read probe (IdorReadValidator._validate): the capture, its own
    object and the absent-id control, the foreign ids, and what the foreign
    reads found so far. One per call, never shared."""
    exchange: HttpExchange
    kind: str
    key: str
    value: str
    headers: dict
    objects: "run_changes.FindingObjects"
    s_own: Any
    b_own: str
    missing: Any
    s_miss: Any
    b_miss: str
    missing_failed: str
    foreigns: list
    anon_headers: dict
    has_session: bool
    unready: str
    candidate: str = ""     # a distinct foreign object we could not show is protected
    protected: str = ""     # a protected foreign object this one principal could read
    protected_at: tuple = (None, "")
    two_why: str = ""
    limited: str = ""       # a foreign read the rate limiter answered decides nothing
    variant: str = ""       # the id variant the current attempt sent ("" = the plain swap)
    distinct: dict = field(default_factory=dict)  # foreign ids whose plain swap returned a distinct object
    failures: SendFailures = field(default_factory=SendFailures)
    # The control reads (unauthenticated, second identity): never part of the
    # verdict's failure accounting, only of whether the measured impact is whole.
    control_failures: SendFailures = field(default_factory=SendFailures)
    # The current attempt's reads by role (own, foreign, anon, owner), for the proof (BN-1).
    sent: dict = field(default_factory=dict)

    def proved(self, result: ValidationResult) -> ValidationResult:
        """`result` naming the exchanges it rests on: this principal's own object, its read
        of the other account's object, and the refused anonymous (and the owner's) read."""
        return result.with_artifacts(
            baseline=self.sent.get("own"), attack=self.sent.get("foreign"),
            controls=[self.sent.get("anon"), self.sent.get("owner")])


class _Answer(tuple):
    """(status, body, Location) of one read, with the run's artifact id of its exchange."""
    artifact_id = ""


class IdorReadValidator(Validator):
    name = "idor_read"
    takes_ownership = True
    finding_classes = {"idor", "bola", "broken_object_level_authorization",
                       "insecure_direct_object_reference"}
    active = True
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})
    resend_after_park = True   # VG-9: read-only (effects within reads/uses_credentials)
    # authz-reads-20261201 check 3: validators.authz_reads settings when its id
    # variants are on (authz_id_variants.variants_settings), else None (no variants).
    authz_variants = None

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 candidate_ids: list[str] | None = None, ownership=None, run_context=None):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        # An optional principals.OwnershipLedger (declared + self-observed facts).
        # None keeps the single-principal behaviour: never a confirmation.
        self.ownership = ownership
        self.run_context = run_context
        # Foreign object ids observed elsewhere in the run (e.g. usernames mined
        # from public content), tried in addition to numeric neighbours.
        self.candidate_ids = candidate_ids or []

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        if (exchange.method or "GET").upper() != "GET":
            return False
        # An object-access claim only (this leg's own classes, or the access-control
        # markers cross_identity uses): an id in the URL alone made this leg apply to
        # every finding on the route, so its read differential "confirmed" XSS,
        # header and transport findings on /rest/basket/<id> (r5).
        if not (super().applies(finding, exchange)
                or access_control_gate._is_access_control_class(finding.vulnerability_class)):
            return False
        return _locate_id(exchange) is not None

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "idor", summary=why,
                                guardrail=guardrail.to_dict() if guardrail else None)

    @staticmethod
    def _held(result: ValidationResult, failures) -> ValidationResult:
        """G2b: the send_failures result, carrying the first guardrail that refused a send."""
        result.guardrail = result.guardrail or getattr(failures, "held_guardrail", None)
        return result

    async def _get(self, url: str, headers: dict, failures=None):
        if failures is not None:
            failures.attempted += 1
        try:
            await global_throttle.acquire(self.run_context)
            async with GatedAsyncClient(self.run_context.gate, self.name, run_context=self.run_context, timeout=self.timeout,
                                        follow_redirects=False, verify=False) as client:
                resp = await client.request("GET", url, headers=headers or None)
            location = (getattr(resp, "headers", None) or {}).get("location", "") or ""
            answer = _Answer((resp.status_code, resp.text or "", location))
            answer.artifact_id = artifact_id_of(resp)
            return answer
        except (SafetyGateBlocked, httpx.HTTPError) as e:
            if failures is not None:
                failures.exception(SendFailures.label("GET", url), e)
                held = (guardrails.from_authorization(e.decision)
                        if isinstance(e, SafetyGateBlocked) else None)
                if held and not getattr(failures, "held_guardrail", None):
                    failures.held_guardrail = held.to_dict()
            return None

    async def _reader(self, exchange: HttpExchange):
        """The principal whose credentials made the captured request: the run
        session that owns them, else the capture's credential alias (provisional)."""
        import asyncio
        from harness import principals, store
        ctx = self.run_context
        if ctx is not None:
            ref, _ = ctx.sessions.bind_headers(exchange.request_headers or {})
            session = ctx.sessions.get(ref)
            if session is not None:
                return session.principal or principals.Principal(
                    id=session.principal_id, role=session.role or "user", provisional=True)
        try:
            pid = await asyncio.to_thread(store.captured_principal_id, exchange)
        except Exception:  # boundary: captured principal unknown
            return None
        return principals.Principal(id=pid, provisional=True)

    async def _ownership_of(self, exchange: HttpExchange, url: str):
        """(decision, source, provenance) for the captured principal reading `url`."""
        from harness import principals
        unknown = (principals.AuthzDecision.UNKNOWN, "none", "")
        if self.ownership is None or not hasattr(self.ownership, "authorization_source"):
            return unknown
        reader = await self._reader(exchange)
        if reader is None or reader.is_anonymous:
            return unknown
        ctx = self.run_context
        ref = principals.object_reference(url, run_id=getattr(ctx, "run_id", "") or "")
        decision, source, provenance = self.ownership.authorization_source(reader, ref, "GET")
        if decision == principals.AuthzDecision.UNAUTHORIZED and reader.provisional \
                and source != "self_observed":
            # A credential alias cannot be compared with a declared owner name.
            return unknown
        return decision, source, provenance

    def _two_principal_ready(self) -> str:
        """"" when a two-principal ownership check can run, else why not. It needs
        the run's self-observed ownership opt-in (authz.self_observed_ownership,
        the owner decision of 2026-11-03) and a second run identity."""
        ctx = self.run_context
        if ctx is None or getattr(ctx, "self_ownership", None) is None:
            return ("authz.self_observed_ownership is off, so ownership the harness observes for "
                    "its own identities is not used")
        principals = {s.principal_id for s in ctx.sessions.identities()}
        if len(principals) < 2:
            return "the run has no second identity"
        return ""

    async def _two_principal(self, exchange, foreign_url, b_own, b_f, markers, anon_headers,
                             failures=None):
        """Show the protected foreign object belongs to ANOTHER run identity:
        (a) an owner-naming field in it (userId, ownerId, customerId, email, ...)
        holds one of identity B's own account keys (from B's token claims or B's
        observed account binding); (b) the reader A's own object carries A's key
        at the same field, so the field is the owner and A and B are different
        accounts of the same kind; (c) B's own session reads the same object.
        Returns ({"b": principal, "field": path, "kind": kind, "status": s}, "")
        or (None, the missing evidence). Values are compared, never reported."""
        from harness.security import is_identity_credential_header
        ctx = self.run_context
        so = getattr(ctx, "self_ownership", None)
        ref, _ = ctx.sessions.bind_headers(exchange.request_headers or {})
        reader = ctx.sessions.get(ref)
        if reader is None:
            return None, "the capture's credentials belong to no run identity"
        mine = _session_accounts(reader, so)
        others = [s for s in ctx.sessions.identities() if s.principal_id != reader.principal_id]
        theirs = [(s, _session_accounts(s, so)) for s in others]
        foreign_fields, own_fields = _owner_fields(b_f), _owner_fields(b_own)
        if not foreign_fields:
            return None, "the foreign object has no owner-naming field (userId, ownerId, email ...)"
        why = ""
        for path, (kind, value) in foreign_fields.items():
            own = own_fields.get(path)
            if own is None or own[0] != kind or own[1] not in mine[kind]:
                why = why or (f"this principal's own object does not carry its own account at the "
                              f"owner field {path}, so that field is not shown to name the owner")
                continue
            if value in mine[kind]:
                why = why or f"the owner field {path} names this principal's own account"
                continue
            owner = next((s for s, keys in theirs if value in keys[kind]), None)
            if owner is None:
                why = why or (f"the owner field {path} names an account no run identity holds "
                              f"(value redacted)")
                continue
            creds = {k: v for k, v in (owner.headers or {}).items() if is_identity_credential_header(k)}
            read = await self._get(foreign_url, dict(anon_headers, **creds), failures)
            if read is None:
                return None, f"the second identity {owner.principal_id}'s read failed or was blocked"
            s_b, b_b, _ = read
            if not (_is_object(s_b, b_b) and _exposes_object(markers, s_b, b_b)
                    and _owner_fields(b_b).get(path) == (kind, value)):
                why = why or (f"the owner field {path} names {owner.principal_id}, but that "
                              f"identity's own session did not read the same object (HTTP {s_b})")
                continue
            return {"b": owner.principal_id, "a": reader.principal_id, "field": path, "kind": kind,
                    "status": s_b, "read": read}, ""
        return None, why

    def _attempts(self, exchange, kind, key, value, foreigns):
        """(foreign id, its plain URL, the URL sent, variant) per attempt: the plain
        swap of each foreign id, then -- with authz_reads id variants on, for a query
        id -- its duplicated/retyped variants (authz_id_variants), variant being
        (label, the endpoint's send budget). Ownership and the second
        identity's read always use the plain URL: the object is the same."""
        cfg = self.authz_variants
        budget = None
        if cfg and kind == "query":
            from .authz_id_variants import endpoint_budget
            budget = endpoint_budget(self.run_context, exchange.url,
                                     cfg["max_sends_per_endpoint"])
        for cand in foreigns:
            plain = _with_id(exchange, kind, key, cand)
            yield cand, plain, plain, None
            if budget is not None:
                from .authz_id_variants import variant_urls
                for label, url in variant_urls(exchange.url, key, value, cand):
                    yield cand, plain, url, (label, budget)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        # Each foreign id is one object another identity may own: the finding's
        # checks touch at most run_changes.FOREIGN_OBJECT_CAP of them.
        objects = run_changes.finding_objects(self.run_context, finding, exchange.url, exchange.method)
        return objects.stamp(await self._validate(finding, exchange, objects))

    async def _validate(self, finding: Finding, exchange: HttpExchange,
                        objects: "run_changes.FindingObjects") -> ValidationResult:
        """Baseline, absent-id control, then each admitted foreign id until one
        confirms (or, with no two-principal check, the first protected one): a
        driver over _idor_open, _idor_try and _idor_verdict. A confirmation then
        counts the remaining foreign ids (_idor_count_rest, active mode only)."""
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope",
                              guardrails.make("scope", reason=f"host {host!r} out of scope"))
        if (exchange.method or "GET").upper() != "GET":
            return self._skip("IDOR read differential is GET-only (no mutating replay)")
        loc = _locate_id(exchange)
        if loc is None:
            return self._skip("no object-id reference (path segment or id query param) to swap")
        probe = await self._idor_open(exchange, loc, objects)
        if isinstance(probe, ValidationResult):
            return probe
        attempts = list(self._attempts(exchange, probe.kind, probe.key, probe.value, probe.foreigns))
        for i, attempt in enumerate(attempts):
            owned = await self._idor_try(probe, attempt)
            if isinstance(owned, ValidationResult):
                # Counted per foreign id: the id variants of one object are not further objects.
                rest = [a for a in attempts[i + 1:] if a[3] is None]
                return await self._idor_count_rest(probe, rest, owned)
            if owned and probe.unready:
                break   # without a two-principal check the first protected object ends it
        return self._idor_verdict(probe)

    async def _idor_try(self, p: "_IdorRead", attempt) -> "ValidationResult | bool | None":
        """One attempt (`_attempts`): a confirmation, True/False from _idor_owned, or None when
        it gave no protected foreign object."""
        cand, foreign_url, send_url, variant = attempt
        p.variant = variant[0] if variant else ""
        foreign = await self._idor_foreign_object(p, cand, foreign_url, send_url, variant)
        if foreign is None:
            return None
        s_f, b_f = foreign
        denied = await self._idor_protected(p, send_url, s_f, b_f)
        if denied is None:
            return None
        return await self._idor_owned(p, foreign_url, s_f, b_f, denied)

    async def _idor_count_rest(self, p: "_IdorRead", rest: list,
                               confirmed: ValidationResult) -> ValidationResult:
        """The measured impact of `confirmed`: the remaining foreign ids are read
        the same way and those that also confirm are counted (active mode only;
        otherwise nothing more is sent and the result is returned as it is).
        Trials are foreign reads that were answered. The foreign-object cap, a
        refused or failed read, or a refused control read ends the count; the
        verdict is `confirmed` whatever the count finds."""
        if not counting_enabled(self.run_context):
            return confirmed
        count = ImpactCount(IMPACT_UNIT, hits=1,
                            trials=p.failures.attempted - len(p.failures.failures))
        self._idor_count_stop(p, count, (0, 0, 0))
        for attempt in rest:
            if not count.stopped and not _under_cap(p.objects, attempt[1]):
                # Checked before admitting, so the count never adds a refusal to the verdict's evidence.
                count.stop(f"the foreign-object cap ({run_changes.FOREIGN_OBJECT_CAP_REASON})")
            if count.stopped:
                break
            before = (len(p.objects.refused), len(p.failures.failures),
                      len(p.control_failures.failures))
            sent = p.failures.attempted
            try:
                owned = await self._idor_try(p, attempt)
            except Exception as exc:  # boundary: a counting read never changes the verdict
                count.stop(f"a read failed ({type(exc).__name__})")
                break
            if self._idor_count_stop(p, count, before) or p.failures.attempted == sent:
                continue
            count.add(isinstance(owned, ValidationResult))
        return count.stamp(confirmed)

    @staticmethod
    def _idor_count_stop(p: "_IdorRead", count: ImpactCount, before: tuple) -> bool:
        """Stop `count` when the cap, a foreign read or a control read refused or
        failed since `before` (refused objects, failures, control failures)."""
        if len(p.objects.refused) > before[0]:
            count.stop(f"the foreign-object cap ({run_changes.FOREIGN_OBJECT_CAP_REASON})")
        elif len(p.failures.failures) > before[1]:
            count.stop(p.failures.failures[-1])
        elif len(p.control_failures.failures) > before[2]:
            count.stop(p.control_failures.failures[-1])
        return bool(count.stopped)

    async def _idor_open(self, exchange: HttpExchange, loc, objects) -> "ValidationResult | _IdorRead":
        """The own-object baseline and the absent-id control; the probe's state,
        or the result that ends it before any foreign read."""
        kind, key, value = loc
        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("host", "content-length")}
        baseline = SendFailures()
        own = await self._get(exchange.url, headers, baseline)
        if own is None:
            if baseline.refused:
                return self._held(baseline.result(self.name, "idor", "IDOR baseline"), baseline)
            return ValidationResult(self.name, "error", "idor",
                                    summary="baseline request blocked or failed")
        s_own, b_own, _ = own
        if not _is_object(s_own, b_own):
            return self._skip("baseline id did not return a substantive object as this principal")
        missing = await self._get(_with_id(exchange, kind, key, _missing_id(value)), headers)
        s_miss, b_miss, _ = missing if missing else (None, "", "")
        # The absent-id control must itself be a healthy answer: without it the
        # endpoint was never shown to tell a real object from an absent one.
        missing_failed = ("failed or was blocked" if missing is None
                          else f"answered HTTP {s_miss}" if s_miss >= 500 else throttled(s_miss))
        foreigns = _foreign_ids(value, self.candidate_ids)
        if not foreigns:
            return ValidationResult(
                self.name, "inconclusive", "idor", confidence=0.0,
                summary="object-scoped endpoint, but no foreign id available to test",
                evidence=(f"{exchange.method} {exchange.url} is object-scoped on the {kind} id "
                          f"{key!r}, but no numeric neighbour or supplied candidate id was available "
                          f"to attempt a cross-object read."))
        anon_headers = {k: v for k, v in headers.items() if k.lower() not in _AUTH_HEADERS}
        # Why a two-principal ownership check cannot run ("" when it can). When it
        # can, every foreign id is tried for one a second identity owns; otherwise
        # the first protected object ends the probe, as before.
        return _IdorRead(exchange, kind, key, value, headers, objects, s_own, b_own, missing, s_miss, b_miss,
                         missing_failed, foreigns, anon_headers, len(anon_headers) < len(headers),
                         self._two_principal_ready(), sent={"own": own})

    async def _idor_foreign_object(self, p: "_IdorRead", cand, foreign_url, send_url, variant):
        """(status, body) of a distinct foreign object read at `cand` as the
        captured principal, or None (over the cap, unsent, no object, the
        principal's own object, or the absent-id page)."""
        if variant and (p.distinct.get(cand) or not variant[1].take(2 if p.has_session else 1)):
            # The plain id already returned a distinct object for cand, or the
            # endpoint's max_sends_per_endpoint is spent: this variant is not sent.
            return None
        if not p.objects.admit(run_changes.foreign_object_id(foreign_url)):
            return None
        fr = await self._get(send_url, p.headers, p.failures)
        if fr is None:
            return None
        s_f, b_f, _ = fr
        if throttled(s_f):
            p.limited = p.limited or throttled(s_f)
            return None
        if not _is_object(s_f, b_f):
            return None
        if not _distinct(p.s_own, p.b_own, s_f, b_f):
            return None  # same as our own object -> not a foreign object
        if variant is None:
            p.distinct[cand] = True
        # The foreign id must also differ from a KNOWN-absent id, else the
        # endpoint just returns the same page for everything (no real object).
        if p.missing is not None and not _distinct(p.s_miss, p.b_miss, s_f, b_f):
            return None
        p.sent["foreign"] = fr
        return s_f, b_f

    async def _idor_protected(self, p: "_IdorRead", send_url: str, s_f, b_f) -> str | None:
        """The denial an unauthenticated read of the foreign object got, or None
        (noting on `p.candidate` why the object was not shown to be protected)."""
        # A different object is only an IDOR when it is protected and this
        # principal's session is what unlocks it. Replay the same foreign read
        # with every credential header removed (the unauthorized principal).
        if not p.has_session:
            p.candidate = p.candidate or (
                f"the capture carries no session or credential header, so the foreign "
                f"object (HTTP {s_f}) is readable without one: a public record or missing "
                f"authentication, not a proven cross-principal read")
            return None
        if p.missing_failed:
            p.candidate = p.candidate or (
                f"the absent-id control {p.missing_failed}, so the endpoint was not shown to "
                f"tell a real object from an absent one")
            return None
        anon = await self._get(send_url, p.anon_headers, p.control_failures)
        if anon is None:
            p.candidate = p.candidate or (
                "the unauthenticated control read of the foreign object was blocked or failed")
            return None
        s_a, b_a, loc_a = anon
        p.sent["anon"] = anon
        if _exposes_object(_object_markers(b_f, p.b_own, p.b_miss), s_a, b_a):
            p.candidate = p.candidate or (
                f"the foreign object is also served without credentials (HTTP {s_a}), so it is "
                f"public to everyone, not protected from this principal")
            return None
        blocker = intermediary_block(b_a)
        if throttled(s_a):
            p.candidate = p.candidate or (
                f"the unauthenticated control read of the foreign object answered HTTP {s_a}, "
                f"which is not an authorization denial ({throttled(s_a)}), so the object was "
                f"not shown to be protected")
            return None
        if blocker:
            p.candidate = p.candidate or (
                f"the unauthenticated control read of the foreign object answered HTTP {s_a} "
                f"with an intermediary's block page ({blocker}), not the "
                f"application's answer, so the object was not shown to be protected")
            return None
        denied = _denial(s_a, b_a, loc_a)
        if not denied:
            # V1: a 5xx (or any answer that is not a login wall) is a failed
            # control, not proof that access is refused.
            p.candidate = p.candidate or (
                f"the unauthenticated control read of the foreign object answered HTTP {s_a}, "
                f"which is not an authorization denial (only 401/403, a redirect to a login "
                f"page or a login page is), so the object was not shown to be protected")
            return None
        return denied

    async def _idor_owned(self, p: "_IdorRead", foreign_url: str, s_f, b_f,
                          denied: str) -> ValidationResult | bool:
        """A confirmation when ownership places the protected foreign object with
        another account; else True when it was recorded as protected, False when
        it is the principal's own (noted on `p.candidate`)."""
        exchange, kind, key = p.exchange, p.kind, p.key
        # The ledger may know whose object this is (declared first, then
        # self-observed); only then can one principal's read be a crossing.
        from harness.principals import AuthzDecision
        decision, source, provenance = await self._ownership_of(exchange, foreign_url)
        if decision == AuthzDecision.UNAUTHORIZED:
            kind_label = "Self-observed" if source == "self_observed" else "Declared"
            return p.proved(ValidationResult(
                self.name, "confirmed", "idor", confidence=0.9,
                summary=(f"IDOR confirmed: changing the {kind} id {key!r} returned another "
                         f"account's protected object to this session"
                         + (f" (id variant: {p.variant}; the plain id was refused)"
                            if p.variant else "")),
                evidence=(f"As the captured principal, {exchange.method} with the {kind} id "
                          f"{key!r} set to a foreign value returned a substantive object "
                          f"(HTTP {s_f}) that differs from this principal's own object and a "
                          f"known-absent id (HTTP {p.s_miss}); the same read without credentials "
                          f"was refused ({denied}). {kind_label} ownership places that object "
                          f"with a different account than this principal's ({provenance}). The "
                          f"other object's contents are redacted; the probe was read-only.")))
        if decision == AuthzDecision.AUTHORIZED:
            p.candidate = p.candidate or (
                f"the foreign object belongs to this principal's own account by "
                f"{source.replace('_', '-')} ownership, so reading it is not a crossing")
            return False
        # V2: the object is protected and this session reads it, but one
        # principal cannot show it belongs to someone else -- unless the run's
        # self-observed ownership (opt-in) and a second identity can.
        if not p.unready:
            shown, why = await self._two_principal(
                exchange, foreign_url, p.b_own, b_f, _object_markers(b_f, p.b_own, p.b_miss),
                p.anon_headers, p.control_failures)
            if shown:
                return self._idor_two_principal(p, s_f, denied, shown)
            p.two_why = p.two_why or why
        if not p.protected:
            p.protected_at = (s_f, denied)
        p.protected = p.protected or "protected"
        return True

    def _idor_two_principal(self, p: "_IdorRead", s_f, denied: str, shown: dict) -> ValidationResult:
        kind, key = p.kind, p.key
        p.sent["owner"] = shown["read"]
        return p.proved(ValidationResult(
            self.name, "confirmed", "idor", confidence=0.9,
            summary=(f"IDOR confirmed: changing the {kind} id {key!r} returned another "
                     f"account's protected object to this session (two principals"
                     + (f"; id variant: {p.variant}" if p.variant else "") + ")"),
            evidence=(f"As the captured principal ({shown['a']}), {p.exchange.method} with the "
                      f"{kind} id {key!r} set to a foreign value returned a substantive "
                      f"object (HTTP {s_f}) that differs from this principal's own object "
                      f"and a known-absent id (HTTP {p.s_miss}); the same read without "
                      f"credentials was refused ({denied}). Self-observed ownership, two "
                      f"principals: the object's owner field {shown['field']} holds the "
                      f"{shown['kind']} of run identity {shown['b']}'s own account (from "
                      f"its credentials), whose own session reads the same object (HTTP "
                      f"{shown['status']}), while this principal's own object carries this "
                      f"principal's different {shown['kind']} at that field. The other "
                      f"object's contents and the account values are redacted; the probe "
                      f"was read-only.")))

    def _idor_verdict(self, p: "_IdorRead") -> ValidationResult:
        """The result when no foreign read confirmed."""
        kind, key, objects = p.kind, p.key, p.objects
        if p.protected:
            return ValidationResult(
                self.name, "inconclusive", "idor", confidence=0.5,
                summary=(f"IDOR candidate (unconfirmed): changing the {kind} id {key!r} returned "
                         f"another protected object to this session, but a single principal cannot "
                         f"show it belongs to someone else; a second identity is needed to confirm"),
                evidence=self._idor_protected_evidence(p))
        if p.candidate:
            return ValidationResult(
                self.name, "inconclusive", "idor", confidence=0.3,
                summary="IDOR candidate (unconfirmed): another object was readable, but it was not "
                        "shown to be protected from this principal",
                evidence=(f"On the {kind} id {key!r}, a foreign id returned a different object, but "
                          f"{p.candidate}. Different objects at neighbouring ids are not proof of "
                          f"broken object-level authorization."))
        if p.failures.failures:
            return self._held(p.failures.result(self.name, "idor", "IDOR foreign reads"), p.failures)
        if p.limited:
            return ValidationResult(
                self.name, "inconclusive", "idor", confidence=0.0,
                summary=f"IDOR check incomplete: a foreign read was not answered by the application "
                        f"({p.limited}); not a negative result",
                evidence=f"On the {kind} id {key!r}, {p.limited} on a foreign id, so access control "
                         f"was not shown to hold.")
        if objects.refused and not objects.ids:
            return ValidationResult(
                self.name, "inconclusive", "idor", confidence=0.0,
                summary=("IDOR read NOT tested: this finding's checks already touched the cap of "
                         f"{run_changes.FOREIGN_OBJECT_CAP} objects owned by another identity "
                         f"({run_changes.FOREIGN_OBJECT_CAP_REASON})"),
                evidence=f"No foreign id on the {kind} id {key!r} was read; this is not a negative result.")
        tried = len(p.foreigns) - len(objects.refused)
        return ValidationResult(
            self.name, "not_confirmed", "idor", confidence=0.0,
            summary="No cross-object read: foreign ids were denied or returned no distinct object",
            evidence=f"Tried {tried} foreign id(s) on the {kind} id {key!r}; access control held.")

    @staticmethod
    def _idor_protected_evidence(p: "_IdorRead") -> str:
        """What a protected foreign object this one principal read shows, and the
        evidence still missing to confirm it."""
        s_f, denied = p.protected_at
        if p.unready:
            detail = (f"{p.unready}; an operator declaration of the object's owner "
                      f"(authz.owners) or authz.self_observed_ownership with a second "
                      f"registered identity whose credentials name the owning account would "
                      f"let this leg confirm")
        else:
            detail = (f"the two-principal check found no other run identity owning a protected "
                      f"foreign object: {p.two_why or 'no owner evidence'}; an operator "
                      f"declaration of the owner (authz.owners) would let this leg confirm")
        return (
            f"As the captured principal, {p.exchange.method} with the {p.kind} id {p.key!r} set to a "
            f"foreign value returned a substantive object (HTTP {s_f}) that differs from both "
            f"this principal's own object and a known-absent id (HTTP {p.s_miss}). The same read "
            f"without credentials was refused ({denied}), so the object is protected. That "
            f"does not show it belongs to another user: this principal may own both objects. "
            f"Missing evidence: a second identity shown to own the object ({detail}), so the "
            f"cross-identity check can show the object's owner and that this principal should "
            f"be denied it (register its session via POST /identities/session-headers), or a "
            f"manual check that the object belongs to another user. The other object's "
            f"contents are redacted; the probe was read-only (no write or delete).")
