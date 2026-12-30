"""Denied read served through another spelling of the request (WSTG-ATHZ-02).

A front end that decides access on the raw path while the application routes on a
normalised one (or trusts a rewrite or client-address header) denies `/admin` and
serves `/%2e/admin`. verb_tamper changes the method of a denied request; nothing
changed its path or these headers. This leg replays a captured GET that answers
401/403, as the same principal, with one spelling at a time. Where the caller may read the page, the
first other identity of the run that is refused it takes its place, and the caller's answer is the reference:

- the path: dot segment (encoded once or twice), encoded climb, doubled or encoded slash, trailing slash, matrix parameter,
  encoded letter, changed case, a format suffix;
- `X-Original-URL` / `X-Rewrite-URL` naming the denied path on a request for `/`;
- client-address headers claiming loopback;
- with `older_api_versions` (off by default), the same path under a lower version segment:
  `/api/v1/report` when `/api/v3/report` is denied;
- with `duplicate_parameters` (off by default, WSTG-INJT-04), a refused query value sent twice
  over, beside a value of the same parameter the run saw this principal read: a check that
  reads one copy while the application uses the other lets the refused one through.

A 2xx is not proof by itself: it can be a catch-all page. Each hit is sent again and
compared with a control that differs only in what should matter: the same spelling of a
path that does not exist, or the same address headers with a public address. A hit whose
control answers alike, that looks like the denial, or that is a login form is dropped.

Confirmed only against a reference: another registered identity that is ALLOWED reads
the denied path normally, and the hit carries the same content (the same-data control
verb_tamper's retired oracle lacked). With no allowed identity the hit is reported as an
observation with the request to check by hand, never as a confirmation.

GET only. A path that reads like a state change (delete, logout, reset, ...) is never
probed: a successful bypass would execute it.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from harness import global_throttle
from harness.access_shown import access_shown, refusal
from harness.identity_compare import similarity
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult, Validator
from .injection_targets import replay_headers
from .readiness import Refusal
from .routing import LabelRule

_DENIED = (401, 403)
_SAME = 0.9
_MAX_REFERENCES = 3
_VERSION = re.compile(r"/v(\d{1,2})(?=/)", re.I)
_MAX_OLDER = 3
_MAX_DUPLICATED = 6
_LOGIN_FORM = re.compile(r"""<input[^>]+type\s*=\s*['"]?password""", re.I)
_REWRITE_HEADERS = ("X-Original-URL", "X-Rewrite-URL")
_ADDRESS_HEADERS = ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP",
                    "X-Originating-IP", "CF-Connecting-IP")
_LOOPBACK, _PUBLIC = "127.0.0.1", "203.0.113.77"      # RFC 5737 documentation address


@dataclass(frozen=True)
class Attempt:
    label: str
    path: str
    headers: tuple[tuple[str, str], ...] = ()
    query: str | None = None        # None: the captured query

    def url(self, parts) -> str:
        query = parts.query if self.query is None else self.query
        return urlunsplit((parts.scheme, parts.netloc, "", "", "")) + self.path + (f"?{query}" if query else "")

    def shown(self) -> str:
        return (self.path + (f"?{self.query}" if self.query else "")
                + (" with " + ", ".join(f"{k}: {v}" for k, v in self.headers[:2]) if self.headers else ""))

    def differs(self) -> str:
        """What a control changes: its query, its header value or its path."""
        return self.query or (self.headers[0][1] if self.headers else self.path)


def _credentials(headers) -> dict:
    return {str(k).lower(): v for k, v in (headers or {}).items() if str(k).lower() in ("authorization", "cookie")}


def duplicated_parameters(exchange: HttpExchange, captured) -> list[tuple[Attempt, Attempt]]:
    """(attack, control) pairs: each refused query value beside one this principal was seen
    reading on the same route, in both orders. The control names a value nobody has."""
    parts, own = urlsplit(exchange.url), _credentials(exchange.request_headers)
    query = parse_qsl(parts.query, keep_blank_values=True)
    out: list[tuple[Attempt, Attempt]] = []
    for i, (name, refused) in enumerate(query):
        allowed = ""
        for seen in captured:
            at = urlsplit(getattr(seen, "url", "") or "")
            pairs = parse_qsl(at.query, keep_blank_values=True)
            if ((seen.method or "GET").upper() == "GET" and seen.response_status == 200 and own
                    and at[:3] == parts[:3] and _credentials(seen.request_headers) == own
                    and len(pairs) == len(query) and pairs[i][0] == name and pairs[i][1] not in ("", refused)
                    and pairs[:i] + pairs[i + 1:] == query[:i] + query[i + 1:]):
                allowed = pairs[i][1]
        if not allowed or not refused:
            continue
        nobody = str(9 * 10 ** 8 + uuid.uuid4().int % 10 ** 8) if refused.isdigit() else f"zz{uuid.uuid4().hex[:10]}"

        def sent(*values, at=i, key=name):
            return Attempt(f"duplicated parameter {key}", parts.path or "/",
                           query=urlencode(query[:at] + [(key, v) for v in values] + query[at + 1:]))
        out += [(sent(allowed, refused), sent(allowed, nobody)), (sent(refused, allowed), sent(nobody, allowed))]
    return out[:_MAX_DUPLICATED]


def _readable(out) -> bool:
    return out is not None and out.status == 200 and len((out.body or "").strip()) > 10


def path_spellings(path: str) -> list[tuple[str, str]]:
    """(label, spelling) of `path` that many routers read as the same resource. Left out:
    `/./` (the HTTP client resolves it) and an encoded control character such as `%09`
    (the run's target policy refuses it as ambiguous)."""
    bare = "/" + path.strip("/")
    if bare == "/":
        return []
    head, _, last = bare.rpartition("/")
    letter = next((i for i, c in enumerate(bare) if c.isalpha()), None)
    out = [
        ("encoded dot segment", "/%2e" + bare),
        ("double-encoded dot segment", "/%252e" + bare),
        ("encoded climb", f"{bare}/..%2f{last}"),
        ("doubled leading slash", "/" + bare),
        ("trailing slash" if not path.endswith("/") else "no trailing slash",
         bare + "/" if not path.endswith("/") else bare),
        ("trailing encoded dot segment", bare + "/%2e"),
        ("matrix parameter", bare + ";x=1"),
        ("matrix dot segment", bare + "/..;/" + last),
        ("empty matrix segment", "/;" + bare),
        ("encoded trailing space", bare + "%20"),
        ("format suffix", bare + ".json"),
        ("doubled inner slash", f"{head}//{last}" if head else ""),
    ]
    if letter is not None:
        out.append(("encoded letter", f"{bare[:letter]}%{ord(bare[letter]):02x}{bare[letter + 1:]}"))
    if bare.upper() != bare:
        out.append(("upper case", bare.upper()))
    return [(label, p) for label, p in out if p and p != path]


def older_versions(path: str) -> list[tuple[str, str]]:
    """(label, path) of `path` under each lower number of its first `v<N>` segment,
    nearest first."""
    found = _VERSION.search(path)
    if found is None:
        return []
    return [(f"older API version v{n}", path[:found.start(1)] + str(n) + path[found.end(1):])
            for n in range(int(found[1]) - 1, 0, -1)][:_MAX_OLDER]


def attempts(path: str, missing: str, older: bool = False) -> list[tuple[Attempt, Attempt]]:
    """(attack, control) pairs for a denied `path`; `missing` is a path of the same
    depth that does not exist."""
    def variants(of):
        return path_spellings(of) + (older_versions(of) if older else [])
    spelled = dict(variants(missing))
    pairs = [(Attempt(label, p), Attempt(label, spelled[label]))
             for label, p in variants(path) if label in spelled]
    pairs += [(Attempt(name, "/", ((name, path),)), Attempt(name, "/", ((name, missing),)))
              for name in _REWRITE_HEADERS]

    def address(value):
        return Attempt("client-address headers", path, tuple((h, value) for h in _ADDRESS_HEADERS))
    return pairs + [(address(_LOOPBACK), address(_PUBLIC))]


def names_request_spelling_bypass(low: str) -> bool:
    """A finding class that names the denied-read bypass access_bypass tests."""
    text = low.replace("_", " ").replace("-", " ")
    return "traversal" not in text and any(term in text for term in (
        "access control bypass", "403 bypass", "401 bypass", "path normalization",
        "path normalisation", "url rewrite", "forced browsing"))


class AccessBypassValidator(Validator):
    name = "access_bypass"
    finding_classes = {"access_control_bypass", "access control bypass", "path normalization bypass",
                       "path_normalization_bypass", "403 bypass", "url rewrite bypass",
                       "forced browsing", "forced_browsing"}
    mechanism_class = "bfla"
    active = True
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})

    engagement_labels = LabelRule(extra=names_request_spelling_bypass)

    @classmethod
    def readiness(cls, q):
        if q.method != "GET" or q.path in ("", "/"):
            return Refusal("unsupported", "unsupported_method",
                           "only a denied GET of a path other than / is replayed")
        q.mechanism = "access_bypass.request_spelling"
        return None

    def __init__(self, allowed_hosts=None, timeout: float = 10.0, run_context=None,
                 older_api_versions: bool = False, duplicate_parameters: bool = False):
        self.duplicate_parameters = duplicate_parameters
        self.older_api_versions = older_api_versions
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.run_context = run_context

    def _result(self, status, summary, **extra) -> ValidationResult:
        return ValidationResult(self.name, status, "bfla", summary=summary,
                                mechanism_classes=("bfla", "access_control_bypass"), **extra)

    def _duplicated(self, exchange: HttpExchange) -> list[tuple[Attempt, Attempt]]:
        if not self.duplicate_parameters:
            return []
        context = getattr(self.run_context, "experiment_context", None) or {}
        return duplicated_parameters(exchange, [c if isinstance(c, HttpExchange) else HttpExchange(**c)
                                                for c in context.get("captured") or []])

    async def _as_others(self, send, plain: Attempt, own_ref):
        """(identity, its answer to the captured request) for at most _MAX_REFERENCES other identities of the run."""
        others = [i for i in self.run_context.sessions.identities() if i.session_id != own_ref and i.headers]
        for ident in others[:_MAX_REFERENCES]:
            yield ident, await send(plain, ident.session_id)

    async def _refused_instead(self, send, plain: Attempt, own_ref, seen):
        """The caller may read the page (`seen`), and the check is about an identity of the run that may not:
        (its session, its answer, the caller's answer as the reference, the caller's name, words for the evidence)."""
        name = next((i.name or i.principal_id for i in self.run_context.sessions.identities() if i.session_id == own_ref), "")
        async for ident, answer in self._as_others(send, plain, own_ref):
            if answer is not None and answer.status in _DENIED:
                words = f" to identity {ident.name or ident.principal_id!r} of this run, asked in place of the captured one"
                return ident.session_id, answer, seen if _readable(seen) else None, name or "of the capture", words
        return own_ref, seen, None, "", ""

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        from harness.crawler import _DESTRUCTIVE_NAVIGATION
        ctx = self.run_context
        parts = urlsplit(exchange.url)
        path = parts.path or "/"
        if ctx is None:
            return self._result("skipped", "access-bypass probes need a run context")
        if (exchange.method or "GET").upper() != "GET" or path == "/":
            return self._result("skipped", "only a denied GET of a path other than / is replayed")
        if _DESTRUCTIVE_NAVIGATION.search(path):
            return self._result("skipped", "the path reads like a state change; a bypass would execute it")

        from harness.run_context import TypedRequest
        from .transport import bind_session
        own_ref, headers = bind_session(ctx, replay_headers(exchange))
        captured_ref = own_ref
        dropped = {h.lower() for h in (*_REWRITE_HEADERS, *_ADDRESS_HEADERS)}
        headers = {k: v for k, v in headers.items() if k.lower() not in dropped}
        case_ref = getattr(finding, "finding_id", "") or ""

        async def send(attempt: Attempt, session_ref=None):
            await global_throttle.acquire(self.run_context)
            out = await ctx.target_transport().execute(
                TypedRequest("GET", attempt.url(parts), headers={**headers, **dict(attempt.headers)}),
                capability=self.name, session_ref=session_ref or own_ref, case_ref=case_ref, max_redirects=0)
            return out if out.ok and out.status is not None else None

        plain = Attempt("captured request", path)
        denied = await send(plain)
        reference, ref_name, asked_as = None, "", ""
        if denied is not None and denied.status not in _DENIED:
            own_ref, denied, reference, ref_name, asked_as = await self._refused_instead(send, plain, own_ref, denied)
        if denied is None or denied.status not in _DENIED:
            got = "no answer" if denied is None else f"HTTP {denied.status}"
            return self._result("skipped", f"the captured request is not denied on replay ({got}), nor to another identity")
        missing = "/".join(path.rstrip("/").split("/")[:-1] + [f"zz{uuid.uuid4().hex[:10]}"])
        front = await send(Attempt("front page", "/"))
        if reference is None:
            async for ident, answer in self._as_others(send, plain, own_ref):
                if _readable(answer):
                    reference, ref_name = answer, ident.name or ident.principal_id
                    break

        def served(out) -> bool:
            return (out is not None and len((out.body or "").strip()) > 10
                    and not refusal(out.status, out.body or ""))

        def alike(a, b) -> bool:
            return a is not None and b is not None and similarity(a.body, b.body) >= _SAME
        unanswered, leads = 0, []
        for attack, control in attempts(path, missing, self.older_api_versions) + ([] if own_ref != captured_ref else self._duplicated(exchange)):
            hit = await send(attack)
            if hit is None:
                unanswered += 1
                continue
            if (not served(hit) or alike(hit, denied) or alike(hit, front)
                    or (_LOGIN_FORM.search(hit.body or "") and reference is None)):
                continue
            check = await send(control)
            again = await send(attack)
            if check is None or (served(check) and alike(check, hit)):
                continue            # answered whatever path or address it is given
            if not served(again) or not alike(again, hit):
                continue
            shown = attack.shown()
            if reference is not None and alike(hit, reference) and access_shown(
                    (hit.status, hit.body), (reference.status, reference.body),
                    [(o.status, o.body) for o in (denied, check)]):
                result = self._result(
                    "confirmed",
                    f"GET {exchange.url} is denied (HTTP {denied.status}) but the same principal reads it "
                    f"through {shown} ({attack.label}): HTTP {hit.status}, {len(hit.body or '')} bytes, "
                    f"the content identity {ref_name!r} is allowed to read.",
                    confidence=0.95, severity="high",
                    evidence=f"Denied at the plain path{asked_as}; served twice through the {attack.label}; matches the "
                             f"allowed identity's answer; the control "
                             f"({control.differs()}) answered "
                             f"HTTP {check.status}.")
                result.baseline_artifact_id = denied.artifact_id or ""
                result.attack_artifact_id = hit.artifact_id or ""
                result.control_artifact_ids = tuple(
                    o.artifact_id for o in (reference, check, again) if o.artifact_id)
                return result
            leads.append((attack, hit, shown))
        if leads:
            attack, hit, shown = leads[0]
            why = ("no other identity of this run may read the path, so there is no reference content"
                   if reference is None else
                   f"its content is not what identity {ref_name!r} reads at the plain path")
            return self._result(
                "not_confirmed",
                f"OBSERVATION (not confirmed): GET {exchange.url} is denied (HTTP {denied.status}) but "
                f"{shown} ({attack.label}) answers HTTP {hit.status} ({len(hit.body or '')} bytes); {why}.",
                confidence=0.5, control_outcome="inconclusive",
                manual_verification=f"Send GET {shown} as the denied user and check whether the answer is the "
                                    f"content that GET {path} refuses.")
        return self._result(
            "not_confirmed", f"no path spelling, rewrite header or client-address header changed the "
                             f"HTTP {denied.status} denial of GET {exchange.url}.", confidence=0.7,
            control_outcome="partial_coverage" if unanswered else "")
