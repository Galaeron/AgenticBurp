"""Deterministic NoSQL operator-injection confirmation.

Login forms: the leg uses two fresh pre-auth sessions. A negative-control username
regex that cannot match must remain on the login boundary; an otherwise identical
regex for the declared administrator identity must reach an authenticated
administrator page. Fresh form pages provide session-bound anti-CSRF values for
each attempt.

Any other request (r7: JSON-body POST/PUT findings were skipped unsent, and the
only nosql traffic of the run was a login-form fetch on another endpoint): an
operator differential on the finding's OWN request -- same method, URL, headers
and body, with one parameter at a time replaced.

A write gets only values that cannot match more than the captured one (_write_param):
the captured value v itself, `{"$in": [v]}`, and `{"$hx": [v]}`, an operator no backend
has, of the same shape and length so that an echo cannot tell them apart.
The input evaluates operators when `$in` answers like v, the unknown operator does
not, and both repeat; the captured write is sent last, so a backend that stored a
probe holds the captured value again. On a PUT/PATCH only the id-like body fields,
and the one the finding names, are tried: any other is a value the write stores. A
credential, identity or contact field (injection_targets.protected_fields) is never one,
outside a login. A DELETE is never probed. A backend that rejects `$in` but accepts a
negated operator is not detected on a write.

On a GET/HEAD, `{"$ne": t}` must behave
differently from `{"$eq": t}`, while `{"$eq": t}` behaves like the plain string
`t`, and both operator responses must repeat. Every send goes through the run's
transport, so the scope, active and mutating-replay gates apply. A write's own
id-like fields are tried first; a body the crawler guessed (r11: `name`/`value`
on every review write) is not the endpoint's inputs and is never a target.

A backend that rejects `$eq` itself (an "unrecognised operator" error) leaves the
leg without an equality control, so `{"$in": [t]}` stands in for it when `$eq` does
not behave like the plain string. A response that reports how many objects it
matched or changed (a count field or a result array) is compared by that count, so
answers whose echoed objects differ between sends are still comparable; when no
equality control works, an operator that matched more objects than the captured
value did (and repeats) still confirms the widened match set.

A GET/HEAD's id-like path segments are injection points too (a server-side
`$where` / JavaScript filter built from a route parameter): each family of
equal-length JavaScript boolean suffixes (`v' || '1'=='1` / `v' && '1'=='2`, the
same quoted with `"`, and unquoted for numeric ids) must split into a true answer
wider than a false one, the false answer must look like a missing id, the two
neutral suffixes (`|| false`, `&& true`) must look like the captured id, and the
true and false answers must repeat. A route that treats the segment as a plain
string or strips its punctuation answers all four alike.

No split counts for repeating in a fixed order: a page that answers by chance, or by turns
between two servers, repeats now and then. Before a read is confirmed, both sides are sent
READ_REPEATS times more in a secret random order (random_order.py), and every answer must be its
own side's; a page that does not read the input passes that once in 12,870 orders at most. A
write sends its two sides _WRITE_REPEATS times each, one pair and then the rest in such an
order (1 in 40), which keeps it to ten sends.
"""
from __future__ import annotations

import re
import json
import uuid
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from functools import partial
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

from harness import global_throttle, guardrails, run_changes
from harness.control_outcome import CONTROL_FAILED
from harness.intermediary_block import throttled
from harness.feature_workflow import extract_forms
from harness.models import Finding, HttpExchange
from . import effects as fx
from .routing import LabelRule
from .base import ValidationResult, Validator
from .random_order import READ_REPEATS, follows, random_order
from .readiness import Refusal
from .injection_targets import (
    BODY, PARTIAL_COVERAGE, QUERY, coverage_note, current_value, guessed_body, mutate, param_targets,
    protected_fields, replay_headers, select_targets, tested_inputs)
from .request_inputs import body_value, is_pointer, leaf_name, mutate_body
from .timing_case import NOSQL, OFF, Point, TimingProof, TimingSettings
from .send_failures import case_of, write_shortfall
from .sqlmap import _content_type_of, _looks_like_json

_MAX_PARAMS = 3


def _as_dict(guardrail) -> dict | None:
    """A Guardrail, its dict, or None, as the dict ValidationResult.guardrail holds."""
    found = guardrails.Guardrail.from_dict(guardrail)
    return found.to_dict() if found else None


# The captured write, $in and the unknown operator twice each, and the captured write
# again: what one verdict on a write costs.
_SENDS_PER_VERDICT = 10
# A write's verdict: this many of each side, in a secret random order.
_WRITE_REPEATS = 4
_UNKNOWN_OPERATOR = "$hx"   # no backend defines it: it matches nothing, or is an error
# Path probing is GET/HEAD only; at most this many id-like segments are tried.
_MAX_PATH_SEGMENTS = 2
_PATH_ID = re.compile(
    r"^(?:\d{1,19}|(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9][A-Za-z0-9_-]{3,79})$")
_VERSION_SEGMENT = re.compile(r"^v\d+$", re.I)
# A body field naming the object a write or lookup matches on.
_ID_FIELD = re.compile(r"^(?:(?i:_?id)|.+(?:_id|Id|ID))$")
# Fields a JSON response uses to say how many objects a filter matched or a write
# changed; matched counts first, so a repeated no-op write still compares alike.
_COUNT_KEYS = ("matchedCount", "matched", "nMatched", "n", "modifiedCount", "nModified",
               "modified", "affectedRows", "affected", "deletedCount", "deleted", "count")
_LIST_KEYS = ("data", "items", "results", "rows", "records", "docs", "documents",
              "original", "updated")


_USER = re.compile(r"(?:^|[_-])(user(?:name)?|login|email)(?:$|[_-])", re.I)
_PASS = re.compile(r"(?:^|[_-])(pass(?:word)?|pwd)(?:$|[_-])", re.I)
_ADMIN_READBACK = re.compile(
    r"(?:your\s+username\s+is\s*:?\s*</?[^>]*>\s*administrator|"
    r"(?:username|account|user)[^\n]{0,80}\badmin[a-z0-9_-]*\b)", re.I)


# Ported from the Burp plane's NoSqlInjectionLogic: text a NoSQL
# engine or driver emits when an operator value reaches it unsanitised.
NOSQL_ERROR_SIGNATURES = ("mongoerror", "bson", "$where", "unexpected token", "castfromstring",
                          "com.mongodb", "e11000", "unknown operator", "couchdb", "n1ql", "cassandra")


def nosql_error_signature(body: str | None) -> str:
    """The first NoSQL engine/driver error signature in `body`, or ""."""
    low = (body or "").lower()
    return next((sig for sig in NOSQL_ERROR_SIGNATURES if sig in low), "")


def judge_operator_probe(baseline_status: int, injected_status: int | None, body: str | None) -> tuple[str, str]:
    """One operator-injection probe ({"$ne": null} in one parameter), pure: the
    Burp plane's judge. ("no_response", ""), ("error", signature) when the
    response carries a NoSQL error signature, ("flip", "") when a request the
    baseline denied (401/403/404) succeeded (2xx), else ("rejected", "")."""
    if injected_status is None or injected_status < 0:
        return "no_response", ""
    signature = nosql_error_signature(body)
    if signature:
        return "error", signature
    if baseline_status in (401, 403, 404) and 200 <= injected_status < 300:
        return "flip", ""
    return "rejected", ""


def _credential_names(body: str) -> tuple[str, str]:
    raw = (body or "").strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            names = list(obj) if isinstance(obj, dict) else []
        except (TypeError, ValueError):
            names = []
    else:
        names = [k for k, _ in parse_qsl(raw, keep_blank_values=True)]
    user = next((k for k in names if _USER.search(k)), "")
    password = next((k for k in names if _PASS.search(k)), "")
    return user, password


def _administrator_readback(final_url: str, body: str) -> bool:
    parts = urlsplit(final_url or "")
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    return query.get("id", "").lower().startswith("admin") or bool(
        _ADMIN_READBACK.search(body or ""))


def _login_boundary(exchange: HttpExchange) -> bool:
    return ((exchange.method or "GET").upper() == "POST"
            and "login" in (urlsplit(exchange.url or "").path or "").lower()
            and all(_credential_names(exchange.request_body or "")))


def _json_object(body: str | None):
    try:
        doc = json.loads(body or "")
    except (TypeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _id_like(name: str) -> bool:
    return bool(_ID_FIELD.match(name or ""))


def operator_targets(exchange: HttpExchange) -> list[tuple[str, str]]:
    """The inputs the operator differential can carry an operator in: query and
    body parameters, but only query parameters on a GET/HEAD (a body there is not
    the request's input).

    A guessed body's fields are not the endpoint's inputs, so none is a target
    (r11: nine runs on the review writes put operators only into the crawler's
    `name`/`value` guess). A body's own id-like fields (`id`, `_id`, `productId`)
    come first, so the parameter cap never drops the key a filter matches on."""
    targets = param_targets(exchange)
    if (exchange.method or "GET").upper() in ("GET", "HEAD"):
        targets = [t for t in targets if t[0] == QUERY]
    elif guessed_body(exchange):
        targets = [t for t in targets if t[0] != BODY]
    if "multipart/" in _content_type_of(exchange).lower():
        targets = [t for t in targets if t[0] != BODY]      # its fields carry text only
    return sorted(targets, key=lambda t: not (t[0] == BODY and _id_like(leaf_name(t[1]))))


def write_targets(exchange: HttpExchange) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """(tried, reachable) inputs of a write: those the check picks itself, and those it
    may use when the finding names one. A DELETE has neither. Left out of both: a
    protected field of any request but a login (an id-like one, the key a filter
    matches on, stays), and an empty value, which matches every object that lacks it."""
    method = (exchange.method or "GET").upper()
    if method == "DELETE":
        return [], []
    inputs = operator_targets(exchange)
    protected = set() if _login_boundary(exchange) else protected_fields(p for _, p in inputs)
    # A nested id of a PUT/PATCH belongs to what is stored, not to the filter: left out.
    if method in ("PUT", "PATCH"):
        inputs = [t for t in inputs if not is_pointer(t[1])]
    reachable = [t for t in inputs if (t[1] not in protected or _id_like(leaf_name(t[1])))
                 and _captured_value(exchange, *t) not in (None, "")]
    tried = [t for t in reachable if t[0] == QUERY or _id_like(leaf_name(t[1])) or method not in ("PUT", "PATCH")]
    return tried, reachable


def _captured_value(exchange: HttpExchange, loc: str, param: str):
    """The scalar `param` was captured with, in its own type; None when it has none."""
    if loc == BODY:
        return body_value(exchange, param)
    return next((v for k, v in parse_qsl(urlsplit(exchange.url).query, keep_blank_values=True) if k == param), None)


def json_write_fields(exchange: HttpExchange) -> list[str]:
    """The top-level fields of a captured JSON object body on a PUT/PATCH which the
    check puts an operator in by itself (write_targets); [] for any other request,
    for a guessed body, and for a body with no such field.

    POST is left out: the differential replays the write six times and deletes
    nothing, and the write checks' restore rule runs a create only when it can
    delete what it made (docs/WRITE_CHECKS.md)."""
    if (exchange.method or "GET").upper() not in ("PUT", "PATCH"):
        return []
    if _json_object(exchange.request_body) is None or guessed_body(exchange):
        return []
    return [p for loc, p in write_targets(exchange)[0] if loc == BODY]


def _bracket_operator(pairs: list[tuple[str, str]], param: str, op: str | None,
                      value) -> list[tuple[str, str]]:
    if op is None:
        repl = [(param, value)]
    elif isinstance(value, list):  # p[$in][0]=v: the qs-style array form
        repl = [(f"{param}[{op}][{i}]", str(v)) for i, v in enumerate(value)]
    else:
        repl = [(f"{param}[{op}]", value)]
    out: list[tuple[str, str]] = []
    for k, v in pairs:
        out.extend(repl if k == param else [(k, v)])
    return out


def operator_request(exchange: HttpExchange, loc: str, param: str, op: str | None,
                     value) -> tuple[str, str] | None:
    """(url, body) with `param` carrying `{op: value}` (or the plain `value` when
    `op` is None): a JSON object in a JSON body, a bracketed key (`p[$ne]=v`) in a
    query or form body. None when the request does not carry `param` there."""
    url, body = exchange.url, exchange.request_body or ""
    if loc == QUERY:
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        if not any(k == param for k, _ in pairs):
            return None
        query = urlencode(_bracket_operator(pairs, param, op, value))
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment)), body
    if _looks_like_json(body, _content_type_of(exchange)):
        mutated = mutate_body(exchange, param, {op: value} if op else value)
        return (url, mutated) if mutated is not None else None
    pairs = parse_qsl(body, keep_blank_values=True)
    if not any(k == param for k, _ in pairs):
        return None
    return url, urlencode(_bracket_operator(pairs, param, op, value))


def match_count(body: str | None) -> int | None:
    """How many objects a JSON response says its request matched or changed: a
    top-level array's length, a count field, or the length of a result array.
    None when the body states no such number."""
    try:
        doc = json.loads(body or "")
    except (TypeError, ValueError):
        return None
    if isinstance(doc, list):
        return len(doc)
    if not isinstance(doc, dict):
        return None
    for key in _COUNT_KEYS:
        value = doc.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    for key in _LIST_KEYS:
        if isinstance(doc.get(key), list):
            return len(doc[key])
    return None


def _shape(outcome) -> tuple:
    """A response's comparable shape: its status and, when the body states how
    many objects matched, that count; otherwise a coarse body length (a created
    object's id or timestamp must not read as a behaviour change)."""
    count = match_count(outcome.body)
    if count is not None:
        return (outcome.status, "matched", count)
    return (outcome.status, len((outcome.body or "").strip()) // 64)


def path_id_segments(exchange: HttpExchange) -> list[int]:
    """Indexes of a GET/HEAD's id-like path segments (a number, or a token of
    letters, digits, '-' and '_' that holds a digit), rightmost first."""
    if (exchange.method or "GET").upper() not in ("GET", "HEAD"):
        return []
    segments = urlsplit(exchange.url or "").path.split("/")
    hits = [i for i, seg in enumerate(segments)
            if seg and _PATH_ID.match(unquote(seg)) and not _VERSION_SEGMENT.match(seg)]
    return list(reversed(hits))[:_MAX_PATH_SEGMENTS]


def _with_segment(url: str, index: int, value: str) -> str:
    parts = urlsplit(url)
    segments = parts.path.split("/")
    segments[index] = quote(value, safe="")
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments), parts.query,
                       parts.fragment))


def path_point(exchange: HttpExchange, index: int, tested: tuple[tuple[str, str], ...] = ()) -> Point:
    """One path segment as an input of a proof by delay."""
    value = unquote(urlsplit(exchange.url).path.split("/")[index])

    def build(text: str) -> tuple[str, str]:
        return _with_segment(exchange.url, index, text), exchange.request_body or ""
    return Point(f"path segment {value!r}", value, build, tested, in_path=True)


async def _fits(sending, shape: tuple) -> bool | None:
    """Whether the answer to `sending` has this shape; None when there is none."""
    out = await sending
    return None if out is None else _shape(out) == shape


def _still_apart(value, same: list, unknown: list) -> bool:
    """Whether a write's answers so far fit an operator that is evaluated: every `$in` answered
    alike, every unknown operator alike and unlike `$in` and unlike the plain `value`."""
    if None in same or None in unknown:
        return False
    one, other = {_shape(o) for o in same}, {_shape(o) for o in unknown}
    return len(one) < 2 and len(other) < 2 and not other & (one | {_shape(value)})


def boolean_families(value: str) -> list[tuple[str, tuple[str, str, str, str]]]:
    """(label, (true, false, neutral-or, neutral-and)) JavaScript suffix families
    for a path value, each member the same length so an echo cannot tell them
    apart: the true member widens a filter, the false one empties it, and the two
    neutral ones leave the captured value's own match."""
    def family(q: str) -> tuple[str, str, str, str]:
        one = f"{q}1{q}"
        return (f"{value}{q} || {one}=={q}1", f"{value}{q} && {one}=={q}2",
                f"{value}{q} || {one}=={q}2", f"{value}{q} && {one}=={q}1")
    quoted = [("single-quoted", family("'")), ("double-quoted", family('"'))]
    if value.isdigit():
        bare = (f"{value} || 1==1", f"{value} && 1==2", f"{value} || 1==2",
                f"{value} && 1==1")
        return [("unquoted", bare)] + quoted
    return quoted


@dataclass
class _NosqlProbe:
    """One operator differential's shared request parts and its send counts."""
    finding: Finding
    exchange: HttpExchange
    method: str
    session_ref: Any
    headers: dict
    token: str
    sent: int = 0
    answered: int = 0
    held: dict | None = None  # the guardrail of the first send a guardrail refused
    refused: str = ""     # the captured write's own refusal when it was sent again
    unrestored: str = ""  # an input whose closing captured write got no accepted answer
    written: list = dataclass_field(default_factory=list)  # inputs that carried an operator in a write


class NosqlValidator(Validator):
    name = "nosql"
    polling_excluded = True

    @classmethod
    def readiness(cls, q):
        if _login_boundary(q.exchange):
            q.mechanism = "nosql.login_operator"
        elif operator_targets(q.exchange) or path_id_segments(q.exchange):
            # r7: the finding's own request, one parameter at a time.
            q.mechanism = "nosql.operator_differential"
        else:
            return Refusal("needs_prerequisite", "missing_parameter",
                           "a captured query or body parameter is required")
        if q.method == "DELETE":
            return Refusal("unsupported", "unsupported_method",
                           "an operator in a DELETE could remove other objects")
        if q.method not in {"GET", "HEAD"} and q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied",
                           "this procedure needs explicit mutating replay permission")
        return None
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("nosql", "mongodb injection", "mongo injection"))
    finding_classes = {"nosql", "nosql injection", "mongodb injection"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, allowed_hosts=None, timeout: float = 10.0, run_context=None,
                 timing: TimingSettings = OFF):
        self.timing = timing
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.run_context = run_context

    def _result(self, status: str, summary: str, *,
                confidence: float = 0.0, evidence: str = "", guardrail=None) -> ValidationResult:
        return ValidationResult(
            validator=self.name, status=status, finding_class="nosql",
            confidence=confidence, summary=summary,
            evidence=evidence, guardrail=_as_dict(guardrail))

    async def _attempt(self, exchange: HttpExchange, user_name: str,
                       pass_name: str, *, administrator: bool, case_ref: str = ""):
        ctx = self.run_context
        if ctx is None:
            return None
        sid = f"nosql-login-{uuid.uuid4().hex[:10]}"
        ctx.sessions.register(sid, sid, allowed_origins=[exchange.url],
                              role="anonymous", name="nosql pre-auth", ephemeral=True)
        transport = ctx.target_transport()
        await global_throttle.acquire(self.run_context)
        page = await transport.send(
            "GET", exchange.url, capability=self.name, session_ref=sid,
            max_redirects=2)
        if not page.ok or page.status != 200:
            return None
        forms = extract_forms(page.body or "", page.final_url or exchange.url)
        form = next((f for f in forms if any(
            (fld.type or "").lower() == "password" or
            _PASS.search(fld.name or "") for fld in f.fields)), None)
        if form is None:
            return None
        values: list[tuple[str, str]] = []
        for field in form.fields:
            name = field.name or ""
            if not name or name in (user_name, pass_name):
                continue
            values.append((name, field.value or ""))
        pattern = "^admin.*$" if administrator else "^harness-no-such-user-[a-f0-9]{24}$"
        ctype = " ".join(str(v) for k, v in (exchange.request_headers or {}).items()
                         if str(k).lower() == "content-type").lower()
        if "application/json" in ctype:
            document = {k: v for k, v in values}
            document[user_name] = {"$regex": pattern}
            document[pass_name] = {"$ne": "harness-impossible-password"}
            body = json.dumps(document, separators=(",", ":"))
            content_type = "application/json"
        else:
            values.extend(((f"{user_name}[$regex]", pattern),
                           (f"{pass_name}[$ne]", "harness-impossible-password")))
            body = urlencode(values)
            content_type = "application/x-www-form-urlencoded"
        await global_throttle.acquire(self.run_context)
        return await transport.send(
            (form.method or "POST").upper(), urljoin(page.final_url or exchange.url, form.action),
            capability=self.name, session_ref=sid, case_ref=case_ref,
            headers={"Content-Type": content_type}, body=body, max_redirects=3)

    async def _operator_differential(self, finding: Finding, exchange: HttpExchange,
                                     note: str = "") -> ValidationResult:
        """The operator differential on the finding's own request, then (GET/HEAD) the
        boolean-suffix differential on its id-like path segments."""
        method = (exchange.method or "GET").upper()
        if method == "DELETE":
            return self._result("skipped", "a DELETE is never probed: an operator in it could "
                                           "remove other objects" + note)
        write = method not in ("GET", "HEAD")
        everything = operator_targets(exchange)
        tried, reachable = write_targets(exchange) if write else (everything, everything)
        targets, coverage = select_targets(finding, tried, _MAX_PARAMS, available=reachable, exchange=exchange)
        guessed = write and guessed_body(exchange)
        left_out = [param for loc, param in everything if (loc, param) not in tried + targets]
        if left_out:
            note = f" ({', '.join(left_out)} not tested: this write may store the value)" + note
            if not getattr(finding, "parameter_name", ""):
                coverage = coverage or PARTIAL_COVERAGE
        if guessed:
            # The body's fields were never tested: not a negative for the endpoint.
            note = (" (the request body is the crawler's guess, not the endpoint's "
                    "inputs, so no body field was tested)") + note
            coverage = coverage or PARTIAL_COVERAGE
        # A per-parameter dispatch is bound to the one input it names.
        segments = ([] if getattr(finding, "parameter_only", False)
                    else path_id_segments(exchange))
        if not targets and not segments:
            return self._result("skipped", "the captured request has no query or body "
                                           "parameter, nor an id-like path segment of a "
                                           "GET, to carry a NoSQL operator" + note)
        op = self._nosql_setup(finding, exchange, note)
        if isinstance(op, ValidationResult):
            return op
        baseline_count = match_count(exchange.response_body)
        decided: list[tuple[str, str]] = []  # targets whose probes all answered: a real negative for them
        for loc, param in targets:
            confirmed = (await self._write_param(op, loc, param, decided) if write else
                         await self._nosql_param(op, loc, param, baseline_count, decided))
            if confirmed is not None:
                return confirmed
            if op.unrestored:
                break
        decided_segments, tried_segments = [], 0
        for index in segments:
            tried_segments += 1
            verdict = await self._path_differential(
                exchange, index, lambda url, body: self._nosql_send_raw(op, url, body))
            if isinstance(verdict, ValidationResult):
                verdict.tested_parameters = tested_inputs(finding, [])
                return verdict
            if verdict:
                decided_segments.append(index)
        return await self._by_delay(finding, exchange, targets, segments, self._nosql_unconfirmed(
            op, note, coverage, targets, decided, decided_segments, tried_segments))

    async def _by_delay(self, finding: Finding, exchange: HttpExchange, targets: list, segments: list[int],
                        result: ValidationResult) -> ValidationResult:
        """No operator and no suffix changed an answer: ask a server-side JavaScript filter
        to wait (validators.timing_proof). Never on a sign-in: each request is an attempt."""
        if not self.timing.enabled or result.status != "not_confirmed" or _login_boundary(exchange):
            return result
        points = [Point(f"{loc} parameter {param!r}", current_value(exchange, loc, param),
                        partial(mutate, exchange, loc, param), tested_inputs(finding, targets))
                  for loc, param in targets]
        points += [path_point(exchange, i) for i in segments]
        return await TimingProof(NOSQL, self.name, "nosql", self.timing, self.run_context,
                                 finding, exchange).extend(result, points)

    def _nosql_setup(self, finding: Finding, exchange: HttpExchange,
                     note: str) -> _NosqlProbe | ValidationResult:
        """The session and token the probes share; a skip when a write's ceiling cannot pay for a verdict."""
        ctx = self.run_context
        from .transport import bind_session
        session_ref, headers = bind_session(ctx, replay_headers(exchange))
        method = (exchange.method or "GET").upper()
        finding_id = getattr(finding, "finding_id", "") or ""
        if method not in ("GET", "HEAD") and finding_id:
            # A write is replayed once per probe: refuse up front, unsent, when the
            # per-finding write ceiling cannot pay for one verdict (fail closed).
            try:
                left, used, ceiling = ctx.gate.mutating_headroom(finding_id, self.name)
            except Exception:  # boundary: fails closed: unknown headroom sends nothing
                left, used, ceiling = 0, 0, 0
            if limit := guardrails.finding_limit(ctx.gate, finding_id, self.name, _SENDS_PER_VERDICT):
                return self._result("skipped", f"the operator differential sends this {method} {_SENDS_PER_VERDICT} times "
                                               f"per parameter, and {limit.reason}" + note, guardrail=limit)
            if left < _SENDS_PER_VERDICT:
                entry = self.name in (getattr(ctx.gate.config, "mutating_ceiling_by_check", None) or {})
                return self._result(
                    "skipped",
                    f"the operator differential sends this {method} {_SENDS_PER_VERDICT} "
                    f"times per parameter, each time for the captured object only; the "
                    f"per-finding write ceiling (validators.mutating_ceiling_by_check."
                    f"{self.name}) allows {left} more ({used}/{ceiling} used)" + note, guardrail=guardrails.make(
                        "ceiling_reached" if used else "ceiling_too_low" if entry else
                        "ceiling_missing", check=self.name, required=_SENDS_PER_VERDICT,
                        reason=f"{used}/{ceiling} writes used, {left} left"))
        token = f"harness-nosql-{uuid.uuid4().hex[:12]}"
        return _NosqlProbe(finding, exchange, method, session_ref, headers, token)

    async def _nosql_send(self, op: _NosqlProbe, loc, param, operator, value):
        """`param` carrying `operator` (or the plain value); None when it cannot be built or got no answer."""
        built = operator_request(op.exchange, loc, param, operator, value)
        if built is None:
            return None
        return await self._nosql_send_raw(op, *built)

    def _affordable(self, op: _NosqlProbe) -> bool:
        """Whether one more verdict, its closing captured write included, fits the write
        ceiling and the request budget."""
        finding_id = getattr(op.finding, "finding_id", "") or ""
        try:
            left = self.run_context.budget.remaining
            writes = (self.run_context.gate.mutating_headroom(finding_id, self.name)[0]
                      if finding_id else _SENDS_PER_VERDICT)
        except Exception:  # boundary: fails closed: unknown headroom sends nothing
            return False
        return writes >= _SENDS_PER_VERDICT and (left is None or left >= _SENDS_PER_VERDICT)

    async def _write_param(self, op: _NosqlProbe, loc: str, param: str,
                           decided: list[tuple[str, str]]) -> ValidationResult | None:
        """One input of a write (see the module doc): confirmed, or None (appended to
        `decided` when every probe answered). No value sent can match an object the
        captured one does not."""
        value = _captured_value(op.exchange, loc, param)
        if not self._affordable(op):
            return None
        body = op.exchange.request_body or ""
        first = await self._nosql_send_raw(op, op.exchange.url, body)
        if first is None:
            return None
        if not 200 <= first.status < 400:
            op.refused = f"the captured {op.method} answered HTTP {first.status} when sent again"
            return None
        same: list = []
        unknown: list = []
        last = None
        op.written.append(param)
        try:
            for equal in random_order(1) + random_order(_WRITE_REPEATS - 1):  # one pair settles most inputs
                side = same if equal else unknown
                side.append(await self._nosql_send(op, loc, param, "$in" if equal else _UNKNOWN_OPERATOR, [value]))
                if not _still_apart(first, same, unknown):
                    break
        finally:
            last = await self._nosql_send_raw(op, op.exchange.url, body, restore_ref=f"nosql_restore:{param}")
            restored = last is not None and 200 <= last.status < 400
            run_changes.mark_restore(
                self.run_context, [o.artifact_id for o in (*same, *unknown) if o], ok=restored,
                detail=f"captured {op.method} sent again after probing {param!r}")
            op.unrestored = "" if restored else param
        if last is None or op.unrestored or None in same or None in unknown:
            return None
        decided.append((loc, param))
        if (len(same) + len(unknown) < 2 * _WRITE_REPEATS or _shape(same[0]) != _shape(last)
                or not _still_apart(last, same, unknown)):
            return None
        where = "query" if loc == QUERY else "body"
        result = self._result(
            "confirmed",
            f"the {where} parameter {param!r} of {op.method} {op.exchange.url} evaluates "
            f"NoSQL operators: {{'$in': [v]}}, v being the captured value, answered like v itself "
            f"(HTTP {last.status}, {len(last.body or '')} bytes) {_WRITE_REPEATS} times, while the same value under "
            f"an operator that does not exist answered HTTP {unknown[0].status} "
            f"({len(unknown[0].body or '')} bytes) as often, in a random order." + self._written_note(op),
            confidence=0.9,
            evidence="Operator differential on the captured write. Every value sent could match only "
                     "the object the captured one matches, so no wider match was tried; the captured "
                     "write was sent last.")
        result.baseline_artifact_id = last.artifact_id
        result.attack_artifact_id = same[0].artifact_id
        result.control_artifact_ids = tuple(
            o.artifact_id for o in (*unknown, *same[1:]) if o.artifact_id)
        result.tested_parameters = tested_inputs(op.finding, [(loc, param)])
        return result

    @staticmethod
    def _written_note(op: _NosqlProbe) -> str:
        """What a write left behind, for the result's summary."""
        return (f" Probe values were written to {', '.join(op.written)}; the captured {op.method} was "
                f"sent again last and accepted." if op.written else "")

    async def _nosql_send_raw(self, op: _NosqlProbe, url, body, restore_ref: str = ""):
        """One counted send through the run; None when refused or unanswered."""
        from harness.run_context import TypedRequest
        await global_throttle.acquire(self.run_context)
        out = await self.run_context.target_transport().execute(
            TypedRequest(op.method, url, headers=op.headers, body=body or None, restore_ref=restore_ref),
            capability=self.name, session_ref=op.session_ref, allow_cancelled_cleanup=bool(restore_ref),
            case_ref=getattr(op.finding, "finding_id", "") or "", max_redirects=0)
        op.sent += 1 if out.executed else 0
        if not out.executed and op.held is None:
            op.held = guardrails.from_outcome(out)   # a guardrail refused it
        if not out.ok or out.status is None:
            return None
        op.answered += 1
        return out

    async def _nosql_param(self, op: _NosqlProbe, loc: str, param: str, baseline_count,
                           decided: list[tuple[str, str]]) -> ValidationResult | None:
        """$ne, the plain value and $eq (or $in) on one input: confirmed, or None (appended to
        `decided` when every probe answered)."""
        token = op.token
        ne = await self._nosql_send(op, loc, param, "$ne", token)
        literal = await self._nosql_send(op, loc, param, None, token)
        eq = await self._nosql_send(op, loc, param, "$eq", token)
        if ne is None or eq is None or literal is None:
            return None  # unanswered or refused: no verdict for this input
        control_op, control_value = "$eq", token
        if _shape(eq) != _shape(literal):
            # The backend may reject $eq itself; a one-element $in is the same
            # non-matching equality written with another operator.
            alt = await self._nosql_send(op, loc, param, "$in", [token])
            if alt is not None and _shape(alt) == _shape(literal):
                eq, control_op, control_value = alt, "$in", [token]
        if _shape(eq) == _shape(literal) and _shape(ne) != _shape(eq):
            return await self._nosql_equality_split(op, loc, param, ne, eq, literal, control_op,
                                                    control_value, baseline_count, decided)
        # No equality control behaves like the plain value: the operator still
        # confirms when it matched more objects than the captured value did,
        # while the plain miss matched fewer, and it repeats.
        ne_count, miss_count = match_count(ne.body), match_count(literal.body)
        if (_shape(ne) != _shape(literal) and ne.status is not None
                and 200 <= ne.status < 300 and None not in (ne_count, miss_count,
                                                           baseline_count)
                and ne_count > baseline_count > miss_count and ne_count >= 2):
            return await self._nosql_widened(op, loc, param, ne, eq, literal, baseline_count,
                                             decided)
        decided.append((loc, param))
        return None

    async def _nosql_equality_split(self, op: _NosqlProbe, loc: str, param: str, ne, eq, literal,
                                    control_op: str, control_value, baseline_count,
                                    decided: list[tuple[str, str]]) -> ValidationResult | None:
        """$ne differed from an equality that matched the plain value: confirmed when both repeat."""
        exchange, method = op.exchange, op.method
        ne2 = await self._nosql_send(op, loc, param, "$ne", op.token)
        eq2 = await self._nosql_send(op, loc, param, control_op, control_value)
        if ne2 is None or eq2 is None:
            return None
        if _shape(ne2) != _shape(ne) or _shape(eq2) != _shape(eq):
            decided.append((loc, param))  # unstable: not an operator effect
            return None
        plain = iter(random_order(READ_REPEATS))      # half the controls are the plain value
        repeats = await follows(
            lambda: _fits(self._nosql_send(op, loc, param, "$ne", op.token), _shape(ne)),
            lambda: _fits(self._nosql_send(op, loc, param, None, op.token) if next(plain) else
                          self._nosql_send(op, loc, param, control_op, control_value), _shape(eq)))
        if not repeats:
            if repeats is False:
                decided.append((loc, param))
            return None
        where = "query" if loc == QUERY else "body"
        shown = "{'$eq': t}" if control_op == "$eq" else "{'$in': [t]}"
        widened = self._widening_note(match_count(ne.body), match_count(literal.body),
                                      baseline_count)
        result = self._result(
            "confirmed",
            f"the {where} parameter {param!r} of {method} {exchange.url} evaluates "
            f"NoSQL operators: {{'$ne': t}} answered HTTP {ne.status} "
            f"({len(ne.body or '')} bytes) twice, while {shown} and the plain string "
            f"t both answered HTTP {eq.status} ({len(eq.body or '')} bytes)."
            + widened,
            confidence=0.9,
            evidence=f"Operator differential on the captured request: a non-matching "
                     f"{control_op} and the literal value agree, $ne differs, and both "
                     f"repeat {READ_REPEATS} times more in a random order." + widened)
        result.baseline_artifact_id = literal.artifact_id
        result.attack_artifact_id = ne.artifact_id
        result.control_artifact_ids = tuple(
            a for a in (eq.artifact_id, eq2.artifact_id) if a)
        result.tested_parameters = tested_inputs(op.finding, [(loc, param)])
        return result

    async def _nosql_widened(self, op: _NosqlProbe, loc: str, param: str, ne, eq, literal,
                             baseline_count, decided: list[tuple[str, str]]) -> ValidationResult | None:
        """$ne matched more objects than the captured value and the miss fewer: confirmed when it repeats."""
        exchange, method = op.exchange, op.method
        ne_count, miss_count = match_count(ne.body), match_count(literal.body)
        ne2 = await self._nosql_send(op, loc, param, "$ne", op.token)
        if ne2 is None:
            return None
        repeats = _shape(ne2) == _shape(ne) and await follows(
            lambda: _fits(self._nosql_send(op, loc, param, "$ne", op.token), _shape(ne)),
            lambda: _fits(self._nosql_send(op, loc, param, None, op.token), _shape(literal)))
        if not repeats:
            if repeats is False:
                decided.append((loc, param))
            return None
        where = "query" if loc == QUERY else "body"
        result = self._result(
            "confirmed",
            f"the {where} parameter {param!r} of {method} {exchange.url} evaluates "
            f"NoSQL operators: {{'$ne': t}} matched {ne_count} objects, twice, where "
            f"the captured value matched {baseline_count} and the plain string t "
            f"{miss_count} (the backend rejected the equality operators, HTTP "
            f"{eq.status}).",
            confidence=0.85,
            evidence="Widened match set on the captured request: an operator value "
                     "matched more objects than the captured value, a plain miss "
                     "matched fewer, and both answers repeat in a random order.")
        result.baseline_artifact_id = literal.artifact_id
        result.attack_artifact_id = ne.artifact_id
        result.control_artifact_ids = tuple(
            a for a in (eq.artifact_id, ne2.artifact_id) if a)
        result.tested_parameters = tested_inputs(op.finding, [(loc, param)])
        return result

    def _nosql_unconfirmed(self, op: _NosqlProbe, note: str, coverage, targets: list,
                           decided: list[tuple[str, str]], decided_segments: list[int],
                           tried_segments: int) -> ValidationResult:
        """No input confirmed: not_confirmed for the decided ones, else error or skipped."""
        exchange, method, finding = op.exchange, op.method, op.finding
        if op.unrestored:
            return self._result(
                "error", f"the closing captured {method} {exchange.url} was not accepted, so "
                         f"{op.unrestored!r} may still hold a probe value; check the object by hand" + note,
                guardrail=op.held)
        if op.refused and not decided:
            return self._result("inconclusive", f"no NoSQL operator was sent: {op.refused}" + note)
        if not decided and not decided_segments:
            # Nothing reached a verdict (refused by the gate, or unanswered): this is
            # not a negative for the finding.
            return self._result(
                "error" if op.sent else "skipped",
                f"no input of {method} {exchange.url} got a complete operator "
                f"differential ({op.sent} sent, {op.answered} answered)" + note,
                guardrail=op.held)
        if (len(decided) < len(targets) or len(decided_segments) < tried_segments) \
                and not coverage:
            coverage = PARTIAL_COVERAGE
        parts = []
        if decided:
            parts.append(f"operator values in {', '.join(p for _, p in decided)} of {method} "
                         f"{exchange.url} behaved like plain strings")
        if decided_segments:
            names = ", ".join(repr(unquote(urlsplit(exchange.url).path.split("/")[i]))
                              for i in decided_segments)
            parts.append(f"JavaScript boolean suffixes on the path segment(s) {names} "
                         f"did not split true from false")
        result = self._result(
            "not_confirmed", "; ".join(parts) + note + coverage_note(coverage, finding)
            + ("; inputs a guardrail refused were not tested" if op.held else "") + self._written_note(op),
            guardrail=op.held)
        result.control_outcome = coverage
        result.tested_parameters = tested_inputs(finding, decided)
        return result

    @staticmethod
    def _widening_note(ne_count, miss_count, baseline_count) -> str:
        if ne_count is None or miss_count is None:
            return ""
        base = "" if baseline_count is None else f", the captured value {baseline_count}"
        return (f" The operator matched {ne_count} objects{base}, the plain miss "
                f"{miss_count}.")

    async def _path_differential(self, exchange: HttpExchange, index: int, send_raw):
        """Boolean-suffix differential on one id-like path segment. Returns a
        confirmed result, True when every probe answered without a split (a
        negative for this segment), or False when no verdict was reached."""
        url = exchange.url
        value = unquote(urlsplit(url).path.split("/")[index])
        miss_value = (str(uuid.uuid4().int)[:max(len(value), 9)] if value.isdigit()
                      else f"harness{uuid.uuid4().hex[:12]}")
        base = await send_raw(url, "")
        miss = await send_raw(_with_segment(url, index, miss_value), "")
        if base is None or miss is None:
            return False
        answered = True
        for label, (true_v, false_v, neutral_or, neutral_and) in boolean_families(value):
            async def probe(v):
                return await send_raw(_with_segment(url, index, v), "")
            t, f = await probe(true_v), await probe(false_v)
            if t is None or f is None:
                answered = False
                continue
            if _shape(t) == _shape(f) or _shape(f) != _shape(miss):
                continue
            t_count, f_count = match_count(t.body), match_count(f.body)
            wider = (t_count > f_count if None not in (t_count, f_count)
                     else len(t.body or "") > len(f.body or ""))
            if not (t.status is not None and 200 <= t.status < 300 and wider):
                continue  # an error on the true member is a syntax split, not a filter
            n_or, n_and = await probe(neutral_or), await probe(neutral_and)
            t2, f2 = await probe(true_v), await probe(false_v)
            if None in (n_or, n_and, t2, f2):
                answered = False
                continue
            if (_shape(n_or) != _shape(base) or _shape(n_and) != _shape(base)
                    or _shape(t2) != _shape(t) or _shape(f2) != _shape(f)):
                continue
            repeats = await follows(lambda: _fits(probe(true_v), _shape(t)), lambda: _fits(probe(false_v), _shape(f)))
            if not repeats:
                answered = answered and repeats is False
                continue
            distinct = _shape(base) != _shape(miss)
            detail = (f"the path segment {value!r} of GET {url} is evaluated as JavaScript "
                      f"({label} suffixes): '{true_v}' answered HTTP {t.status} "
                      f"({len(t.body or '')} bytes"
                      + (f", {t_count} objects" if t_count is not None else "")
                      + f") twice, '{false_v}' answered like a missing id (HTTP {f.status}, "
                      f"{len(f.body or '')} bytes) twice, and the neutral suffixes "
                      f"'{neutral_or}' / '{neutral_and}' answered like the captured id "
                      f"(HTTP {base.status}, {len(base.body or '')} bytes).")
            result = self._result(
                "confirmed", detail, confidence=0.9 if distinct else 0.8,
                evidence="Boolean differential on an id-like path segment: equal-length "
                         "true/false JavaScript suffixes split into a wider and an empty "
                         "answer, both repeat in a random order, and the neutral suffixes keep the captured "
                         "id's answer" + ("" if distinct else
                                          " (the captured id answers like a missing one)")
                         + ".")
            result.baseline_artifact_id = base.artifact_id
            result.attack_artifact_id = t.artifact_id
            result.control_artifact_ids = tuple(
                a for a in (f.artifact_id, miss.artifact_id, n_or.artifact_id,
                            n_and.artifact_id, t2.artifact_id, f2.artifact_id) if a)
            return result
        return answered

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        if not self.applies(finding, exchange):
            return self._result("skipped", "finding class is not NoSQL injection")
        if not _login_boundary(exchange):
            return await self._operator_differential(finding, exchange)
        user_name, pass_name = _credential_names(exchange.request_body or "")
        case_ref = case_of(finding)
        short = write_shortfall(self.run_context, self.name, case_ref, "POST", 2,
                                "the operator login and its control")
        if short is not None:
            return self._result("skipped", short[0], guardrail=short[1])

        control = await self._attempt(
            exchange, user_name, pass_name, administrator=False, case_ref=case_ref)
        if control is None:
            # No HTML login form behind the URL (an API login): test the captured
            # request itself rather than give up on a page that is not there.
            return await self._operator_differential(
                finding, exchange, note=" (no login form page was available)")
        if not control.ok:
            return self._result("error", "negative-control login request failed to execute",
                                guardrail=guardrails.from_outcome(control))
        if _administrator_readback(control.final_url, control.body or ""):
            # The negative control itself misbehaved, so nothing was compared.
            result = self._result("not_confirmed",
                                  "negative control unexpectedly reached an administrator page")
            result.control_outcome = CONTROL_FAILED
            return result

        probe = await self._attempt(
            exchange, user_name, pass_name, administrator=True, case_ref=case_ref)
        if probe is None or not probe.ok:
            return self._result("error", "administrator operator probe failed to execute",
                                guardrail=guardrails.from_outcome(probe))
        if limited := throttled(probe.status) or throttled(control.status):
            return self._result("inconclusive", f"operator-shaped login not decided: {limited}")
        if probe.status == 200 and _administrator_readback(probe.final_url, probe.body or ""):
            return self._result(
                "confirmed",
                "MongoDB operator-shaped credentials bypassed authentication and an independent account page read back the administrator identity.",
                confidence=0.95,
                evidence="Non-matching regex control stayed unauthenticated; ^admin.*$ plus a password inequality reached an authenticated administrator page.")
        return self._result("not_confirmed", "operator-shaped login did not reach an administrator account page")
