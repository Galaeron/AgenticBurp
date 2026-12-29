"""Send a form's own first step before posting the form (BN-2, transport.form_prerequisites, off).

Some forms only accept a value the server handed out just before: a challenge id, an
anti-forgery token, an answer the server returns in clear. A write leg replays the captured
body, whose value is spent, so every post fails and no check on that form reaches a verdict.

When it applies. All of these hold:

  - the setting is on, and the sender is one of WRITE_LEGS (a check that tests the token
    itself -- csrf, challenge_echo, one_time_credential, race_condition -- never is);
  - this run posted the form at least MIN_FAILURES times and every post failed;
  - the run's captures show an earlier GET on the same origin whose answer holds, under the
    same name, a token-shaped value the captured submission sent (`_bindings`);
  - the body about to be sent still carries those captured values. A leg that put its own
    payload in the field keeps it.

Then that GET is sent first, as the same session, and the captured values are replaced with
the fresh ones. Only values the server returned are used: nothing is solved, guessed or
decoded. A question whose answer the server does not return in clear stays unanswered.

A case that already posted the form the old way keeps doing so to its end, so a leg never
compares a control sent one way with an attack sent the other.
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness.models import HttpExchange
from harness.security import is_identity_credential_header

MIN_FAILURES = 2
MAX_FETCHES = 200           # per run; the run's request budget binds first
MAX_CAPTURES = 500          # the capture list is read newest last, this many at most
WRITE_LEGS = frozenset({
    "write_integrity", "sequence", "client_trust", "stored_xss", "api_security_validator",
    "business_flow", "cross_identity", "file_upload", "inband_injection", "command_injection",
    "ssti", "nosql", "query_injection", "code_eval", "argument_option", "page_directives",
    "mail_header", "format_string"})
_TOKEN_NAME = re.compile(r"csrf|xsrf|nonce|token|captcha|challenge|authenticity|ticket", re.I)
_REFUSING = range(400, 600)


@dataclass(frozen=True)
class Step:
    """One captured first step: the GET, and which submitted field (or header) takes which
    field of its answer. `stale` holds the captured values, the only ones ever replaced."""
    url: str
    fields: tuple = ()        # ((submitted field, answer field), ...)
    headers: tuple = ()       # ((request header, answer field), ...)
    stale: tuple = ()         # ((submitted field or header, captured value), ...)


@dataclass
class FormSteps:
    """A run's record of failed posts and the steps found for them. Thread-safe."""
    posts: dict = field(default_factory=dict)      # route -> [failures, successes]
    active: set = field(default_factory=set)       # routes whose first step is now sent
    raw_cases: set = field(default_factory=set)    # (route, sender, case) that posted it as captured
    fetches: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def note(self, route: tuple, status: int | None) -> None:
        with self._lock:
            seen = self.posts.setdefault(route, [0, 0])
            if status in _REFUSING and status != 429:
                seen[0] += 1
            elif status is not None and status < 400:
                seen[1] += 1

    def wants(self, route: tuple, sender: tuple) -> bool:
        """The first step is due for this send; else the case is on record as sent as captured."""
        with self._lock:
            failures, successes = self.posts.get(route, (0, 0))
            if failures >= MIN_FAILURES and not successes:
                self.active.add(route)
            if route in self.active and (route, sender) not in self.raw_cases and self.fetches < MAX_FETCHES:
                self.fetches += 1
                return True
            self.raw_cases.add((route, sender))
            return False


def _route(method: str, url: str) -> tuple:
    parts = urlsplit(url or "")
    return (method or "GET").upper(), f"{parts.scheme}://{parts.netloc}".lower(), parts.path


def _origin(url: str) -> str:
    return _route("", url)[1]


def _json(text):
    try:
        return json.loads(text) if isinstance(text, str) and text.strip() else None
    except ValueError:
        return None


def _form(body: str) -> list[tuple[str, str]]:
    return parse_qsl(body, keep_blank_values=True) if "=" in body and body.lstrip()[:1] not in "{[<" else []


class _Inputs(HTMLParser):
    """An HTML page's named input values and named meta contents (first one wins)."""

    def __init__(self):
        super().__init__()
        self.found: dict = {}

    def handle_starttag(self, tag, attrs):
        got = dict(attrs)
        value = got.get("value") if tag == "input" else got.get("content") if tag == "meta" else None
        if got.get("name") and value:
            self.found.setdefault(got["name"], value)


def answer_fields(body: str) -> dict:
    """{name: value} of a first step's answer: a JSON object's fields (one level down too) or
    an HTML page's inputs and meta tags."""
    doc = _json(body)
    out: dict = {}
    if isinstance(doc, dict):
        for level in [doc] + [v for v in doc.values() if isinstance(v, dict)]:
            for key, value in level.items():
                if isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip():
                    out.setdefault(str(key), value)
    elif doc is None and "<" in (body or ""):
        page = _Inputs()
        page.feed(body)
        out = page.found
    return out


def _submitted(body) -> dict:
    doc = _json(body)
    if isinstance(doc, dict):
        return {str(k): v for k, v in doc.items()
                if isinstance(v, (str, int, float)) and not isinstance(v, bool)}
    return dict(_form(body or ""))


def _bindings(submission, issuer) -> Step | None:
    """How `issuer`'s captured answer fed `submission`'s captured body, or None.

    A handle is a field of the same name and the same value, token-shaped by its name or by
    the path that issued it. With a handle found, a field the answer also names but shows
    something else under (the question) takes the answer field that holds exactly what was
    submitted (the value returned in clear)."""
    answer = answer_fields(issuer.response_body or "")
    if not answer:
        return None
    by_name = {k.lower(): k for k in answer}
    issues = bool(_TOKEN_NAME.search(urlsplit(issuer.url).path))
    sent = _submitted(submission.request_body)
    fields, stale = [], []
    for name, value in sent.items():
        source = by_name.get(name.lower())
        if source and str(answer[source]) == str(value) and (issues or _TOKEN_NAME.search(name)):
            fields.append((name, source))
            stale.append((name, value))
    headers = []
    for name, value in (submission.request_headers or {}).items():
        source = next((k for k, v in answer.items() if _TOKEN_NAME.search(k) and str(v) == str(value)), None)
        if source and re.search(r"csrf|xsrf", str(name), re.I):
            headers.append((name, source))
            stale.append((name, value))
    if not fields and not headers:
        return None
    taken = {n for n, _s in fields}
    for name, value in sent.items():
        shown = by_name.get(name.lower())
        if name in taken or shown is None or str(answer[shown]) == str(value) or not str(value).strip():
            continue
        clear = next((k for k, v in answer.items() if k != shown and str(v) == str(value)), None)
        if clear is not None:
            fields.append((name, clear))
            stale.append((name, value))
    return Step(issuer.url, tuple(fields), tuple(headers), tuple(stale))


def _captures(ctx) -> list:
    context = getattr(ctx, "experiment_context", None)
    out = []
    for item in list((context.get("captured") if isinstance(context, dict) else None) or ())[-MAX_CAPTURES:]:
        try:
            out.append(item if isinstance(item, HttpExchange) else HttpExchange(**item))
        except (TypeError, ValueError):
            continue
    return out


def _still_captured(step: Step, request) -> bool:
    """The outgoing request carries every captured value the step would replace."""
    sent = _submitted(request.body)
    headers = {str(k).lower(): v for k, v in (request.headers or {}).items()}
    named = {n for n, _s in step.headers}
    return all(str(headers.get(n.lower()) if n in named else sent.get(n)) == str(v) for n, v in step.stale)


def find_step(ctx, request) -> Step | None:
    """The captured first step of this request's form, or None. The GET must come before the
    submission in the capture list; the latest one that fits wins."""
    route, captures = _route(request.method, request.url), _captures(ctx)
    for at in range(len(captures) - 1, -1, -1):
        submission = captures[at]
        if _route(submission.method, submission.url) != route:
            continue
        for issuer in reversed(captures[:at]):
            if ((issuer.method or "GET").upper() != "GET" or _origin(issuer.url) != route[1]
                    or not 200 <= (issuer.response_status or 0) < 300):
                continue
            step = _bindings(submission, issuer)
            if step is not None and _still_captured(step, request):
                return step
    return None


def _filled(request, step: Step, fresh: dict):
    """`request` with the step's fields taken from `fresh`; None when one is missing there."""
    wanted = [s for _n, s in (*step.fields, *step.headers)]
    if any(s not in fresh for s in wanted):
        return None
    values = {n: fresh[s] for n, s in step.fields}
    doc = _json(request.body)
    if isinstance(doc, dict):
        if len(re.findall(r'"\s*:', json.dumps(doc))) != len(re.findall(r'"\s*:', request.body or "")):
            return None     # a key sent twice on purpose: rebuilding the body would drop one
        # A value keeps the JSON type it was captured with (an answer may be a string there).
        body = json.dumps({k: (type(v)(values[k]) if isinstance(v, str) else values[k]) if k in values else v
                           for k, v in doc.items()})
    elif values:
        body = urlencode([(k, str(values.get(k, v))) for k, v in _form(request.body or "")])
    else:
        body = request.body
    headers = dict(request.headers or {})
    for name, source in step.headers:
        headers = {k: (str(fresh[source]) if k.lower() == name.lower() else v) for k, v in headers.items()}
    return replace(request, headers=headers, body=body)


async def prepare(transport, request, *, capability: str, session_ref: str | None, case_ref: str, case: str):
    """`request`, or a copy filled from the form's freshly sent first step. `case` is the
    record's case, which one leg's controls and attacks share."""
    ctx = transport.ctx
    if ((request.method or "GET").upper() not in ("POST", "PUT", "PATCH") or capability not in WRITE_LEGS
            or request.restore_ref or not ctx.transport_settings().form_prerequisites):
        return request
    if not ctx.form_steps.wants(_route(request.method, request.url), (capability, case)):
        return request
    step = find_step(ctx, request)
    if step is None:
        return request
    drop = {n.lower() for n, _s in step.headers} | {"content-type", "content-length", "host"}
    headers = {k: v for k, v in (request.headers or {}).items()
               if k.lower() not in drop and not (session_ref is None and is_identity_credential_header(k))}
    first = replace(request, method="GET", url=step.url, headers=headers, body=None)
    got = await transport.execute(first, capability=capability, session_ref=session_ref,
                                  case_ref=case_ref, max_redirects=0)
    if not got.ok or not 200 <= (got.status or 0) < 300:
        return request
    return _filled(request, step, answer_fields(got.body)) or request


def note(ctx, request, outcome, *, capability: str) -> None:
    """Record how one write leg's post of a form ended (nothing when the setting is off)."""
    if (outcome.ok and capability in WRITE_LEGS and (request.method or "GET").upper() in ("POST", "PUT", "PATCH")
            and ctx.transport_settings().form_prerequisites):
        ctx.form_steps.note(_route(request.method, request.url), outcome.status)
