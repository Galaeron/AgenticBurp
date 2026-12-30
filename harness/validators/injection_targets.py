"""
Shared injection-point enumeration for the parameter-mutating confirmation legs
(command injection, SSTI, path traversal).

Each of these legs needs the same two primitives the SSRF leg spells out inline:
enumerate every settable parameter (query + JSON body + form body), and produce a
copy of the exchange with ONE of them replaced by a payload. Factored here so the
legs share one tested implementation instead of drifting copies -- the sqlmap_params
mutators (`_mutate_query_param` / `_mutate_json_param` / `_mutate_form_param`) are
the low-level primitives; this wraps them with enumeration and a body/URL rebuild.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlsplit

from harness import one_time_values
from harness.models import HttpExchange
from harness.validators.request_inputs import (
    body_inputs, body_value, is_pointer, leaf_name, mutate_body, untested_inputs,
)
from harness.validators.sqlmap_params import _mutate_query_param, _query_top_level_params

QUERY = "query"
BODY = "body"


def _json_object(body: str | None):
    import json
    try:
        doc = json.loads(body or "")
    except (TypeError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def guessed_body(exchange: HttpExchange) -> bool:
    """True when the request body is the role crawler's guess, not a captured
    request's inputs: a placeholder body, or one a leg built on top of it (r11:
    a mass-assignment probe added privilege fields to `{"name": "probe", "value":
    "probe"}` and was stored as a capture variant). Every key/value of a guess
    still present means the guess is what the endpoint was sent."""
    from harness.models import request_body_is_placeholder, synthesized_bodies
    if request_body_is_placeholder(exchange):
        return True
    doc = _json_object(exchange.request_body)
    if not doc:
        return False
    for guess in synthesized_bodies():
        fields = _json_object(guess)
        if fields and all(k in doc and doc[k] == v for k, v in fields.items()):
            return True
    return False


# Words of a field name that mark a credential or an anti-forgery value, an identity,
# or a contact address: overwriting one can lock its owner out or misdirect a message.
_PROTECTED_WORDS = frozenset(
    "pass password passwd passcode passphrase pwd pin secret token key apikey credential credentials otp mfa totp "
    "csrf xsrf captcha nonce signature hash answer session auth authorization "
    "user username login logon account role roles admin permission permissions owner firstname lastname fullname "
    "surname nickname displayname realname ssn iban passport dob birthday birthdate "
    "email mail phone telephone tel mobile cell fax address street zip postcode postal".split())
_PROTECTED_PART = re.compile(r"passw|secret|token|csrf|xsrf|captcha|email|phone|username", re.I)


def _name_words(name: str) -> list[str]:
    split = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name or "").lower()
    return [w.rstrip("0123456789") or w for w in re.split(r"[^a-z0-9]+", split) if w]


def protected_fields(names) -> set[str]:
    """The fields among a write's `names` no check may overwrite: credentials, identity
    and contact fields. A personal name counts as identity: `first_name` and the like
    always, a bare `name` when the same write carries another protected field."""
    names = list(names)
    found = {n for n in names if _PROTECTED_PART.search(n or "") or _PROTECTED_WORDS & set(_name_words(n))
             or re.search(r"(?:first|last|full|middle|given|family|display|real|nick|legal)_?name", n or "", re.I)}
    return found | ({n for n in names if _name_words(n) == ["name"]} if found else set())


def param_targets(exchange: HttpExchange) -> list[tuple[str, str]]:
    """Every (location, param) worth injecting into -- query params first, then the
    body's inputs (request_inputs: form and multipart fields, JSON values at any depth,
    GraphQL variables), flat ones before nested ones. Order is stable so a leg that stops at the first
    confirmation is deterministic.

    A guessed body (`guessed_body`) names no parameter of the endpoint, so
    its keys are never targets; only the query string's are."""
    out: list[tuple[str, str]] = []
    for k in _query_top_level_params(exchange.url):
        out.append((QUERY, k))
    if exchange.request_body and not guessed_body(exchange):
        out += [(BODY, k) for k in body_inputs(exchange)]
    return out


def _named_target(named: str, loc: str | None, available: list[tuple[str, str]]) -> tuple[str, str] | None:
    """The input a finding means by `named`: its own name, else a nested one written as a path
    ("filter.name", "variables.input.id") or, when only one input ends so, by its last key."""
    reachable = [t for t in available if loc is None or t[0] == loc]
    if hit := next((t for t in reachable if t[1] == named), None):
        return hit
    path = "/" + re.sub(r"\[(\w+)\]", r".\1", named).replace(".", "/").strip("/")
    nested = [t for t in reachable if is_pointer(t[1])]
    for matches in ([t for t in nested if t[1] == path],
                    [t for t in nested if path.count("/") > 1 and t[1].endswith(path)],
                    [t for t in nested if leaf_name(t[1]) == named]):
        if len(matches) == 1:
            return matches[0]
    return None


# control_outcome markers for a not_confirmed that is NOT a controlled negative for
# the finding's own case (defined in harness/control_outcome.py). The confirmation
# gate counts only "control_held" as refuting, so either marker lands the
# finding as inconclusive, never refuted; coverage reads them as a case left open.
from harness.control_outcome import NAMED_PARAMETER_UNTESTED, PARTIAL_COVERAGE  # noqa: E402,F401

_LOCATION_ALIASES = {"query": QUERY, "url": QUERY, "body": BODY, "json": BODY, "form": BODY,
                     "body_json": BODY, "body_form": BODY}
# Named locations these legs never inject into: a same-named query/body parameter
# is a different input, so it must not stand in for the one the finding names.
_UNREACHABLE_LOCATIONS = {"header", "cookie", "path"}


def select_targets(finding, candidates: list[tuple[str, str]], limit: int,
                   *, available: list[tuple[str, str]] | None = None,
                   exchange: HttpExchange | None = None,
                   ) -> tuple[list[tuple[str, str]], str]:
    """Bound a leg's injection points without dropping the one the agent named.

    `candidates` is the leg's own ordered choice (e.g. file-shaped params first);
    `available` is every point the leg could inject into (defaults to candidates),
    so a named parameter outside the leg's shape heuristic is still tested.
    Returns (targets, coverage): coverage is "" when a negative over `targets` is a
    controlled negative for this finding's case, else a marker for control_outcome.
    With `exchange`, inputs of its body that no check can inject into count as left out.
    """
    available = list(candidates if available is None else available)
    named = (getattr(finding, "parameter_name", "") or "").strip()
    if named:
        raw_loc = (getattr(finding, "parameter_location", "") or "").strip().lower()
        loc = _LOCATION_ALIASES.get(raw_loc)
        hit = None
        if raw_loc not in _UNREACHABLE_LOCATIONS:
            hit = _named_target(named, loc, available)
        if getattr(finding, "parameter_only", False):
            # Per-parameter dispatch: test that point alone, so the verdict is
            # bound to it; a point the request lacks is not tested at all.
            return ([hit], "") if hit is not None else ([], NAMED_PARAMETER_UNTESTED)
        if hit is None:
            return list(candidates[:limit]), NAMED_PARAMETER_UNTESTED
        rest = [t for t in candidates if t != hit]
        return [hit] + rest[:max(limit - 1, 0)], ""
    left_out = len(candidates) > limit or bool(exchange is not None and untested_inputs(exchange))
    return list(candidates[:limit]), PARTIAL_COVERAGE if left_out else ""


def tested_inputs(finding, targets) -> tuple[tuple[str, str], ...]:
    """What a leg reports in ValidationResult.tested_parameters: under a
    per-parameter dispatch, the one input it was bound to once that input is its
    only target; otherwise nothing, so the case driver keeps the request-level rule."""
    if getattr(finding, "parameter_only", False) and len(targets) == 1:
        return (((finding.parameter_location or "").strip().lower(),
                 (finding.parameter_name or "").strip()),)
    return ()


# Coverage case driving: legs that can test ONE input per dispatch, by the case
# locations each can address on its own. sqlmap's `-p` naming of JSON body keys
# is unverified, so its JSON keys stay request-level; it reaches the path's object
# id through its custom injection marker (r9: those cases were never tested).
# browser_xss injects into the query string and, like dom_xss, into a client-side
# route input the page reads (client_routes.py: "route" is a parameter of the
# fragment route, "page" one of the HTML page's own query, "segment" a router-
# declared `:name` segment of the route path); dom_xss also places
# its payload in one query parameter, which a page script reads from
# location.search.
PER_PARAMETER_LOCATIONS = {
    "ssti": frozenset({"query", "body_form", "body_json"}),
    "command_injection": frozenset({"query", "body_form", "body_json"}),
    "sqlmap": frozenset({"query", "body_form", "path"}),
    "inband_injection": frozenset({"query", "body_form", "body_json", "path"}),
    "open_redirect": frozenset({"query", "body_form", "body_json"}),
    "ssrf": frozenset({"query", "body_form", "body_json"}),
    "browser_xss": frozenset({"query", "route", "page", "segment"}),
    "dom_xss": frozenset({"query", "route", "page", "segment"}),
    "path_traversal": frozenset({"query", "body_form", "body_json"}),
    "query_injection": frozenset({"query", "body_form", "body_json"}),
    "code_eval": frozenset({"query", "body_form", "body_json"}),
    "format_string": frozenset({"query", "body_form", "body_json"}),
    "padding_oracle": frozenset({"query"}),
    "weak_cipher": frozenset({"query"}),
    "argument_option": frozenset({"query", "body_form", "body_json"}),
    "page_directives": frozenset({"query", "body_form", "body_json"}),
    "remote_include": frozenset({"query"}),
    "reach_metadata": frozenset({"query", "body_form", "body_json"}),
    "reach_services": frozenset({"query", "body_form", "body_json"}),
    "reach_protocols": frozenset({"query", "body_form", "body_json"}),
    "reach_filter": frozenset({"query", "body_form", "body_json"}),
    "xml_value": frozenset({"body_form", "body_json"}),
    "stream_event": frozenset({"query", "body_form", "body_json"}),
}
# Legs whose request-level attempt also tests an input that no parameter case
# names, by the case location that input has: path traversal injects into the
# request's last path segment. Such a leg's endpoint check fans out over the
# parameter inputs it can test alone; once each was tested alone, its
# request-level attempt still runs, bound to that location only, so it never
# repeats the parameters' probes (and each input keeps its own mutating-send allowance).
# dom_xss's request-level attempt places its payload in the raw URL fragment
# (location.hash), which no parameter case names, and loads the routes of the
# views a crawl saw issuing the request.
REQUEST_LEVEL_INPUTS = {"path_traversal": "path", "dom_xss": "fragment"}
# At most this many parameter cases of one cell are dispatched one by one (the
# legs' own six-parameter cap); the rest stay inconclusive.
PER_PARAMETER_FIELD_CAP = 6
# A check that runs only on an input for which another one saw something in this run, and that other one. The coverage drive
# and the confirmation of findings start it after its source.
RUNS_AFTER = dict.fromkeys(("reach_metadata", "reach_services", "reach_protocols", "reach_filter"), "ssrf")


def case_target(confirmation: str, case_key) -> tuple[str, str] | None:
    """The (parameter_location, parameter_name) a per-parameter dispatch of
    `confirmation` names for a coverage `case_key`, or None when that leg cannot
    test the input on its own (header, path, nested JSON, a repeated name)."""
    loc = getattr(case_key, "parameter_location", "") or ""
    name = getattr(case_key, "parameter_name", "") or ""
    if (not name or getattr(case_key, "occurrence", 0)
            or loc not in PER_PARAMETER_LOCATIONS.get(confirmation, ())):
        return None
    if loc == "body_json":
        # A top-level key only: "/name" (RFC 6901 escapes undone).
        if not name.startswith("/") or "/" in name[1:]:
            return None
        name = name[1:].replace("~1", "/").replace("~0", "~")
    return loc, name


def coverage_note(coverage: str, finding, exchange: HttpExchange | None = None) -> str:
    """One evidence sentence saying why a negative does not refute this finding."""
    if coverage == NAMED_PARAMETER_UNTESTED:
        return (f" The parameter the finding names ({finding.parameter_name!r}) is not an "
                f"injectable point this leg can reach, so this is not a negative for it.")
    if coverage == PARTIAL_COVERAGE:
        left = ", ".join(untested_inputs(exchange)[:3]) if exchange is not None else ""
        return (" Not every parameter was tested" + (f" (left out: {left})" if left else "")
                + ", so this is not a negative for the endpoint.")
    return ""


def current_value(exchange: HttpExchange, loc: str, param: str) -> str:
    """The captured value of one input as text ("" when absent or not a scalar)."""
    if loc == QUERY:
        pairs = parse_qsl(urlsplit(exchange.url).query, keep_blank_values=True)
    else:
        value = body_value(exchange, param)
        return "" if value is None else str(value)
    return next((v for k, v in pairs if k == param), "")


def _captured_values(url: str, body: str) -> list[str]:
    """Every value the captured query, form or JSON body holds."""
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        doc = None
    out = [v for _, v in parse_qsl(urlsplit(url).query) + ([] if doc is not None else parse_qsl(body))]
    rows = [doc]
    while rows:
        item = rows.pop()
        if isinstance(item, (dict, list)):
            rows += item.values() if isinstance(item, dict) else item
        elif item is not None:
            out.append(str(item))
    return out


def mutate(exchange: HttpExchange, loc: str, param: str, value: str) -> tuple[str, str]:
    """(url, body) with `param` at `loc` replaced by `value`; the other of the
    pair is returned unchanged. Falls back to the original on a mutator miss so a
    caller always gets a sendable pair."""
    url, body = exchange.url, (exchange.request_body or "")
    one_time_values.sent_as_probe(str(value), _captured_values(url, body))
    if loc == QUERY:
        url = _mutate_query_param(url, param, value) or url
    else:
        body = mutate_body(exchange, param, value) or body
    return url, body


def replay_headers(exchange: HttpExchange) -> dict[str, str]:
    """The captured request headers minus the two that must be recomputed for a
    replayed send (Host is set by the client from the URL; Content-Length by the
    body)."""
    return {k: v for k, v in (exchange.request_headers or {}).items()
            if k.lower() not in ("host", "content-length")}
