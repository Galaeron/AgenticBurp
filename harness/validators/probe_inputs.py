"""What the checks that change one input of a read share: which JSON fields a request carries,
whether a POST is a search, how a request's own page size keeps an answer small, how often a
proof may be repeated, and how many inputs a run may still ask.

A JSON field is a string or a number inside the JSON object of the body, or of a query
parameter that holds one (`?filter={"status":"open"}`).
"""
from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from harness import destructive_urls, guardrails
from harness.models import HttpExchange
from . import query_injection_grammar as g
from .injection_targets import guessed_body
from .random_order import READ_REPEATS

READ_METHODS = ("GET", "HEAD")
# A proof on a POST search is held to the write ceiling: this many of each side at least.
LEAST_REPEATS = 4
MAX_INPUTS_A_RUN = 20
REMOVED = object()          # JsonField.put: leave the field out
_MAX_DEPTH = 3
_PAGE_SIZE = frozenset({"limit", "size", "per_page", "perpage", "page_size", "pagesize", "top", "$top",
                        "take", "rows"})
_SEARCH_WORD = re.compile(r"search|query|quer(?:y|ies)|find|lookup|filter|list|browse", re.I)
_WRITING_WORD = re.compile(
    r"(?:^|[-_/])(?:add|create|new|insert|save|store|upload|register|signup|update|edit|change|set|send|"
    r"order|checkout|pay|transfer|import)(?:[-_/.]|$)", re.I)


def json_object(text: str | None) -> dict | None:
    try:
        doc = json.loads(text or "")
    except (TypeError, ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


@dataclass(frozen=True)
class JsonField:
    """One string or number of a JSON object. `holder` is the query parameter whose value the
    object is, "" for the body."""
    holder: str
    path: tuple[str, ...]
    value: Any

    @property
    def name(self) -> str:
        return self.path[-1]

    @property
    def location(self) -> str:
        return "query" if self.holder else "body"

    @property
    def label(self) -> str:
        inner = self.name if len(self.path) == 1 else "/" + "/".join(self.path)
        return f"{self.holder}/{inner.lstrip('/')}" if self.holder else inner

    def put(self, exchange: HttpExchange, value: Any) -> tuple[str, str]:
        """(url, body) with this field set to `value`, or left out for REMOVED."""
        pairs = parse_qsl(urlsplit(exchange.url).query, keep_blank_values=True)
        text = next((v for k, v in pairs if k == self.holder), "") if self.holder else exchange.request_body
        doc = json_object(text) or {}
        inner = doc
        for step in self.path[:-1]:
            inner = inner[step]
        if value is REMOVED:
            inner.pop(self.name, None)
        else:
            inner[self.name] = copy.deepcopy(value)
        if not self.holder:
            return exchange.url, json.dumps(doc)
        return with_query(exchange.url, [(k, json.dumps(doc) if k == self.holder else v) for k, v in pairs]), \
            exchange.request_body or ""


def with_query(url: str, pairs: list[tuple[str, str]]) -> str:
    return urlunsplit(urlsplit(url)._replace(query=urlencode(pairs)))


def _fields_of(doc: dict, holder: str, path: tuple[str, ...] = ()) -> Iterator[JsonField]:
    nested = []
    for key, value in doc.items():
        here = (*path, str(key))
        if isinstance(value, dict):
            nested.append((here, value))
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip():
            yield JsonField(holder, here, value)
    for here, value in nested:
        if len(here) < _MAX_DEPTH:
            yield from _fields_of(value, holder, here)


def json_fields(exchange: HttpExchange) -> list[JsonField]:
    """Every JSON field of the request: a query parameter's first, then the body's."""
    found: list[JsonField] = []
    for name, value in parse_qsl(urlsplit(exchange.url).query, keep_blank_values=True):
        if (doc := json_object(value)) is not None:
            found += _fields_of(doc, name)
    body = json_object(exchange.request_body)
    if body is not None and not guessed_body(exchange):
        found += _fields_of(body, "")
    return found


def captured(run) -> list[HttpExchange]:
    """The requests this run holds as captured."""
    context = getattr(run, "experiment_context", None)
    items = (context.get("captured") if isinstance(context, dict) else None) or ()
    return [c if isinstance(c, HttpExchange) else HttpExchange(**c) for c in list(items)[:500]]


def same_address(a: HttpExchange, b: HttpExchange) -> bool:
    return (urlsplit(a.url)[:3] == urlsplit(b.url)[:3]
            and (a.method or "GET").upper() == (b.method or "GET").upper())


def captured_types(run, exchange: HttpExchange, field: JsonField) -> set[type]:
    """The types the application itself was seen to send in this field: what it takes by design."""
    seen = set()
    for other in captured(run):
        if not same_address(other, exchange):
            continue
        pairs = dict(parse_qsl(urlsplit(other.url).query, keep_blank_values=True))
        value: Any = json_object(pairs.get(field.holder) if field.holder else other.request_body)
        for step in field.path:
            value = value.get(step) if isinstance(value, dict) else None
        seen.add(type(value))
    return seen


# -- which requests may carry a probe ----------------------------------------------------------

def _scalars(value: Any) -> set[str]:
    if isinstance(value, dict):
        return set().union(*(_scalars(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(_scalars(v) for v in value))
    return {str(value)}


def not_a_search(exchange: HttpExchange) -> str:
    """Why this captured request is no read, "" when it is one. A POST is one only when the
    capture shows a search: a query in, records out, nothing created."""
    method = (exchange.method or "GET").upper()
    if method in READ_METHODS:
        return ""
    if method != "POST":
        return f"a {method} is a write"
    path = urlsplit(exchange.url).path
    if destructive_urls.state_change(exchange.url) or _WRITING_WORD.search(path):
        return "the address of this POST names a change, not a search"
    if exchange.response_status != 200:
        return f"the captured POST answered HTTP {exchange.response_status}, not a search's 200"
    if guessed_body(exchange) or not ((exchange.request_body or "").strip() or urlsplit(exchange.url).query):
        return "the captured POST carries no query of its own"
    if g.records(exchange.response_body) is not None:
        return ""
    answer = json_object(exchange.response_body)
    if answer is None:
        return "the captured POST did not answer records"
    if _SEARCH_WORD.search(path):
        return ""
    ident = g.id_value(answer)
    asked = _scalars(json_object(exchange.request_body) or dict(parse_qsl(exchange.request_body or ""))) | \
        _scalars(dict(parse_qsl(urlsplit(exchange.url).query)))
    return "" if ident and ident in asked else "the captured POST may have created what it answered"


def write_refusal(run, method: str, leg: str, finding_id: str, least: int) -> tuple[str, Any]:
    """(why a request of a writing method may not carry a probe, its guardrail); ("", None) when it may."""
    if method in READ_METHODS:
        return "", None
    if not run.gate.config.allow_mutating_replay:
        why = "a POST is a state-changing method to the gate; it needs validators.allow_mutating_replay"
        return why, guardrails.make("mutating_replay_off", reason=why)
    ceilings = run.gate.config.mutating_ceiling_by_check or {}
    left, used = writes_left(run, leg, finding_id)
    if leg in ceilings and (limit := guardrails.finding_limit(run.gate, finding_id, leg, least)):
        return f"one verdict needs {least} writes, and {limit.reason}", limit
    if leg not in ceilings or left < least:
        why = (f"the write ceiling leaves {left if leg in ceilings else 0} requests and one verdict needs {least} "
               f"(validators.mutating_ceiling_by_check.{leg})")
        code = "ceiling_missing" if leg not in ceilings else "ceiling_reached" if used else "ceiling_too_low"
        return why, guardrails.make(code, check=leg, required=least, reason=why)
    return "", None


def writes_left(run, leg: str, finding_id: str) -> tuple[int, int]:
    """(writes left, writes used) of a finding under the leg's ceiling."""
    try:
        left, used, _ = run.gate.mutating_headroom(finding_id or None, leg)
    except Exception:  # boundary: an unreadable gate counts as no headroom, so nothing is sent
        return 0, 0
    return left, used


def closing_repeats(method: str, left: int) -> int:
    """How often each side of the closing proof goes out: a read's full number, a POST's as many
    as the ceiling still pays for; 0 when that is too few to prove anything."""
    if method in READ_METHODS:
        return READ_REPEATS
    each = min(READ_REPEATS, left // 2)
    return each if each >= LEAST_REPEATS else 0


# -- how much is asked ---------------------------------------------------------------------------

def small_page(exchange: HttpExchange, records: int) -> HttpExchange:
    """The request with its own page size lowered to two more records than its answer holds, so a
    value that matches everything returns two others and not the whole table. Unchanged when the
    request names no page size, or its answer may be cut off by it."""
    def lower(name: Any, value: Any) -> int | None:
        if str(name).lower() not in _PAGE_SIZE or isinstance(value, bool) or not str(value).isdigit():
            return None
        return records + 2 if int(value) > records + 2 else None
    pairs = parse_qsl(urlsplit(exchange.url).query, keep_blank_values=True)
    if any(lower(k, v) for k, v in pairs):
        return exchange.model_copy(update={"url": with_query(
            exchange.url, [(k, str(lower(k, v) or v)) for k, v in pairs])})
    body = json_object(exchange.request_body)
    if body is not None and any(lower(k, v) for k, v in body.items()):
        doc = {k: (type(v)(lower(k, v)) if lower(k, v) else v) for k, v in body.items()}
        return exchange.model_copy(update={"request_body": json.dumps(doc)})
    return exchange


def may_ask(run, leg: str, key: tuple) -> bool:
    """Whether this input is among the leg's MAX_INPUTS_A_RUN of the run (and counts it)."""
    asked = run.probed_inputs.setdefault(leg, set())
    if key not in asked and len(asked) >= MAX_INPUTS_A_RUN:
        return False
    asked.add(key)
    return True


def input_key(exchange: HttpExchange, location: str, name: str) -> tuple:
    from harness.engagement import template_object_ids
    parts = urlsplit(exchange.url)
    return (exchange.method or "GET").upper(), parts.netloc, template_object_ids(parts.path or "/"), location, name
