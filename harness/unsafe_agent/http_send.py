"""`http_send`: a request to the pinned host, new or built on a stored exchange.

The model names a base exchange (a reference in the run's TrafficLog) and the
changes to make: method, path, query parameters, headers, body; or it names no
base and gives a path, for a request of its own. The harness
builds the request: the URL always comes from the PinnedTarget, so the model
never picks the scheme, host or port. The model cannot set credentials either:
identity headers (Authorization, Cookie, API keys ...), Host, Proxy-* and the
transport's own headers are refused as mutations and dropped from the replayed
base. A session the operator registered is attached only by the harness
(`session_ref`): the run's default one, or the one of the `identity` the call
names (identities.py).

The send goes through the run's TargetTransport (scope lock, engagement terms,
safety gate, pacing and back-off, request budget, cancel, address checks), with
no redirect following. The response becomes a new exchange in the TrafficLog.
"""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness import request_meaning
from harness.run_context import is_transport_controlled_header
from harness.security import is_identity_credential_header
from harness.crawler import _DESTRUCTIVE_NAVIGATION
from harness.unsafe_agent.loop_control import fingerprint
from harness.unsafe_agent.precondition import PinnedTarget
from harness.unsafe_agent.traffic import TrafficLog, excerpt, stored_doc

CAPABILITY = "unsafe_agent.http_send"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
METHODS = SAFE_METHODS | frozenset({"POST", "PUT", "PATCH", "DELETE"})
MUTATION_KEYS = ("method", "path", "query", "headers", "body")
_ARGUMENTS = frozenset({"base_ref", "identity", *MUTATION_KEYS})
_PLAIN_PATH = re.compile(r"(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?\Z")
_MAX_BODY = 64 * 1024
_MAX_HEADER = 4096
RESULT_CHARS = 2_000     # of the answer's body in the result; read_exchange pages the rest


class SendRefused(ValueError):
    """The requested send cannot be built; nothing was sent."""


def _refused_header(name: str) -> str:
    low = (name or "").strip().lower()
    if not low or any(c in low for c in ":\r\n "):
        return "is not a valid header name"
    if low == "host" or low.startswith("proxy-"):
        return "is fixed by the harness"
    if is_identity_credential_header(low):
        return "is a credential: only the harness attaches an identity"
    if is_transport_controlled_header(low):
        return "is controlled by the transport"
    return ""


@dataclass(frozen=True)
class Request:
    """A built request: method, pinned URL, headers, body."""
    method: str
    url: str
    headers: dict
    body: str | None
    identity: str = ""

    @property
    def mutating(self) -> bool:
        return request_meaning.writes(request_meaning.asked_methods(
            self.method, self.url, self.headers, self.body))


def is_active(args: dict) -> bool:
    """Whether an http_send call is an active step: any mutation, or a method
    other than GET/HEAD/OPTIONS. An unmodified replay of a read is recon, and so
    is a read of a plain path without a base exchange: no query, headers or body,
    and not a path that looks state-changing (logout, delete)."""
    if not isinstance(args, dict):
        return True
    method = str(args.get("method") or "").upper()
    if method and method not in SAFE_METHODS:
        return True
    if not args.get("base_ref"):
        path = str(args.get("path") or "")
        return (any(args.get(k) not in (None, "", {}, []) for k in ("query", "headers", "body"))
                or not _PLAIN_PATH.match(path) or bool(_DESTRUCTIVE_NAVIGATION.search(path)))
    return any(args.get(k) not in (None, "", {}, []) for k in MUTATION_KEYS if k != "method")


def _base_of(traffic: TrafficLog, args: dict) -> tuple[dict, str]:
    """(the base exchange, its reference), or an empty base for a request that
    names none and gives a path."""
    if not args.get("base_ref"):
        if isinstance(args.get("path"), str) and args["path"]:
            return {}, ""
        raise SendRefused("give a base_ref (an exchange of this run) or a path")
    ref = traffic.resolve(str(args["base_ref"]))
    base = traffic.get(ref) if ref else None
    if base is None:
        raise SendRefused("base_ref names no exchange of this run")
    return base, ref


def _query(base_query: str, changes: Any) -> str:
    pairs = parse_qsl(base_query, keep_blank_values=True)
    if changes in (None, ""):
        return urlencode(pairs)
    if not isinstance(changes, dict):
        raise SendRefused("query is a mapping of parameter -> value (null removes one)")
    current = dict(pairs)
    for k, v in changes.items():
        if v is None:
            current.pop(str(k), None)
        else:
            current[str(k)] = str(v)
    return urlencode(list(current.items()))


def _headers(base: dict, changes: Any) -> dict:
    headers = {k: v for k, v in (base.get("request_headers") or {}).items()
               if not _refused_header(k) and "redacted" not in str(v).lower()}
    if changes in (None, ""):
        return headers
    if not isinstance(changes, dict):
        raise SendRefused("headers is a mapping of name -> value (null removes one)")
    for k, v in changes.items():
        why = _refused_header(str(k))
        if why:
            raise SendRefused(f"header {k!r} {why}")
        if v is not None and (any(c in str(v) for c in "\r\n") or len(str(v)) > _MAX_HEADER):
            raise SendRefused(f"header {k!r} value is not a single bounded line")
        headers = {n: x for n, x in headers.items() if n.lower() != str(k).lower()}
        if v is not None:
            headers[str(k)] = str(v)
    return headers


def build(target: PinnedTarget, traffic: TrafficLog, args: dict) -> tuple[Request, str]:
    """(request, base_ref) for an http_send call, or SendRefused."""
    if not isinstance(args, dict):
        raise SendRefused("http_send takes a mapping of arguments")
    unknown = sorted(set(args) - _ARGUMENTS)
    if unknown:
        raise SendRefused(f"unknown http_send arguments {unknown}: the host, scheme, port and "
                          "credentials are fixed by the harness")
    base, base_ref = _base_of(traffic, args)
    base_url = urlsplit(str(base.get("url") or ""))
    method = str(args.get("method") or base.get("method") or "GET").upper()
    if method not in METHODS:
        raise SendRefused(f"method {method!r} is not one of {sorted(METHODS)}")
    query = _query(base_url.query, args.get("query"))
    try:
        url = target.url(str(args.get("path") or base_url.path or "/"), query)
    except ValueError as e:
        raise SendRefused(f"path refused: {e}") from None
    headers = _headers(base, args.get("headers"))
    if "body" in args:
        body: Any = args.get("body")
    else:   # a replayed read carries no body; a replayed write keeps the captured one
        body = None if method in ("GET", "HEAD") else base.get("request_body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    if body is not None and not isinstance(body, str):
        raise SendRefused("body is a string, or JSON")
    if body and len(body) > _MAX_BODY:
        raise SendRefused(f"body exceeds {_MAX_BODY} bytes")
    if body and not base_ref and not any(k.lower() == "content-type" for k in headers):
        headers["Content-Type"] = ("application/json" if body.lstrip().startswith(("{", "["))
                                   else "application/x-www-form-urlencoded")
    return Request(method=method, url=url, headers=headers, body=body or None,
                   identity=str(args.get("identity") or base.get("identity") or "")), base_ref


async def send(transport: Any, traffic: TrafficLog, request: Request, *,
               session_ref: str | None = None, case_ref: str = "",
               observe: Callable[[str, dict | None, str], None] | None = None) -> dict:
    """Send `request` through the run's transport and record the exchange.
    Returns the tool result the model sees. `observe(ref, headers, body)` gets the
    answer as it came (identities.Identities.observe)."""
    started = time.monotonic()
    outcome = await transport.send(request.method, request.url, capability=CAPABILITY,
                                   session_ref=session_ref, headers=dict(request.headers),
                                   body=request.body, case_ref=case_ref, max_redirects=0)
    if outcome.status is None and str(outcome.error or "").startswith("refused: "):
        return {"refused": outcome.error}       # the run's admission step
    if outcome.status is None:
        return {"sent": outcome.executed, "refused": outcome.outcome,
                "detail": (outcome.error or "")[:300]}
    doc = stored_doc(method=request.method, url=request.url, request_headers=request.headers,
                     request_body=request.body, response_status=outcome.status,
                     response_headers=outcome.headers, response_body=outcome.body,
                     identity=request.identity)
    ref = traffic.add(doc)
    if observe is not None:
        observe(ref, outcome.headers, outcome.body or "")
    body = outcome.body or ""
    return {"sent": True, "ref": ref, "status": outcome.status,
            "fingerprint": fingerprint(outcome.status, body), "length": len(body),
            "ms": round((time.monotonic() - started) * 1000),
            "headers": dict(list(doc["response_headers"].items())[:20]),
            "body": excerpt(body, RESULT_CHARS)}


async def replay(transport: Any, target: PinnedTarget, request: dict, *,
                 session_ref: str | None = None) -> dict:
    """lead_proof's `send`: one stored request replayed to the pinned host.
    Returns the response in the stored exchange's keys."""
    built = replay_request(target, request)
    outcome = await transport.send(built.method, built.url, capability=CAPABILITY + ".proof",
                                   session_ref=session_ref, headers=built.headers,
                                   body=built.body, max_redirects=0)
    if outcome.status is None:
        raise SendRefused(f"proof replay not sent: {outcome.error or outcome.outcome}")
    return {"response_status": outcome.status, "response_body": outcome.body or ""}


def replay_request(target: PinnedTarget, request: dict) -> Request:
    """The request a replay of `request` sends: the pinned host, no captured credentials."""
    url = str(request.get("url") or "")
    if not target.owns(url):
        raise SendRefused("a proof replay may only go to the pinned host")
    method = str(request.get("method") or "GET").upper()
    if method not in METHODS:
        raise SendRefused(f"method {method!r} is not replayed")
    headers = {k: v for k, v in (request.get("headers") or {}).items()
               if not _refused_header(k) and "redacted" not in str(v).lower()}
    return Request(method=method, url=url, headers=headers, body=request.get("body") or None)
