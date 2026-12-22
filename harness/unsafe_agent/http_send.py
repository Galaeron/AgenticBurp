"""`http_send`: replay a captured exchange, with mutations, to the pinned host.

The model names a base exchange (a reference in the run's TrafficLog) and the
changes to make: method, path, query parameters, headers, body. The harness
builds the request: the URL always comes from the PinnedTarget, so the model
never picks the scheme, host or port. The model cannot set credentials either:
identity headers (Authorization, Cookie, API keys ...), Host, Proxy-* and the
transport's own headers are refused as mutations and dropped from the replayed
base. A session the operator registered is attached only by the harness
(`session_ref`).

The send goes through the run's TargetTransport (scope lock, engagement terms,
safety gate, pacing and back-off, request budget, cancel, address checks), with
no redirect following. The response becomes a new exchange in the TrafficLog.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness.run_context import is_transport_controlled_header
from harness.security import is_identity_credential_header
from harness.unsafe_agent.loop_control import fingerprint
from harness.unsafe_agent.precondition import PinnedTarget
from harness.unsafe_agent.traffic import TrafficLog, excerpt, stored_doc

CAPABILITY = "unsafe_agent.http_send"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
METHODS = SAFE_METHODS | frozenset({"POST", "PUT", "PATCH", "DELETE"})
MUTATION_KEYS = ("method", "path", "query", "headers", "body")
_MAX_BODY = 64 * 1024
_MAX_HEADER = 4096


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

    @property
    def mutating(self) -> bool:
        return self.method not in SAFE_METHODS


def is_active(args: dict) -> bool:
    """Whether an http_send call is an active step: any mutation, or a method
    other than GET/HEAD/OPTIONS. An unmodified replay of a read is recon."""
    if not isinstance(args, dict):
        return True
    method = str(args.get("method") or "").upper()
    if method and method not in SAFE_METHODS:
        return True
    return any(args.get(k) not in (None, "", {}, []) for k in MUTATION_KEYS if k != "method")


def build(target: PinnedTarget, traffic: TrafficLog, args: dict) -> tuple[Request, str]:
    """(request, base_ref) for an http_send call, or SendRefused."""
    if not isinstance(args, dict):
        raise SendRefused("http_send takes a mapping of arguments")
    unknown = sorted(set(args) - {"base_ref", *MUTATION_KEYS})
    if unknown:
        raise SendRefused(f"unknown http_send arguments {unknown}: the host, scheme, port and "
                          "credentials are fixed by the harness")
    base_ref = traffic.resolve(str(args.get("base_ref") or ""))
    base = traffic.get(base_ref) if base_ref else None
    if base is None:
        raise SendRefused("base_ref names no exchange of this run")
    base_url = urlsplit(str(base.get("url") or ""))
    method = str(args.get("method") or base.get("method") or "GET").upper()
    if method not in METHODS:
        raise SendRefused(f"method {method!r} is not one of {sorted(METHODS)}")
    path = args.get("path") or base_url.path or "/"
    pairs = parse_qsl(base_url.query, keep_blank_values=True)
    query = args.get("query")
    if query not in (None, ""):
        if not isinstance(query, dict):
            raise SendRefused("query is a mapping of parameter -> value (null removes one)")
        current = dict(pairs)
        for k, v in query.items():
            if v is None:
                current.pop(str(k), None)
            else:
                current[str(k)] = str(v)
        pairs = list(current.items())
    try:
        url = target.url(str(path), urlencode(pairs))
    except ValueError as e:
        raise SendRefused(f"path refused: {e}") from None
    headers = {k: v for k, v in (base.get("request_headers") or {}).items()
               if not _refused_header(k) and "redacted" not in str(v).lower()}
    changes = args.get("headers")
    if changes not in (None, ""):
        if not isinstance(changes, dict):
            raise SendRefused("headers is a mapping of name -> value (null removes one)")
        for k, v in changes.items():
            why = _refused_header(str(k))
            if why:
                raise SendRefused(f"header {k!r} {why}")
            if v is None:
                headers = {n: x for n, x in headers.items() if n.lower() != str(k).lower()}
            elif any(c in str(v) for c in "\r\n") or len(str(v)) > _MAX_HEADER:
                raise SendRefused(f"header {k!r} value is not a single bounded line")
            else:
                headers[str(k)] = str(v)
    if "body" in args:
        body: Any = args.get("body")
    else:   # a replayed read carries no body; a replayed write keeps the captured one
        body = None if method in ("GET", "HEAD") else base.get("request_body")
    if body is not None and not isinstance(body, str):
        raise SendRefused("body is a string")
    if body and len(body) > _MAX_BODY:
        raise SendRefused(f"body exceeds {_MAX_BODY} bytes")
    return Request(method=method, url=url, headers=headers, body=body or None), base_ref


async def send(transport: Any, traffic: TrafficLog, request: Request, *,
               session_ref: str | None = None, case_ref: str = "") -> dict:
    """Send `request` through the run's transport and record the exchange.
    Returns the tool result the model sees."""
    outcome = await transport.send(request.method, request.url, capability=CAPABILITY,
                                   session_ref=session_ref, headers=dict(request.headers),
                                   body=request.body, case_ref=case_ref, max_redirects=0)
    if outcome.status is None:
        return {"sent": outcome.executed, "refused": outcome.outcome,
                "detail": (outcome.error or "")[:300]}
    doc = stored_doc(method=request.method, url=request.url, request_headers=request.headers,
                     request_body=request.body, response_status=outcome.status,
                     response_headers=outcome.headers, response_body=outcome.body)
    ref = traffic.add(doc)
    return {"sent": True, "ref": ref, "status": outcome.status,
            "fingerprint": fingerprint(outcome.status, outcome.body),
            "headers": {k: v for k, v in list((outcome.headers or {}).items())[:20]},
            "body": excerpt(outcome.body)}


async def replay(transport: Any, target: PinnedTarget, request: dict, *,
                 session_ref: str | None = None) -> dict:
    """lead_proof's `send`: one stored request replayed to the pinned host.
    Returns the response in the stored exchange's keys."""
    url = str(request.get("url") or "")
    if not target.owns(url):
        raise SendRefused("a proof replay may only go to the pinned host")
    method = str(request.get("method") or "GET").upper()
    if method not in METHODS:
        raise SendRefused(f"method {method!r} is not replayed")
    headers = {k: v for k, v in (request.get("headers") or {}).items()
               if not _refused_header(k) and "redacted" not in str(v).lower()}
    outcome = await transport.send(method, url, capability=CAPABILITY + ".proof",
                                   session_ref=session_ref, headers=headers,
                                   body=request.get("body") or None, max_redirects=0)
    if outcome.status is None:
        raise SendRefused(f"proof replay not sent: {outcome.outcome}")
    return {"response_status": outcome.status, "response_body": outcome.body or ""}
