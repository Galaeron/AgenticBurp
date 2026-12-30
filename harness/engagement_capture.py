"""
Request templates and capture variants of the engagement graph's endpoints.

A capture variant is one observed request (its replayable template, the identity
key of the credentials it was sent with, and the redacted response). This module
builds them, re-keys them across a re-login, picks the ones an identity can
replay, substitutes another identity's capture, and slims their bodies for a job
result. harness.engagement re-exports every name.
"""
from __future__ import annotations
import re
import hashlib
import json
from urllib.parse import urlsplit

from harness import message_inputs
from harness.path_keys import is_object_id_segment

def path_id_values(url_or_path: str) -> list[str]:
    """The concrete value at each `{id}` slot that normalize_path() produces for
    this URL, in path order. /accounts/17/orders/42 -> ["17", "42"]. Matches the
    same segments normalize_path collapses (the shared object-id rule), so the
    n-th value belongs to the n-th `{id}` of the normalized path."""
    s = url_or_path or ""
    if "://" in s:
        s = urlsplit(s).path or "/"
    else:
        s = s.split("?", 1)[0].split("#", 1)[0]
    return [seg for i, seg in enumerate(s.split("/")) if i > 0 and is_object_id_segment(seg)]


# The request template's object_id: the LAST path segment of digits or of 8+ hex
# or dash characters. The coverage case CaseKey("path", "object_id") names it, so a
# leg that injects into that case's input finds the segment with this same rule.
_LEAF_OBJECT_ID_SEGMENT = re.compile(r"\d+|[0-9a-fA-F-]{8,}")


def leaf_object_id_index(path: str) -> int | None:
    """Index, in `path.split("/")`, of the segment template_from_exchange records as
    the request's object_id (the leaf object id); None when the path has none."""
    found = None
    for i, seg in enumerate((path or "").split("/")):
        if seg and _LEAF_OBJECT_ID_SEGMENT.fullmatch(seg):
            found = i
    return found


# `template["body_source"]` of a write body built from the object's observed
# read (settable fields only), not a captured request's body.
READ_BUILT_BODY = "read"


def template_body_is_read_built(template: dict | None) -> bool:
    return (template or {}).get("body_source") == READ_BUILT_BODY


def _body_quality(template: dict | None) -> int:
    """0: no body; 1: the crawler's guess; 2: built from a read; 3: captured."""
    from harness.models import body_is_placeholder
    body = str((template or {}).get("body") or "")
    if not body.strip():
        return 0
    if template_body_is_read_built(template):
        return 2
    return 1 if body_is_placeholder(body) else 3


def template_from_exchange(ex) -> dict:
    """A compact, replayable request TEMPLATE captured from a real exchange:
    method, query string, request body, content-type, and the observed leaf object
    id -- the detail the graph otherwise fabricates away (empty body, {id}->1, query
    stripped). Accepts an HttpExchange or a dict."""
    if isinstance(ex, dict):
        get = lambda k, d=None: ex.get(k, d)
    else:
        get = lambda k, d=None: getattr(ex, k, d)
    url = get("url", "") or ""
    method = (get("method", "GET") or "GET").upper()
    headers = dict(get("request_headers", {}) or {})
    body = get("request_body", "") or ""
    parts = urlsplit(url)
    ctype = next((v for k, v in headers.items() if (k or "").lower() == "content-type"), "")
    leaf = leaf_object_id_index(parts.path or "")
    obj_id = (parts.path or "").split("/")[leaf] if leaf is not None else None
    # object_id is the LEAF id only. path_ids keeps every id in path order, so a
    # nested route (/accounts/17/orders/42) can be replayed with each parameter
    # intact rather than the leaf id copied into every slot.
    kept = message_inputs.protocol_headers(headers)
    return {"method": method, "query": parts.query or "", "body": body,
            "content_type": ctype or "", "object_id": obj_id,
            "path_ids": path_id_values(url), **({"protocol_headers": kept} if kept else {})}


# Request headers that never say who is calling. Every other header may carry an
# identity: capture_identity_key hashes them, and the missing-auth probe's anonymous
# replay drops them.
PUBLIC_REQUEST_HEADERS = frozenset({
    "host", "content-type", "content-length", "accept", "accept-encoding",
    "accept-language", "user-agent", "connection", "referer", "origin",
    "cache-control", "pragma", "upgrade-insecure-requests"})


def is_public_request_header(name) -> bool:
    """True for a request header that carries no identity (Sec-* included)."""
    lowered = (name or "").lower()
    return lowered in PUBLIC_REQUEST_HEADERS or lowered.startswith('sec-') or message_inputs.is_protocol_header(lowered)


def capture_identity_key(headers) -> str:
    """Match observed credentials without storing another copy in the graph."""
    credentials = {k.lower(): v for k, v in (headers or {}).items()
                   if not is_public_request_header(k)}
    return hashlib.sha256(json.dumps(credentials, sort_keys=True).encode()).hexdigest()


def capture_variant(exchange) -> dict:
    from harness import security
    data = exchange if isinstance(exchange, dict) else exchange.model_dump()
    variant = {"template": template_from_exchange(data), "url": data.get("url", ""),
               "identity_key": capture_identity_key(data.get("request_headers")),
               "response_status": data.get("response_status"),
               "response_headers": security.redact_headers(data.get("response_headers") or {}),
               "response_body": security.redact_secrets_in_body(data.get("response_body") or "")}
    variant["capture_id"] = hashlib.sha256(json.dumps(variant, sort_keys=True).encode()).hexdigest()
    return variant


def _variant_digest(fields: dict) -> str:
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


def stable_capture_id(variant: dict) -> str:
    """A capture's id without its credentials: capture_id's digest over the same
    fields minus `identity_key`. identity_key (and so capture_id) hashes the
    credential VALUES, which a re-login changes; this does not (r9: a resumed run
    whose roles logged in again re-ran every finished authenticated worklist node)."""
    return _variant_digest({k: v for k, v in (variant or {}).items()
                            if k not in ("capture_id", "identity_key")})


def rekey_variant(variant: dict, identity_key: str) -> dict:
    """The same capture under another identity key (the same principal after a
    re-login), with capture_id recomputed the way capture_variant() computes it."""
    moved = {k: v for k, v in variant.items() if k != "capture_id"}
    moved["identity_key"] = identity_key
    moved["capture_id"] = _variant_digest(moved)
    return moved


# Marks a variant built from an access-matrix probe rather than a full capture.
ACCESS_MATRIX_SOURCE = "access_matrix"


def identity_probe_variant(probe: dict) -> dict:
    """A capture variant for one role-crawl probe (E5b), built with
    capture_variant()'s semantics: the replayable request template, the identity
    key computed from the probe's own credential headers, the response status and
    redacted headers. The response body is NOT kept ("" plus its sha256 and
    length); the deduped full capture already holds it, and bodies are most of a
    snapshot. `source` and the digest fields make its capture_id differ from a full
    capture's, so dedup by capture_id still tells the two apart."""
    variant = capture_variant(dict(probe, response_body=""))
    variant.update(response_body_sha256=probe.get("response_body_sha256") or "",
                   response_body_len=int(probe.get("response_body_len") or 0),
                   source=ACCESS_MATRIX_SOURCE)
    variant.pop("capture_id", None)
    variant["capture_id"] = hashlib.sha256(json.dumps(variant, sort_keys=True).encode()).hexdigest()
    return variant


def identity_variants(ep, identity_key: str) -> list:
    """The variants a check can replay AS this identity: its full captures, plus
    its access-matrix probe unless a full capture already holds the same request
    (the full one also carries the response). Empty when the identity was never
    observed on this endpoint. Only observed requests count; nothing is built.
    (Credential substitution, `substituted_variant`, is separate: the
    coverage drive asks for it only when this is empty.)"""
    mine = [v for v in (getattr(ep, "capture_variants", None) or [])
            if v.get("identity_key") == identity_key]
    shapes = lambda v: json.dumps(v.get("template"), sort_keys=True)   # noqa: E731
    full = [v for v in mine if v.get("source") != ACCESS_MATRIX_SOURCE]
    held = {shapes(v) for v in full}
    return full + [v for v in mine if v.get("source") == ACCESS_MATRIX_SOURCE
                   and shapes(v) not in held]


def replayable_variants(ep, identity_key: str) -> list:
    """`identity_variants`, with captures that differ only by throwaway values and
    drew the same response replayed once (replay_dedupe.distinct_replays). Object
    ids, identities and differing responses are never merged."""
    from harness.replay_dedupe import distinct_replays
    return distinct_replays(identity_variants(ep, identity_key),
                            endpoint_variants=getattr(ep, "capture_variants", None) or [])



# Credential substitution (an owner decision). A query or body
# field whose name says it carries a credential; a capture holding one is not
# replayed under another identity (it would send the source identity's secret).
_CREDENTIAL_FIELD = re.compile(
    r"(?i)(?:csrf|xsrf|token|session|sessid|jwt|bearer|password|passwd|secret|"
    r"api[_-]?key|access[_-]?key|authorization|(?<![a-z0-9])auth(?![a-z])|(?<![a-z0-9])sid(?![a-z]))"
    r"[\w.-]*[\"']?\s*[:=]")
_SECRET_MIN_LEN = 6


def _source_secrets(headers) -> list:
    """The credential values the source identity sends: each non-public header
    value, each cookie value and a bearer/basic token without its scheme."""
    found = []
    for name, value in (headers or {}).items():
        if is_public_request_header(name) or not value:
            continue
        value = str(value)
        found.append(value)
        if (name or "").lower() == "cookie":
            found += [part.split("=", 1)[1] for part in value.split(";") if "=" in part]
        elif " " in value:
            found.append(value.split(" ", 1)[1])
    return [v.strip() for v in found if len(v.strip()) >= _SECRET_MIN_LEN]


def substituted_variant(variant: dict, identity_key: str, source: str,
                        source_headers=None) -> dict | None:
    """Another identity's capture, to replay AS the identity `identity_key` names.

    Captures hold no request headers, and the replay attaches only the replaying
    identity's own credentials (worklist_investigator._seed_exchange), so the
    source identity's Authorization, cookies and session headers never travel. Its
    response is dropped too: it was the source identity's, and a verdict must not
    read it as this identity's. `substituted_from` names the source so every
    verdict built on it says so. None when the captured URL, query or body
    carries a credential (a field named like one, or one of the source's own
    credential values): replaying it would send the source's secret."""
    template = dict(variant.get("template") or {})
    text = " ".join(str(template.get(k) or "") for k in ("query", "body")) + " " + str(
        variant.get("url") or "")
    if _CREDENTIAL_FIELD.search(text) or any(
            secret in text for secret in _source_secrets(source_headers)):
        return None
    moved = {k: v for k, v in variant.items()
             if k not in ("capture_id", "response_body_sha256", "response_body_len")}
    moved.update(template=template, identity_key=identity_key, response_status=None,
                 response_headers={}, response_body="", substituted_from=source,
                 substituted_capture_id=variant.get("capture_id") or "")
    moved["capture_id"] = _variant_digest(moved)
    return moved


_RESULT_BODY_HEAD = 200


def compact_variant_bodies(entry: dict) -> dict:
    """A COPY of a worklist entry whose capture_variants carry a digest of each
    response body (sha256, length, a short head) instead of the body itself. The
    job result is read, not replayed: the full bodies stay in the engagement
    state and its snapshot, which `entry` (a live to_dict()) is never mutated by."""
    variants = []
    for variant in entry.get("capture_variants") or []:
        if not isinstance(variant, dict) or "response_body" not in variant:
            variants.append(variant)
            continue
        body = variant.get("response_body") or ""
        slim = {k: v for k, v in variant.items() if k != "response_body"}
        if variant.get("source") != ACCESS_MATRIX_SOURCE:
            # (a probe variant already holds the digest of a body it never kept)
            slim["response_body_sha256"] = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
            slim["response_body_len"] = len(body)
        slim["response_body_head"] = body[:_RESULT_BODY_HEAD]
        variants.append(slim)
    return dict(entry, capture_variants=variants) if "capture_variants" in entry else dict(entry)
