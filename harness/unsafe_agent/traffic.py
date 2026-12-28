"""The run's captured exchanges, and the read-only tools over them.

Every exchange the agent may cite is held here, as the JSON bytes of a stored
exchange (the shape `lead_proof` reads back: method, url, request_headers,
request_body, response_status, response_headers, response_body). Its reference
is the sha256 of those bytes, so a lead's `baseline_ref` / `proof_ref` name an
exchange the proof call can re-hash. Only the harness adds exchanges: the
operator's capture at start, and the responses of the agent's own sends.

`search` and `diff` read this log and send nothing.
"""
from __future__ import annotations

import difflib
import hashlib
import json
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from harness import security, unlabelled_secrets
from harness.unsafe_agent.patterns import first_matches

_EXCERPT = 600
_SEARCH_LIMIT = 20
_DIFF_LINES = 5_000
_FIELDS = ("url", "request_headers", "request_body", "response_headers", "response_body")


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, dict):
        return "\n".join(f"{k}: {v}" for k, v in value.items())
    return str(value)


def stored_doc(*, method: str, url: str, request_headers: dict | None = None,
               request_body: str | None = None, response_status: int | None = None,
               response_headers: dict | None = None, response_body: str | None = None,
               source: str = "sent", identity: str = "") -> dict:
    """One exchange in the stored shape, with secrets redacted from headers.
    `identity` names who sent it when it was not the run's default."""
    return {**({"identity": identity} if identity else {}),
            "method": (method or "GET").upper(), "url": url,
            "request_headers": security.redact_headers(dict(request_headers or {})),
            "request_body": request_body or "",
            "response_status": response_status,
            "response_headers": security.redact_headers(dict(response_headers or {})),
            "response_body": response_body or "", "source": source}


@dataclass
class TrafficLog:
    """The run's exchanges by reference (sha256 of the stored bytes)."""
    _blobs: dict[str, bytes] = field(default_factory=dict)
    _order: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        unlabelled_secrets.keep_references(self)    # the agent names exchanges by them

    def issued(self, value: str) -> bool:
        """Whether `value` is a reference of this log (a masked prompt keeps it readable)."""
        return value in self._blobs

    def add(self, doc: dict) -> str:
        data = json.dumps(doc, sort_keys=True).encode("utf-8")
        ref = hashlib.sha256(data).hexdigest()
        if ref not in self._blobs:
            self._blobs[ref] = data
            self._order.append(ref)
        return ref

    def fetch_blob(self, ref: str) -> bytes | None:
        """The stored bytes of `ref` (lead_proof's fetch_blob), or None."""
        return self._blobs.get((ref or "").lower())

    def get(self, ref: str) -> dict | None:
        data = self.fetch_blob(ref)
        return json.loads(data) if data is not None else None

    def resolve(self, ref: str) -> str:
        """The full reference for `ref` or a unique prefix of at least 8 hex digits."""
        ref = (ref or "").strip().lower()
        if ref in self._blobs:
            return ref
        if len(ref) >= 8:
            hits = [r for r in self._order if r.startswith(ref)]
            if len(hits) == 1:
                return hits[0]
        return ""

    def refs(self) -> list[str]:
        return list(self._order)

    def __len__(self) -> int:
        return len(self._order)

    # -- read-only tools -----------------------------------------------------

    def summary(self, ref: str) -> dict:
        doc = self.get(ref) or {}
        return {"ref": ref, "method": doc.get("method"), "url": doc.get("url"),
                "status": doc.get("response_status"), "source": doc.get("source"),
                **({"identity": doc["identity"]} if doc.get("identity") else {}),
                "bytes": len(str(doc.get("response_body") or ""))}

    def search(self, pattern: str, *, field_name: str = "", limit: int = _SEARCH_LIMIT) -> dict:
        """Exchanges whose `field_name` (or any field) matches `pattern`, a
        case-insensitive regular expression or, when it does not compile, text.
        PatternRefused when the pattern does not finish (patterns.py)."""
        if field_name and field_name not in _FIELDS:
            return {"error": f"unknown field {field_name!r}; one of {list(_FIELDS)}"}
        refs = list(self._order)
        rows = [(ref, name, _text((self.get(ref) or {}).get(name))) for ref in refs
                for name in ([field_name] if field_name else _FIELDS)]
        hits: dict[str, dict] = {}
        for (ref, name, text), m in zip(rows, first_matches(pattern or "", [r[2] for r in rows])):
            if m is None or ref in hits:
                continue
            if len(hits) >= max(1, min(limit, _SEARCH_LIMIT)):
                break
            hits[ref] = {**self.summary(ref), "field": name,
                         "match": excerpt(text[max(0, m[0] - 80):m[1] + 80])}
        return {"hits": list(hits.values()), "searched": len(refs)}

    def parameters(self) -> dict:
        """Every query, form and top-level JSON parameter name seen, by method and path."""
        seen: dict[str, set[str]] = {}
        for ref in self._order:
            doc = self.get(ref) or {}
            parts = urlsplit(str(doc.get("url") or ""))
            key = f"{doc.get('method')} {parts.path or '/'}"
            names = {k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}
            body = str(doc.get("request_body") or "")
            if body.lstrip().startswith("{"):
                names |= _json_names(body)
            elif "=" in body and not body.lstrip().startswith("["):
                names |= {k for k, _ in parse_qsl(body, keep_blank_values=True)}
            seen.setdefault(key, set()).update(names)
        return {k: sorted(v) for k, v in sorted(seen.items())}

    def diff(self, ref_a: str, ref_b: str) -> dict:
        """What differs between two exchanges: status, header names, and a
        bounded unified diff of the response bodies."""
        a, b = self.get(ref_a), self.get(ref_b)
        if a is None or b is None:
            return {"error": "unknown exchange reference"}
        lines = list(difflib.unified_diff(
            str(a.get("response_body") or "").splitlines()[:_DIFF_LINES],
            str(b.get("response_body") or "").splitlines()[:_DIFF_LINES], lineterm="", n=1))
        ha, hb = set(a.get("response_headers") or {}), set(b.get("response_headers") or {})
        return {"status": [a.get("response_status"), b.get("response_status")],
                "headers_only_in_a": sorted(ha - hb), "headers_only_in_b": sorted(hb - ha),
                "body_lengths": [len(str(a.get("response_body") or "")),
                                 len(str(b.get("response_body") or ""))],
                "body_diff": "\n".join(lines)[:_EXCERPT * 3]}


def _json_names(body: str) -> set[str]:
    """The top-level names of a JSON object body (none when it does not parse)."""
    try:
        return set(json.loads(body))
    except ValueError:
        return set()


def excerpt(text: object, limit: int = _EXCERPT) -> str:
    value = _text(text)
    return value if len(value) <= limit else value[:limit] + f"... [{len(value) - limit} more]"
