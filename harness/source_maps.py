"""
Exposed JavaScript source maps: find them, read the original sources they carry.

A production bundle often ships with its source map (`//# sourceMappingURL=main.js.map`,
an inline `data:` URI, or an unreferenced `main.js.map` beside the script). A map with
`sourcesContent` is the application's own client source: comments, unshipped routes,
readable request calls, sometimes credentials. crawler.py fetches at most
MAX_MAPS of them, mines the recovered sources like any other script, and records what
was exposed; exposure_findings turns that record into engagement findings.

This module is pure: parsing and judging only, no network. Values matched as secrets
are redacted by confidential_info_detector before they are stored.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urljoin, urlsplit

from harness.evidence import confirm_finding

# Per crawl: maps fetched, and unreferenced `<script>.map` names tried.
MAX_MAPS = 6
MAX_GUESSES = 3
_MAX_MAP_CHARS = 25_000_000
_MAX_SOURCES = 2000
_MAX_SOURCE_CHARS = 1_000_000
_MAX_TOTAL_CHARS = 12_000_000

_REFERENCE = re.compile(r"(?://|/\*)[#@]\s*sourceMappingURL\s*=\s*([^\s'\"*]+)")
_XSSI = re.compile(r"^\)\]\}'?[^\n]*\n")
# Third-party and bundler-runtime sources: not the application's own code.
_VENDOR = re.compile(r"(?:^|/)(?:node_modules|bower_components)/|^webpack/|\(webpack\)|/webpack/"
                     r"(?:runtime|bootstrap)|^(?:external |ignored|\0)|/~/")
_SECRET_CATEGORIES = ("secret", "private_key")


@dataclass
class SourceMap:
    sources: list[str] = field(default_factory=list)               # every name listed
    contents: list[tuple[str, str]] = field(default_factory=list)  # (own source, text)


def reference(script: str) -> str | None:
    """The last sourceMappingURL a script names (the one browsers use), or None."""
    found = None
    for m in _REFERENCE.finditer(script or ""):
        found = m.group(1)
    return found


def is_inline(ref: str) -> bool:
    return ref[:5].lower() == "data:"


def decode_inline(ref: str) -> str:
    """The map text of a `data:` reference; "" when it is not decodable."""
    head, sep, data = ref.partition(",")
    if not sep or len(data) > _MAX_MAP_CHARS:
        return ""
    if ";base64" not in head.lower():
        return unquote(data)
    try:
        return base64.b64decode(unquote(data), validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


def map_url(script_url: str, ref: str | None) -> str | None:
    """The same-origin URL of a script's map: the referenced one, or the conventional
    `<script>.map` when the script names none. None for another origin."""
    parts = urlsplit(script_url)
    if ref is None:
        if not parts.path.endswith((".js", ".mjs", ".cjs")):
            return None
        return f"{parts.scheme}://{parts.netloc}{parts.path}.map"
    try:
        url = urljoin(script_url, ref)
        target = urlsplit(url)
    except ValueError:
        return None
    if (target.scheme, target.netloc) != (parts.scheme, parts.netloc):
        return None
    return url


def parse(text: str) -> SourceMap | None:
    """A source map (v3, flat or with `sections`), or None when `text` is not one --
    an SPA that answers every path with its index page is the common case."""
    if not text or len(text) > _MAX_MAP_CHARS:
        return None
    text = _XSSI.sub("", text.lstrip("\ufeff \r\n\t"), count=1)
    if not text.startswith("{"):
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    sections = data.get("sections")
    maps = ([s.get("map") for s in sections if isinstance(s, dict)]
            if isinstance(sections, list) else [data])
    out, total, valid = SourceMap(), 0, False
    for one in maps:
        if not (isinstance(one, dict) and isinstance(one.get("sources"), list)
                and "mappings" in one):
            continue
        valid = True
        texts = one.get("sourcesContent")
        texts = texts if isinstance(texts, list) else []
        for i, name in enumerate(one["sources"]):
            if len(out.sources) >= _MAX_SOURCES:
                break
            name = str(name or "")
            out.sources.append(name)
            content = texts[i] if i < len(texts) else None
            bare = re.sub(r"^webpack://[^/]*/", "", name)
            if not isinstance(content, str) or not content.strip() or _VENDOR.search(bare):
                continue
            content = content[:_MAX_SOURCE_CHARS]
            if total + len(content) > _MAX_TOTAL_CHARS:
                continue
            total += len(content)
            out.contents.append((name, content))
    return out if valid else None


def exposure_record(map_path: str, script_path: str, smap: SourceMap, *,
                    inline: bool = False) -> dict:
    """What one map exposed, safe to persist: names, counts and redacted matches."""
    from harness.confidential_info_detector import scan_text
    secrets: list[dict] = []
    seen: set = set()
    for name, content in smap.contents:
        for match in scan_text(content, name):
            # A field-name match ("password: '...'") in source code is a form label or a
            # test value far more often than a credential; only value shapes count here.
            if match.category not in _SECRET_CATEGORIES or match.confidence < 0.9 \
                    or match.pattern == "JWT":
                continue
            if (match.pattern, match.redacted) not in seen and len(secrets) < 10:
                seen.add((match.pattern, match.redacted))
                secrets.append({"pattern": match.pattern, "source": name[:200],
                                "severity": match.severity, "redacted": match.redacted})
    return {"path": map_path, "script": script_path, "inline": inline,
            "sources": len(smap.sources), "own_sources": len(smap.contents),
            "sample": [name[:160] for name, _ in smap.contents[:5]], "secrets": secrets}


def exposure_findings(record: dict) -> list[dict]:
    """Engagement findings for one record. A map that carries none of the application's
    own source text discloses nothing worth reporting and yields none."""
    own = int(record.get("own_sources") or 0)
    if not own:
        return []
    path = str(record.get("path") or "")
    where = f"inline in {path}" if record.get("inline") else f"at {path}"
    sample = ", ".join(str(s) for s in record.get("sample") or [])
    # Two classes on purpose: an endpoint keeps one finding per class.
    out = [{
        "vulnerability_class": "sensitive_file_exposure", "severity": "low", "confidence": 0.95,
        "summary": f"JavaScript source map exposes original source: {path}",
        "evidence": (f"a parsed version-3 source map {where} (for {record.get('script')}) carries "
                     f"the text of {own} non-vendor source file(s) of {record.get('sources')} "
                     f"listed, e.g. {sample}"),
        "suggested_test": "Read the recovered sources for unlinked routes, client-side access "
                          "checks and credentials; stop publishing source maps.",
        "confirmation_method": "source_map_probe"}]
    confirm_finding(out[0], leg="source_map_probe")
    secrets = list(record.get("secrets") or [])
    if secrets:
        rank = {"critical": 3, "high": 2, "medium": 1}
        severity = max((s["severity"] for s in secrets), key=lambda s: rank.get(s, 0))
        listed = "; ".join(f"{s['pattern']} in {s['source']}: {s['redacted']}" for s in secrets[:6])
        out.append({
            "vulnerability_class": "info_disclosure", "severity": severity, "confidence": 0.8,
            "summary": f"Credential in source recovered from a source map: {path}",
            "evidence": f"{len(secrets)} secret-shaped value(s), redacted: {listed}",
            "suggested_test": "Check with the owner whether each credential is live, then rotate it.",
            # The shape is matched, not that the credential works.
            "confirmed": False})
    return out
