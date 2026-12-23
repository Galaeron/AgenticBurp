"""Cross-host pattern memory (P2.5).

An append-only, host-agnostic memory of "this SHAPE of endpoint, on some
past engagement, turned out to be this vulnerability class" -- so a new
engagement against a DIFFERENT host can be nudged toward the right
specialist for a familiar-looking endpoint, without re-deriving that
signal from scratch every time.

No private data ever crosses engagements: a pattern is keyed on
(vulnerability_class, signature), where `signature` is built ONLY from the
request's structural shape -- HTTP method, the normalized path template
(engagement.normalize_path collapses object ids, so /orders/42 and
/orders/{id} are the same shape), and the SORTED PARAMETER NAMES (never
values). No host, no query values, no headers, no credentials, no evidence
text, no summary prose ever enters the store. This is deliberately a much
narrower signal than a Finding -- it cannot leak a secret because it never
carries anything but shape.

`engagement.normalize_path` only collapses segments that are PURELY numeric
or long-hex -- an arbitrary token, an email address, or a private project
name used as a path segment (or as a query parameter NAME, not value) would
survive verbatim into the shared store. Raw path normalization
is not a privacy boundary on its own, so this module applies its OWN
additional, conservative allowlist filter on top of it (`_sanitize_shape`):
any path segment or parameter NAME that is not an ordinary short
lowercase-alnum/hyphen/underscore route word is generalized away (a segment
becomes the same "{id}" placeholder normalize_path already uses; a
parameter name is dropped from the signature entirely) BEFORE it can ever
reach `record_pattern`. This is deliberately conservative -- it would rather
overgeneralize a legitimate route word than risk retaining a private token.

Storage is a plain append-only JSONL file (one line per confirmed pattern
observation) -- simple, human-auditable, and trivially portable; no schema
migration machinery needed for something this small. Duplicate observations
of the same (vulnerability_class, signature) are harmless (the file is a
log, not a keyed table) and collapse naturally at read time.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from harness.engagement import normalize_path

DEFAULT_PATH = Path(__file__).parent / "pattern_memory.jsonl"

# Conservative allowlist for a path segment / parameter NAME that is safe to
# retain literally: short, lowercase (case alone carries no privacy risk, so
# the check is applied case-insensitively), plain identifier characters only.
# Anything else -- mixed alphanumeric tokens, emails, punctuation, long
# opaque strings -- is generalized away rather than risk retaining private
# data. Deliberately favors false positives (overgeneralizing a real
# route word) over false negatives (retaining a private token).
_SAFE_TOKEN = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


def _is_safe_token(value: str) -> bool:
    return bool(value) and bool(_SAFE_TOKEN.match(value.lower()))


def _sanitize_path(path: str) -> str:
    """Generalize any path segment normalize_path left untouched that is not
    an ordinary route word, to the same "{id}" placeholder."""
    segments = path.split("/")
    return "/".join(seg if (seg in ("", "{id}") or _is_safe_token(seg)) else "{id}"
                    for seg in segments)


def _sanitize_names(names) -> list[str]:
    """Keep only parameter NAMES that look like ordinary identifiers; drop
    anything else (an email address, an opaque token) rather than let it
    reach the shared store under the guise of being "just a name"."""
    return sorted({str(n) for n in names if n and _is_safe_token(str(n))})


def _query_param_names(url: str) -> list[str]:
    """Query parameter NAMES only, never values -- the values are exactly
    the kind of private/host-specific data this store must never carry."""
    try:
        return [k for k, _v in parse_qsl(urlsplit(url or "").query, keep_blank_values=True)]
    except ValueError:
        return []


def _method_and_url(exchange) -> tuple[str, str]:
    if isinstance(exchange, dict):
        return (exchange.get("method") or "GET"), (exchange.get("url") or "")
    return (getattr(exchange, "method", None) or "GET"), (getattr(exchange, "url", None) or "")


def signature_for(method: str, url: str, param_names: list[str] | None = None) -> str:
    """A host-agnostic structural signature: METHOD + normalized path
    template + sorted parameter NAMES. Never includes host, query/body
    VALUES, headers, or any evidence/response content. Any path segment or
    parameter NAME that is not an ordinary route-word/identifier is
    generalized away by `_sanitize_path`/`_sanitize_names` before it can
    enter the signature -- e.g. an email address or an opaque private
    token never survives, whether it appears in the path or as a param name.

    `param_names=None` (the default) auto-extracts query parameter NAMES
    from `url` itself; pass an explicit list to use different/additional
    names instead (e.g. signature_for_finding folding in a finding's own
    parameter_name)."""
    path = _sanitize_path(normalize_path(url))
    names = _query_param_names(url) if param_names is None else param_names
    names = _sanitize_names(names)
    return f"{(method or 'GET').upper()} {path} params={','.join(names)}"


def signature_for_finding(finding: dict, exchange) -> str:
    """Convenience: build a signature from a confirmed finding + the
    exchange it was confirmed on. A finding's own parameter_name is folded
    in ONLY when its parameter_location is "query" or "body" -- a
    path-scoped object id (parameter_location empty/"path") is already
    represented by normalize_path's {id} collapse, so adding the raw id
    value's "name" there would make the signature depend on incidental
    naming rather than shape and could fail to match an otherwise
    identical endpoint. Only NAMES ever enter the signature -- see
    signature_for's docstring."""
    if isinstance(finding, dict):
        loc = (finding.get("parameter_location") or "").strip().lower()
        pname = finding.get("parameter_name") or ""
    else:
        loc = (getattr(finding, "parameter_location", "") or "").strip().lower()
        pname = getattr(finding, "parameter_name", "") or ""
    method, url = _method_and_url(exchange)
    params = set(_query_param_names(url))
    if pname and loc in ("query", "body"):
        params.add(pname)
    return signature_for(method, url, sorted(params))


def record_pattern(vulnerability_class: str, signature: str, *, path: Path | str = DEFAULT_PATH) -> None:
    """Append one observation. Append-only: never rewrites or dedupes the
    file in place (that would need a read-modify-write race window this
    module deliberately avoids -- see known_patterns() for read-time dedup)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    record = {"vulnerability_class": vulnerability_class, "signature": signature,
              "recorded_at": time.time()}
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def known_patterns(path: Path | str = DEFAULT_PATH) -> set[tuple[str, str]]:
    """Every distinct (vulnerability_class, signature) ever recorded. Missing
    file -> empty set, never an error (a fresh install has no memory yet)."""
    p = Path(path)
    if not p.exists():
        return set()
    seen: set[tuple[str, str]] = set()
    with p.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            vc, sig = rec.get("vulnerability_class"), rec.get("signature")
            if vc and sig:
                seen.add((vc, sig))
    return seen


def suggest_classes_for_exchange(exchange, *, path: Path | str = DEFAULT_PATH) -> list[str]:
    """On a NEW exchange (any host), check pattern memory FIRST: does this
    exchange's structural shape match a vulnerability class seen on some
    PAST engagement? Returns the matching vulnerability classes (there can
    be more than one pattern for the same shape), sorted for determinism.
    Empty when the memory has nothing for this shape -- never guesses."""
    method, url = _method_and_url(exchange)
    sig = signature_for(method, url, _query_param_names(url))
    return sorted({vc for (vc, s) in known_patterns(path) if s == sig})


# ---------------------------------------------------------------------------
# Per-host negative memory: what tested as a controlled negative on one host
# ---------------------------------------------------------------------------
# A second log beside the pattern file. Unlike the cross-host patterns above it
# is keyed on the host, because "this check held here" says nothing about another
# host. A line records only shape: host, vulnerability class, the structural
# signature, the validator's name and version, the date and a config
# fingerprint -- never a value, header, evidence or summary. Only a controlled
# negative (the leg ran and its control held) is recorded; an error, a skip or an
# inconclusive negative is not. A later confirmed result for the same host,
# class and shape appends a "positive" line that clears the earlier negatives.
NEGATIVE_MAX_PER_HOST = 200
NEGATIVE_MAX_AGE_DAYS = 90
# The log is compacted (stale, cleared and over-cap lines dropped) once it has
# this many lines, so it stays bounded without a rewrite on every append.
_NEGATIVE_COMPACT_LINES = 4000
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.:-]{0,63}$")
_HEX = re.compile(r"^[0-9a-f]{8,64}$")
_HOST = re.compile(r"^[a-z0-9.-]{1,253}(:[0-9]{1,5})?$")


def negatives_path(pattern_path: Path | str = DEFAULT_PATH) -> Path:
    """The negative log that sits beside the pattern file `pattern_path`."""
    p = Path(pattern_path)
    return p.with_name(p.stem + ".negatives.jsonl")


def host_key(url: str) -> str:
    """The lower-case host (and explicit port) of `url`; no user info, path or
    query. "" when the URL names no usable host."""
    try:
        parts = urlsplit(url or "")
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    key = f"{host}:{port}" if host and port else host
    return key if _HOST.match(key or "") else ""


def shape_of(exchange) -> str:
    """The structural signature of the exchange itself (query parameter NAMES
    only): what a later run has before any finding exists."""
    method, url = _method_and_url(exchange)
    return signature_for(method, url)


def memory_config_fingerprint(config: dict | None) -> str:
    """A fingerprint of the effective config, leaving out the pattern_memory
    section (turning the memory or its skip flag on is not a config change that
    makes an earlier negative stale). Redacted first, so no secret reaches it."""
    from harness.config_fingerprint import config_fingerprint
    cfg = {k: v for k, v in (config or {}).items() if k != "pattern_memory"}
    return config_fingerprint(cfg)[:32]


def _clean_name(value) -> str:
    text = str(value or "").strip()
    return text if _NAME.match(text) else ""


def _today(now: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(now))


def _append(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def record_negative(url: str, vulnerability_class: str, signature: str, shape: str,
                    validator: str, validator_version: str = "", *,
                    config_fingerprint: str, path: Path | str,
                    now: float | None = None) -> bool:
    """Append one controlled negative for the host of `url`. False (nothing
    written) when any field fails the shape checks: an unusual host, class or
    validator name, a signature or shape not built by signature_for, or a
    fingerprint that is not hex."""
    now = time.time() if now is None else now
    host = host_key(url)
    vc, val = _clean_name(vulnerability_class), _clean_name(validator)
    version = _clean_name(validator_version) if validator_version else ""
    fingerprint = (config_fingerprint or "").lower()
    if not (host and vc and val and _HEX.match(fingerprint)
            and _is_signature(signature) and _is_signature(shape)):
        return False
    p = Path(path)
    _append(p, {"kind": "negative", "host": host, "vulnerability_class": vc,
                "signature": signature, "shape": shape, "validator": val,
                "validator_version": version, "config_fingerprint": fingerprint,
                "date": _today(now), "recorded_at": now})
    _maybe_compact(p, now)
    return True


def record_positive(url: str, vulnerability_class: str, shape: str, *, path: Path | str,
                    now: float | None = None) -> bool:
    """A confirmed result for the host of `url`: clears the negatives recorded
    for this class and shape before it. Written only when one exists."""
    now = time.time() if now is None else now
    host, vc = host_key(url), _clean_name(vulnerability_class)
    p = Path(path)
    if not (host and vc and _is_signature(shape)):
        return False
    if not any(r.get("kind") == "negative" and _key(r) == (host, vc, shape)
               for r in _read(p)):
        return False
    _append(p, {"kind": "positive", "host": host, "vulnerability_class": vc,
                "shape": shape, "date": _today(now), "recorded_at": now})
    return True


def _is_signature(value) -> bool:
    text = str(value or "")
    return bool(text) and len(text) <= 512 and " params=" in text and "?" not in text


def _key(rec: dict) -> tuple[str, str, str]:
    return (rec.get("host") or "", rec.get("vulnerability_class") or "", rec.get("shape") or "")


def _at(rec: dict) -> float:
    """A line's recorded_at; 0.0 (oldest) for a missing or unreadable one."""
    try:
        return float(rec.get("recorded_at") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _read(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict) and rec.get("kind") in ("negative", "positive"):
                out.append(rec)
    return out


def _live(records: list[dict], now: float) -> list[dict]:
    """The negatives not cleared by a later positive, not older than the age
    limit, and at most NEGATIVE_MAX_PER_HOST (the newest) per host."""
    max_age = NEGATIVE_MAX_AGE_DAYS * 86400.0
    cleared_at: dict[tuple[str, str, str], float] = {}
    for rec in records:
        if rec.get("kind") == "positive":
            key = _key(rec)
            cleared_at[key] = max(cleared_at.get(key, 0.0), _at(rec))
    kept: list[dict] = []
    for rec in records:
        if rec.get("kind") != "negative":
            continue
        at = _at(rec)
        if now - at > max_age or at <= cleared_at.get(_key(rec), -1.0):
            continue
        kept.append(rec)
    kept.sort(key=lambda r: _at(r), reverse=True)
    per_host: dict[str, int] = {}
    bounded = []
    for rec in kept:
        host = rec.get("host") or ""
        per_host[host] = per_host.get(host, 0) + 1
        if per_host[host] <= NEGATIVE_MAX_PER_HOST:
            bounded.append(rec)
    return bounded


def _maybe_compact(path: Path, now: float) -> None:
    records = _read(path)
    if len(records) < _NEGATIVE_COMPACT_LINES:
        return
    live = sorted(_live(records, now), key=lambda r: _at(r))
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for rec in live:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
    tmp.replace(path)


def known_negatives(url: str, shape: str, *, path: Path | str, config_fingerprint: str,
                    validator_versions: dict[str, str] | None = None,
                    now: float | None = None) -> list[dict]:
    """The current negatives for the host of `url` and this exchange `shape`.

    An entry is left out when it was cleared by a later positive, is older than
    NEGATIVE_MAX_AGE_DAYS, was recorded under another config fingerprint, or --
    when `validator_versions` (validator name -> version, the registry's now) is
    given -- names a validator that is gone or whose version changed. Newest
    first. Missing file -> [] (nothing remembered yet)."""
    now = time.time() if now is None else now
    host = host_key(url)
    if not host:
        return []
    fingerprint = (config_fingerprint or "").lower()
    out = []
    for rec in _live(_read(Path(path)), now):
        if rec.get("host") != host or rec.get("shape") != shape:
            continue
        if rec.get("config_fingerprint") != fingerprint:
            continue
        if validator_versions is not None:
            name = rec.get("validator") or ""
            if name not in validator_versions or (
                    (validator_versions.get(name) or "") != (rec.get("validator_version") or "")):
                continue
        out.append(rec)
    return out


def validator_version(validator) -> str:
    """The version a validator's negative is bound to: its `version`, else its
    `mechanism_version` (bumped when the leg's mechanism changes)."""
    return str(getattr(validator, "version", "") or getattr(validator, "mechanism_version", "") or "")


def registry_versions(registry) -> dict[str, str] | None:
    """validator name -> validator_version for the validators `registry` holds
    now; None when it exposes none (then versions are not compared)."""
    validators = getattr(registry, "validators", None)
    if not isinstance(validators, dict):
        return None
    return {str(getattr(v, "name", "") or key): validator_version(v)
            for key, v in validators.items()}


def remember_validation(pm_settings, config, exchange, finding, result, validator) -> str:
    """Record one validator result in the host's negative memory.

    A controlled negative (control_outcome.is_controlled_negative) is recorded; a
    confirmed result clears that class's negatives for the shape; every other
    result (error, skipped, inconclusive, a negative whose control did not hold)
    is left out. Returns "negative", "positive" or "" (nothing written). Only when
    pattern_memory.enabled; never raises into the caller's verdict."""
    if pm_settings is None or not getattr(pm_settings, "enabled", False):
        return ""
    from harness.control_outcome import is_controlled_negative
    try:
        url = getattr(exchange, "url", "") or ""
        vc = getattr(finding, "vulnerability_class", "") or getattr(result, "finding_class", "")
        path = negatives_path(getattr(pm_settings, "path", None) or DEFAULT_PATH)
        shape = shape_of(exchange)
        if getattr(result, "confirmed", False):
            return "positive" if record_positive(url, vc, shape, path=path) else ""
        if not is_controlled_negative(getattr(result, "status", ""), False,
                                      getattr(result, "control_outcome", "")):
            return ""
        name = getattr(result, "validator", "") or getattr(validator, "name", "")
        written = record_negative(
            url, vc, signature_for_finding(finding, exchange), shape, name,
            validator_version(validator),
            config_fingerprint=memory_config_fingerprint(config), path=path)
        return "negative" if written else ""
    except (OSError, ValueError, TypeError) as exc:
        import logging
        logging.getLogger("harness.pattern_memory").warning(
            "negative memory not recorded: %s", exc)
        return ""
