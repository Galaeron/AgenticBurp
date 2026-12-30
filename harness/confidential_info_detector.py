"""
Confidential-information response detector -- A4.

A deterministic, stateless pass over a single response looking for things that
should never be in it: live secrets (cloud keys, private keys, tokens), internal
infrastructure leakage (private IPs, internal hostnames, absolute filesystem or
cloud-storage paths), and regulated PII (credit-card / national-ID shapes). It
complements, not duplicates, the two things already here:

  - anomaly_detector.py is a STATEFUL behavioral profiler (needs a baseline of
    ~10 exchanges, reasons about deviations). This is stateless and per-response.
  - the info_disclosure agent is an LLM. This is regex -- fast, free, and exact,
    so a real AWS key or a `-----BEGIN PRIVATE KEY-----` block is caught with
    certainty and a citable match, not a probabilistic judgment.

Two rules the whole module is built around:

  1. NEVER echo a secret back. Every match is REDACTED before it appears in a
     finding's evidence -- you get the pattern name and a masked sample (a few
     leading/trailing chars), never the live value. The detector's own output
     must not become a second copy of the leak.
  2. Prefer precision. The patterns are high-signal shapes (structured key
     prefixes, key blocks, Luhn-valid card numbers), not broad guesses, because
     a confidential-info finding that cries wolf is worse than useless. Lower-
     signal categories (emails, private IPs) are still reported but at low
     severity, clearly separated from the high-severity secret matches.

Runs on the RESPONSE (body + headers): this is about what the application
GAVE BACK, not what the tester sent.
"""
from __future__ import annotations
import json
import re
from dataclasses import dataclass, field

from harness.models import Finding, HttpExchange
from harness.token_text import masked, value_mark


@dataclass(frozen=True)
class _Pattern:
    name: str
    category: str        # secret | private_key | pii | internal_host | internal_path
    severity: str        # info | low | medium | high | critical
    rx: re.Pattern
    luhn: bool = False   # validate the match with the Luhn checksum (card numbers)
    # The match is driven by a FIELD NAME (e.g. "password": ...), not by a value
    # shape. Group 1 is the value. Such a match reaches high confidence only when
    # that value is itself shaped like a secret (see _secret_shaped).
    name_keyed: bool = False


def _p(name, category, severity, pattern, flags=0, luhn=False, name_keyed=False) -> _Pattern:
    return _Pattern(name, category, severity, re.compile(pattern, flags), luhn, name_keyed)


# High-signal secret shapes. Ordered roughly most- to least-severe; the scan
# reports every distinct match, not just the first.
_PATTERNS: tuple[_Pattern, ...] = (
    _p("Private key block", "private_key", "critical",
       r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    _p("AWS access key id", "secret", "high", r"\bAKIA[0-9A-Z]{16}\b"),
    _p("AWS secret access key", "secret", "high",
       r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})"),
    _p("Google API key", "secret", "high", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    _p("Slack token", "secret", "high", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    _p("GitHub token", "secret", "high", r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"),
    _p("Stripe live key", "secret", "high", r"\b[sr]k_live_[0-9A-Za-z]{16,}\b"),
    _p("Google OAuth client secret", "secret", "high", r"\bGOCSPX-[0-9A-Za-z_\-]{20,}\b"),
    _p("GitHub fine-grained token", "secret", "high", r"\bgithub_pat_[0-9A-Za-z]{22}_[0-9A-Za-z]{59}\b"),
    _p("GitLab token", "secret", "high", r"\bglpat-[0-9A-Za-z_\-]{20,}"),
    _p("npm access token", "secret", "high", r"\bnpm_[0-9A-Za-z]{36}\b"),
    _p("SendGrid API key", "secret", "high", r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b"),
    _p("Slack webhook URL", "secret", "medium",
       r"https://hooks\.slack\.com/services/T[0-9A-Z]{6,}/B[0-9A-Z]{6,}/[0-9A-Za-z]{20,}"),
    _p("Model provider API key", "secret", "high",
       r"\bsk-(?:ant-(?:api|admin)\d\d-[0-9A-Za-z_\-]{80,}|(?:proj|svcacct|admin)-[0-9A-Za-z_\-]{40,})"),
    # A stored password hash, whatever the field is called.
    _p("Password hash", "secret", "high",
       r"\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}(?![./A-Za-z0-9])"
       r"|\$argon2(?:id|i|d)\$v=\d+\$[^\s\"'<>]{20,}"
       r"|\$(?:5|6)\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43,86}"
       r"|\bpbkdf2_sha(?:1|256|512)\$\d+\$[^\s\"'<>$]+\$[A-Za-z0-9+/=]{27,}"
       r"|\bscrypt:\d+:\d+:\d+\$[^\s\"'<>$]+\$[0-9a-f]{64,}"),
    _p("JWT", "secret", "medium", r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    _p("Credential in connection string", "secret", "high",
       r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^:\s/]+:[^@\s/]+@"),
    _p("Basic-auth credentials in URL", "secret", "high",
       r"(?i)\bhttps?://[^:\s/]+:[^@\s/]+@"),
    _p("Password field in body", "secret", "medium",
       r"(?i)[\"']?passw(?:or)?d[\"']?\s*[:=]\s*[\"']([^\"'\s]{3,})[\"']", name_keyed=True),
    # PII
    _p("Credit-card number", "pii", "high", r"\b(?:\d[ -]?){13,19}\b", luhn=True),
    _p("US SSN", "pii", "high", r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    # Internal infrastructure leakage
    _p("Private IP address", "internal_host", "low",
       r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"),
    _p("Internal hostname", "internal_host", "low",
       r"\b[a-z0-9][a-z0-9\-]*\.(?:internal|local|corp|intranet|lan)\b", re.IGNORECASE),
    _p("Cloud storage path", "internal_path", "medium",
       r"\b(?:s3://[a-z0-9.\-]+|gs://[a-z0-9.\-]+|https?://[a-z0-9.\-]*\.blob\.core\.windows\.net)\S*"),
    _p("Absolute filesystem path", "internal_path", "low",
       r"(?:/(?:var|etc|home|root|opt|usr)/[\w./\-]+|[A-Za-z]:\\\\?(?:Users|Windows|inetpub)\\[\w.\\\-]+)"),
)

_MAX_MATCHES_PER_PATTERN = 5

# Confidence tiers. A value-shape match (key prefix, key block, Luhn card) is
# exact; a field-name match without a secret-shaped value is only a lead; one
# inside a UI-label / translation bundle is weaker still.
_CONF_SHAPE = 0.9
_CONF_NAME_ONLY = 0.3
_CONF_LABEL_BUNDLE = 0.15

# Values shaped like stored secrets: modular-crypt hashes (bcrypt, sha-crypt,
# md5-crypt, argon2, scrypt/pbkdf2 variants), bare hex digests, and long opaque
# tokens mixing letters and digits with no whitespace.
_SECRET_SHAPES = (
    re.compile(r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$"),
    re.compile(r"^\$(?:1|5|6|apr1|y|argon2(?:id|i|d)|scrypt|pbkdf2[-\w]*)\$\S{8,}$"),
    re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}"
               r"|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})$"),
    re.compile(r"^(?=[A-Za-z0-9+/=_\-.]*\d)(?=[A-Za-z0-9+/=_\-.]*[A-Za-z])[A-Za-z0-9+/=_\-.]{32,}$"),
)

# Field names that hold record timestamps (createdAt, updated_at, deletedAt,
# modified, lastLoginTime, ...) and the values they carry.
_TIMESTAMP_KEY = re.compile(
    r"(?:At|_[aA][tT]|-at|_[oO][nN]|[Dd]ate|DATE|[Tt]ime|TIME|[Tt]imestamp)$"
    r"|^(?i:created|updated|deleted|modified|inserted|timestamp)$")
_TIMESTAMP_VALUE = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?\s*(?:Z|[+-]\d{2}:?\d{2})?)?"
    r"|\d{10}|\d{13})$")
_TIMESTAMP_PAIR = re.compile(
    r"[\"']([A-Za-z_][\w-]*)[\"']\s*:\s*[\"']?([0-9][0-9:.+\-TZ ]{7,})[\"']?")


def _secret_shaped(value: str) -> bool:
    v = (value or "").strip()
    return bool(v) and any(rx.match(v) for rx in _SECRET_SHAPES)


def _timestamp_spans(text: str) -> list[tuple[int, int]]:
    """Character spans of timestamp-named fields holding a date/epoch value."""
    spans = []
    for m in _TIMESTAMP_PAIR.finditer(text):
        if _TIMESTAMP_KEY.search(m.group(1)) and _TIMESTAMP_VALUE.match(m.group(2).strip()):
            spans.append(m.span(2))
    return spans


def _is_label_bundle(text: str) -> bool:
    """A flat JSON map of short human-readable strings: a UI label / translation
    bundle or a question/catalogue list. Field names there (e.g. a "PASSWORD"
    label) describe UI text, not stored data."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return False
    if isinstance(data, dict) and isinstance(data.get("data"), (dict, list)):
        data = data["data"]
    values: list = []
    if isinstance(data, dict):
        values = list(data.values())
    elif isinstance(data, list) and all(isinstance(x, dict) for x in data):
        # A catalogue: records whose only non-numeric fields are text/timestamps.
        for rec in data:
            values.extend(v for k, v in rec.items()
                          if not isinstance(v, (int, float, bool, type(None)))
                          and not _TIMESTAMP_KEY.search(str(k)))
    if len(values) < 5 or not all(isinstance(v, str) for v in values):
        return False
    if any(_secret_shaped(v) for v in values):
        return False
    human = sum(1 for v in values if len(v) <= 200 and (" " in v.strip() or v.isalpha()))
    return human >= 0.8 * len(values)


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _luhn_ok(digits: str) -> bool:
    ds = [int(c) for c in re.sub(r"\D", "", digits)]
    if not (13 <= len(ds) <= 19):
        return False
    total, alt = 0, False
    for d in reversed(ds):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


# A card candidate that is part of a number is not a card: the fraction or the
# exponent of a float (Prometheus `/metrics`: `process_cpu_seconds_total
# 4.123456789012347`), the integer part before a decimal point, or a grouped run
# longer than a card's 19 digits.
_NUMBER_BEFORE = re.compile(r"(?:\.|\d[eE][+-]?)$")
_NUMBER_AFTER = re.compile(r"\.\d|[eE][+-]?\d")


def _inside_a_number(text: str, start: int, end: int) -> bool:
    end = start + len(text[start:end].rstrip(" -"))
    if _NUMBER_BEFORE.search(text, max(0, start - 3), start) or _NUMBER_AFTER.match(text, end):
        return True
    # The whole run, extended over the separators the candidate itself uses.
    seps = set(text[start:end]) & {" ", "-"}

    def joins(i: int, step: int) -> bool:
        return (0 <= i < len(text) and text[i].isdigit()) or (
            text[i:i + 1] in seps and 0 <= i + step < len(text) and text[i + step].isdigit())
    while start > 0 and joins(start - 1, -1):
        start -= 1
    while end < len(text) and joins(end, 1):
        end += 1
    return sum(c.isdigit() for c in text[start:end]) > 19


# An address, a host name or a path is the finding itself: it is shown, but for a piece that is a secret.
_SHOWN_AS_IS = frozenset({"internal_host", "internal_path"})
_SHOWN_CHARS = 120
_READ_CHARS = 2000      # of a longer one only the length is told: a secret cut in two would not be seen
_USER_PASSWORD = re.compile(r"[^\s/:@]+:(?!//)[^\s@]+@")
_QUERY = re.compile(r"[?#].+", re.DOTALL)


def _shown(category: str, value: str) -> str:
    """The value as a finding, a report and the scan route show it."""
    value = value.strip()
    if category not in _SHOWN_AS_IS or len(value) > _READ_CHARS:
        return masked(value)
    value = _USER_PASSWORD.sub(lambda m: masked(m[0][:-1]) + "@", value)
    value = _QUERY.sub(lambda m: m[0][0] + masked(m[0][1:]), value)
    for pattern in _PATTERNS:
        if pattern.category in ("secret", "private_key"):
            value = pattern.rx.sub(lambda m: masked(m[0]), value)
    value = "".join(c if c.isprintable() else "?" for c in value)
    if len(value) <= _SHOWN_CHARS:
        return value
    # At a slash, so that no piece is cut in two: half a random value is not known as one any more.
    whole = value[:_SHOWN_CHARS - 1].rfind("/") + 1
    return value[:whole] + "…" if whole else masked(value)


@dataclass
class ConfidentialMatch:
    pattern: str
    category: str
    severity: str
    location: str        # "response_body" | "header:<name>"
    redacted: str
    confidence: float = _CONF_SHAPE
    mark: str = field(default="", repr=False)       # equal for equal values; not part of any output

    def to_dict(self) -> dict:
        return {"pattern": self.pattern, "category": self.category, "severity": self.severity,
                "location": self.location, "redacted": self.redacted,
                "confidence": self.confidence}


def _scan_text(text: str, location: str, categories: tuple[str, ...] = ()) -> list[ConfidentialMatch]:
    matches: list[ConfidentialMatch] = []
    if not text:
        return matches
    ts_spans = _timestamp_spans(text)
    bundle = None
    for pat in _PATTERNS:
        if categories and pat.category not in categories:
            continue
        found = 0
        for m in pat.rx.finditer(text):
            raw = m.group(0)
            if pat.luhn and (not _luhn_ok(raw) or _inside_a_number(text, m.start(), m.end())):
                continue
            # A digit run inside a createdAt/updatedAt-style field is a date or
            # epoch value, never a card number or ID.
            if any(s <= m.start() < e or s < m.end() <= e for s, e in ts_spans):
                continue
            severity, confidence = pat.severity, _CONF_SHAPE
            if pat.name_keyed and not _secret_shaped(m.group(1)):
                if bundle is None:
                    bundle = _is_label_bundle(text)
                severity = "info" if bundle else "low"
                confidence = _CONF_LABEL_BUNDLE if bundle else _CONF_NAME_ONLY
            matches.append(ConfidentialMatch(pat.name, pat.category, severity,
                                             location, _shown(pat.category, raw), confidence, value_mark(raw.strip())))
            found += 1
            if found >= _MAX_MATCHES_PER_PATTERN:
                break
    return matches


def scan_text(text: str, location: str, categories: tuple[str, ...] = ()) -> list[ConfidentialMatch]:
    """_scan_text for callers holding text that is not a captured response
    (source_maps.py: a recovered source file named by `location`; app_files: one value,
    asked for some `categories` only)."""
    return _scan_text(text, location, categories)


def scan_response(exchange: HttpExchange) -> list[ConfidentialMatch]:
    """Every confidential-info match in the exchange's RESPONSE (body + header
    values), deduplicated by (pattern, value, location)."""
    out: list[ConfidentialMatch] = []
    out.extend(_scan_text(exchange.response_body or "", "response_body"))
    for name, value in (exchange.response_headers or {}).items():
        # Skip the header whose whole job is to carry a token to the client on
        # request; a Set-Cookie value isn't a server-side leak the way a key in
        # a JSON body is. Still scan other headers (e.g. a debug header echoing
        # an internal path).
        if name.lower() in ("set-cookie", "authorization"):
            continue
        out.extend(_scan_text(value or "", f"header:{name}"))

    seen: set[tuple] = set()
    deduped: list[ConfidentialMatch] = []
    for m in out:
        key = (m.pattern, m.mark, m.location)
        if key not in seen:
            seen.add(key)
            deduped.append(m)
    return deduped


def findings_from_exchange(exchange: HttpExchange) -> list[Finding]:
    """Group the matches into Findings -- one per category, at that category's
    highest matched severity, with REDACTED evidence. Empty when nothing
    matched."""
    matches = scan_response(exchange)
    if not matches:
        return []
    by_cat: dict[str, list[ConfidentialMatch]] = {}
    for m in matches:
        by_cat.setdefault(m.category, []).append(m)

    findings: list[Finding] = []
    for category, ms in by_cat.items():
        severity = max((m.severity for m in ms), key=lambda s: _SEV_RANK[s])
        confidence = max(m.confidence for m in ms)
        patterns = sorted({m.pattern for m in ms})
        samples = "; ".join(f"{m.pattern}[{m.location}]={m.redacted}" for m in ms[:6])
        findings.append(Finding(
            vulnerability_class="info_disclosure",
            confidence=confidence,
            summary=f"Confidential information in response ({category}): {', '.join(patterns)}",
            evidence=f"Deterministic response scan matched {len(ms)} item(s) (secret values redacted): {samples}",
            suggested_test="Confirm the value is real (not example/placeholder data) and remove it from "
                           "the response; rotate any exposed credential.",
            basis="derived",
            severity=severity,
            owasp_category="A01:2021-Broken Access Control" if category in ("internal_path", "internal_host")
                           else "A02:2021-Cryptographic Failures" if category in ("secret", "private_key")
                           else "A04:2021-Insecure Design",
            confirmed=False,
            validation_hints=[f"confidential_info:{category}"],
        ))
    return findings
