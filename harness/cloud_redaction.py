"""The redaction every prompt goes through before it is sent to a cloud model.

A cloud model (an Ollama `-cloud`/`:cloud` model, or a remote provider such as
OpenAI or Anthropic) runs off this machine, so cookies and tokens in a prompt
would leave the host. `redact_pair` strips them from a system/user prompt pair:

- Cookie and Set-Cookie values (each cookie's value; names and attributes stay);
- the values of other credential headers (Authorization, X-API-Key, X-Auth-Token,
  anything `security.is_credential_header` classes as a credential), as header
  lines and as JSON keys;
- bearer tokens and JWT-shaped strings anywhere in the text;
- the run's session and identity secrets: the header values of every live
  session (`track` registers each SessionManager) and of every identity in
  `identity_headers`, wherever they appear;
- API-key-shaped strings (sk-..., AKIA..., ghp_..., xox?-..., AIza..., glpat-...);
- with `ollama.mask_unlabelled_secrets` (on by default), what no name or format above shows:
  private keys, more issuers' formats and random-looking strings (unlabelled_secrets).

Each distinct value gets one placeholder for the whole pair, numbered by kind
(`[REDACTED-COOKIE-1]`, `[REDACTED-BEARER-2]` ...), so the model can still tell
two tokens apart and see that a value repeats. Local models are never passed
through here: the send path calls it only for a cloud model.
"""
from __future__ import annotations

import re
import threading
import weakref
from dataclasses import dataclass, field

from harness import identity_headers, security, unlabelled_secrets

# A known secret shorter than this is not replaced as a bare substring: a short
# value ("1", "yes") would otherwise blank ordinary words in the prompt.
_MIN_KNOWN_LEN = 8

_MANAGERS: "weakref.WeakSet" = weakref.WeakSet()
_MANAGERS_LOCK = threading.Lock()

# Each pattern passes over the text once: blank lines and repeated token heads in a page
# must not make a long prompt slow (test_unlabelled_secrets holds them to that).
_COOKIE_LINE_RE = re.compile(r"(?im)^([^\S\n]*(set-cookie|cookie)\s*:\s*)(.*)$")
_HEADER_LINE_RE = re.compile(r"(?m)^([^\S\n]*([A-Za-z][A-Za-z0-9_-]*)\s*:[ \t]*)(\S.*)$")
_JSON_PAIR_RE = re.compile(r'("([A-Za-z][A-Za-z0-9_ -]*)"\s*:\s*")((?:[^"\\]|\\.)*)(")')
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9\-._~+/]{8,}=*)")
# Group 1: what stands before the token in the same run of characters.
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]++\.eyJ[A-Za-z0-9_-]{4,}+\.)([A-Za-z0-9_-]*?)"
                     r"\b(eyJ[A-Za-z0-9_-]{4,}+\.eyJ[A-Za-z0-9_-]{4,}+\.[A-Za-z0-9_-]*+)")
_API_KEY_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}"
    r"|glpat-[A-Za-z0-9_-]{20,})")
_PLACEHOLDER_RE = re.compile(r"^\[REDACTED-[A-Z]+-\d+\]$")


def track(manager) -> None:
    """Remember a run's SessionManager (weakly) so its sessions' credentials are
    known secrets while it lives."""
    with _MANAGERS_LOCK:
        _MANAGERS.add(manager)


def _header_secrets(headers: dict) -> list[str]:
    values = []
    for name, value in (headers or {}).items():
        if not isinstance(value, str) or not security.is_credential_header(name):
            continue
        values.append(value)
        if str(name).strip().lower() in ("cookie", "set-cookie"):
            values += [v for _, v in _cookie_pairs(value)]
        match = _BEARER_RE.match(value.strip())
        if match:
            values.append(match.group(2))
    return values


def known_secrets() -> list[str]:
    """The live sessions' and identities' credential values, longest first."""
    values: list[str] = []
    with _MANAGERS_LOCK:
        managers = list(_MANAGERS)
    for manager in managers:
        for session in manager.all():
            values += _header_secrets(session.headers)
    for headers in identity_headers.all_headers():
        values += _header_secrets(headers)
    unique = {v.strip() for v in values if isinstance(v, str) and len(v.strip()) >= _MIN_KNOWN_LEN}
    return sorted(unique, key=len, reverse=True)


def _cookie_pairs(value: str) -> list[tuple[str, str]]:
    pairs = []
    for part in value.split(";"):
        name, sep, val = part.partition("=")
        if sep and name.strip() and val.strip():
            pairs.append((name.strip(), val.strip()))
    return pairs


@dataclass
class Redactor:
    """One prompt pair's value -> placeholder map and per-kind counts."""
    known: list[str] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    unlabelled: bool = False        # ollama.mask_unlabelled_secrets
    _depth: int = 0                 # inside this many encoded values

    def placeholder(self, value: str, kind: str) -> str:
        if _PLACEHOLDER_RE.match(value) or value in (security.SECRET_VALUE_PLACEHOLDER,
                                                     security.REDACTED_PLACEHOLDER):
            return value
        if value not in self.mapping:
            self.counts[kind] = self.counts.get(kind, 0) + 1
            self.mapping[value] = f"[REDACTED-{kind}-{self.counts[kind]}]"
        return self.mapping[value]

    def _cookie_value(self, value: str, set_cookie: bool) -> str:
        parts = value.split(";")
        out = []
        for i, part in enumerate(parts):
            name, sep, val = part.partition("=")
            if sep and val.strip() and (not set_cookie or i == 0):
                lead = val[:len(val) - len(val.lstrip())]
                out.append(f"{name}={lead}{self.placeholder(val.strip(), 'COOKIE')}")
            else:
                out.append(part)
        return ";".join(out)

    def _credential(self, name: str, value: str) -> str:
        lowered = name.strip().lower().replace(" ", "-").replace("_", "-")
        if lowered in ("cookie", "set-cookie"):
            return self._cookie_value(value, lowered == "set-cookie")
        match = _BEARER_RE.match(value)
        if match:
            return match.group(1) + self.placeholder(match.group(2), "BEARER")
        return self.placeholder(value, "CREDENTIAL")

    def text(self, text):
        if not isinstance(text, str) or not text:
            return text
        text = _COOKIE_LINE_RE.sub(
            lambda m: m[1] + self._cookie_value(m[3], m[2].lower() == "set-cookie"), text)

        def header_line(m):
            if m[2].lower() in ("cookie", "set-cookie") or not security.is_credential_header(m[2]):
                return m[0]
            return m[1] + self._credential(m[2], m[3].rstrip())

        text = _HEADER_LINE_RE.sub(header_line, text)

        def json_pair(m):
            if not (security.is_credential_header(m[2].replace(" ", "-"))) or not m[3]:
                return m[0]
            return m[1] + self._credential(m[2], m[3]) + m[4]

        text = _JSON_PAIR_RE.sub(json_pair, text)
        text = _BEARER_RE.sub(lambda m: m[1] + self.placeholder(m[2], "BEARER"), text)
        text = _JWT_RE.sub(lambda m: m[1] + self.placeholder(m[2], "JWT"), text)
        text = _API_KEY_RE.sub(lambda m: self.placeholder(m[0], "APIKEY"), text)
        known = [v for v in self.known if isinstance(v, str) and len(v) >= _MIN_KNOWN_LEN]
        if known:
            # One pass, longest value first, so a replacement is never matched again.
            pattern = "|".join(re.escape(v) for v in sorted(set(known), key=len, reverse=True))
            text = re.sub(pattern, lambda m: self.placeholder(m[0], "SESSION"), text)
        if self.unlabelled:
            text = unlabelled_secrets.mask(text, self.placeholder, self._inside, self._depth)
        return text

    def _inside(self, text: str) -> str:
        """The text an encoded value holds, redacted like the prompt itself."""
        self._depth += 1
        try:
            return self.text(text)
        finally:
            self._depth -= 1

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact_pair(system_prompt, user_prompt, *, known=None, unlabelled: bool = True) -> tuple:
    """(system_prompt, user_prompt, counts) with every secret replaced. One
    placeholder map covers both prompts. `known` defaults to `known_secrets()`;
    `unlabelled` is `ollama.mask_unlabelled_secrets`."""
    redactor = Redactor(known=list(known_secrets() if known is None else known),
                        unlabelled=unlabelled)
    return redactor.text(system_prompt), redactor.text(user_prompt), dict(redactor.counts)
