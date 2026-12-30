"""Passive facts a run learns from its own responses, for checks that need
something the run already saw but no capture kept.

The run transport hands every answered hop here (before a redirect is followed),
so a 3xx whose off-scope follow is refused still teaches something. Four facts are
kept, all bounded and best-effort: an observer error never fails a send. Each
answer's status and Retry-After also go to the origin's back-off
(global_throttle.observe_response), so a 429/503 slows that origin's next send.

- Allowed redirect targets: a 3xx whose Location's host is off the request's
  origin and equals the host of an absolute-URL query value of that request. That
  is an endpoint redirecting to an external target its allowlist accepted. The
  open-redirect check uses it to try allowlist-bypass shapes (the allowed URL in a
  non-host part of the sentinel URL).
- Public keys: PEM public keys and RSA JWKs found in a response body. The JWT
  check reuses them for its RS256 -> HS256 key-confusion forgery without fetching
  any new path.
- Refused files: the URL (no query) of each GET of a file-like name the target
  refused (REFUSED_FILE_STATUSES). The file-filter bypass check retries a bypass it proved on
  them (BN-3).

- Named hosts: the host names the target itself gave, in a redirect or in the alternative
  names of its certificate (virtual_hosts asks for those that are in scope).

Nothing here names an application: parameters, paths and keys are learned from
whatever the target answered.
"""
from __future__ import annotations

import json
import re
import threading
from urllib.parse import parse_qsl, urljoin, urlsplit

from harness import global_throttle, scope_lock

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

# Bounds: a run keeps a few targets per (origin, path, parameter) and a few keys.
MAX_TARGETS_PER_PARAM = 3
MAX_REDIRECT_KEYS = 256
MAX_PUBLIC_KEYS = 8
MAX_KEYS_PER_BODY = 4
MAX_SCANNED_BODY = 512 * 1024
# The server refused this file by name: not "log in first" (401) and not "absent" (404).
REFUSED_FILE_STATUSES = frozenset({403, 406, 415, 451})
MAX_REFUSED_FILES = 500
MAX_NAMED_HOSTS = 200
MAX_ASKED = 20_000
_FILE_NAME = re.compile(r"/[^/]*[^/.][^/]*\.[A-Za-z0-9]{1,8}$")

_PEM_RE = re.compile(
    r"-----BEGIN (RSA )?PUBLIC KEY-----[A-Za-z0-9+/=\s\\]{64,8192}?-----END (RSA )?PUBLIC KEY-----")


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _origin(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    return f"{(parts.scheme or '').lower()}://{(parts.netloc or '').lower()}"


def _absolute_http(value: str) -> bool:
    low = (value or "").strip().lower()
    return low.startswith("http://") or low.startswith("https://")


def allowed_redirect_targets(url: str, status, location: str) -> list[tuple[str, str]]:
    """(query parameter, value) pairs this response shows an endpoint redirecting
    to: a 3xx whose Location host is off the request's host and is the host of
    that parameter's absolute http(s) URL value. [] for anything else."""
    if status not in REDIRECT_STATUSES or not location:
        return []
    request_host = _host(url)
    try:
        destination = _host(urljoin(url, location.strip()))
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return []
    if not destination or destination == request_host:
        return []
    return [(name, value) for name, value in pairs
            if _absolute_http(value) and _host(value) == destination]


def _jwk_documents(body: str) -> list[dict]:
    """RSA JWKs in a JSON body: a JWK Set's keys, or one bare JWK."""
    try:
        document = json.loads(body)
    except (TypeError, ValueError):
        return []
    items = []
    if isinstance(document, dict):
        keys = document.get("keys")
        items = keys if isinstance(keys, list) else [document]
    elif isinstance(document, list):
        items = document
    return [item for item in items
            if isinstance(item, dict) and item.get("kty") == "RSA"
            and isinstance(item.get("n"), str) and isinstance(item.get("e"), str)][:MAX_KEYS_PER_BODY]


def public_keys_in(body: str) -> list[tuple[str, str, str]]:
    """(kind, kid, material) for each public key a body carries: kind "pem" with
    the PEM block as served (JSON-escaped newlines unescaped), or "jwk" with one
    RSA JWK as JSON. Cheap when the body carries none."""
    if not body or len(body) > MAX_SCANNED_BODY:
        return []
    out: list[tuple[str, str, str]] = []
    if "-----BEGIN" in body:
        for match in _PEM_RE.finditer(body):
            block = match.group(0)
            if "\\" in block:
                block = block.replace("\\r", "").replace("\\n", "\n").replace("\\/", "/")
            out.append(("pem", "", block))
            if len(out) >= MAX_KEYS_PER_BODY:
                return out
    if '"kty"' in body:
        for item in _jwk_documents(body.strip()):
            out.append(("jwk", str(item.get("kid") or ""),
                        json.dumps({"kty": "RSA", "n": item["n"], "e": item["e"],
                                    **({"kid": item["kid"]} if item.get("kid") else {})})))
    return out[:MAX_KEYS_PER_BODY]


def certificate_names(der: bytes) -> list[str]:
    """The DNS names a certificate (DER) is valid for, without wildcards."""
    from cryptography import x509
    certificate = x509.load_der_x509_certificate(der)
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return [n for n in names.get_values_for_type(x509.DNSName) if not n.startswith("*")][:MAX_NAMED_HOSTS]


class RunObservations:
    """The run's passive store of the facts above. Thread-safe; every method
    swallows its own errors so a send never fails here."""

    def __init__(self):
        self._lock = threading.Lock()
        self._targets: dict[tuple[str, str, str], list[str]] = {}
        self._keys: list[tuple[str, str, str, str]] = []   # (source url, kind, kid, material)
        self._refused: dict[str, None] = {}                # file URLs, in order seen
        self._asked: dict[str, int] = {}                   # address of a GET -> its last status
        self._hosts: dict[str, str] = {}                   # host name -> where it was named
        self._certificates: set[str] = set()               # origins whose certificate was read

    def observe(self, *, method: str, url: str, status, headers, body_fn) -> None:
        try:
            target = scope_lock.parse_scope_url(url)
            if target is not None:
                global_throttle.observe_response(target.origin, status, headers)
            if (method or "GET").upper() == "GET" and status in REDIRECT_STATUSES:
                location = next((v for k, v in (headers or {}).items()
                                 if (k or "").lower() == "location"), "")
                self.record_named_host(_host(urljoin(url, location.strip()[:4096])), "redirect")
                for name, value in allowed_redirect_targets(url, status, location):
                    self.record_redirect_target(url, name, value)
            if (method or "GET").upper() == "GET" and status in REFUSED_FILE_STATUSES:
                self.record_refused_file(url)
            if status is not None and 200 <= int(status) < 300 and len(self._keys) < MAX_PUBLIC_KEYS:
                body = body_fn() if callable(body_fn) else (body_fn or "")
                if isinstance(body, str) and ("-----BEGIN" in body or '"kty"' in body):
                    for kind, kid, material in public_keys_in(body):
                        self.record_public_key(url, kind, kid, material)
        except Exception:  # boundary: passive observation; never fail the send
            pass

    def record_redirect_target(self, url: str, param: str, value: str) -> None:
        key = (_origin(url), urlsplit(url).path or "/", param)
        with self._lock:
            known = self._targets.get(key)
            if known is None:
                if len(self._targets) >= MAX_REDIRECT_KEYS:
                    return
                known = self._targets[key] = []
            if value not in known and len(known) < MAX_TARGETS_PER_PARAM:
                known.append(value)

    def record_named_host(self, host: str, source: str) -> None:
        name = scope_lock.canonical_host(host or "") or ""
        with self._lock:
            if "." in name and len(self._hosts) < MAX_NAMED_HOSTS:
                self._hosts.setdefault(name, source)

    def named_hosts(self) -> dict[str, str]:
        """Host names the target gave, and where: "redirect" or "certificate"."""
        with self._lock:
            return dict(self._hosts)

    def note_asked(self, method: str, url: str, status) -> None:
        """An address the run asked for, so that no other check asks for one that is known to be absent."""
        if (method or "").upper() != "GET" or not isinstance(status, int):
            return
        with self._lock:
            if url in self._asked or len(self._asked) < MAX_ASKED:
                self._asked[url] = status

    def asked_status(self, url: str) -> int | None:
        """The status of the run's last GET of exactly this address; None when it was not asked."""
        with self._lock:
            return self._asked.get(url)

    def observe_certificate(self, url: str, response) -> None:
        """The names in the certificate the answer came with, once per origin. Never raises."""
        try:
            origin = _origin(url)
            if not origin.startswith("https:") or origin in self._certificates:
                return
            self._certificates.add(origin)
            stream = response.extensions.get("network_stream")
            tls = stream.get_extra_info("ssl_object") if stream is not None else None
            raw = tls.getpeercert(binary_form=True) if tls is not None else None
            for name in certificate_names(raw) if raw else ():
                self.record_named_host(name, "certificate")
        except Exception:  # boundary: passive observation; never fail the send
            pass

    def record_refused_file(self, url: str) -> None:
        parts = urlsplit(url)
        if not _FILE_NAME.search(parts.path) or "%00" in parts.path or "%2500" in parts.path:
            return      # not a file name, or a bypass attempt of our own
        with self._lock:
            if len(self._refused) < MAX_REFUSED_FILES:
                self._refused[f"{parts.scheme}://{parts.netloc}{parts.path}"] = None

    def refused_files(self, directory: str) -> list[str]:
        """The refused file URLs below `directory` (an absolute URL ending in `/`), in order."""
        with self._lock:
            return [url for url in self._refused if url.startswith(directory)]

    def redirect_targets(self, url: str, param: str) -> list[str]:
        """The allowed external targets seen for this endpoint's parameter."""
        try:
            key = (_origin(url), urlsplit(url).path or "/", param)
        except ValueError:
            return []
        with self._lock:
            return list(self._targets.get(key, ()))

    def redirects_to(self, host: str) -> list[tuple[str, str, str]]:
        """(origin, path, parameter) of each endpoint seen redirecting to `host`."""
        with self._lock:
            return [key for key, values in self._targets.items() if any(_host(v) == host for v in values)]

    def record_public_key(self, url: str, kind: str, kid: str, material: str) -> None:
        with self._lock:
            if len(self._keys) >= MAX_PUBLIC_KEYS:
                return
            if any(k[1] == kind and k[3] == material for k in self._keys):
                return
            self._keys.append((url, kind, kid, material))

    def public_keys(self) -> list[tuple[str, str, str, str]]:
        """(source url, kind, kid, material) for every key the run has seen."""
        with self._lock:
            return list(self._keys)
