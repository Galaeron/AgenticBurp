"""Immutable target-I/O restrictions; captured data admission is separate.

The policy also carries the run's engagement terms (engagement_terms.py): a send
outside the engagement window, to an excluded host, or under max_phase "recon" is
refused here, on every transport hop and in SafetyGate.authorize.

Two senders read a request off the wire instead of building its URL: the egress proxy
of the unsafe agent's container and the mitmproxy addon. They ask `wire_denial`, which
puts the raw request target through the same `denial_reason`. The egress proxy gets the
policy as plain data (`to_plain`, `from_plain`) and runs this same file, so this module,
engagement_terms and scope_lock import the standard library only at load."""
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import posixpath
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, unquote, urlsplit

from harness import request_meaning
from harness.scope_lock import parse_scope_url

if TYPE_CHECKING:
    from harness.engagement_terms import EngagementTerms
    from harness.leave_out import LeftOut


def _decoded_path(path):
    if not isinstance(path, str) or not path.startswith('/') or '\\' in path:
        return None
    for _ in range(4):
        if re.search(r'%(?![0-9a-fA-F]{2})', path):
            return None
        decoded = unquote(path, errors='strict')
        if decoded == path:
            return path
        path = decoded
    return None  # ambiguous deeper encoding cannot bypass an exclusion


def _normalized(path):
    if '\\' in path or any(ord(c) < 32 or ord(c) == 127 for c in path):
        return None
    return '/' + posixpath.normpath('/' + path.lstrip('/')).lstrip('/')


def _canonical_path(path):
    decoded = _decoded_path(path)
    return None if decoded is None else _normalized(decoded)


def _trimmed(path):
    """`path` with the dots and spaces at the end of each segment removed, as Windows does."""
    def trim(segment):
        bare = segment.rstrip(' ')
        return bare if bare in ('.', '..') else segment.rstrip('. ')
    return '/'.join(map(trim, path.split('/')))


def _folded(path):
    """`path` for a comparison without regard to capitals (the same steps as in Java)."""
    return path.upper().lower()


def _target_paths(path):
    """Every path a server may resolve this request path to, or None if ambiguous.

    A decoded NUL is the one control character that servers are known to read
    two ways. A C-string file layer stops at it, and a sanitizer may strip it.
    Both readings are returned so that an exclusion holds for either one. This
    lets a path-filter probe such as `name.bak%2500.md` be sent without it ever
    reaching an excluded path. Any other control character stays ambiguous.
    Path parameters (`/logout;x=1`) are read two ways as well: some servers drop them
    from each segment, others take them as part of its name. So are dots and spaces at
    the end of a segment, which Windows servers drop.
    """
    decoded = _decoded_path(path)
    if decoded is None:
        return None
    texts = [decoded] if '\x00' not in decoded else [decoded.split('\x00', 1)[0], decoded.replace('\x00', '')]
    texts += ['/'.join(s.split(';', 1)[0] for s in text.split('/')) for text in texts if ';' in text]
    texts += [trimmed for trimmed in map(_trimmed, texts) if trimmed not in texts]
    readings = tuple(_normalized(text) for text in texts)
    return None if None in readings else readings


# Printable ASCII but '#': what a raw request target keeps as it is.
_WIRE_SAFE = "".join(map(chr, range(0x21, 0x7f))).replace("#", "")
_PLAIN_KEYS = frozenset({"captured_only", "excluded_path_prefixes", "terms"})


@dataclass(frozen=True)
class TargetRequestPolicy:
    captured_only: bool = False
    excluded_path_prefixes: tuple[str, ...] = ()
    terms: "EngagementTerms | None" = None   # None: no engagement terms
    # What the operator takes out while the run goes on (engagement.steering; RunContext.create); None: off.
    left_out: "LeftOut | None" = field(default=None, compare=False, repr=False)

    @classmethod
    def from_config(cls, config: Any = None) -> "TargetRequestPolicy":
        """The policy from transport.captured_only / excluded_path_prefixes and
        operating_profile of typed settings, a LoadedConfig or a config dict
        (merged over config.yaml's values and parsed strictly: a misspelt or
        wrong-typed key raises ConfigError)."""
        from harness import config_model
        settings = config_model.settings_from(config)
        transport = settings.transport
        captured = transport.captured_only or settings.operating_profile.strip().lower() == 'passive-only'
        normalized = []
        for prefix in transport.excluded_path_prefixes:
            if '?' in prefix or '#' in prefix:
                raise ValueError('excluded path prefix must be an absolute path')
            try:
                path = _canonical_path(prefix)
            except (UnicodeError, ValueError):
                path = None
            if path is None:
                raise ValueError('excluded path prefix is malformed')
            normalized.append(path.rstrip('/') or '/')
        from harness.engagement_terms import EngagementTerms
        terms = EngagementTerms.from_section(settings.engagement_terms)
        return cls(captured, tuple(sorted(set(normalized))), terms)

    def denial_reason(self, url, headers=None):
        """Why no request may go to `url`, or "". With `headers` (a mapping or pairs), a
        path that a rewrite header names (request_meaning.REWRITE_HEADERS) is judged too:
        a server may answer for that path instead of the URL's."""
        if self.captured_only:
            return 'captured-only operation: target fetching is blocked; supplied traffic remains untested'
        if parse_scope_url(url) is None:
            return 'malformed target URL'
        terms_reason = self.terms.send_denial(url) if self.terms is not None else ''
        if terms_reason:
            return terms_reason
        if self.left_out is not None and (out := self.left_out.denial(url)):
            return out
        try:
            paths = _target_paths(urlsplit(url).path or '/')
        except (UnicodeError, ValueError):
            paths = None
        if paths is None:
            return 'ambiguous target path'
        if any(prefix == '/' or path == prefix or path.startswith(prefix + '/')
               for path in map(_folded, paths) for prefix in self._compared_prefixes()):
            return 'target endpoint excluded by path policy; no request sent'
        return self.rewrite_denial(url, headers) if headers else ''

    def _compared_prefixes(self) -> set[str]:
        """The excluded paths in the form request paths are compared in; one that is only
        dots and spaces does not become "/" by it."""
        trimmed = (_normalized(_trimmed(p)) or '/' for p in self.excluded_path_prefixes)
        return {_folded(p) for p in (*self.excluded_path_prefixes, *(t for t in trimmed if t != '/'))}

    def rewrite_denial(self, origin: str, headers: Any) -> str:
        """Why a path that a rewrite header names may not be asked of `origin`, or ""."""
        if not self.excluded_path_prefixes:
            return ""
        at = parse_scope_url(origin)
        for named in request_meaning.rewrite_targets(headers):
            reason = self.wire_denial(at.origin if at else origin, named.encode("utf-8", "surrogateescape"))
            if reason:
                return reason
        return ""

    def wire_denial(self, origin: str, target: str | bytes) -> str:
        """`denial_reason` for a request target as it stands on the wire ("/path?query",
        bytes, or their latin-1 text), sent to `origin`; "" while nothing is restricted.

        Bytes a URL cannot carry are percent-encoded first, so none of them is dropped or
        read as something else. Servers read a '#' two ways, as the end of the path or as
        part of it: both readings must be allowed. With no path excluded the target does not
        matter, however unusual it is: the origin alone is judged."""
        if not self.restricts:
            return ""
        if not self.excluded_path_prefixes:
            return self.denial_reason(origin + "/")
        raw = target.encode("latin-1") if isinstance(target, str) else target
        for reading in dict.fromkeys((raw, raw.split(b"#", 1)[0])):
            reason = self.denial_reason(origin + quote(reading, safe=_WIRE_SAFE))
            if reason:
                return reason
        return ""

    def listed_login_denial(self, url: str) -> str:
        """Why no login may be sent to `url`, or "": every path a server may read in it is compared."""
        if self.terms is None or not self.terms.listed_logins:
            return ""
        at = parse_scope_url(url)
        try:
            paths = _target_paths(urlsplit(url).path or '/')
        except (UnicodeError, ValueError):
            paths = None
        if at is None or paths is None:
            return 'ambiguous target path'
        return next(filter(None, (self.terms.listed_login_denial(at.origin + quote(path)) for path in paths)), "")

    def listed_wire_denial(self, origin: str, target: str | bytes, headers: Any = ()) -> str:
        """`listed_login_denial` for a request target as it stands on the wire, sent to `origin`; a path that a
        rewrite header names and the host its Host header names are judged too."""
        if self.terms is None or not self.terms.listed_logins:
            return ""
        headers = list(headers)
        origins = [origin, *(f"http://{value.strip()}" for name, value in headers if name.strip().lower() == "host")]
        targets = [target.encode("latin-1") if isinstance(target, str) else target,
                   *(named.encode("utf-8", "surrogateescape") for named in request_meaning.rewrite_targets(headers))]
        return next(filter(None, (self.listed_login_denial(at + quote(reading, safe=_WIRE_SAFE))
                                  for at in origins for raw in targets
                                  for reading in dict.fromkeys((raw, raw.split(b"#", 1)[0])))), "")

    def write_denial(self, origin: str) -> str:
        """Why no request that changes data may be sent to `origin` (max_phase), or ""."""
        return self.terms.mutating_denial(origin) if self.terms is not None else ""

    def to_plain(self) -> dict:
        """The policy as JSON data for the egress proxy's container."""
        return {"captured_only": self.captured_only,
                "excluded_path_prefixes": list(self.excluded_path_prefixes),
                "terms": self.terms.to_mapping() if self.terms is not None else {}}

    @classmethod
    def from_plain(cls, raw: Any) -> "TargetRequestPolicy":
        """The policy `to_plain` wrote. Anything else raises ValueError: a policy that
        cannot be read is never an empty one."""
        from harness.engagement_terms import EngagementTerms
        if not isinstance(raw, dict) or set(raw) != _PLAIN_KEYS:
            raise ValueError("the target policy is missing or has other fields")
        captured, prefixes, terms = (raw["captured_only"], raw["excluded_path_prefixes"],
                                     raw["terms"])
        if not isinstance(captured, bool) or not isinstance(prefixes, list) \
                or not isinstance(terms, dict):
            raise ValueError("the target policy has a field of the wrong type")
        if any(not isinstance(p, str) or _canonical_path(p) != p for p in prefixes):
            raise ValueError("the target policy has an unreadable excluded path")
        return cls(captured, tuple(prefixes), EngagementTerms.from_mapping(terms))

    @property
    def restricts(self) -> bool:
        """True when this policy can refuse a URL that is in scope."""
        return bool(self.captured_only or self.excluded_path_prefixes
                    or (self.terms is not None and self.terms.active)
                    or (self.left_out is not None and self.left_out.forms))

    def status(self):
        return {'captured_only': self.captured_only,
                'target_fetching': 'blocked' if self.captured_only else 'subject to scope/gate/endpoint policy',
                'excluded_path_prefixes': list(self.excluded_path_prefixes),
                'engagement_terms': self.terms.describe() if self.terms is not None else {'active': False},
                'capture_analysis': 'supplied data only; blocked fetching is not a negative test result'}


# -- the policy for a tool whose requests nobody judges ---------------------------------

_CURRENT: ContextVar[TargetRequestPolicy | None] = ContextVar("target_policy", default=None)
_DEFAULT: list[TargetRequestPolicy | None] = [None]


def set_default(policy: TargetRequestPolicy) -> None:
    """The process-wide policy, set where engagement_terms.set_default is."""
    _DEFAULT[0] = policy


@contextmanager
def bound(policy: TargetRequestPolicy) -> Iterator[None]:
    """`policy` for the tools this context starts."""
    token = _CURRENT.set(policy)
    try:
        yield
    finally:
        _CURRENT.reset(token)


def unjudged_tool_denial() -> str:
    """Why a tool may not be launched straight at the target, or "". Inside a run each of
    its requests goes through the run's transport; without one nothing can hold it to a
    path, so it does not start while a path is excluded or nothing may be fetched. The
    engagement terms are tool_runner's check."""
    policy = _CURRENT.get() or _DEFAULT[0]
    if policy is None:      # nobody set one: the operator's own configuration
        from harness import config_model
        try:
            policy = TargetRequestPolicy.from_config(config_model.load_config())
        except ValueError:
            return "the target policy cannot be read"
    if policy.captured_only:
        return ("transport.captured_only (or the passive-only profile) is set: no request may be sent "
                "to the target")
    if policy.excluded_path_prefixes:
        return ("transport.excluded_path_prefixes is set, and outside a run the tool's requests "
                "cannot be checked one by one")
    return ""
