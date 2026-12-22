"""Which origins a run may contact: ScopePolicy and the discovery adapter HostAllowScope,
split from run_context.py. Import these names from harness.run_context.
"""
from __future__ import annotations

from dataclasses import dataclass

from harness import scope_lock


@dataclass(frozen=True)
class ScopePolicy:
    """Which origins a run may contact. FAIL CLOSED: an empty allow-list permits
    nothing, so a misconfigured scope never silently allows the whole internet.

    CONTRACT (read before relying on this for DNS-rebinding protection):
    `in_scope` is a HOSTNAME-STRING membership check against `allowed_hosts`. It
    does NOT resolve the hostname and does NOT pin the address httpx ultimately
    connects to -- DNS resolution happens later, inside httpx's own connect path,
    entirely outside this check. Consequently: (1) an unlisted hostname is always
    refused, regardless of what it resolves to -- that is real and tested; but
    (2) an ALREADY-ALLOWED hostname whose resolution changes between the scope
    check and the actual connect (classic DNS rebinding) is NOT caught here --
    the hostname string is still in `allowed_hosts`, so `in_scope` still returns
    True, and the request proceeds to whatever address it resolves to at connect
    time. This policy authorizes hostnames, not resolved addresses; it is not an
    address-level rebinding defense. See harness/test_dns_resolution_boundary.py
    for the characterization tests. The address defense lives at the
    connect instead -- every client a run builds pins each name to its first
    answer for the whole run and refuses special-purpose addresses (AddressPins)."""
    allowed_hosts: frozenset = frozenset()
    allowed_schemes: frozenset = frozenset({"http", "https"})

    @staticmethod
    def origin_of(url: str) -> str:
        parsed = scope_lock.parse_scope_url(url)
        return parsed.origin if parsed else ""

    @staticmethod
    def host_of(url: str) -> str:
        return scope_lock.host_of(url)

    def in_scope(self, url: str) -> bool:
        return scope_lock.scope_matches(url, self.allowed_hosts,
                                        allowed_schemes=self.allowed_schemes)

    def same_origin(self, a: str, b: str) -> bool:
        origin = self.origin_of(a)
        return bool(origin) and origin == self.origin_of(b)


@dataclass(frozen=True)
class HostAllowScope(ScopePolicy):
    """Discovery compatibility adapter using the shared strict intersection.

    Bare hosts match exactly. Wildcard/CIDR/scheme/port forms grant no authority,
    preserving strict ScopePolicy/gate denials across every adapter. Empty passive
    admission remains compatible; active admission is closed. See SCOPE_POLICY.md.

    `hosts` is the ORIGINAL list (kept as a tuple so the dataclass stays hashable);
    the base `allowed_hosts` frozenset is left empty and unused by this subclass.
    """
    hosts: tuple = ()
    active_mode: bool = False

    def in_scope(self, url: str) -> bool:
        return scope_lock.scope_matches(url, self.hosts,
                                        allow_unset=not self.active_mode,
                                        allowed_schemes=self.allowed_schemes)
