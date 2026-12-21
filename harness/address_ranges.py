"""Which IP addresses a run, or a model client, may never connect to.

`special_purpose_reason(ip)` is the target rule (run_context.AddressPins applies it
to every connect, a resolved name and an IP literal alike): link-local (cloud
metadata 169.254.169.254 among them), multicast, unspecified, reserved, the
carrier-grade NAT block 100.64.0.0/10 (Alibaba's metadata 100.100.100.200 sits in
it) and the known cloud metadata addresses are refused. Loopback and private
addresses are accepted: lab targets live there.

An IPv6 address that carries an IPv4 address is judged by the IPv4 address too, so
a refused IPv4 range cannot be reached through another spelling of it:
v4-mapped (::ffff:a.b.c.d), v4-compatible (::a.b.c.d), NAT64 (64:ff9b::/96 and the
local-use 64:ff9b:1::/48, RFC 6052 layouts), 6to4 (2002::/16) and Teredo
(2001::/32, its server and client addresses).

`metadata_reason(ip)` is the model-endpoint rule: a model base_url that resolves to a
link-local or known metadata address is refused (localhost and LAN model servers
are fine).
"""
from __future__ import annotations

import ipaddress

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

CGNAT = ipaddress.ip_network("100.64.0.0/10")
NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
NAT64_LOCAL_USE = ipaddress.ip_network("64:ff9b:1::/48")

# Instance-metadata services reached by a fixed address (AWS IPv4/IPv6 and ECS task
# metadata, Alibaba, Oracle/Azure-style 192.0.0.192).
METADATA_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200", "192.0.0.192"))


def _nat64_layouts(addr: ipaddress.IPv6Address, prefix_len: int) -> list[ipaddress.IPv4Address]:
    """The IPv4 address RFC 6052 places after a `prefix_len` NAT64 prefix (bits 64-71
    are the reserved "u" octet and never carry address bits)."""
    raw = addr.packed
    start = prefix_len // 8
    octets = [b for i, b in enumerate(raw[start:], start) if i != 8][:4]
    return [ipaddress.IPv4Address(bytes(octets))] if len(octets) == 4 else []


def embedded_ipv4(addr: IPAddress) -> list[ipaddress.IPv4Address]:
    """Every IPv4 address `addr` carries (empty for IPv4 and plain IPv6)."""
    if not isinstance(addr, ipaddress.IPv6Address):
        return []
    found: list[ipaddress.IPv4Address] = []
    if addr.ipv4_mapped is not None:
        found.append(addr.ipv4_mapped)
    packed = addr.packed
    if packed[:12] == bytes(12) and int(addr) > 1:          # v4-compatible ::a.b.c.d
        found.append(ipaddress.IPv4Address(packed[12:]))
    if addr in NAT64_WELL_KNOWN:
        found.append(ipaddress.IPv4Address(packed[12:]))
    elif addr in NAT64_LOCAL_USE:
        for prefix_len in (48, 56, 64, 96):
            found.extend(_nat64_layouts(addr, prefix_len))
    if addr.sixtofour is not None:
        found.append(addr.sixtofour)
    if addr.teredo is not None:
        found.extend(addr.teredo)
    return found


def _own_reason(addr: IPAddress) -> str:
    if addr in METADATA_ADDRESSES:
        return "metadata"
    if addr.is_loopback:      # ::1 sits in a "reserved" block; loopback is allowed like 127/8
        return ""
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT:
        return "carrier-grade NAT"
    for label, hit in (("link-local", addr.is_link_local), ("multicast", addr.is_multicast),
                       ("unspecified", addr.is_unspecified), ("reserved", addr.is_reserved)):
        if hit:
            return label
    return ""


def special_purpose_reason(ip: str) -> str:
    """Why `ip` is never a run's destination, or "" when it may be."""
    addr = ipaddress.ip_address(ip)
    embedded = embedded_ipv4(addr)
    mapped = isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None
    for v4 in embedded:
        label = _own_reason(v4)
        if label:
            return f"resolved to a special-purpose ({label}) address {v4} (embedded in {addr})"
    if mapped:                # ::ffff:127.0.0.1 is judged as 127.0.0.1 alone
        return ""
    label = _own_reason(addr)   # e.g. ::/8 (v4-compatible, NAT64) is reserved itself
    return f"resolved to a special-purpose ({label}) address {addr}" if label else ""


def metadata_reason(ip: str) -> str:
    """Why a model endpoint at `ip` is refused (link-local or cloud metadata), or ""."""
    addr = ipaddress.ip_address(ip)
    for candidate in (addr, *embedded_ipv4(addr)):
        if candidate in METADATA_ADDRESSES:
            return f"a cloud metadata address ({candidate})"
        if candidate.is_link_local:
            return f"a link-local address ({candidate})"
    return ""
