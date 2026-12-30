"""Practice targets: the one place that says whether an address is a machine the operator owns for practice.

`engagement.practice_targets` (shipped empty) names them, each as "host" or {host: ..., resettable: true}, where
`resettable` means that the operator can put the whole application back. An address counts only when exactly its
host is listed. A loopback address does not count by itself: a tunnel or a port forward on 127.0.0.1 can lead to
somebody else's machine. A name counts whatever it resolves to, but only while the run holds every name to its first address (security.pin_connect_address), so a
name that changes its address between two sends is still connected to the machine it was at the first.

A check that may run on practice targets only is named in PRACTICE_ONLY. The run's transport then asks
`send_refusal` for every send and every redirect of it (run_context_send.admit_hop). No setting changes that:
the list below is code, and it changes only after the owner has reviewed a live trial. A check asks `refusal`
itself before it starts, to say why nothing was sent.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

__all__ = ["PRACTICE_ONLY", "can_be_reset", "config_problems", "is_practice_target", "refusal", "send_refusal"]

# The capabilities (validator names) that never send anywhere else.
PRACTICE_ONLY = frozenset({
    "upload_active", "upload_settings", "upload_archive", "upload_tools", "upload_race", "remote_include",
    "request_capture"})

_NAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*")


def _ip(host: str) -> Any:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _entry(raw: Any) -> tuple[str, bool] | None:
    """(host, resettable) of one entry, None when it is not one."""
    host, reset = (raw.get("host"), raw.get("resettable", False)) if isinstance(raw, dict) else (raw, False)
    if isinstance(raw, dict) and set(raw) - {"host", "resettable"} or not isinstance(host, str) or not isinstance(reset, bool):
        return None
    host = host.strip().lower().rstrip(".")
    ip = _ip(host.strip("[]"))
    if ip is not None:
        return str(ip), reset
    # 127.1, 0x7f.1 and other spellings of an address are no names.
    return (host, reset) if _NAME.fullmatch(host) and not re.search(r"(?:\A|\.)(?:\d+|0x[0-9a-f]*)\Z", host) else None


def _listed(run: Any) -> dict[str, bool]:
    engagement = (getattr(run, "config", None) or {}).get("engagement")
    raw = engagement.get("practice_targets") if isinstance(engagement, dict) else None
    return dict(e for e in map(_entry, raw if isinstance(raw, (list, tuple)) else ()) if e)


def _host(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower() if parts.scheme in ("http", "https", "ws", "wss") else ""
    except ValueError:
        return ""
    return str(_ip(host) or host)


def refusal(run: Any, url: str) -> str:
    """Why `url` is no practice target of this run; "" when it is one."""
    host = _host(url)
    if not host:
        return "the address names no host"
    ip = _ip(host)
    if host not in _listed(run):
        return f"{host} is no practice target (engagement.practice_targets), and this check runs on practice targets only"
    if ip is None and getattr(run, "address_pins", None) is None:
        return (f"{host} is a name, and the run does not hold it to one address (security.pin_connect_address is off), "
                "so it cannot count as a practice target")
    return ""


def is_practice_target(run: Any, url: str) -> bool:
    return not refusal(run, url)


def can_be_reset(run: Any, url: str) -> bool:
    """Whether the operator said that this practice target can be put back as a whole."""
    return is_practice_target(run, url) and _listed(run).get(_host(url), False)


def send_refusal(run: Any, capability: str, url: str) -> str:
    """The transport's question at every send: why `capability` may not send to `url`, "" when it may."""
    return refusal(run, url) if capability in PRACTICE_ONLY else ""


def config_problems(cfg: dict) -> list[str]:
    """What is wrong with engagement.practice_targets, for config_schema.validate_config."""
    raw = ((cfg or {}).get("engagement") or {}).get("practice_targets")
    if raw is None:
        return []
    if not isinstance(raw, list):
        return ["engagement.practice_targets must be a list of hosts"]
    return [f"engagement.practice_targets: {item!r} is no host name or IP address (no scheme, port, path or wildcard), and an "
            "entry with details is {host: ..., resettable: true or false}" for item in raw if _entry(item) is None]
