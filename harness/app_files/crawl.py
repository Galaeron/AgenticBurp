"""The routes of a file as the start of a run: GET requests of the target's own origin that no page has shown yet."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from harness.destructive_urls import state_change
from harness.models import HttpExchange
from harness.scope_lock import host_in_scope

from .report import Report

_INTERFACE = re.compile(r"(?i)/(?:api|rest|graphql|v\d{1,2}|auth|user|account|login|admin)")
MOST = 200          # captures a run reads (engagement_builder.MAX_SEED_CAPTURES)


def run_body(reports: list[Report], target: str, allowed_hosts: Any) -> tuple[dict[str, Any], dict[str, int]]:
    """(the body of POST /engagement/{host}/investigate, how many routes were left out and why)."""
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.netloc or "@" in parts.netloc:
        raise ValueError("--target takes the address of the application, http or https and without a login")
    if not host_in_scope(target, allowed_hosts, active_mode=True):
        raise ValueError("--target is not in server.allowed_hosts")
    origin = f"{parts.scheme}://{parts.netloc}"
    left = {"another origin": 0, "a write": 0, "a value to fill in": 0, "reads like a state change": 0, "past the limit": 0}
    urls: dict[str, None] = {}
    # What reads like an interface for programs first: only MOST go along.
    for route in sorted((r for report in reports for r in report.routes), key=lambda r: not _INTERFACE.search(r.address)):
        url = route.address if "://" in route.address else origin + route.address
        if "://" in route.address and (urlsplit(url).scheme, urlsplit(url).netloc.lower()) != (parts.scheme, parts.netloc.lower()):
            left["another origin"] += 1
        elif route.method != "GET":
            left["a write"] += 1
        elif any(sign in url for sign in "{}$%<>"):
            left["a value to fill in"] += 1
        elif state_change(url, guessed=True) is not None:
            left["reads like a state change"] += 1
        elif len(urls) >= MOST and url not in urls:
            left["past the limit"] += 1
        else:
            urls[url] = None
    seeds = [HttpExchange(url=url, method="GET", request_headers={}).model_dump() for url in urls]
    return ({"base_url": origin + "/", "roles": [{"role": "anonymous", "headers": {}}], "seed_exchanges": seeds},
            {why: n for why, n in left.items() if n})


__all__ = ["run_body"]
