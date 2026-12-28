"""The engagement's limits on a test plan that Burp runs.

The plan's requests leave from Burp, not from the harness, so the harness judges the
plan when Burp asks to run it (POST /test-plans/{id}/dispatch): `refusal` puts the
plan's own URL to the TargetRequestPolicy every other sender asks. What can change after
that answer goes with it (`for_dispatch`), and the extension checks it on every send:

  window_seconds           how long the engagement window and the day's hours stay open;
  only_host                with excluded hosts set, the one host the plan may send to;
  excluded_path_prefixes   the paths no request may name, in any spelling.

None when nothing is set. An extension from before this field ignores it: its plans are
then judged at the dispatch alone.
"""
from __future__ import annotations

import datetime as _dt
import re
from typing import Any

from harness import scope_lock
from harness.target_request_policy import TargetRequestPolicy

REASON = "target_policy"
UNREADABLE = "the engagement's limits cannot be read"


def policy_of(config: Any) -> TargetRequestPolicy | None:
    """The configured policy; None when it cannot be read, which refuses every plan."""
    try:
        return TargetRequestPolicy.from_config(config)
    except ValueError:
        return None


def refusal(policy: TargetRequestPolicy | None, url: str) -> str:
    """Why a plan aimed at `url` may not run now, or ""."""
    if policy is None:
        return UNREADABLE
    scheme, _, rest = url.partition("://")
    host = re.split(r"[/?#]", rest, maxsplit=1)[0]
    return policy.wire_denial(f"{scheme}://{host}", rest[len(host):].encode("utf-8"))


def for_dispatch(policy: TargetRequestPolicy, url: str, *,
                 now: _dt.datetime | None = None) -> dict | None:
    """What the extension checks on each send of a dispatched plan; None for no limit."""
    terms = policy.terms
    seconds = terms.seconds_left(now) if terms is not None else None
    host = scope_lock.host_of(url) if terms is not None and terms.excluded_hosts else None
    if seconds is None and host is None and not policy.excluded_path_prefixes:
        return None
    return {"window_seconds": seconds, "only_host": host,
            "excluded_path_prefixes": list(policy.excluded_path_prefixes)}
