"""The harness's own callback listener for one target, or why it cannot be used there."""
from __future__ import annotations

from typing import Any

import harness.collaborator as _collab

__all__ = ["callback_listener"]


def callback_listener(collaborator: Any, enabled: bool, target_url: str) -> tuple[Any, str]:
    """(listener, "") or (None, why no address can be served to this target)."""
    from .jndi_injection_validator import callback_unavailable_reason
    if not enabled:
        return None, callback_unavailable_reason(oob_enabled=False, advertise_host=None, target_url=target_url)
    try:
        listener = _collab.resolve(collaborator)
    except (OSError, ValueError) as exc:
        return None, f"the callback listener could not start ({type(exc).__name__})"
    if _collab.listener_stopped(listener):
        return None, "the callback listener is stopped"
    why = callback_unavailable_reason(oob_enabled=True, target_url=target_url,
                                      advertise_host=getattr(listener, "advertise_host", None))
    return (None, why) if why else (listener, "")
