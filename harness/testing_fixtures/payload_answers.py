"""A double for the target of a true/false SQL probe: it answers by the payload a request
carries, whatever order the requests come in."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import unquote_plus


def by_payload(true: Any, false: Any, other: Any = None, *, only: str = "") -> Callable[..., Any]:
    """A `side_effect`: `true` for a request with the always-true predicate, `false` for the
    always-false one, `other` (default `true`) for any other. With `only`, the predicate counts
    in the parameter of that name alone. Reads every argument of the call."""
    def answer(*args: Any, **kwargs: Any) -> Any:
        text = unquote_plus(" ".join(str(a) for a in (*args, *kwargs.values())))
        rest = true if other is None else other
        if only and f"{only}=zq" not in text:
            return rest
        return false if "'1'='2'" in text else true if "'1'='1'" in text else rest
    return answer
