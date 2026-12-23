"""Web cache deception, proven with two clients (WSTG-CONF-13).

A shared cache that stores by file extension keeps `/account/x.css`; an application that
ignores the extra segment answers it with the account page. Whoever asks for that URL next
reads the first visitor's page from the cache.

Each spelling gets a URL of its own with a random name, so the only cached copy is of the run
identity's own page, at an address nobody else asks for:

1. the page as the run identity, and as a client with no credentials: the words only the
   identity's page has are the private marks (none: nothing to prove, nothing more is sent);
2. the random URL as the identity: it must carry private marks;
3. the same URL as the client with no credentials: the marks in this answer are the leak;
4. control, a second random URL the identity never opened, with no credentials: it must
   carry none, else the page is simply public at such a path.

Step 4 is what separates a cache from an open route. Sends GETs whatever the captured method
was, and never to a path that reads like a state change. Off by default (`validators.web_cache_deception.enabled`): step 2 leaves a
copy of the test identity's page in the target's cache until it expires.
"""
from __future__ import annotations

import re
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from harness import global_throttle
from harness.models import HttpExchange

from .injection_targets import replay_headers
from .transport import bind_session

# {n}: the random name. A path segment, a matrix parameter, an encoded slash.
_SUFFIXES = ("/{n}.css", ";{n}.css", "%2f{n}.js")
_MARK = re.compile(r"[A-Za-z0-9_@.+-]{4,}")
_MIN_MARKS = 2


@dataclass
class DeceptionProof:
    """What the two clients saw. `leaked` only when the control URL carried no mark."""
    leaked: bool = False
    detail: str = ""
    url: str = ""
    marks: int = 0
    baseline: Any = None
    attack: Any = None
    controls: list[Any] = field(default_factory=list)
    unanswered: int = 0


def _marks(outcome: Any) -> set[str]:
    return set(_MARK.findall(outcome.body or "")) if outcome.status == 200 else set()


async def prove(run_context: Any, exchange: HttpExchange, *, capability: str,
                case_ref: str = "") -> DeceptionProof:
    """Run the proof for one captured page of a run identity."""
    from harness.crawler import _DESTRUCTIVE_NAVIGATION
    parts = urlsplit(exchange.url)
    path = parts.path.rstrip("/")
    session, headers = bind_session(run_context, replay_headers(exchange))
    if not session:
        return DeceptionProof(detail="the captured request carries no run identity's credentials")
    if not path or _DESTRUCTIVE_NAVIGATION.search(path):
        return DeceptionProof(detail="no path to extend, or one that reads like a state change")

    from harness.run_context import TypedRequest

    async def get(new_path: str, session_ref: str | None) -> Any:
        await global_throttle.acquire(run_context)
        url = urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))
        return await run_context.target_transport().execute(
            TypedRequest("GET", url, headers=headers), capability=capability,
            session_ref=session_ref, case_ref=case_ref, max_redirects=0)

    own, public = await get(parts.path, session), await get(parts.path, None)
    if not own.ok or not public.ok:
        return DeceptionProof(detail="the page did not answer both clients", unanswered=1)
    private = _marks(own) - _marks(public) if own.status == 200 else set()
    if len(private) < _MIN_MARKS:
        return DeceptionProof(detail="the page shows the identity nothing a client without credentials misses")
    proof = DeceptionProof(detail="no cached copy of the private page reached the second client")
    for suffix in _SUFFIXES:
        if await _one_spelling(proof, get, path + suffix, private, session):
            proof.leaked, proof.baseline = True, own
            proof.controls.append(public)
            break
    return proof


async def _one_spelling(proof: DeceptionProof, get: Callable[[str, str | None], Awaitable[Any]],
                        template: str, private: set[str], session: str) -> bool:
    def fresh() -> str:
        return template.format(n="hx" + secrets.token_hex(8))
    target = fresh()
    seen = await get(target, session)
    shown = private & _marks(seen) if seen.ok else set()
    if len(shown) < _MIN_MARKS:
        proof.unanswered += not seen.ok
        return False
    second = await get(target, None)
    leaked = shown & _marks(second) if second.ok else set()
    if len(leaked) < _MIN_MARKS:
        proof.unanswered += not second.ok
        return False
    control = await get(fresh(), None)
    if not control.ok or leaked & _marks(control):
        proof.unanswered += not control.ok
        return False
    proof.url, proof.marks, proof.attack, proof.controls = target, len(leaked), second, [control]
    return True
