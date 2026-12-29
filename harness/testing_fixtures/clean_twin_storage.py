"""Clean-twin pages: what a page keeps in the browser, and what its script policy and its worker let in.
The pages themselves are storage_pages.py's; the safe ones are its look-alikes."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from . import storage_pages as sp
from .clean_twin_core import Capture, Reply, Request, Twin, page

_G, _SCRIPTS = "storage", "storage_scripts"       # two groups: together they take too long for one module
_SID = "tk5d1c7e90ab43f268"         # the session of the captures
# The shop decides about its own policy and cache rule.
_LEFT_OUT = ("Content-Security-Policy", "Cache-Control")


def _login(root: str) -> dict[str, Any]:
    return {"path": f"{root}/login", "method": "POST", "body": {"username": sp.USER, "password": sp.PASSWORD}, "cookie": "sid"}


def _captures(part: str, root: str, flaw: str, safe: tuple[str, ...], *, login: bool = True
              ) -> Callable[[bool], tuple[Capture, ...]]:
    headers = (("Cookie", f"sid={_SID}"),) if login else ()

    def captures(vulnerable: bool) -> tuple[Capture, ...]:
        # Without the parameter: the safe pages print it as markup too, which other checks report, correctly.
        found = [sp.address(part, flaw)] if vulnerable else [sp.PATHS[part] + kind for kind in safe]
        return tuple(Capture(root + path, headers=headers) for path in found)
    return captures


def _shown(name: str, twin: Twin, req: Request, vulnerable: bool) -> Reply:
    def make() -> sp.Shop:
        shop = sp.Shop(vulnerable, root=f"/{name}")
        shop.sessions.add(_SID)
        return shop
    with twin.lock:
        answer = twin.of(name, make).answer(req.method, req.raw_path, req.headers, req.body)
    return Reply(answer.body, answer.status, answer.kind, {
        **dict.fromkeys(_LEFT_OUT), "Referrer-Policy": "same-origin", **dict(answer.headers)})


@page("keeps", legs="browser_storage", proves="stored_credential", group=_G,
      captures=_captures("stored", "/keeps", "local", ("public_key", "refused", "csrf")),
      looks="a public key, a dead token or a CSRF token in localStorage: none of them opens the account")
def keeps(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown("keeps", twin, req, vulnerable)


@page("leaves", legs="browser_storage", proves="credential_kept_after_logout", group=_G, login=_login("/leaves"),
      captures=_captures("logout", "/leaves", "left", ("tab",)),
      looks="a token in sessionStorage, which a tab forgets, that the logout takes away and ends")
def leaves(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown("leaves", twin, req, vulnerable)


@page("recalls", legs="browser_storage", proves="cached_account_page", group=_G, login=_login("/recalls"),
      captures=_captures("cached", "/recalls", "max_age", ("no_store",)),
      looks="an account page the back button leads to, which the browser may not keep")
def recalls(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown("recalls", twin, req, vulnerable)


@page("guards", legs="browser_storage", proves="script_policy_gap", group=_SCRIPTS,
      captures=_captures("policy", "/guards", "wildcard", ("nonce", "base"), login=False),
      looks="a script policy without 'strict-dynamic' or with a relative script, and a fresh nonce and base-uri that hold")
def guards(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown("guards", twin, req, vulnerable)


@page("helps", legs="browser_storage", proves="service_worker_script", group=_SCRIPTS,
      captures=_captures("worker", "/helps", "import", ("checked", "fixed"), login=False),
      looks="a service worker whose address has a parameter, which takes scripts of its own site only")
def helps(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown("helps", twin, req, vulnerable)
