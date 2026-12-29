"""Clean-twin pages: what another website gets of them, in a frame, by a script tag or as a sign.
The pages themselves are isolation_pages.py's; the safe ones are its look-alikes."""
from __future__ import annotations

from collections.abc import Callable, Iterable

from . import isolation_pages as ip
from .clean_twin_core import Capture, Reply, Request, Twin, page

_G = "isolation"
_SID = "alice-4f0a"
_LOGIN = (("Cookie", f"sid={_SID}"),)
# The login goes along with requests of other sites: what keeps a page safe is the page.
_COOKIE = f"sid={_SID}; Path=/; HttpOnly; Secure; SameSite=None"

# Headers that would settle it by themselves: with them no other site gets anything.
_LEFT_OUT = ("Content-Security-Policy", "X-Frame-Options")
# One of each kind for the twin; test_browser_isolation judges them all. No JSONP here: content_exposure
# reports a callback on any page, by design.
_FRAME = ("login_form_only", "public_widget", "buster_that_works", "only_signs_out")
_SCRIPT = ("public_script", "guarded_json", "json_object", "resource_policy")


def _shown(pages: dict[str, ip.Page], req: Request) -> Reply:
    found = pages.get(req.path.rsplit("/", 1)[-1])
    if found is None:
        return Reply({"ok": True})
    signed_in = req.cookies.get("sid") == _SID
    answer = found(ip.Asked(req.path, signed_in, req.headers))
    headers = {**dict.fromkeys(_LEFT_OUT), **dict(answer.headers)}
    if signed_in:
        headers["Set-Cookie"] = _COOKIE
    return Reply(answer.body, answer.status, answer.kind, headers)


def _captures(name: str, flaw: str, safe: Iterable[str], query: str = "") -> Callable[[bool], tuple[Capture, ...]]:
    def captures(vulnerable: bool) -> tuple[Capture, ...]:
        return tuple(Capture(f"/{name}/{one}{query}", headers=_LOGIN) for one in ([flaw] if vulnerable else safe))
    return captures


@page("embed", legs="browser_isolation", proves="framed_action", group=_G,
      captures=_captures("embed", "form", _FRAME),
      looks="opens in a frame of any site: the login form, a public widget, a page that hides itself, or no button that acts")
def embed(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(ip.FRAME_FLAWS if vulnerable else ip.FRAME_SAFE, req)


@page("snippet", legs="browser_isolation", proves="script_inclusion", group=_G,
      captures=_captures("snippet", "callback", _SCRIPT, "?callback=show"),
      looks="a script or data any site can load: the same for everybody, guarded, or kept back by the browser")
def snippet(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(ip.SCRIPT_FLAWS if vulnerable else ip.SCRIPT_SAFE, req)


@page("glimpse", legs="browser_isolation", proves="cross_site_leak", group=_G,
      captures=_captures("glimpse", "frames", ip.LEAK_SAFE),
      looks="answers differently with a login, in ways no other site can see")
def glimpse(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(ip.LEAK_FLAWS if vulnerable else ip.LEAK_SAFE, req)
