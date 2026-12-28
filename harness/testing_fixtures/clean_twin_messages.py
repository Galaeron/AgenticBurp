"""Clean-twin pages: messages from other windows, requests and redirects built from the address.
The pages themselves are browser_pages.py's; the safe ones are its look-alikes."""
from __future__ import annotations

from . import browser_pages as bp
from .clean_twin_core import Capture, Reply, Request, Twin, page

_G = "messages"
_LOGIN = (("Cookie", "sid=alice-4f0a"),)
_INLINE = {"Content-Security-Policy": None}     # the pages carry their script inline


def _shown(pages: dict[str, str], req: Request) -> Reply:
    body = pages.get(req.path.rsplit("/", 1)[-1])
    return Reply(body, headers=_INLINE) if body else Reply({"ok": True})


@page("inbox", legs="browser_messages", proves="web_messaging", group=_G,
      captures=lambda vulnerable: (
          (Capture("/inbox/no_check", user="alice"),) if vulnerable else
          tuple(Capture(f"/inbox/{name}", user="alice") for name in
                ("origin_exact", "origin_list", "checks_source", "as_text", "parses_only", "foreign_frame"))),
      looks="listens for messages: from named origins, from its own frame, as text, or ignored")
def inbox(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(bp.MESSAGE_FLAWS if vulnerable else bp.MESSAGE_SAFE, req)


@page("parcel", legs="browser_messages", proves="client_request_path", group=_G,
      captures=lambda vulnerable: (
          (Capture("/parcel/marks_read?id=5", user="alice", headers=_LOGIN),) if vulnerable else
          (Capture("/parcel/encoded?id=5", user="alice", headers=_LOGIN),
           Capture("/parcel/listed?id=5", user="alice", headers=_LOGIN))),
      roots=("/parcel", "/api/items"),
      looks="its script puts the id of the address into a request path, encoded or from a list")
def parcel(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(bp.PATH_FLAWS if vulnerable else bp.PATH_SAFE, req)


@page("onward", legs="browser_messages", proves="open_redirect", group=_G,
      captures=lambda vulnerable: (
          (Capture("/onward/slash_only?next=/home"),) if vulnerable else
          (Capture("/onward/own_origin?next=/home"), Capture("/onward/leaving_step?next=/home"))),
      looks="its script follows ?next=, on its own origin only, or shows a leaving page")
def onward(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(bp.REDIRECT_FLAWS if vulnerable else bp.REDIRECT_SAFE, req)
