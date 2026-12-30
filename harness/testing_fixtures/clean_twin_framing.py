"""Clean-twin pages: how requests are cut (validators.http_request_smuggling). One server that reads every length as it is
written; the pairs that disagree are two_servers.py's (test_desync_checks), because one HTTP server cannot be both."""
from __future__ import annotations

from .clean_twin_core import Capture, Reply, Request, Twin, page

_G = "framing"
_LEGS = "desync_length desync_http2 request_capture"


@page("pipeline", legs=_LEGS, proves="", group=_G, captures=Capture("/pipeline"),
      looks="answers a form and the request after it on one connection, each with its own page")
def pipeline(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return Reply("<html><body><p>Parcels leave the depot every morning at seven</p></body></html>")


@page("staff-only", legs="pseudo_headers", proves="", group=_G, captures=Capture("/staff-only"),
      looks="refuses everybody by the one address it reads, whatever else a request names")
def staff_only(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return Reply("<html><body><p>You may not see this page</p></body></html>", 403)


@page("repeater", legs=_LEGS, proves="", group=_G, captures=Capture("/repeater"),
      looks="shows the last thing it was sent, a hidden request included, as text")
def repeater(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    from html import escape
    with twin.lock:
        last = twin.of("repeater", dict)
        said = last.get("body", "")
        if req.method == "POST":
            last["body"] = req.raw_body.decode("latin-1")
    return Reply("<html><body><p>The board in the hall shows the last note that anybody left for the people who work here "
                 f"</p><pre>{escape(said)}</pre></body></html>")
