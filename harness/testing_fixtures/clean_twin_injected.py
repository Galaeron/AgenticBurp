"""Clean-twin pages for client_injection: templates, nested names, clobbered names and markup in the
browser. The pages themselves are injection_pages.py's; the safe ones are its look-alikes."""
from __future__ import annotations

from collections.abc import Callable

from . import injection_pages as ip
from .clean_twin_core import Capture, Reply, Request, Twin, page

_G = "injected"
_INLINE = {"Content-Security-Policy": None}     # the pages carry their script inline


def _captures(name: str, flaw: str, safe: str) -> Callable[[bool], tuple[Capture, ...]]:
    return lambda vulnerable: tuple(Capture(f"/{name}/{kind}?q=red") for kind in
                                    ([flaw] if vulnerable else safe.split()))


def _shown(pages: dict[str, str], req: Request) -> Reply:
    body = pages.get(req.path.rsplit("/", 1)[-1])
    return Reply(ip.render_value(body, req.query.get("q", "")), headers=_INLINE) if body else Reply({"ok": True})


@page("results", legs="client_injection", proves="client_template_injection", group=_G,
      captures=_captures("results", "from_script", "v_pre text_binding calculator_star"),
      looks="a library computes templates, but not in what the visitor sent; a calculator")
def results(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(ip.TEMPLATE_FLAWS if vulnerable else ip.TEMPLATE_SAFE, req)


@page("facets", legs="client_injection", proves="client_prototype_pollution", group=_G,
      captures=_captures("facets", "query", "no_prototype map"),
      looks="its script builds nested names from the address, without a prototype or in a Map")
def facets(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(ip.POLLUTION_FLAWS if vulnerable else ip.POLLUTION_SAFE, req)


@page("banner", legs="client_injection", proves="dom_clobbering", group=_G,
      captures=_captures("banner", "script_address", "defined_first ids_removed"),
      looks="lets markup through and reads a global: defined before, or with ids taken out")
def banner(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown(ip.CLOBBER_FLAWS if vulnerable else ip.CLOBBER_SAFE, req)


@page("comment", legs="client_injection", proves="html_injection", group=_G,
      captures=_captures("comment", "form", "keeps_bold textarea sandboxed"),
      looks="a sanitizer that keeps <b>; the markup as text, or in a sandboxed frame")
def comment(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    flaws = {name: body for name, (body, _what, _severity) in ip.MARKUP_FLAWS.items()}
    return _shown(flaws if vulnerable else {**ip.MARKUP_LEADS, **ip.MARKUP_SAFE,
                                            "textarea": ip.ESCAPED_TEXTAREA}, req)
