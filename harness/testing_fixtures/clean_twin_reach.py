"""Clean-twin pages that fetch an address for the caller: reach_server.World under one path each.

Every one of them does call our listener, so `ssrf` is right about both forms. What the safe form lacks is anything behind it:
the texts that the checks of what the fetch reaches look for are there, and come from somewhere else.
"""
from __future__ import annotations

from .clean_twin_core import FRONT, Capture, Reply, Request, Twin, page
from .reach_server import World


def _page(name: str, leg: str, proves: str, habits: str, flaw: str, looks: str) -> None:
    """`habits`: the safe form's words of World; `flaw`: the vulnerable form's."""
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        def make() -> World:
            world = World(flaw if vulnerable else habits)
            world.base = twin.base
            world.front = lambda: FRONT     # type: ignore[method-assign]
            return world
        world: World = twin.of(name, make)
        # No lock around it: the fetch may come back to this server.
        status, headers, body = world(req.method, req.raw_path.removeprefix(f"/{name}") or "/", req.headers, req.body)
        # As text: a page that quotes an address in HTML would have a flaw of another kind.
        return Reply(body, status, "text/plain; charset=utf-8", dict(headers))
    page(name, legs=f"{leg} ssrf", proves=proves, group="reach", looks=looks,
         captures=Capture(f"/{name}/fetch?url=http%3A%2F%2Fexample.org%2F"))(handler)


_page("region-check", "reach_metadata", "cloud_metadata_read", "quotes formless", "aws",
      "quotes the address it was given, and a metadata service answers it with a text that is no region")
_page("search-status", "reach_services", "internal_service_reach", "alike", "services",
      "answers every address with the greeting of a search service")
_page("importer", "reach_protocols", "fetch_protocol_reach", "names quotes", "files",
      "names the service and the port it could not reach, and quotes the address")
_page("mirror", "reach_filter", "fetch_filter_bypass", "filter elsewhere", "filter",
      "refuses 127.0.0.1 as it is written, and fetches from another machine: its loopback is not ours")
