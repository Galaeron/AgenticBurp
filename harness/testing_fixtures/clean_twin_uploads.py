"""Clean-twin pages that take a file: upload_server.World under one path each."""
from __future__ import annotations

import re

from .clean_twin_core import TOKENS, Capture, Reply, Request, Twin, page
from .upload_server import World

_BODY = ('--b0\r\nContent-Disposition: form-data; name="note"\r\n\r\nhi\r\n--b0\r\nContent-Disposition: form-data; name="doc"; '
         'filename="mine.jpg"\r\nContent-Type: image/jpeg\r\n\r\nx\r\n--b0--\r\n')


def _page(name: str, leg: str, proves: str, habits: str, flaw: str, looks: str) -> None:
    """`habits`: the safe form's words of World; `flaw`: the vulnerable form's."""
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        def make() -> World:
            world = World(flaw if vulnerable else habits)
            world.users = tuple(f"Bearer {token}" for token in TOKENS.values())
            return world
        world: World = twin.of(name, make)
        with twin.lock:
            status, headers, body = world(req.method, req.raw_path.removeprefix(f"/{name}") or "/", req.headers, req.raw_body)
        if isinstance(body, str):
            body = re.sub(r'(?<=")/files', f"/{name}/files", body)
        # The files are the application's own answers: its script policy stands on its pages, not on them.
        return Reply(body, status, "text/html; charset=utf-8", {
            **({"Content-Security-Policy": None} if req.method == "GET" and status == 200 else {}), **headers})
    page(name, legs=leg, proves=proves, group="uploads", looks=looks, captures=(
        Capture(f"/{name}/files", "POST", user="alice", body=_BODY, type="multipart/form-data; boundary=b0"),
        Capture(f"/{name}/files/1", "DELETE", user="alice")))(handler)


_page("album", "upload_photo", "photo_location", "", "keeps",
      "keeps every picture and shows it to every visitor, without the place it was taken at")
_page("stickers", "upload_two_kinds", "two_kind_upload", "as_text", "pages",
      "keeps a picture named .html and serves it under that name, as text")
