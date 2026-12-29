"""Clean-twin pages: uploads in one shared folder (validators.upload_depth, the checks for practice targets).
The application behind them is upload_folder_server.py's; the safe pages are its look-alikes."""
from __future__ import annotations

import secrets

from .clean_twin_core import TOKENS, Capture, Reply, Request, Twin, page
from .upload_folder_server import TOKEN, FolderWorld

_G = "upload_folders"
_BODY = ('--b0\r\nContent-Disposition: form-data; name="doc"; filename="mine.txt"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b0--\r\n')


def _captures(name: str) -> tuple[Capture, ...]:
    return (Capture(f"/{name}/files", "POST", user="alice", body=_BODY, type="multipart/form-data; boundary=b0"),
            Capture(f"/{name}/files/7", "DELETE", user="alice"))


def _shown(name: str, twin: Twin, req: Request, words: str) -> Reply:
    def make() -> FolderWorld:
        world = FolderWorld(words)
        world.folder = f"/{name}/up"
        world.top = secrets.randbelow(10**6)        # the ids of the captures do not come back
        return world
    with twin.lock:
        world = twin.of(name, make)
    # Not under the lock: the page of the race is asked while it looks at a file.
    path = req.path.removeprefix(f"/{name}") if req.path.startswith(f"/{name}/files") else req.path
    kind, _, boundary = req.headers.get("content-type", "").partition("boundary=")
    if req.method == "POST" and not ("multipart/" in kind and boundary and req.raw_body.startswith(f"--{boundary}\r\n".encode())
                                     and b'filename="' in req.raw_body):
        return Reply("no file in the request", 400)
    known = req.headers.get("authorization") == f"Bearer {TOKENS['alice']}"
    status, headers, body = world(req.method, path, {**req.headers, "authorization": TOKEN if known else ""}, req.raw_body)
    return Reply(body, status, headers.pop("Content-Type", "text/plain"), headers)


@page("shelf", legs="upload_settings", proves="upload_server_settings", group=_G, captures=_captures("shelf"),
      looks="keeps a file named .htaccess beside the others and serves it, but no server reads it as settings")
def shelf(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown("shelf", twin, req, "obeys" if vulnerable else "")


@page("unpacks", legs="upload_archive", proves="archive_path_traversal", group=_G, captures=_captures("unpacks"),
      looks="unpacks an archive with ../ in the name of an entry, but drops the ../ and stays in the folder")
def unpacks(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown("unpacks", twin, req, "unzips climbs tidy" if vulnerable else "unzips untars tidy")


@page("doorway", legs="upload_race", proves="upload_race", group=_G, captures=_captures("doorway"),
      looks="refuses a script after a look at it, but before it lies where it is served")
def doorway(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _shown("doorway", twin, req, "scans" if vulnerable else "checks")
