"""Clean-twin pages about the password-reset flow (P20). The application is reset_server.World; its mails are
`.eml` files in a folder of this process, which the run's mailbox reads (mail_sink.folder).

Each page has habits that look like a flaw and are none; its vulnerable form has the flaw of one class instead.
"""
from __future__ import annotations

import functools
import json
import tempfile
from pathlib import Path

from .clean_twin_core import TOKENS, Capture, Reply, Request, Twin, page
from .reset_server import CASE_WORDS, USERS, World, folder_to

ADDRESSES = USERS
_TOKENS = "reset_tokens"        # with "reset", two groups: a module of all four pages is too slow
_KEEP: list[tempfile.TemporaryDirectory[str]] = []


@functools.cache
def mail_folder() -> str:
    _KEEP.append(tempfile.TemporaryDirectory(prefix="twin-mail-"))
    return _KEEP[0].name


def _captures(name: str) -> tuple[Capture, ...]:
    me = tuple(Capture(f"/{name}/api/me", user=user) for user in USERS)
    return (Capture(f"/{name}/forgot", "POST", body=json.dumps({"email": "someone@shop.test"})),
            Capture(f"/{name}/reset", "POST", body=json.dumps(
                {"token": "0" * 31 + "a", "email": "someone@shop.test", "password": "x"})),
            Capture(f"/{name}/account/password", "POST", body=json.dumps({"current_password": "a", "new_password": "b"})), *me)


def _page(name: str, proves: str, habits: str, looks: str, group: str = "reset") -> None:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        def build() -> World:
            world = World(CASE_WORDS[proves] if vulnerable else habits, folder_to(Path(mail_folder())), twin.base, f"/{name}")
            world.sessions.update({token: user for user, token in TOKENS.items() if user in USERS})
            return world
        with twin.lock:
            world: World = twin.of(name, build)
        status, headers, text = world(req.method, req.raw_path, req.headers, req.body)
        return Reply(text, status, headers["Content-Type"])
    page(name, legs="reset_flow", proves=proves, group=group, captures=_captures(name), looks=looks,
         login=World(prefix=f"/{name}").login("alice"))(handler)


_page("recover-link", "reset_link_poisoning", "host_in_text",
      "the mail quotes the host the request named in its text; the link goes to the right one")
_page("recover-twice", "reset_token_reuse", "says_ok same_token",
      "a second click says the password was changed and changes nothing; one open token is mailed again when asked twice")
_page("recover-bare", "reset_without_token", "says_ok", "answers a request without a token as if it had worked",
      group=_TOKENS)
_page("recover-after", "reset_token_outlives_change", "says_ok",
      "answers an ended token as if it had worked", group=_TOKENS)
