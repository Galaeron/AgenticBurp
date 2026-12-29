"""Clean-twin pages about values that change a mail, a mail command, an exported table or an output format (P14). The
application is output_server.World; its mails are `.eml` files in the folder of clean_twin_reset, which the run's mailbox reads.

Each page has habits that look like a flaw and are none; its vulnerable form has one flaw instead.
"""
from __future__ import annotations

import json
from pathlib import Path

from .clean_twin_core import TOKENS, Capture, Reply, Request, Twin, page
from .clean_twin_reset import mail_folder
from .output_server import ADDRESSES, World
from .reset_server import folder_to

_ALL = "mail_header mail_command export_formula format_string"
_JSON = "application/json"


def _page(name: str, proves: str, flaw: str, habits: str, captures: tuple[Capture, ...], looks: str) -> None:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        with twin.lock:
            world: World = twin.of(name, lambda: World(flaw if vulnerable else habits, folder_to(Path(mail_folder())), twin.base,
                                                       f"/{name}", tokens=TOKENS))
            status, headers, text = world(req.method, req.raw_path, req.headers, req.body)
        kind = headers.pop("Content-Type", "text/html; charset=utf-8")
        return Reply(text, status, kind, headers)
    page(name, legs=_ALL, proves=proves, group="outputs", captures=captures, looks=looks)(handler)


_INVITE = json.dumps({"email": ADDRESSES["alice"], "name": "Ann", "message": "come and see"})


def _notes(name: str, export: str) -> tuple[Capture, ...]:
    note = Capture(f"/{name}/api/notes", "POST", "alice", json.dumps({"title": "Bread", "note": "one loaf"}), _JSON)
    return (Capture(f"/{name}/api/notes/{export}", user="bob"), Capture(f"/{name}/api/notes/{export}", user="alice"), note,
            Capture(f"/{name}/api/notes/2", "DELETE", "alice"))


_page("invite-friend", "mail_header_injection", "raw_header", "fold",
      (Capture("/invite-friend/invite", "POST", body=_INVITE, type=_JSON),),
      "a line break in the name becomes a folded line of the subject, and the mail's text repeats it")
_page("read-mail", "mail_command_injection", "raw_command", "lists",
      (Capture("/read-mail/webmail/list?mailbox=INBOX"),),
      "shows the mail server's list of capabilities and its error for an unknown folder on every page")
_page("notes-csv", "formula_injection", "raw_cells", "", _notes("notes-csv", "export.csv"),
      "keeps a value that starts with = and puts an apostrophe in front of it in the export")
_page("notes-json", "", "", "raw_cells as_json", _notes("notes-json", "export.csv"),
      "a download named .csv that is JSON, with the value as it came")
_page("notes-xlsx", "formula_injection", "raw_cells", "", _notes("notes-xlsx", "export.xlsx"),
      "a workbook whose cells hold such values as text")
_page("greet", "format_string", "c_format", "decodes", (Capture("/greet/hello?name=ann"),),
      "repeats a directive in the page, with %% shown as it came")
