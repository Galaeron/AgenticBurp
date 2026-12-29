"""An application whose values end in a mail, in a command to its mail server, in an exported table or in an output
format. `World(words)` is sound; each word gives it one flaw, or one habit that only looks like one. Its mails go to
`deliver(address, raw)`, as in reset_server.

  mail     raw_header   the name stands in the subject as it came          known_header  the same, own headers dropped
           refuse       a line break is refused                            fold          a line break becomes a folded header
           encode       the subject is encoded (RFC 2047)                  bare_return   line feeds go, carriage returns stay
           (the message, which is mail text, always keeps its lines)
  webmail  raw_command  the folder stands in the IMAP command as it came   bare_word     the same without quotes
           lists        every page shows the server's capabilities         quiet         the server's answers are not shown
           says_ok      every line of the value comes back with "OK" behind it
  export   raw_cells    values go into the table as they came              signs_only    only = + - are guarded
           drops_sign   a sign in front is taken away                      refuse_sign   such a value is refused
           as_json      the download is JSON                               own_only      an export holds the caller's own notes
           no_delete    a note cannot be deleted
  greeting c_format, percent, braces, named   an output function takes the value as its format
           fails        a directive gives an error page                    decodes       the page shows %25 as %
  turns    every second request is answered as if there were no flaw
"""
from __future__ import annotations

import csv
import io
import itertools
import json
import random
import re
import zipfile
from collections.abc import Callable
from email.header import Header
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit
from xml.sax.saxutils import escape

from harness.models import HttpExchange

ADDRESSES = {"alice": "alice@shop.test", "bob": "bob@shop.test"}
TOKENS = {"alice": "tok-out-alice-51c0", "bob": "tok-out-bob-77de"}
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
_JSON = {"Content-Type": "application/json"}
_FLAWS = frozenset("raw_header known_header raw_command bare_word raw_cells signs_only c_format percent braces named".split())
_CAPABILITIES = "* CAPABILITY IMAP4rev1 IDLE"
_FOLDERS = ("INBOX", "Sent")


def _form(body: str) -> dict[str, str]:
    """The fields of a JSON object, everything as text; anything else has none."""
    try:
        doc = json.loads(body)
    except ValueError:
        return {}
    return {k: v if isinstance(v, str) else json.dumps(v) for k, v in doc.items()} if isinstance(doc, dict) else {}


def workbook(rows: list[list[str]], formulas: bool) -> bytes:
    """An XLSX with one sheet; with `formulas`, a value that starts with = is a formula cell, as spreadsheet libraries write it."""
    def cell(value: str) -> str:
        if formulas and value.startswith("="):
            return f"<c><f>{escape(value[1:])}</f><v>0</v></c>"
        return f'<c t="inlineStr"><is><t xml:space="preserve">{escape(value)}</t></is></c>'
    sheet = "".join(f"<row>{''.join(map(cell, row))}</row>" for row in rows)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("xl/worksheets/sheet1.xml", '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                         f"<sheetData>{sheet}</sheetData></worksheet>")
    return out.getvalue()


class World:
    def __init__(self, words: str = "", deliver: Callable[[str, bytes], None] = lambda _a, _m: None, base: str = "",
                 prefix: str = "", seed: int = 0, tokens: dict[str, str] | None = None) -> None:
        self.words, self.deliver, self.base, self.prefix = set(words.split()), deliver, base, prefix
        self.tokens = tokens or TOKENS
        self.notes: dict[int, dict[str, str]] = {1: {"title": "Milk", "note": "two bottles", "owner": "bob"}}
        self.ids = itertools.count(2)
        self.seen: list[tuple[str, str, str]] = []
        self.mails: list[tuple[str, bytes]] = []
        self.random, self.phase = random.Random(seed), seed % 2       # whose turn is first
        self.commands: list[str] = []       # what the mail server was told

    def __call__(self, method: str, path: str, headers: dict[str, str], body: str) -> tuple[int, dict[str, str], Any]:
        self.seen.append((method, path, body))
        words = self.words
        if "turns" in words and (len(self.seen) + self.phase) % 2:
            words = words - _FLAWS
        parts = urlsplit(path)
        where = parts.path.removeprefix(self.prefix)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        user = next((u for u, t in self.tokens.items() if headers.get("authorization") == f"Bearer {t}"), "")
        if where == "/invite" and method == "POST":
            return self.invite(_form(body), words)
        if where == "/contact" and method == "POST":
            return self.invite({"email": ADDRESSES["alice"], **dict(parse_qsl(body, keep_blank_values=True))}, words)
        if where == "/webmail/list":
            return self.webmail(query.get("mailbox", "INBOX"), words)
        if where.startswith("/api/notes"):
            return self.note(method, where.removeprefix("/api/notes"), body, user, words)
        if where == "/hello":
            return self.greet(query.get("name", ""), words)
        return 404, {}, "<p>No such page.</p>"

    # -- a mail ------------------------------------------------------------------------------------------------

    def invite(self, form: dict[str, str], words: set[str]) -> tuple[int, dict[str, str], str]:
        to, name = form.get("email", ""), form.get("name", "")
        if words & {"refuse"} and re.search(r"[\r\n]", name + to) or not re.match(r"[^\s@]+@[^\s@]+", to):
            return 400, _JSON, '{"error": "no line breaks, please"}'
        if "fold" in words:
            name = re.sub(r"\r?\n", "\r\n ", name)
        elif "bare_return" in words:
            name = name.replace("\n", "")
        elif not words & {"raw_header", "known_header", "encode"}:
            name = re.sub(r"[\r\n]+", " ", name)
        to = re.sub(r"[\r\n].*", "", to, flags=re.S)
        subject = Header(f"{name} invites you", "utf-8").encode() if "encode" in words else f"{name} invites you"
        head = [f"To: {to}", *re.split(r"\r?\n(?! )", f"Subject: {subject}")]
        copies = [line[4:].strip() for line in head if line.lower().startswith("bcc:")]
        head = [line for line in head if not line.lower().startswith("bcc:")
                and ("known_header" not in words or not line.startswith("X-"))]
        raw = "\r\n".join(["From: shop@shop.test", *head, "", f"{form.get('name', '')} wrote:", form.get("message", ""), ""])
        for address in dict.fromkeys([to, *copies]):
            self.mails.append((address, raw.encode()))
            self.deliver(address, raw.encode())
        return 200, _JSON, '{"sent": true}'

    # -- a webmail -----------------------------------------------------------------------------------------------

    def _imap(self, sent: str) -> list[str]:
        """What a mail server answers to these lines."""
        answers = []
        for line in filter(None, sent.split("\r\n")):
            self.commands.append(line)
            tag, _, rest = line.partition(" ")
            verb, _, what = rest.partition(" ")
            name = re.match(r'"([^"]*)"|(\S*)', what)
            folder = (name[1] or name[2] or "") if name else ""
            if verb == "NOOP" and not what.strip('" '):
                answers.append(f"{tag} OK NOOP completed")
            elif verb == "CAPABILITY" and not what:
                answers += [_CAPABILITIES, f"{tag} OK done"]
            elif verb in ("SELECT", "STATUS") and folder:
                answers.append(f"{tag} OK done" if folder in _FOLDERS else f"{tag} NO Mailbox does not exist: {folder}")
            else:
                answers.append(f"{tag} BAD unknown command or arguments")
        return answers

    def webmail(self, folder: str, words: set[str]) -> tuple[int, dict[str, str], str]:
        if "says_ok" in words:
            return 200, {}, "<ul>" + "".join(f"<li>{escape(line)} OK</li>" for line in re.split(r"[\r\n]+", folder)) + "</ul>"
        if not words & {"raw_command", "bare_word"}:
            folder = re.sub(r'[\r\n"\\]', " ", folder)
        told = self._imap(f"A7 SELECT {folder}\r\n" if "bare_word" in words else f'A7 SELECT "{folder}"\r\n')
        shown = [] if "quiet" in words else [a for a in told if a != "A7 OK done"]
        if "lists" in words:
            shown.append(_CAPABILITIES)
        return 200, {}, f"<h1>Folder {escape(folder)}</h1><pre>{escape(chr(10).join(shown))}</pre>"

    # -- notes and their export ----------------------------------------------------------------------------------

    def note(self, method: str, rest: str, body: str, user: str, words: set[str]) -> tuple[int, dict[str, str], Any]:
        if not user:
            return 401, _JSON, '{"error": "sign in"}'
        if rest.startswith("/export"):
            return self.export("xlsx" in rest, user, words)
        if method == "POST" and not rest:
            form = _form(body)
            title = str(form.get("title", ""))
            if "refuse_sign" in words and re.match(r"[\s=+\-@]", title):
                return 422, _JSON, '{"error": "a title starts with a letter"}'
            ident = next(self.ids)
            self.notes[ident] = {"title": title, "note": str(form.get("note", "")), "owner": user}
            return 201, _JSON, json.dumps({"id": ident, **self.notes[ident]})
        ident = int(rest.strip("/") or 0) if rest.strip("/").isdigit() else 0
        if ident not in self.notes or self.notes[ident]["owner"] != user:
            return 404, _JSON, '{"error": "no such note"}'
        if method == "DELETE":
            if "no_delete" in words:
                return 409, _JSON, '{"error": "not now"}'
            del self.notes[ident]
            return 204, _JSON, ""
        return 200, _JSON, json.dumps({"id": ident, **self.notes[ident]})

    @staticmethod
    def _guarded(value: str, words: set[str]) -> str:
        if "raw_cells" in words:
            return value
        if "drops_sign" in words:
            return value.lstrip("=+-@\t\r")
        return f"'{value}" if value[:1] in ("=+-" if "signs_only" in words else "=+-@\t\r") and value else value

    def export(self, xlsx: bool, user: str, words: set[str]) -> tuple[int, dict[str, str], Any]:
        held = [n for n in self.notes.values() if "own_only" not in words or n["owner"] == user]
        if "as_json" in words:
            return 200, {**_JSON, "Content-Disposition": 'attachment; filename="notes.csv"'}, json.dumps(held)
        rows = [["title", "note", "owner"], *([self._guarded(v, words) for v in n.values()] for n in held)]
        if xlsx:
            plain = [["title", "note", "owner"], *(list(n.values()) for n in held)]
            return 200, {"Content-Type": XLSX}, workbook(plain, "raw_cells" in words)
        out = io.StringIO(newline="")
        csv.writer(out, quoting=csv.QUOTE_ALL).writerows(rows)
        return 200, {"Content-Type": "text/csv; charset=utf-8"}, out.getvalue()

    # -- a greeting ------------------------------------------------------------------------------------------------

    def _printf(self, text: str) -> str:
        """The few directives of C's printf the tests need, with what lies on the stack as arguments."""
        def one(found: re.Match[str]) -> str:
            if found[0] == "%%":
                return "%"
            return format(self.random.getrandbits(32), "x").rjust(int(found[2] or 0), "0" if found[1] else " ")
        return re.sub(r"%%|%(0?)(\d*)x", one, text)

    def greet(self, name: str, words: set[str]) -> tuple[int, dict[str, str], str]:
        shown = name
        try:
            if "c_format" in words:
                shown = self._printf(name)
            elif "percent" in words:
                shown = name % ("a visitor of the shop",)
            elif "braces" in words:
                shown = name.format("a visitor of the shop")
            elif "named" in words:
                shown = name.format(user="a visitor of the shop")
            elif "fails" in words and re.search(r"(?<!%)(?:%%)*%[0-9a-z]", name):
                raise ValueError("directive")
        except (ValueError, TypeError, IndexError, KeyError, AttributeError):
            if "fails" in words or "percent" in words:
                return 500, {}, "<p>Something went wrong.</p>"
        if "decodes" in words:
            shown = unquote(shown)
        return 200, {}, f"<p>Hello {escape(shown)}</p>"

    # -- what was captured --------------------------------------------------------------------------------------------

    def capture(self, method: str, path: str, body: str = "", user: str = "", kind: str = "application/json") -> HttpExchange:
        """The request and its answer from an earlier day; the application's state stays as it was."""
        headers = {"Content-Type": kind} if body else {}
        if user:
            headers["Authorization"] = f"Bearer {self.tokens[user]}"
        status, sent, text = World(prefix=self.prefix, tokens=self.tokens)(
            method, self.prefix + path, {k.lower(): v for k, v in headers.items()}, body)
        return HttpExchange(url=self.base + self.prefix + path, method=method, request_headers=headers, request_body=body,
                            response_status=status, response_headers=sent,
                            response_body=text.decode("latin-1") if isinstance(text, bytes) else text)

    def invitation(self, email: str = ADDRESSES["alice"], **more: str) -> HttpExchange:
        return self.capture("POST", "/invite", json.dumps({"email": email, "name": "Ann", "message": "come and see", **more}))

    def exports(self, name: str = "export.csv", users: str = "bob") -> list[HttpExchange]:
        """The export as each of `users` sees it, then alice's note, made and deleted."""
        return [*(self.capture("GET", f"/api/notes/{name}", user=u) for u in users.split()),
                self.capture("POST", "/api/notes", json.dumps({"title": "Bread", "note": "one loaf"}), "alice"),
                HttpExchange(url=f"{self.base}{self.prefix}/api/notes/2", method="DELETE", response_status=204,
                             request_headers={"Authorization": f"Bearer {self.tokens['alice']}"})]


__all__ = ["ADDRESSES", "TOKENS", "World", "workbook"]
