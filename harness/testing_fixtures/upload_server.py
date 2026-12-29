"""An application with a file upload. `World(words)` is sound; each word gives it one flaw, or one habit that only looks like one.

  POST /files       stores a file, answers {"id", "url"}          GET /files/<id>/<name>   the file
  DELETE /files/<id>                                                GET /files               the page with the upload form

  keeps        pictures keep their metadata           mixed        a file's address serves any uploaded file by chance
  private      a file needs a session                 one_picture  an upload replaces the user's one picture (id 1)
  no_delete    a DELETE is refused                    lying_delete a DELETE says yes and does nothing
  renames      files get another name                 token        an upload needs the page's one-time token
  refuses      no upload is taken
  pages        an .html file is served as a page    as_text      it is served as text     as_download  as a page to download
  runs         a .php file is computed when read    runs_all     every file is             flaky      or not, by chance
  any_by_chance  any file is computed or not, by chance
  renders      an SVG's picture address is fetched   previews     every address in a file is fetched
  by_chance    an address in a file is fetched or not, by chance
  GET /index.php?page=home.php   a page by its name, from the server's own list
  includes     an address is fetched and run         shows        fetched and shown          sums       and every a*b worked out
  adds_ending  ".php" is put behind the name
  any_page     every file is served as a page       checks_name  a file named .html is refused
"""
from __future__ import annotations

import json
import random
import re
import secrets
import urllib.request
from email.parser import BytesParser
from typing import Any
from urllib.parse import parse_qs

from harness.models import HttpExchange

TOKEN = "Bearer t-alice"
_TYPES = {"jpg": "image/jpeg", "gif": "image/gif", "svg": "image/svg+xml"}


_PHP = re.compile(r"<\?php echo (\d+)\*(\d+); \?>")


def run_php(text: str) -> str:
    """The one statement the checks write, worked out."""
    return _PHP.sub(lambda m: str(int(m[1]) * int(m[2])), text)


def fetch(url: str) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as answer:
        return str(answer.read().decode())


class World:
    takes_bytes = True

    def __init__(self, words: str = "", *, seed: int = 0, base: str = "http://127.0.0.1:9") -> None:
        self.words, self.base, self.chance = set(words.split()), base, random.Random(seed)
        self.files: dict[int, tuple[str, bytes]] = {1: ("mine.jpg", b"\xff\xd8\xffthe user's own")}
        self.tokens: set[str] = set()
        self.fetch: Any = fetch
        self.users: tuple[str, ...] = (TOKEN,)
        self.log: list[tuple[str, str]] = []

    # -- captures -----------------------------------------------------------------------------------------------------
    def capture(self, method: str, path: str, *, status: int = 200, answer: str = "", body: str = "", kind: str = "") -> HttpExchange:
        return HttpExchange(url=self.base + path, method=method, response_status=status, response_body=answer, response_headers={"X-Powered-By": "PHP"},
                            request_headers={"Authorization": TOKEN, "Referer": self.base + "/files", **({"Content-Type": kind} if kind else {})}, request_body=body)

    def upload(self) -> HttpExchange:
        body = ('--b0\r\nContent-Disposition: form-data; name="note"\r\n\r\nhi\r\n--b0\r\nContent-Disposition: form-data; name="doc"; '
                'filename="mine.jpg"\r\nContent-Type: image/jpeg\r\n\r\nx\r\n--b0--\r\n')
        return self.capture("POST", "/files", answer='{"id": 1, "url": "/files/1/mine.jpg"}', body=body,
                            kind="multipart/form-data; boundary=b0")

    def page(self) -> HttpExchange:
        return self.capture("GET", "/index.php?page=home.php", answer="<p>Welcome</p>")

    def captures(self) -> list[HttpExchange]:
        return [self.upload(), self.capture("DELETE", "/files/7", status=204), self.page()]

    # -- the application ----------------------------------------------------------------------------------------------
    def __call__(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], Any]:
        path, _, query = path.partition("?")
        self.log.append((method, path))
        known = headers.get("authorization") in self.users
        if method == "POST" and path == "/files":
            return self._store(headers, body) if known else (401, {}, "sign in")
        if method == "GET" and path == "/index.php":
            return self._include(parse_qs(query).get("page", [""])[0])
        if method == "GET" and path == "/files":
            return self._page()
        if m := re.fullmatch(r"/files/(\d+)(?:/([^/]+))?", path):
            number = int(m[1])
            if method == "DELETE":
                return self._delete(number) if known else (401, {}, "sign in")
            if number in self.files and m[2] == self.files[number][0]:
                return self._serve(number) if known or "private" not in self.words else (401, {}, "sign in")
        return 404, {}, "not here"

    def _include(self, name: str) -> tuple[int, dict[str, str], str]:
        name += ".php" if "adds_ending" in self.words else ""
        if name.startswith("http://") and (how := self.words & {"includes", "shows", "sums"}):
            text = self.fetch(name)
            if "includes" in how:
                text = run_php(text)
            elif "sums" in how:
                text = re.sub(r"(\d+)\*(\d+)", lambda m: str(int(m[1]) * int(m[2])), run_php(text))
            return 200, {"Content-Type": "text/html"}, f"<div>{text}</div>"
        return (200, {"Content-Type": "text/html"}, "<p>Welcome</p>") if name.startswith("home.php") else (404, {}, "no such page")

    def _tool(self, name: str, text: str) -> None:
        """What a picture tool does with a file it was given."""
        seen = [url for url in re.findall(r'http://[^\s"<]+', text) if "w3.org" not in url]
        if "renders" in self.words and name.endswith(".svg"):
            seen = re.findall(r'<image[^>]*href="([^"]+)"', re.sub(r"<!--.*?-->", "", text))
        elif "by_chance" in self.words:
            seen = seen[:self.chance.random() < 0.7]
        elif "previews" not in self.words:
            seen = []
        for url in seen:
            self.fetch(url)

    def _page(self) -> tuple[int, dict[str, str], str]:
        if "token" not in self.words:
            return 404, {}, "not here"
        self.tokens.add(token := secrets.token_hex(8))
        return 200, {}, ('<form action="/files" method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" '
                         f'value="{token}"><input type="file" name="doc"><input type="submit"></form>')

    def _store(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], str]:
        message = BytesParser().parsebytes(b"Content-Type: " + headers.get("content-type", "").encode() + b"\r\n\r\n" + body)
        if not message.is_multipart():
            return 400, {}, "no file in the request"
        parts = {str(p.get_param("name", header="content-disposition")): p for p in message.get_payload()}      # type: ignore[union-attr]
        if "token" in self.words:
            token = bytes(parts["csrf"].get_payload(decode=True)).decode() if "csrf" in parts else ""   # type: ignore[union-attr]
            if token not in self.tokens:
                return 403, {}, "no token"
            self.tokens.discard(token)
        if "refuses" in self.words or "doc" not in parts:
            return 400, {}, "no such file is taken"
        name = str(parts["doc"].get_filename())     # type: ignore[union-attr]
        data = body.split(b"\r\n\r\n", 1 + list(parts).index("doc"))[-1].rpartition(b"\r\n--")[0]
        if name.endswith(".html") and "checks_name" in self.words:
            return 400, {}, "no such file is taken"
        number = 1 if "one_picture" in self.words else max(self.files) + 1
        if "renames" in self.words:
            name = f"{secrets.token_hex(4)}.{name.rpartition('.')[2]}"
        self.files[number] = (name, data)
        self._tool(name, data.decode("utf-8", "replace"))
        return 201, {"Content-Type": "application/json"}, json.dumps({"id": number, "url": f"/files/{number}/{name}"})

    def _delete(self, number: int) -> tuple[int, dict[str, str], str]:
        if "no_delete" in self.words:
            return 405, {}, "no"
        if "lying_delete" not in self.words:
            self.files.pop(number, None)
        return 204, {}, ""

    def _serve(self, number: int) -> tuple[int, dict[str, str], bytes]:
        name, data = self.files[self.chance.choice([n for n in self.files if n > 1]) if "mixed" in self.words else number]
        if "keeps" not in self.words and data[2:4] == b"\xff\xe1":         # the EXIF block goes
            data = data[:2] + data[4 + int.from_bytes(data[4:6], "big"):]
        if "runs_all" in self.words or name.endswith(".php") and ("runs" in self.words or "flaky" in self.words and self.chance.random() < 0.9):
            data = run_php(data.decode("utf-8", "replace")).encode()
        if "any_by_chance" in self.words and self.chance.random() < 0.5:
            data = run_php(data.decode("utf-8", "replace")).encode()
        kind = _TYPES.get(name.rpartition(".")[2], "application/octet-stream")
        if "any_page" in self.words or name.endswith(".html") and self.words & {"pages", "as_download"}:
            kind = "text/html"
        elif name.endswith(".html") and "as_text" in self.words:
            kind = "text/plain"
        return 200, {"Content-Type": kind, "X-Content-Type-Options": "nosniff", **(
            {"Content-Disposition": "attachment"} if "as_download" in self.words else {})}, data
