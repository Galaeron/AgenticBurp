"""Clean-twin pages: input that looks like it reaches an interpreter, and does not."""
from __future__ import annotations

import html
import json
import re
import sqlite3
import urllib.request
from collections.abc import Callable
from urllib.parse import quote, unquote, urlsplit

from .clean_twin_core import HTML, JSON, TEXT, Capture, Reply, Request, Twin, page
from .value_engines import called_by_unpickling

_G = "injection"
_PRODUCTS = [("lamp", "home"), ("desk", "home"), ("chair", "home"), ("rug", "floor"), ("sofa", "living")]


def _fetch(url: str) -> None:
    """What a server-side fetch does; only loopback is ever reached."""
    if urlsplit(url).hostname == "127.0.0.1":
        try:
            urllib.request.urlopen(url, timeout=2).read(64)     # nosec B310 - loopback only
        except (OSError, ValueError):
            pass


def _db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE items(name TEXT, room TEXT)")
    db.executemany("INSERT INTO items VALUES (?,?)", _PRODUCTS)
    return db


@page("sql-search", legs="inband_injection sqlmap", proves="sqli", group=_G,
      captures=Capture("/sql-search?room=home"),
      looks="echoes the term and lists rows; the term is a bound parameter")
def sql_search(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    room = req.query.get("room", "")
    with twin.lock:
        db = twin.of("sql-search", _db)
        try:
            if vulnerable:
                rows = db.execute(f"SELECT name FROM items WHERE room='{room}'").fetchall()
            else:
                rows = db.execute("SELECT name FROM items WHERE room=?", (room,)).fetchall()
        except sqlite3.Error:
            rows = []
    items = "".join(f"<li>{name}</li>" for (name,) in rows)
    return Reply(f"<html><body><p>{len(rows)} results for {html.escape(room)}</p><ul>{items}</ul></body></html>")


_PEOPLE = [{"cn": n, "objectClass": "person"} for n in ("ann", "ben", "cat")]


def _ldap(text: str) -> list[dict[str, str]]:
    """Search a tiny directory with an RFC 4515 filter (and, or, not, equality)."""
    def node(i: int) -> tuple[Callable[[dict[str, str]], bool], int]:
        if text[i] != "(":
            raise ValueError("bad search filter")
        op = text[i + 1]
        if op in "&|!":
            parts: list[Callable[[dict[str, str]], bool]] = []
            i += 2
            while text[i] == "(":
                part, i = node(i)
                parts.append(part)
            if text[i] != ")" or not parts:
                raise ValueError("bad search filter")
            tests: dict[str, Callable[[dict[str, str]], bool]] = {
                "&": lambda e: all(p(e) for p in parts), "|": lambda e: any(p(e) for p in parts),
                "!": lambda e: not parts[0](e)}
            return tests[op], i + 1
        end = text.index(")", i)
        key, _, value = text[i + 1:end].partition("=")
        if "(" in value or not key:
            raise ValueError("bad search filter")
        value = re.sub(r"\\([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), value) if value != "*" else value
        return (lambda e: key in e and (value == "*" or e[key].lower() == value.lower())), end + 1
    try:
        test, end = node(0)
    except (IndexError, ValueError):
        raise ValueError("bad search filter") from None
    if end != len(text):
        raise ValueError("bad search filter")
    return [e for e in _PEOPLE if test(e)]


@page("directory", legs="inband_injection", proves="ldap_injection", group=_G,
      captures=Capture("/directory?cn=ann"),
      looks="a directory lookup by name; the name is escaped as RFC 4515 asks")
def directory(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    cn = req.query.get("cn", "")
    if not vulnerable:
        cn = re.sub(r"[\\*()\0]", lambda m: f"\\{ord(m[0]):02x}", cn)
    try:
        found = _ldap(f"(&(cn={cn})(objectClass=person))")
    except ValueError as exc:
        return Reply({"error": str(exc)}, 500)
    return Reply({"entries": [e["cn"] for e in found]})


@page("nosql-lookup", legs="nosql", proves="nosql", group=_G,
      captures=Capture("/nosql-lookup?sku=A1"),
      looks="a document lookup that takes sku[$ne]-shaped input; only the plain value is read")
def nosql_lookup(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    stock = {"A1": "lamp", "B2": "desk", "C3": "rug"}
    match = {k: v for k, v in stock.items() if k == req.query.get("sku")}
    if vulnerable:
        for key, value in req.query.items():
            op = re.fullmatch(r"sku\[\$(\w+)\]", key)
            if op:
                tests: dict[str, Callable[[str], bool]] = {
                    "ne": lambda k: k != value, "gt": lambda k: k > value, "eq": lambda k: k == value,
                    "regex": lambda k: re.search(value, k) is not None,
                    "in": lambda k: k in value.split(","), "nin": lambda k: k not in value.split(","),
                    "exists": lambda k: value not in ("false", "0")}
                test = tests.get(op[1])
                try:
                    match = {k: v for k, v in stock.items() if test and test(k)}
                except re.error:
                    match = {}
    return Reply({"items": [{"sku": k, "name": v} for k, v in match.items()]})


@page("ping", legs="command_injection", proves="command_injection", group=_G,
      captures=Capture("/ping?host=web1"),
      looks="echoes a sanitised host into what looks like command output; no command runs")
def ping(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    host = req.query.get("host", "")
    if not vulnerable:
        cleaned = re.sub(r"[;|&^$`%<>\\\n]", "", host)
        return Reply(f"<html><body><pre>PING {html.escape(cleaned)}: queued</pre></body></html>")
    out = []        # a shell's printf, echo and whoami, emulated: nothing is executed
    for segment in re.split(r"[;|&\n]", f"ping -c1 {host}"):
        words = segment.split()
        if words[:1] == ["whoami"]:
            out.append("www-data")
        elif words[:1] == ["printf"] and len(words) > 1:
            out.append(words[1].replace("%s", "".join(words[2:]), 1))
        elif words[:1] == ["echo"]:
            out.append(" ".join(words[1:]).replace("^", ""))
    return Reply("<html><body><pre>" + "\n".join(out) + "</pre></body></html>")


@page("greeting", legs="ssti", proves="ssti", group=_G,
      captures=Capture("/greeting?who=ann"),
      looks="echoes the name, braces included, as text")
def greeting(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    name = req.query.get("who", "")
    if vulnerable:
        name = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", lambda m: str(int(m[1]) * int(m[2])), name)
    return Reply(f"<html><body><p>Hello {html.escape(name)}</p></body></html>")


_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


@page("docs", legs="path_traversal", proves="path_traversal", group="links",
      captures=Capture("/docs?file=guide.txt"),
      looks="an unknown file falls back to a guide that quotes a passwd line on every answer")
def docs(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    name = req.query.get("file", "")
    if vulnerable:
        parts: list[str] = ["srv", "docs"]
        for segment in re.split(r"[\\/]+", unquote(name)):
            if segment == "..":
                parts = parts[:-1]
            elif segment not in ("", "."):
                parts.append(segment)
        if "/".join(parts).endswith("etc/passwd"):
            return Reply(_PASSWD, type=TEXT)
        return Reply("Guide: keep the server patched.", 200 if name == "guide.txt" else 404, TEXT)
    return Reply("Guide: an account line looks like root:x:0:0:root:/root:/bin/sh. Never expose the file.",
                 type=TEXT)


@page("import-xml", legs="xxe", proves="xxe", group="links",
      captures=Capture("/import-xml", "POST", body="<?xml version='1.0'?><order><item>lamp</item></order>",
                       type="application/xml"),
      looks="takes XML and echoes the item; the parser refuses a DOCTYPE")
def import_xml(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    entity = re.search(r"<!ENTITY\s+(?:%\s+)?\w+\s+SYSTEM\s+[\"']([^\"']+)", req.body)
    if vulnerable and entity:
        _fetch(entity[1])
    if not vulnerable and "<!DOCTYPE" in req.body.upper():
        return Reply("<error>document type declarations are not allowed</error>", 400, "application/xml")
    item = re.search(r"<item>([^<&]*)</item>", req.body)
    return Reply(f"<ok>{item[1] if item else ''}</ok>", type="application/xml")


@page("preview", legs="ssrf", proves="ssrf", group="links",
      captures=Capture("/preview?url=https%3A%2F%2Fshop.invalid%2Fa"),
      looks="takes a URL and answers as if it had loaded it; nothing is fetched")
def preview(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    url = req.query.get("url", "")
    if vulnerable:
        _fetch(url)
    return Reply(f"<html><body><p>Preview queued for {html.escape(url)}</p></body></html>")


# base64 of a pickled {'theme': 'dark'}
_PICKLE = "gASVEwAAAAAAAAB9lIwFdGhlbWWUjARkYXJrlHMu"


@page("prefs", legs="deserialization_oob", proves="deserialization", group=_G,
      captures=Capture("/prefs", headers=(("Cookie", f"prefs={_PICKLE}"),)),
      looks="sends a pickle-shaped cookie; the server compares it with a stored value, never loads it")
def prefs(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    import base64
    raw = req.cookies.get("prefs", "")
    if vulnerable:
        try:        # what loading the pickle would fetch, read from its bytes: nothing is loaded
            found = called_by_unpickling(base64.b64decode(unquote(raw) + "=="))
        except ValueError:
            found = []
        for url in found:
            _fetch(url)
    return Reply({"theme": "dark" if raw == _PICKLE else "light"})


@page("go", legs="open_redirect", proves="open_redirect", group="links",
      captures=Capture("/go?next=home"),
      looks="redirects where the parameter says, but only to a path on its own host")
def go(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    target = req.query.get("next", "home")
    if not vulnerable and not re.fullmatch(r"[a-z]+", target):
        target = "/"
    return Reply("", 302, headers={"Location": quote(target, safe=":/?=&%@#")})


@page("lang", legs="header_injection", proves="header_injection", group=_G,
      captures=Capture("/lang?code=en"),
      looks="copies the parameter into a response header, line breaks removed")
def lang(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    code = req.query.get("code", "")
    if not vulnerable:
        code = re.sub(r"[^\w-]", "", code)
    return Reply("<html><body><p>Language saved</p></body></html>", raw_head=f"X-Language: {code}\r\n")


@page("find", legs="browser_xss", proves="xss", group="browser",
      captures=Capture("/find?q=lamp"),
      looks="echoes the search term, escaped")
def find(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    q = req.query.get("q", "")
    return Reply(f"<html><body><h1>Results for {q if vulnerable else html.escape(q)}</h1></body></html>",
                 headers={"Content-Security-Policy": None} if vulnerable else {})


@page("tabs", legs="dom_xss", proves="dom_xss", group="browser",
      captures=Capture("/tabs"),
      looks="a script copies location.hash into the page, as text")
def tabs(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if vulnerable:
        return Reply("<html><body><div id=out></div><script>document.getElementById('out')."
                     "innerHTML = decodeURIComponent(location.hash.slice(1));</script></body></html>",
                     headers={"Content-Security-Policy": None})
    if req.path == "/tabs/show.js":
        return Reply("document.getElementById('out').textContent = decodeURIComponent(location.hash.slice(1));",
                     type="application/javascript")
    return Reply("<html><body><div id=out></div><script src='/tabs/show.js'></script></body></html>")


@page("comments", legs="stored_xss", proves="xss", group="browser",
      captures=Capture("/comments", "POST", body=json.dumps({"text": "nice lamp"}), type=JSON),
      looks="stores a comment and shows it to everyone, escaped")
def comments(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    stored = twin.of("comments", lambda: ["first"])
    if req.method == "POST":
        with twin.lock:
            stored.append(str(req.data.get("text", "")))
        return Reply({"ok": True}, 201)
    shown = "".join(f"<div>{c if vulnerable else html.escape(c)}</div>" for c in list(stored))
    return Reply(f"<html><body>{shown}</body></html>", type=HTML,
                 headers={"Content-Security-Policy": None} if vulnerable else {})

