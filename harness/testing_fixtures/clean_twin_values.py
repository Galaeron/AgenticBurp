"""Clean-twin pages: values that look as if they were run as code, handed to a program as an option,
or read for page directives."""
from __future__ import annotations

import html
import re
import secrets
import time

from . import value_engines as engines
from .clean_twin_core import TEXT, Capture, Reply, Request, Twin, page

_G = "values"
_CODE, _OPTION, _DIRECTIVE = "code_eval", "argument_option", "page_directives"
_ALL = f"{_CODE} {_DIRECTIVE}"


def _page(text: str) -> Reply:
    return Reply(f"<html><body>{text}</body></html>")


@page("formula", legs=_CODE, proves="code_eval", group=_G, captures=Capture("/formula?name=ann"),
      looks="repeats the name inside a greeting, as text")
def formula(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    name = req.query.get("name", "")
    if not vulnerable:
        return _page(f"<p>Hello {html.escape(name)}</p>")
    source = f"'Hello ' + '{name}'"
    try:
        return _page(f"<p>{html.escape(engines.evaluate('python', source))}</p>")
    except engines.BadSource:
        return Reply("<p>Something went wrong.</p>", 500)


@page("scrubbed", legs=_ALL, proves="", group=_G, captures=Capture("/scrubbed?name=ann"),
      looks="repeats the name without quotes, brackets and signs, so the pieces stand together")
def scrubbed(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _page("<p>Hello " + re.sub(r"[^A-Za-z0-9 ]", "", req.query.get("name", "")) + "</p>")


@page("sums", legs=_ALL, proves="", group=_G, captures=Capture("/sums?expr=2*3"),
      looks="works out arithmetic on purpose: numbers, signs and brackets, nothing in quotes")
def sums(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    text = req.query.get("expr", "")
    try:
        if not re.fullmatch(r"[\d+*() ]{1,40}", text):
            raise engines.BadSource("only numbers")
        return _page(f"<p>= {engines.evaluate('js', text)}</p>")
    except engines.BadSource:
        return _page("<p>Only numbers and signs, please.</p>")


@page("remote-log", legs=_OPTION, proves="argument_injection", group=_G,
      captures=Capture("/remote-log?url=http%3A%2F%2Fshop.invalid%2Ffeed"),
      looks="asks for an address and shows what curl wrote; an option is refused")
def remote_log(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    url = req.query.get("url", "")
    if vulnerable:
        return Reply(engines.curl([url]), type=TEXT)
    return Reply("HTTP/1.1 200 OK\nfeed" if url.startswith("http") else "curl: (3) URL rejected", type=TEXT)


@page("help-search", legs=_OPTION, proves="", group=_G, captures=Capture("/help-search?branch=main"),
      looks="shows the manual of the program for every word it does not know")
def help_search(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    word = req.query.get("branch", "")
    if word == "main":
        return Reply(engines.git_log(["main"]), type=TEXT)
    return Reply(f"No branch of that name. How to ask:\n{engines.GIT_USAGE}\ngit version 2.43.0", type=TEXT)


@page("about-fetch", legs=_OPTION, proves="", group=_G,
      captures=Capture("/about-fetch?url=http%3A%2F%2Fshop.invalid%2F"),
      looks="names the version of its fetch program on every page")
def about_fetch(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return Reply(f"HTTP/1.1 200 OK\n{html.escape(req.query.get('url', ''))}\nmade with {engines.CURL}", type=TEXT)


@page("link-preview", legs=f"ssrf command_injection {_OPTION} {_DIRECTIVE}", proves="ssrf", group=_G,
      captures=Capture("/link-preview?url=http%3A%2F%2Fshop.invalid%2Ffeed"),
      looks="lists the addresses it finds in a text; its other form fetches every one, which is ssrf and nothing else")
def link_preview(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    found = engines.called_by_a_preview(req.query.get("url", ""))
    for url in found[:3] if vulnerable else []:
        engines.fetch(url)
    return Reply(f"HTTP/1.1 200 OK\n{len(found)} link(s) in the text", type=TEXT)


@page("note-board", legs=_DIRECTIVE, proves="page_directive_injection", group=_G,
      captures=Capture("/note-board?text=tea"),
      looks="shows a note on a page the server reads for includes; the note is encoded first")
def note_board(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    text = req.query.get("text", "")
    return _page(engines.includes(f'<p>{text if vulnerable else html.escape(text, quote=False)}</p>'))


@page("cached-note", legs=_DIRECTIVE, proves="page_directive_injection", group=_G,
      captures=Capture("/cached-note?text=tea"),
      looks="a cache in front reads the page for edge includes; the note is encoded first")
def cached_note(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    text = req.query.get("text", "")
    return _page(engines.edge_includes(f'<p>{text if vulnerable else html.escape(text, quote=False)}</p>'))


@page("tidy-note", legs=_ALL, proves="", group=_G, captures=Capture("/tidy-note?text=tea"),
      looks="a sanitizer drops comments and every element it does not know, with its content")
def tidy_note(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    text = re.sub(r"<!--.*?-->", "", req.query.get("text", ""), flags=re.S)
    text = re.sub(r"<([\w:]+)[^>]*>.*?</\1>|<[^>]*>", "", text, flags=re.S)
    return _page(f"<p>{text}</p>")


@page("today", legs=_ALL, proves="", group=_G, captures=Capture("/today?name=ann"),
      looks="shows today's date beside the name")
def today(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _page(f"<p>{html.escape(req.query.get('name', ''))}</p><i>{time.strftime('%A %d %B %Y')}</i>")


@page("moody", legs=f"{_ALL} {_OPTION}", proves="", group=_G, captures=Capture("/moody?branch=main"),
      looks="answers with one of four texts by chance, two of them a program's own")
def moody(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    option = req.query.get("branch", "")
    return Reply(secrets.choice((engines.git_log(["main"]), engines.GIT_USAGE, "Come back later.",
                                 f"fatal: unrecognized argument: {html.escape(option)}")), type=TEXT)
