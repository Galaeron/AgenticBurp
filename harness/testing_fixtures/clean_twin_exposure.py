"""Clean-twin pages: answers that look like a leak, and are not."""
from __future__ import annotations

import json
from collections.abc import Iterable
from urllib.parse import unquote

from .clean_twin_core import JSON, TEXT, Capture, Reply, Request, Twin, page

_G = "exposure"
_TRACE = ("Traceback (most recent call last):\n  File \"/srv/shop/app.py\", line 41, in checkout\n"
          "    total = cart.total()\nTypeError: unsupported operand type(s) for +: 'int' and 'NoneType'\n")


@page("oops", legs="verbose_error error_handling", proves="stack_trace", group=_G,
      passive=True, captures=Capture("/oops"),
      looks="an error page with a fixed text about errors, line numbers and a support code")
def oops(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if vulnerable:
        return Reply(_TRACE, 500, TEXT)
    return Reply("<html><body><h1>Something went wrong</h1><p>An error occurred at line 41 of your order "
                 "form. Our staff can trace it with code SHOP-0041.</p></body></html>", 500)


@page("changelog", legs="verbose_error", proves="", group=_G, captures=Capture("/changelog"),
      looks="release notes that name exceptions and a stack trace in prose")
def changelog(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    text = ("Fixed: the export no longer raises TypeError. A stack trace was once shown to shoppers "
            "when a cart was empty; it is now kept in the log.")
    return Reply(f"<html><body><pre>{text}</pre></body></html>")


@page("plain", legs="security_headers", proves="missing_headers", group=_G, passive=True,
      captures=Capture("/plain"),
      looks="an ordinary page; its headers are all there")
def plain(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return Reply("<html><body><p>Opening hours: 9 to 5.</p></body></html>",
                 headers={"X-Content-Type-Options": None} if vulnerable else {})


_LISTED = {"readme.md": "# Readme\nInstall with make.\n", "guide.md": "# Guide\nStep one: open the box.\n"}
_LEAK = "[database]\nhost = db.internal\npassword = fixture-s3cret\n"


def _index(directory: str, names: Iterable[str]) -> str:
    rows = "".join(f'<li><a href="{directory}/{n}">{n}</a></li>' for n in names)
    return (f"<!DOCTYPE html><html><head><title>Index of {directory}</title></head><body>"
            f"<h1>Index of {directory}</h1><ul>{rows}</ul></body></html>")


@page("manuals", legs="listing_exposure content_exposure", proves="info_disclosure", group=_G,
      captures=Capture("/manuals"),
      looks="a page that lists files; they are the public manuals, on a page of the shop's own")
def manuals(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    files = {**_LISTED, "app.conf.bak": _LEAK} if vulnerable else _LISTED
    name = req.path[len("/manuals"):].strip("/")
    if name:
        return Reply(files[name], type=TEXT) if name in files else Reply("Not found", 404, TEXT)
    if vulnerable:
        return Reply(_index("/manuals", files))
    rows = "".join(f'<li><a href="/manuals/{n}">{n}</a></li>' for n in files)
    return Reply(f"<html><head><title>Manuals</title></head><body><h1>Manuals</h1><ul>{rows}</ul></body></html>")


@page("archive", legs="filter_bypass listing_exposure", proves="poison_null_byte",
      group=_G, captures=Capture("/archive"),
      looks="a JSON list with a file it refuses to serve; no spelling of the name gets it")
def archive(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    files = {**_LISTED, "app.conf.bak": _LEAK}
    raw = req.raw_path.split("?", 1)[0][len("/archive"):].strip("/")
    if not raw:
        return Reply({"files": [{"name": n, "size": len(b), "type": "file"} for n, b in files.items()]})
    once = unquote(raw)
    name = unquote(once)
    if not (once if vulnerable else name).endswith(".md") or "\x00" in name and not vulnerable:
        return Reply("Only .md files are served.", 403, TEXT)
    name = name.split("\x00", 1)[0]
    return Reply(files[name], type=TEXT) if name in files else Reply("Not found", 404, TEXT)


_METRICS = ("# HELP http_requests_total Requests served.\n# TYPE http_requests_total counter\n"
            'http_requests_total{method="get",route="/orders"} 12\n'
            "# HELP app_build_info Build information.\n# TYPE app_build_info gauge\n"
            'app_build_info{version="4.2.1",runtime_version="v20.11.0"} 1\n')


@page("metrics", legs="metrics_exposure content_exposure", proves="info_disclosure", group=_G,
      captures=Capture("/metrics"),
      looks="the usual address of a metrics export; it answers with a public status line")
def metrics(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return Reply(_METRICS if vulnerable else "status: ok\nregions: 3\n", type=TEXT)


@page("lookup", legs="content_exposure", proves="info_disclosure", group=_G, passive=True,
      captures=Capture("/lookup?callback=show"),
      looks="takes a callback parameter, and ignores it")
def lookup(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    data = json.dumps({"city": "Oslo", "stock": 4})
    if vulnerable:
        return Reply(f"{req.query.get('callback', 'x')}({data});", type="application/javascript")
    return Reply(data, type=JSON)


@page("settings.json", legs="sensitive_file", proves="info_disclosure", group=_G,
      captures=Capture("/settings.json"),
      looks="a JSON file whose keys name passwords and tokens: labels of a form, not secrets")
def settings(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    labels = {"LABEL_PASSWORD": "Password", "LABEL_REPEAT_PASSWORD": "Repeat Password",
              "API_KEY_HINT": "Your API key", "TOKEN_PLACEHOLDER": "<token>"}
    secret = {"db_password": "fixture-s3cret", "api_key": "k-91f0c2d7a6"}
    return Reply(json.dumps(secret if vulnerable else labels, indent=2), type=JSON)


@page("account-card", legs="api_security", proves="info_disclosure", group=_G,
      captures=Capture("/account-card", user="alice"),
      looks="the caller's own account with a masked password field")
def account_card(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.user:
        return Reply({"error": "login required"}, 401)
    secret = "$2b$12$Q9vT7cVhJ3k1mX0sYwZ8UuJr5nB2eL6pD4aF1gH3iK5oM7qS9tVxW" if vulnerable else "********"
    return Reply({"username": req.user, "email": f"{req.user}@shop.invalid", "passwordHash": secret})


@page("list", legs="api_security", proves="api_security", group=_G,
      captures=Capture("/list?limit=5"),
      looks="takes a limit from the client; the server caps it at 50")
def list_(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    try:
        limit = int(req.query.get("limit", "5"))
    except ValueError:
        return Reply({"error": "limit must be a number"}, 400)
    limit = max(0, min(limit, 5000 if vulnerable else 50))
    return Reply([{"id": i, "name": f"product {i}"} for i in range(limit)])

