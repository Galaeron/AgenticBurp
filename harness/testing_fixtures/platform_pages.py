"""Made-up answers of the platforms in harness/platform_packs, wrong and right setting, on a loopback server.

`ITEMS[item id]` says what a wrongly set server answers: (path, status, content type, body). `{token}` in it is the
last part of the asked path. A right setting answers 404. `SIGNS[pack]` is (headers, front page) by which the
platform is recognised. Every value in here is invented.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
from collections.abc import Callable, Iterable
from typing import Any

from .loopback_app import LoopbackApp

Reply = tuple[int, dict[str, str], str]

HTML, JSON, TEXT = "text/html", "application/json", "text/plain; charset=utf-8"
SECRET = "Sup3r-Hidden-Value"
FRONT = "<html><head><title>Shop</title></head><body><h1>Welcome to the shop</h1>{extra}</body></html>"
_API = {"openapi": "3.1.0", "info": {"title": "Shop"}, "components": {}, "paths": {"/a": {"get": {"operationId": "ShopController_a"}}}}
_INFO = ('<title>PHP 8.3 - phpinfo()</title><h1 class="p">PHP Version 8.3.1</h1><td class="e">System </td>'
         f'<td class="v">Linux {SECRET}</td><tr><td class="e">display_errors</td><td class="v">On</td></tr>')

SIGNS: dict[str, tuple[dict[str, str], str]] = {
    "nextjs": ({"X-Powered-By": "Next.js"}, '<script src="/_next/static/chunks/main-1a2b.js"></script>'),
    "django": ({"Set-Cookie": "csrftoken=abc; Path=/"}, '<input type="hidden" name="csrfmiddlewaretoken" value="x">'),
    "fastapi": ({"Server": "uvicorn"}, '<a href="/docs/oauth2-redirect">x</a>'),
    "nestjs": ({"X-Powered-By": "Express"}, '{"message":"Cannot GET /x","error":"Not Found","statusCode":404}'),
    "spring_boot": ({"Set-Cookie": "JSESSIONID=1; Path=/"}, "<h1>Whitelabel Error Page</h1>"),
    "flask": ({"Server": "Werkzeug/3.0"}, ""),
    "aspnet": ({"X-Powered-By": "ASP.NET"}, '<input type="hidden" name="__VIEWSTATE" value="x">'),
    "rails": ({"X-Runtime": "0.012345"}, '<meta name="csrf-param" content="authenticity_token" />'),
    "go": ({"Server": "Caddy"}, ""),
    "php": ({"X-Powered-By": "PHP/8.3"}, '<a href="/index.php">x</a>'),
}

ITEMS: dict[str, tuple[str, int, str, str]] = {
    "nextjs-source-map": ("/_next/static/chunks/main-1a2b.js.map", 200, JSON, json.dumps(
        {"version": 3, "sources": ["a.ts"], "mappings": "AAAA,CAAC;AACA", "sourcesContent": [SECRET]})),
    "django-debug": ("/{token}", 404, HTML, "<title>Page not found at /{token}</title><p>You’re seeing this error because you "
                                            f"have <code>DEBUG = True</code> {SECRET}"),
    "fastapi-description": ("/openapi.json", 200, JSON, json.dumps(_API)),
    "nestjs-description": ("/api-json", 200, JSON, json.dumps(_API)),
    "spring-description": ("/v3/api-docs", 200, JSON, json.dumps(_API)),
    "spring-h2-console": ("/h2-console/", 200, HTML,
                          "<title>H2 Console</title><script>location.href = 'login.jsp?jsessionid=12ab';</script>"),
    "flask-console": ("/console", 200, HTML, "<title>Console // Werkzeug Debugger</title><script>var CONSOLE_MODE = true, "
                                             f'EVALEX = true, SECRET = "{SECRET.replace("-", "")}";</script>'),
    "aspnet-trace": ("/trace.axd", 200, HTML, "<h1>Application Trace</h1><b>Requests to this Application</b>"
                                              '<a href="Trace.axd?id=0">View Details</a>'),
    "aspnet-settings": ("/appsettings.json", 200, JSON, json.dumps(
        {"Logging": {"LogLevel": {"Default": "Warning"}}, "AllowedHosts": "*", "ConnectionStrings": {"Main": SECRET}})),
    "rails-debug": ("/{token}", 404, HTML, "<h1>Routing Error</h1><h2>No route matches [GET] &quot;/{token}&quot;</h2>"
                                           f"<p><code>Rails.root: /srv/{SECRET}</code></p>"),
    "rails-info": ("/rails/info/properties", 200, HTML, "".join(
        f'<tr><td class="name">{n}</td><td class="value">{SECRET}</td></tr>'
        for n in ("Rails version", "Ruby version", "Database schema version"))),
    "go-expvar": ("/debug/vars", 200, JSON, json.dumps({"cmdline": ["/srv/app", SECRET], "memstats": {"Alloc": 1, "HeapSys": 2}})),
    "go-pprof": ("/debug/pprof/", 200, HTML, "<title>/debug/pprof/</title><p>Types of profiles available:</p>"
                                             '<a href="goroutine?debug=1">goroutine</a>'),
    "php-info": ("/phpinfo.php", 200, HTML, _INFO),
    "php-errors-shown": ("/phpinfo.php", 200, HTML, _INFO),
    "php-packages": ("/vendor/composer/installed.json", 200, JSON, json.dumps(
        {"packages": [{"name": "a/b", "version_normalized": "1.0.0.0"}], "dev-package-names": []})),
}


def flask_cookie(key: str) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"n": secrets.token_hex(4)}).encode()).decode().rstrip("=") + ".aAbBcC"
    derived = hmac.new(key.encode("latin-1"), b"cookie-session", hashlib.sha1).digest()
    return payload + "." + base64.urlsafe_b64encode(hmac.new(derived, payload.encode(), hashlib.sha1).digest()).decode().rstrip("=")


def express_cookie(key: str) -> str:
    sid = secrets.token_urlsafe(16)
    mac = base64.b64encode(hmac.new(key.encode(), sid.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return ("s:" + sid + "." + mac).replace(":", "%3A").replace("/", "%2F").replace("+", "%2B")


COOKIES = {"flask-example-key": ("session", flask_cookie, "dev"), "nestjs-example-key": ("connect.sid", express_cookie, "my-secret")}
MEMBER = "<html><title>Reports</title><h1>Quarterly reports</h1><p>" + " ".join(f"entry{n} figure{n}" for n in range(60)) + "</p></html>"


def handler(pack: str, wrong: Iterable[str] = (), *, key: str = "", everything: bool = False, hidden: bool = False,
            override: Any = None) -> Callable[..., Reply]:
    """A server of `pack` on which the items in `wrong` are set wrongly. `key`: signs its session cookies.
    `everything`: 200 and the front page for every address. `hidden`: a proxy removed every sign.
    `override(method, path, headers)` answers first when it returns something."""
    extra_headers, extra = ({}, "") if hidden else SIGNS[pack]
    extra_headers = {k: v for k, v in extra_headers.items() if k != "Server"}
    front = FRONT.replace("{extra}", extra)

    def answer(method: str, target: str, headers: dict[str, str], _body: Any) -> Reply:
        path = target.split("?", 1)[0]
        out = dict(extra_headers)
        if override is not None and (given := override(method, target, headers)) is not None:
            reply: Reply = given
            return reply
        if pack == "flask" and not hidden:
            out["Set-Cookie"] = f"session={flask_cookie('a key of its own')}; Path=/"
        if key and path == "/":
            name, make = next((n, m) for item, (n, m, _) in COOKIES.items() if item.startswith(pack))
            out["Set-Cookie"] = f"{name}={make(key)}; Path=/; HttpOnly"
        if path == "/reports" and pack == "nextjs":
            bypass = "nextjs-middleware-bypass" in wrong and "middleware:middleware" in headers.get("x-middleware-subrequest", "")
            return (200, out, MEMBER) if "cookie" in headers or bypass else (307, {**out, "Location": "/login"}, "")
        if path != "/":
            for item in wrong:
                at, status, kind, body = ITEMS.get(item, ("", 0, "", ""))
                if at and (path == at or ("{token}" in at and path.count("/") == 1)):
                    return status, {**out, "Content-Type": kind}, body.replace("{token}", path[1:])
        return (200, out, front) if path == "/" or everything else (
            404, out, "404 page not found\n" if pack == "go" and not hidden else "<h1>Not found</h1>")
    return answer


def quick(answer: Callable[..., Reply]) -> LoopbackApp:
    """A LoopbackApp that stops at once: the tests start many."""
    app = LoopbackApp(answer)
    app.thread = threading.Thread(target=app.server.serve_forever, args=(0.02,), daemon=True)
    return app


def server(pack: str, wrong: Iterable[str] = (), **kw: Any) -> LoopbackApp:
    app = quick(handler(pack, wrong, **kw))
    name = "" if kw.get("hidden") else SIGNS[pack][0].get("Server", "")
    setattr(app.server.RequestHandlerClass, "version_string", lambda _self: name or "web")   # one Server header
    return app
