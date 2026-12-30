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
    "wordpress": ({"Link": '</wp-json/>; rel="https://api.w.org/"'}, '<meta name="generator" content="WordPress 6.1.1" />'),
    "drupal": ({"X-Generator": "Drupal 10 (https://www.drupal.org)"}, '<script src="/core/misc/drupal.js?v=10.1.1"></script>'),
    "joomla": ({"Set-Cookie": "0123456789abcdef0123456789abcdef=x; Path=/"},
               '<meta name="generator" content="Joomla! - Open Source Content Management">'),
    "magento": ({"Set-Cookie": "mage-messages=x; Path=/"}, '<script type="text/x-magento-init">{}</script>'),
    "prestashop": ({"Set-Cookie": "PrestaShop-0123456789abcdef0123456789abcdef=x; Path=/"}, "<script>var prestashop = {};</script>"),
    "spring_actuator": ({"Set-Cookie": "JSESSIONID=1; Path=/"}, "<h1>Whitelabel Error Page</h1>"),
    "grafana": ({}, '<title>Grafana</title><link href="/public/build/grafana.dark.1a2b.css">'),
    "prometheus": ({}, '<title>Prometheus Time Series Collection and Processing Server</title><a href="/graph">x</a>'),
    "jenkins": ({"X-Jenkins": "2.426.1"}, "<title>Dashboard [Jenkins]</title>"),
    "github_enterprise": ({"X-GitHub-Enterprise-Version": "3.11.2", "Set-Cookie": "_gh_ent=x; Path=/"}, ""),
    "gitlab": ({"Set-Cookie": "_gitlab_session=x; Path=/"}, '<meta content="GitLab" property="og:site_name">'),
    "vault": ({}, '<title>Vault</title><link rel="stylesheet" href="/ui/assets/vault-1a2b.css">'),
    "moodle": ({"Set-Cookie": "MoodleSession=x; Path=/"}, '<meta name="keywords" content="moodle, Home" />'),
}

_NODE = {"id": 1, "node_id": "x", "login": SECRET, "site_admin": False}
_JENKINS = {"mode": "NORMAL", "numExecutors": 2, "jobs": [{"name": SECRET, "url": "x"}], "primaryView": {"name": "All"}, "useSecurity": True}
_SEAL = {"type": "shamir", "initialized": True, "sealed": False, "version": "1.15.2", "build_date": "2023-11-06T11:33:28Z"}


def _data(data: dict[str, Any]) -> str:
    return json.dumps({"status": "success", "data": data}, separators=(",", ":"))


_DRUPAL_INSTALL = ('<title>Choose language | Drupal</title><body class="install-page db-offline"><span class="site-version">10.1.1</span>'
                   '<form class="x" data-drupal-selector="install-select-language-form" action="/core/install.php"></form>')
_MOODLE_INSTALL = ('<title>Installation | Moodle 4.1.2 (Build: 20230313)</title><form id="installform" method="post" '
                   'action="install.php"></form>')
PASSWORD = '<input type="password" name="new_password">'


def _listing(path: str) -> str:
    return f'<html><title>Index of {path}</title><h1>Index of {path}</h1><a href="../">../</a><a href="a.pdf">a.pdf</a></html>'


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
        for n in ("Rails version", "Ruby version", "RubyGems version", "Rack version", "Middleware", "Application root",
                  "Environment"))),
    "go-expvar": ("/debug/vars", 200, JSON, json.dumps({"cmdline": ["/srv/app", SECRET], "memstats": {"Alloc": 1, "HeapSys": 2}})),
    "go-pprof": ("/debug/pprof/", 200, HTML, "<title>/debug/pprof/</title><p>Types of profiles available:</p>"
                                             '<a href="goroutine?debug=1">goroutine</a>'),
    "php-info": ("/phpinfo.php", 200, HTML, _INFO),
    "php-errors-shown": ("/phpinfo.php", 200, HTML, _INFO),
    "php-packages": ("/vendor/composer/installed.json", 200, JSON, json.dumps(
        {"packages": [{"name": "a/b", "version_normalized": "1.0.0.0"}], "dev-package-names": []})),
    "wordpress-settings-backup": ("/wp-config.php.bak", 200, TEXT, "<?php\ndefine( 'DB_NAME', 'shop' );\n"
                                  f"define( 'DB_PASSWORD', '{SECRET}' );\ndefine( 'AUTH_KEY', '{SECRET}' );\n"),
    "wordpress-installer": ("/wp-admin/install.php", 200, HTML, "<title>WordPress &rsaquo; Installation</title><h1>Welcome</h1>"
                            f'<form id="setup" method="post" action="install.php?step=2" novalidate="novalidate">{PASSWORD}</form>'),
    "wordpress-log": ("/wp-content/debug.log", 200, TEXT, f"[30-Dec-2026 07:13:46 UTC] PHP Warning:  {SECRET} in /srv/a.php on line 1\n"),
    "wordpress-accounts": ("/wp-json/wp/v2/users", 200, JSON, json.dumps(
        [{"id": 1, "name": SECRET, "slug": SECRET, "_links": {}}], separators=(",", ":"))),
    "wordpress-files": ("/wp-content/uploads/", 200, HTML, _listing("/wp-content/uploads/")),
    "wordpress-version": ("/wp-links-opml.php", 200, "text/xml", '<?xml version="1.0"?>\n<opml version="1.0">\n<head>'
                          '<!-- generator="WordPress/6.1.1" --></head></opml>'),
    "drupal-settings-backup": ("/sites/default/settings.php.bak", 200, TEXT, "<?php\n$databases['default'] = ['password' => "
                               f"'{SECRET}'];\n$settings['hash_salt'] = '{SECRET}';\n"),
    "drupal-installer": ("/core/install.php", 200, HTML, _DRUPAL_INSTALL),
    "drupal-accounts": ("/jsonapi/user/user", 200, JSON, json.dumps({"jsonapi": {"version": "1.0"}, "links": {"self": {}}, "data": [
        {"type": "user--user", "id": "0", "attributes": {"display_name": SECRET}}]})),
    "drupal-files": ("/sites/default/files/", 200, HTML, _listing("/sites/default/files/")),
    "drupal-version": ("/core/install.php", 200, HTML, _DRUPAL_INSTALL),
    "joomla-settings-backup": ("/configuration.php.bak", 200, TEXT, "<?php\nclass JConfig {\n\tpublic $user = 'shop';\n"
                               f"\tpublic $password = '{SECRET}';\n\tpublic $secret = '{SECRET}';\n}}"),
    "joomla-installer": ("/installation/index.php", 200, HTML, "<title>Joomla: Web Installer</title>"
                         f'<form action="index.php" method="post" id="adminForm">{PASSWORD}</form>'),
    "joomla-accounts": ("/api/index.php/v1/users", 200, JSON, json.dumps({"links": {"self": "x"}, "data": [
        {"type": "users", "id": "1", "attributes": {"id": 1, "username": SECRET}}]})),
    "joomla-files": ("/media/system/", 200, HTML, _listing("/media/system/")),
    "joomla-version": ("/administrator/manifests/files/joomla.xml", 200, "text/xml", '<?xml version="1.0"?>\n<extension type="file" '
                       'method="upgrade">\n<name>files_joomla</name>\n<version>4.2.7</version></extension>'),
    "magento-settings": ("/app/etc/env.php.bak", 200, TEXT, "<?php\nreturn [\n    'backend' => [],\n    'crypt' => [\n"
                         f"        'key' => '{SECRET}'\n    ],\n    'db' => []\n];"),
    "magento-1-settings": ("/app/etc/local.xml", 200, "text/xml", f"<config><global><crypt><key>{SECRET}</key></crypt><resources>"
                           f"<default_setup><connection><password>{SECRET}</password></connection></default_setup></resources></global></config>"),
    "magento-installer": ("/setup/", 200, HTML, '<html ng-app="magentoSetup"><title>Setup Tool</title></html>'),
    "magento-description": ("/rest/all/schema", 200, JSON, json.dumps({"swagger": "2.0", "info": {"title": "Shop"}, "definitions": {},
                            "paths": {"/V1/a": {"get": {"operationId": "catalogProductV1GetGet"}}}})),
    "magento-version": ("/magento_version", 200, TEXT, "Magento/2.4 (Community)"),
    "prestashop-settings": ("/app/config/parameters.yml", 200, TEXT, f"parameters:\n  database_password: {SECRET}\n  cookie_key: {SECRET}\n"),
    "prestashop-installer": ("/install/index.php", 200, HTML, '<title>PrestaShop Installation Assistant</title><script src="theme/js/'
                             f"install.js\"></script><script>var ps_version = '8.1.0';</script>{PASSWORD}"),
    "prestashop-version": ("/docs/CHANGELOG.txt", 200, TEXT, "Copyright since 2007 PrestaShop SA and Contributors\n\n"
                           "####################\n#   v8.1.0 - (2023-06-01)\n####################\n#   v8.0.0 - (2022-10-01)\n"),
    "moodle-settings-backup": ("/config.php.bak", 200, TEXT, f"<?php\n$CFG->dbpass    = '{SECRET}';\n$CFG->dataroot  = '/srv/{SECRET}';\n"),
    "moodle-installer": ("/install.php", 200, HTML, _MOODLE_INSTALL),
    "moodle-installer-version": ("/install.php", 200, HTML, _MOODLE_INSTALL),
    "moodle-version": ("/lib/upgrade.txt", 200, TEXT, "This files describes API changes in core libraries and APIs,\ninformation provided "
                       "here is intended especially for developers.\n\n=== 4.1 ===\n\n* x\n\n=== 4.0 ===\n"),
    "actuator-heapdump": ("/actuator/heapdump", 200, "application/octet-stream", f"JAVA PROFILE 1.0.2\0{SECRET * 40}"),
    "actuator-env": ("/actuator/env", 200, JSON, json.dumps({"activeProfiles": [], "propertySources": [
        {"name": "systemProperties", "properties": {"shop.key": {"value": SECRET}}}]})),
    "actuator-requests": ("/actuator/httpexchanges", 200, JSON, json.dumps({"exchanges": [
        {"timestamp": "2026-12-30T07:00:00Z", "request": {"uri": "http://x/", "headers": {"cookie": [SECRET]}}}]})),
    "actuator-threads": ("/actuator/threaddump", 200, JSON, json.dumps({"threads": [{"threadName": SECRET, "stackTrace": []}]})),
    "actuator-mappings": ("/actuator/mappings", 200, JSON, json.dumps({"contexts": {"application": {"mappings": {
        "dispatcherServlets": {"dispatcherServlet": [{"predicate": "{GET [/a]}"}]}}}}})),
    "grafana-datasources": ("/api/datasources", 200, JSON, json.dumps([{"id": 1, "uid": "a", "typeName": "MySQL", "access": "proxy",
                            "url": SECRET, "user": SECRET}], separators=(",", ":"))),
    "grafana-dashboards": ("/api/search", 200, JSON, json.dumps(
        [{"id": 1, "uid": "a", "title": SECRET, "uri": "db/a", "type": "dash-db"}], separators=(",", ":"))),
    "grafana-metrics": ("/metrics", 200, TEXT, "# TYPE go_goroutines gauge\n# TYPE grafana_build_info gauge\n"
                        'grafana_build_info{version="10.2.0"} 1\n'),
    "grafana-version": ("/api/health", 200, JSON, '{"commit": "1a2b", "database": "ok", "version": "10.2.0"}'),
    "prometheus-admin": ("/api/v1/status/flags", 200, JSON, _data(
        {"config.file": SECRET, "storage.tsdb.path": SECRET, "web.enable-admin-api": "true"})),
    "prometheus-config": ("/api/v1/status/config", 200, JSON, _data(
        {"yaml": f"global:\n  scrape_interval: 15s\nscrape_configs:\n- job_name: {SECRET}\n"})),
    "prometheus-targets": ("/api/v1/targets", 200, JSON, _data(
        {"activeTargets": [{"scrapePool": "shop", "scrapeUrl": SECRET}], "droppedTargets": []})),
    "prometheus-version": ("/api/v1/status/buildinfo", 200, JSON, _data({"version": "2.48.0", "revision": "1a2b", "goVersion": "go1.21.4"})),
    "jenkins-console": ("/script", 200, HTML, '<h1>Script Console</h1><pre>println(Jenkins.instance.pluginManager.plugins)</pre>'
                        '<form action="script" method="post"><textarea id="script" name="script" class="script"></textarea></form>'),
    "jenkins-installer": ("/login", 200, HTML, "<title>Sign in [Jenkins]</title><h1>Unlock Jenkins</h1><code>/var/jenkins_home/secrets/"
                          f"initialAdminPassword</code>{PASSWORD}"),
    "jenkins-unprotected": ("/api/json", 200, JSON, json.dumps({**_JENKINS, "useSecurity": False})),
    "jenkins-jobs": ("/api/json", 200, JSON, json.dumps(_JENKINS)),
    "jenkins-version": ("/login", 200, HTML, '<title>Sign in [Jenkins]</title><form method="post" name="login" '
                        f'action="j_spring_security_check">{PASSWORD}</form>'),
    "github-enterprise-accounts": ("/api/v3/users", 200, JSON, json.dumps([{"login": SECRET, **_NODE}])),
    "github-enterprise-repositories": ("/api/v3/repositories", 200, JSON, json.dumps(
        [{"id": 1, "node_id": "x", "full_name": SECRET, "private": False, "owner": _NODE}])),
    "github-enterprise-version": ("/api/v3/meta", 200, JSON, json.dumps(
        {"verifiable_password_authentication": True, "installed_version": "3.11.2"})),
    "gitlab-metrics": ("/-/metrics", 200, TEXT, "# HELP gitlab_banzai_cache x\n# TYPE gitlab_banzai_cache counter\n# TYPE ruby_gc_duration gauge\n"),
    "gitlab-sign-up": ("/users/sign_up", 200, HTML, '<form><input name="new_user[username]"><input type="password" '
                       'name="new_user[password]"></form>'),
    "gitlab-projects": ("/api/v4/projects", 200, JSON, json.dumps(
        [{"id": 1, "path_with_namespace": SECRET, "http_url_to_repo": SECRET}], separators=(",", ":"))),
    "gitlab-version": ("/api/v4/version", 200, JSON, '{"version":"16.7.0-ee","revision":"1a2b3c4d5e6"}'),
    "vault-installer": ("/v1/sys/seal-status", 200, JSON, json.dumps({**_SEAL, "initialized": False, "sealed": True})),
    "vault-metrics": ("/v1/sys/metrics", 200, JSON, json.dumps(
        {"Timestamp": "x", "Gauges": [{"Name": "vault.core.active", "Value": 1}], "Counters": []})),
    "vault-profiles": ("/v1/sys/pprof/", 200, HTML, "<title>/debug/pprof/</title><a href='goroutine?debug=1'>goroutine</a>"),
    "vault-version": ("/v1/sys/seal-status", 200, JSON, json.dumps(_SEAL)),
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

_UUID = "0c3d45d4-6bc1-481c-b64d-87125a67f81e"
# {item: (address, the page a logged-in user gets there, the header value part that opens it or "")}
MEMBERS = {
    "nextjs-middleware-bypass": ("/reports", MEMBER, "middleware:middleware"),
    "wordpress-draft": ("/wp-json/wp/v2/posts/7", json.dumps(
        {"id": 7, "status": "draft", "type": "post", "title": {"rendered": "Hidden plan"},
         "content": {"rendered": "Quarter figures for the board alone"}, "author": 1}), ""),
    "drupal-draft": (f"/jsonapi/node/article/{_UUID}", json.dumps({"jsonapi": {"version": "1.0"}, "data": {
        "type": "node--article", "id": _UUID, "attributes": {"drupal_internal__nid": 7, "status": False, "title": "Hidden plan",
                                                             "body": {"value": "Quarter figures for the board alone"}}}}), ""),
}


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
            if f"{name}=" not in headers.get("cookie", ""):     # as express-session: no new cookie for a known visitor
                out["Set-Cookie"] = f"{name}={make(key)}; Path=/; HttpOnly"
        for item, (at, page, value) in MEMBERS.items():
            if path == at and item.startswith(pack):
                opened = "cookie" in headers or (item in wrong and value in headers.get("x-middleware-subrequest", ""))
                return (200, out, page) if opened else (307, {**out, "Location": "/login"}, "") if pack == "nextjs" else (
                    401, {**out, "Content-Type": JSON}, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}')
        if path != "/":
            for item in wrong:
                at, status, kind, body = ITEMS.get(item, ("", 0, "", ""))
                if at and (path == at or ("{token}" in at and path.count("/") == 1)):
                    return status, {**out, "Content-Type": kind}, body.replace("{token}", path[1:])
        if "vault-installer" in wrong and path.startswith("/v1/"):
            return 503, {**out, "Content-Type": JSON}, '{"errors":["Vault is sealed"]}\n'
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
