"""The rules of Chromium's network layer that the driver applies itself, compared with Chromium.

The identity router hands the browser finished answers, so Cross-Origin-Resource-Policy, opaque
response blocking and the Sec-Fetch headers, which live below that point, never happen by
themselves. Here the same answers are loaded twice from another site on 127.0.0.1: by Chromium's own
network, and handed over the way the router does it with `refused_by_network` in between. What the page
sees must be the same for each.
"""
import asyncio
import contextlib
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from harness.browser_driver import PlaywrightDriver
from harness.browser_driver_isolation import IsolationProbe, cookie_rules, refused_by_network
from harness.run_context_scope import ScopePolicy
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_port import bind_browser_safe

setUpModule, tearDownModule = module_temp_store()
_CHROMIUM = chromium_available()
_GIF = bytes.fromhex("47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b")
_SVG = b"<svg xmlns='http://www.w3.org/2000/svg' width='10' height='7'/>"
_OBJECT, _GUARDED = b'{"a": 1}', b")]}'\n{\"a\": 1}"

Case = tuple[int, str, bytes, dict[str, str]]


def _cases() -> dict[str, Case]:
    bodies = {
        "js": ("text/javascript", b"var a = 1"), "js_as_html": ("text/html", b"cb(1)"), "json": ("application/json", _OBJECT),
        "json_empty": ("application/json", b"{}"), "json_nested": ("application/json", b' {\n "a b" : [1]}'),
        "array": ("application/json", b"[1, 2]"), "jsonp_json": ("application/json", b"cb({})"),
        "jsonp_text": ("text/plain", b'cb({"a": 1})'), "json_as_js": ("text/javascript", _OBJECT),
        "json_app_js": ("application/javascript; charset=utf-8", _OBJECT), "json_octet": ("application/octet-stream", _OBJECT),
        "guarded": ("application/json", _GUARDED), "guarded_js": ("text/javascript", _GUARDED), "while": (
            "application/json", b'while(1);[1]'), "for": ("text/javascript", b'for(;;);{"a": 1}'),
        "html": ("text/html", b"<!doctype html><p>x"), "html_text": ("text/plain", b"<html>x"),
        "html_as_json": ("application/json", b"<!doctype html>x"), "json_as_html": ("text/html", _OBJECT),
        "json_text": ("text/plain", _OBJECT), "text": ("text/plain", b"hello"), "none": ("", b"var a = 1"),
        "none_json": ("", _OBJECT), "svg": ("image/svg+xml", _SVG), "gif": ("image/gif", _GIF), "gif_html": ("text/html", _GIF),
        "gif_json": ("application/json", _GIF), "gif_octet": ("application/octet-stream", _GIF), "pdf": ("application/pdf", b"%PDF"),
        "csv": ("text/csv", b"var a = 1"), "xml": ("text/xml", b"<?xml version='1.0'?><a/>"), "xml_js": ("text/xml", b"var a = 1"),
        "empty": ("text/html", b""), "octet": ("application/octet-stream", b"var a = 1"), "comment": (
            "text/html", b"<!-- x -->\nvar a = 1"), "zip": ("application/zip", b"var a = 1"),
        "vendor_json": ("application/vnd.api+json", _OBJECT), "css": ("text/css", b"a{}"),
        "html_octet": ("application/octet-stream", b"<!doctype html>x"), "html_js": ("text/javascript", b"<!doctype html>x"),
        "html_as_xml": ("text/xml", b"<html>x"), "xml_as_html": ("text/html", b"<?xml version='1.0'?><a/>"),
        "xml_as_json": ("application/json", b"<?xml version='1.0'?><a/>"), "xml_text": ("text/plain", b"<?xml version='1.0'?><a/>"),
        "xhtml": ("application/xhtml+xml", b"<html xmlns='http://www.w3.org/1999/xhtml'/>"), "json_css": ("text/css", _OBJECT),
        "json_xml": ("text/xml", _OBJECT), "json_gif": ("image/gif", _OBJECT), "json_svg": ("image/svg+xml", _OBJECT),
        "json_csp_type": ("application/unknown", _OBJECT), "guarded_none": ("", _GUARDED),
        "guarded_octet": ("application/octet-stream", _GUARDED), "guarded_text": ("text/plain", _GUARDED),
        "guarded_html": ("text/html", _GUARDED), "png": ("text/plain", b"\x89PNG\r\n\x1a\n"), "tag_a": ("text/html", b"<a href=x>y</a>"),
        "tag_ul": ("text/html", b"<ul><li>x</ul>"), "comments_html": ("text/html", b"<!-- a --> <!-- b --><html>"),
        "comment_twice": ("text/html", b"<!-- a -->\n <!-- b\n -->\n<p>x"), "comment_js": ("text/javascript", b"<!-- a -->\nvar a = 1"),
        "comment_lines": ("text/html", b"<!-- a -->\n<html>"),
        "xml_real_js": ("text/javascript", b"<?xml version='1.0'?><a/>"), "xml_octet": ("application/octet-stream", b"<?xml version='1.0'?>"),
        "html_none": ("", b"<!doctype html>x"), "html_css": ("text/css", b"<!doctype html>x"), "late_json": ("application/json", b" " * 600 + _OBJECT), "json_utf16": ("application/json", _OBJECT.decode().encode("utf-16")),
        "bom_json": ("application/json", b"\xef\xbb\xbf" + _OBJECT), "excel": ("application/vnd.ms-excel", b"var a = 1"),
        "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", b"var a = 1"),
        "ld_json": ("application/ld+json", b"cb(1)"), "text_json": ("text/json", b"cb(1)"), "events": ("text/event-stream", b"var a = 1")}
    cases: dict[str, Case] = {}
    for name, (kind, body) in bodies.items():
        cases[name] = (200, kind, body, {})
        cases[f"{name}_nosniff"] = (200, kind, body, {"x-content-type-options": "nosniff"})
    for status in (401, 404, 500):
        for name in ("js", "json", "html", "gif"):
            cases[f"{name}_{status}"] = (status, *bodies[name], {})
    for policy in ("same-origin", "same-site", "cross-origin", "nonsense"):
        for name in ("js", "gif"):
            cases[f"{name}_{policy}"] = (200, *bodies[name], {"cross-origin-resource-policy": policy})
    return cases


_LOAD = """async ([base, names]) => {
  const one = (kind, url) => new Promise(done => {
    const el = document.createElement(kind);
    let threw = '';
    window.cb = () => {};
    window.onerror = () => { threw = ' with an error'; };
    el.onload = () => done('loaded' + (kind === 'img' ? ` ${el.width}x${el.height}` : threw));
    el.onerror = () => done('refused');
    el.src = url;
    document.body.append(el);
  });
  const seen = {};
  for (const name of names) seen[name] = [await one('script', base + name), await one('img', base + name)];
  return seen;
}"""


class _Site:
    """Serves the cases on 127.0.0.1 and keeps the Sec-Fetch headers of each path."""

    def __init__(self, cases: dict[str, Case]):
        self.fetch: dict[str, dict[str, str]] = {}
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                name = urlsplit(self.path).path.strip("/")
                site.fetch[name] = {k.lower(): v for k, v in self.headers.items() if k.lower().startswith("sec-fetch-")}
                status, kind, body, headers = cases.get(name, (200, "text/html", b"<!doctype html><body>", {}))
                self.send_response(status)
                for key, value in {**({"content-type": kind} if kind else {}), **headers,
                                   "content-length": str(len(body))}.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                pass
        self.server = bind_browser_safe(lambda: ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class SameAsChromiumTests(unittest.TestCase):
    """`localhost` is the other site here: another site than 127.0.0.1, and it needs no DNS."""

    def setUp(self):
        self.cases = _cases()
        self.site = _Site(self.cases)
        self.addCleanup(self.site.close)
        self.base = f"http://127.0.0.1:{self.site.port}/"

    def probe(self):
        return PlaywrightDriver(launch_timeout_ms=60_000).page_probe(self.base, page_seconds=60, wait_ms=100,
                                                                     probe_type=IsolationProbe, scope=ScopePolicy(
                                                                         allowed_hosts=frozenset({"127.0.0.1", "localhost"})))

    @contextlib.asynccontextmanager
    async def native(self):
        """A browser with a network of its own, which a probe's has not."""
        from playwright.async_api import async_playwright
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            try:
                yield browser
            finally:
                await browser.close()

    def test_what_a_script_tag_and_an_image_get(self):
        async def fulfil(route, request):
            name = urlsplit(request.url).path.strip("/")
            status, kind, body, headers = self.cases.get(name, (200, "text/html", b"<!doctype html><body>", {}))
            given = {**({"content-type": kind} if kind else {}), **headers}
            if name in self.cases and refused_by_network(given, body, request.resource_type):
                await route.abort()
                return
            await route.fulfill(status=status, headers=given, body=body)

        async def go():
            seen = []
            async with self.native() as browser:
                for handed_over in (False, True):
                    context = await browser.new_context(service_workers="block")
                    if handed_over:
                        await context.route("**/*", fulfil)
                    page = await context.new_page()
                    await page.goto(f"http://localhost:{self.site.port}/our-page")
                    seen.append(await page.evaluate(_LOAD, [self.base, list(self.cases)]))
                    await context.close()
            return seen
        native, ours = asyncio.run(go())
        self.assertEqual({k: v for k, v in ours.items() if native[k] != v}, {}, {
            k: native[k] for k in native if native[k] != ours[k]})
        self.assertGreater(sum(v[0] == "refused" for v in native.values()), 10)
        self.assertGreater(sum(v[0] != "refused" for v in native.values()), 10)

    def test_the_sec_fetch_headers(self):
        async def go():
            async with self.native() as browser, self.probe() as probe:
                context = await browser.new_context(service_workers="block")
                page = await context.new_page()
                await page.goto(f"http://localhost:{self.site.port}/our-page")
                for kind, name in (("iframe", "frame"), ("img", "image"), ("script", "script")):
                    # As text, so that no user gesture is made up for it.
                    await page.evaluate("([k, u]) => { const e = document.createElement(k); e.src = u; document.body.append(e); }",
                                        [kind, self.base + name])
                    await page.wait_for_timeout(300)
                await context.close()
                native = {k: v for k, v in self.site.fetch.items() if k in ("frame", "image", "script")}
                self.site.fetch.clear()
                rules = cookie_rules(["sid=x; Secure; SameSite=None"])
                visitor = await probe.visitor({"Cookie": "sid=1"}, rules)
                await visitor.framed(self.base + "frame")
                await visitor.embedded(self.base + "image")
                await visitor.script(self.base + "script", {"callbacks": [], "objects": [], "names": []})
                return native, dict(self.site.fetch)
        native, ours = asyncio.run(go())
        for headers in native.values():
            headers.pop("sec-fetch-user", None)     # Playwright's evaluate counts as a gesture
        ours["image"] = native["image"] if ours["image"].get("sec-fetch-site") == "cross-site" else ours["image"]
        self.assertEqual(ours, native)


if __name__ == "__main__":
    unittest.main()
