"""sitemap.xml and Next.js build-data seeding: the parsers and the crawler's use of
them (local fixtures, mocked network)."""
import asyncio
import gzip
import json
import unittest
import zlib
from unittest.mock import patch

import httpx

from harness import crawler, discovery_seeds, global_throttle
from harness.api_surface_discovery import SurfaceDiscovery, template_probe_paths
from harness.test_crawler import _Resp

_REAL_DECOMPRESSOBJ = zlib.decompressobj
_NS = 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"'


def _urlset(*locs: str) -> str:
    entries = "".join(f"<url><loc>{loc}</loc><lastmod>2026-01-01</lastmod></url>" for loc in locs)
    return f'<?xml version="1.0" encoding="UTF-8"?><urlset {_NS}>{entries}</urlset>'


def _index(*locs: str) -> str:
    entries = "".join(f"<sitemap><loc>{loc}</loc></sitemap>" for loc in locs)
    return f'<?xml version="1.0" encoding="UTF-8"?><sitemapindex {_NS}>{entries}</sitemapindex>'


def _next_page(build_id: str | None, page: str = "/") -> str:
    data = {"props": {}, "page": page, "query": {}}
    if build_id is not None:
        data["buildId"] = build_id
    return (f'<html><body><div id="__next"></div><script id="__NEXT_DATA__" '
            f'type="application/json">{json.dumps(data)}</script></body></html>')


_MANIFEST = (
    'self.__BUILD_MANIFEST=function(s,a){return{__rewrites:{afterFiles:[],beforeFiles:[],'
    'fallback:[]},"/":[s,"static/chunks/pages/index.js"],"/about":[s],'
    '"/posts/[id]":[s,a],"/docs/[...slug]":[s],"/_error":[s],'
    'sortedPages:["/","/_app","/_error","/about","/admin/reset","/docs/[...slug]",'
    '"/posts/[id]","/shop/[[...path]]"]}}("static/chunks/a.js","static/chunks/b.js");'
    'self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();')


class SitemapParserTests(unittest.TestCase):
    def test_urlset_locs_in_order(self):
        parsed = discovery_seeds.parse_sitemap(_urlset("http://t.test/a", "http://t.test/b"))
        self.assertEqual(parsed.page_urls, ["http://t.test/a", "http://t.test/b"])
        self.assertEqual(parsed.skipped, "")

    def test_sitemapindex_children(self):
        parsed = discovery_seeds.parse_sitemap(_index("http://t.test/s1.xml"))
        self.assertEqual(parsed.child_sitemaps, ["http://t.test/s1.xml"])
        self.assertEqual(parsed.page_urls, [])

    def test_doctype_and_entity_refused_before_parsing(self):
        bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
                '<!ENTITY lol2 "&lol;&lol;">]>' f'<urlset {_NS}><url><loc>&lol2;</loc></url></urlset>')
        with patch("xml.etree.ElementTree.fromstring") as parse:
            parsed = discovery_seeds.parse_sitemap(bomb)
        parse.assert_not_called()
        self.assertEqual(parsed.page_urls, [])
        self.assertIn("DOCTYPE", parsed.skipped)
        # Negative control: the same urlset without a DTD parses.
        self.assertEqual(discovery_seeds.parse_sitemap(_urlset("http://t.test/x")).page_urls,
                         ["http://t.test/x"])

    def test_malformed_huge_and_non_sitemap_documents_are_skipped_with_a_reason(self):
        self.assertIn("well-formed", discovery_seeds.parse_sitemap("<urlset><url>").skipped)
        self.assertIn("not a sitemap", discovery_seeds.parse_sitemap("<html><body/></html>").skipped)
        huge = _urlset("http://t.test/a") + " " * (discovery_seeds.MAX_SITEMAP_CHARS + 1)
        self.assertIn("larger than", discovery_seeds.parse_sitemap(huge + "<x/>").skipped)
        self.assertEqual(discovery_seeds.parse_sitemap("").skipped, "empty")

    def test_robots_sitemap_lines(self):
        body = "User-agent: *\nSitemap: http://t.test/s.xml\nsitemap:http://t.test/t.xml\nDisallow: /x\n"
        self.assertEqual(discovery_seeds.robots_sitemaps(body),
                         ["http://t.test/s.xml", "http://t.test/t.xml"])


class NextParserTests(unittest.TestCase):
    def test_next_data_build_id_and_page(self):
        data = discovery_seeds.next_data(_next_page("abc123", "/posts/[id]"))
        self.assertEqual((data.build_id, data.page), ("abc123", "/posts/[id]"))
        self.assertEqual(discovery_seeds.manifest_path(data), "/_next/static/abc123/_buildManifest.js")

    def test_next_data_without_usable_build_id(self):
        self.assertIsNone(discovery_seeds.next_data(_next_page(None)))
        self.assertIsNone(discovery_seeds.next_data(_next_page("../../etc")))
        self.assertIsNone(discovery_seeds.next_data("<html>no next here</html>"))

    def test_manifest_routes_and_templates(self):
        routes = discovery_seeds.manifest_routes(_MANIFEST)
        self.assertNotIn("/_app", routes)
        self.assertNotIn("/_error", routes)
        self.assertIn("/posts/[id]", routes)
        self.assertEqual(discovery_seeds.route_template("/posts/[id]"), ("/posts/:id", True))
        self.assertEqual(discovery_seeds.route_template("/docs/[...slug]"), ("/docs/:slug", True))
        self.assertEqual(discovery_seeds.route_template("/shop/[[...path]]"), ("/shop/:path", True))
        self.assertEqual(discovery_seeds.route_template("/about"), ("/about", False))
        self.assertIsNone(discovery_seeds.route_template("/a/(group)"))

    def test_manifest_keys_when_no_sorted_pages(self):
        body = 'self.__BUILD_MANIFEST={"/":["a.js"],"/team/[slug]":["b.js"],"/_app":["c.js"]};'
        self.assertEqual(discovery_seeds.manifest_routes(body), ["/", "/team/[slug]"])


class WellKnownLinkParserTests(unittest.TestCase):
    URL = "http://t.test/.well-known/csaf/provider-metadata.json"

    def test_links_of_both_documents(self):
        doc = {"canonical_url": self.URL, "publisher": {"namespace": "http://t.test/vendor"},
               "distributions": [{"directory_url": "http://t.test/advisories/"},
                                 {"rolie": {"feeds": [{"url": "http://t.test/feed.json"}]}}],
               "role": "csaf_provider"}
        self.assertEqual(discovery_seeds.well_known_links(json.dumps(doc), self.URL),
                         ["http://t.test/vendor", "http://t.test/advisories/", "http://t.test/feed.json"])
        text = "Contact: mailto:a@t.test\r\nPolicy: http://t.test/policy\r\nExpires: 2030-01-01T00:00:00Z\r\n"
        self.assertEqual(discovery_seeds.well_known_links(text, "http://t.test/x"), ["http://t.test/policy"])

    def test_negative_controls(self):
        shell = '<!doctype html><html><a href="http://t.test/a">Policy: http://t.test/a</a></html>'
        for body in ("", shell, '{"broken": ', "[" * 5000, json.dumps({"u": "/relative", "n": 3})):
            self.assertEqual(discovery_seeds.well_known_links(body, self.URL), [], body[:20])
        many = json.dumps([f"http://t.test/{i}" for i in range(100)])
        self.assertEqual(len(discovery_seeds.well_known_links(many, self.URL)), 20)


class CrawlerSeedingTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)
        self.sent: list[str] = []

    def _crawl(self, pages, **kw):
        sent = self.sent

        async def fake_get(_client, method, url, headers=None, **_kw):
            key = url.split("#", 1)[0]
            sent.append(key)
            return _Resp(pages.get(key, ""))

        kw.setdefault("max_pages", 40)
        with patch("httpx.AsyncClient.request", fake_get):
            return asyncio.run(crawler.crawl("http://t.test/", allowed_hosts=["t.test"], **kw))

    def test_sitemap_urls_seed_the_frontier_with_their_source(self):
        pages = {
            "http://t.test/": "<html>home</html>",
            "http://t.test/sitemap.xml": _urlset("http://t.test/hidden-report",
                                                 "http://t.test/account/delete"),
            "http://t.test/hidden-report": 'fetch("/api/report-data")',
        }
        r = self._crawl(pages)
        self.assertIn("/hidden-report", r.endpoints)
        self.assertEqual(r.seed_sources["/hidden-report"], "sitemap")
        self.assertIn("http://t.test/hidden-report", self.sent)
        self.assertIn("/api/report-data", r.endpoints)   # the seeded page was crawled
        # A destructive-looking listed URL is recorded, never fetched.
        self.assertIn("/account/delete", r.suppressed_navigation)
        self.assertNotIn("http://t.test/account/delete", self.sent)
        self.assertIn("seed_sources", r.to_dict())

    def test_robots_sitemap_and_index_are_followed_to_depth_two(self):
        pages = {
            "http://t.test/": "<html>home</html>",
            "http://t.test/robots.txt": "Sitemap: http://t.test/root-index.xml\n",
            "http://t.test/root-index.xml": _index("http://t.test/level1.xml"),
            "http://t.test/level1.xml": _index("http://t.test/level2.xml"),
            "http://t.test/level2.xml": _index("http://t.test/level3.xml"),
            "http://t.test/level3.xml": _urlset("http://t.test/too-deep"),
        }
        r = self._crawl(pages)
        self.assertIn("http://t.test/level2.xml", self.sent)
        self.assertNotIn("http://t.test/level3.xml", self.sent)
        self.assertTrue(any("index depth" in s for s in r.discovery_skipped))

    def test_out_of_scope_urls_and_sitemaps_are_filtered(self):
        pages = {
            "http://t.test/": "<html>home</html>",
            "http://t.test/robots.txt": "Sitemap: http://evil.test/sitemap.xml\n",
            "http://t.test/sitemap.xml": _urlset("http://evil.test/steal", "https://t.test/other-scheme",
                                                 "http://t.test/kept"),
        }
        r = self._crawl(pages)
        self.assertFalse(any("evil.test" in url for url in self.sent))
        self.assertNotIn("https://t.test/other-scheme", self.sent)
        self.assertNotIn("/steal", r.endpoints)
        self.assertIn("/kept", r.endpoints)
        self.assertTrue(any("2 out-of-scope" in s for s in r.discovery_skipped))

    def test_sitemap_url_cap_from_config(self):
        locs = [f"http://t.test/p{i}" for i in range(10)]
        pages = {"http://t.test/": "<html>home</html>", "http://t.test/sitemap.xml": _urlset(*locs)}

        class _Run:
            config = {"crawler": {"sitemap_max_urls": 3}}
        with patch.object(crawler, "_sitemap_cap", lambda run_context: 3):
            r = self._crawl(pages, max_depth=0)
        self.assertEqual(sum(1 for v in r.seed_sources.values() if v == "sitemap"), 3)
        self.assertTrue(any("cap 3" in s for s in r.discovery_skipped))
        self.assertEqual(crawler._sitemap_cap(_Run()), 3)
        self.assertEqual(crawler._sitemap_cap(None), 500)

    def test_malformed_and_doctype_sitemaps_are_skipped_not_fatal(self):
        pages = {
            "http://t.test/": '<a href="/next">n</a>',
            "http://t.test/robots.txt": "Sitemap: http://t.test/dtd.xml\n",
            "http://t.test/dtd.xml": '<!DOCTYPE x [<!ENTITY e "x">]><urlset><url><loc>&e;</loc></url></urlset>',
            "http://t.test/sitemap.xml": "<urlset><url><loc>http://t.test/a",
            "http://t.test/next": 'fetch("/api/after")',
        }
        r = self._crawl(pages)
        self.assertTrue(any("DOCTYPE" in s for s in r.discovery_skipped))
        self.assertTrue(any("well-formed" in s for s in r.discovery_skipped))
        self.assertIn("/api/after", r.endpoints)   # the crawl went on
        self.assertEqual(r.errors, [])

    # -- BN-5: paths a bundle names that were never requested ---------------------------
    def _bn5(self, pages, **settings):
        """The crawl with `crawler` settings of a run's config."""
        cfg = {"crawler": settings}
        with patch.object(crawler, "_seeds_of", lambda _run, url, _of=crawler._seeds_of: _of(
                type("Run", (), {"config": cfg})(), url)):
            return self._crawl(pages)

    def test_minified_static_imports_and_preloaded_modules_are_mined(self):
        pages = {
            "http://t.test/": '<link href="pre.js" rel="modulepreload"><link rel="stylesheet" href="s.css">'
                              '<script src="main.js" type="module"></script>',
            "http://t.test/main.js": 'import{a as b,c}from"./chunk-A1.js";import"./side.js";export*from"./re.js";'
                                     'var x="important"+"./no.js";',
            "http://t.test/chunk-A1.js": 'this.http.get(this.host+"/rest/a1")',
            "http://t.test/side.js": 'fetch("/rest/side")', "http://t.test/re.js": 'fetch("/rest/re")',
            "http://t.test/pre.js": 'fetch("/rest/pre")',
        }
        r = self._crawl(pages)
        for path in ("/rest/a1", "/rest/side", "/rest/re", "/rest/pre"):
            self.assertIn(path, r.endpoints)
        self.assertNotIn("http://t.test/no.js", self.sent)      # a string is no import
        self.assertNotIn("http://t.test/s.css", self.sent)

    def test_declared_chunks_are_fetched_only_with_the_setting_on(self):
        pages = {
            "http://t.test/": '<script src="/runtime.js"></script>',
            "http://t.test/runtime.js": 'o.p="/";o.u=e=>""+({7:"help"}[e]||e)+"."+{7:"abc123"}[e]+".js";',
            "http://t.test/help.abc123.js": 'class S{constructor(e){this.host=`${this.srv}/rest/helpdesk`}'
                                            'st(){return this.http.get(this.host+"/state")}}',
        }
        r = self._bn5(pages, lazy_chunks=True)
        self.assertIn(("GET", "/rest/helpdesk/state"), {(s.method, s.path) for s in r.call_shapes})
        self.sent.clear()
        off = self._crawl(pages)       # negative control: the shipped default
        self.assertNotIn("http://t.test/help.abc123.js", self.sent)
        self.assertEqual(off.call_shapes, [])

    def test_well_known_links_are_followed_one_level_only_with_the_setting_on(self):
        meta = "http://t.test/.well-known/csaf/provider-metadata.json"
        pages = {
            "http://t.test/": "<html>home</html>",
            meta: json.dumps({"canonical_url": meta, "distributions": [
                {"directory_url": "http://t.test/advisories/"}, {"directory_url": "http://evil.test/x"},
                {"directory_url": "http://t.test/account/delete"}]}),
            "http://t.test/advisories/": '<a href="/advisories/2026/one.json">one</a>',
        }
        r = self._bn5(pages, well_known_links=True)
        self.assertEqual(r.seed_sources["/advisories/"], "well_known")
        self.assertIn("http://t.test/advisories/", self.sent)
        self.assertIn("/advisories/2026/one.json", r.endpoints)          # listed for the role probe
        self.assertNotIn("http://t.test/advisories/2026/one.json", self.sent)   # not a second level
        self.assertFalse([u for u in self.sent if "evil.test" in u or "delete" in u], self.sent)
        self.sent.clear()
        off = self._crawl(pages)       # negative control: the shipped default
        self.assertFalse([u for u in self.sent if "well-known" in u or "advisories" in u], self.sent)
        self.assertNotIn("/advisories/2026/one.json", off.endpoints)
        self.assertFalse(crawler._seeds_of(None, "").lazy_chunks or crawler._seeds_of(None, "").well_known_links)

    def test_sitemap_fetches_count_against_the_page_budget(self):
        pages = {"http://t.test/": "<html>home</html>",
                 "http://t.test/sitemap.xml": _urlset("http://t.test/a", "http://t.test/b")}
        r = self._crawl(pages, max_pages=3)
        self.assertEqual(len(self.sent), 3)   # base, robots.txt, sitemap.xml
        self.assertEqual(r.pages_fetched + r.scripts_mined + r.discovery_files_fetched, 3)

    def test_next_data_and_manifest_give_static_pages_and_dynamic_templates(self):
        manifest = "http://t.test/_next/static/bld42/_buildManifest.js"
        pages = {
            "http://t.test/": _next_page("bld42", "/"),
            manifest: _MANIFEST,
            "http://t.test/about": "<html>about</html>",
        }
        r = self._crawl(pages)
        self.assertEqual(self.sent.count(manifest), 1)
        self.assertIn("/about", r.endpoints)
        self.assertEqual(r.seed_sources["/about"], "next_build_manifest")
        self.assertIn("http://t.test/about", self.sent)
        self.assertIn("/admin/reset", r.suppressed_navigation)
        self.assertNotIn("http://t.test/admin/reset", self.sent)
        self.assertEqual(r.route_templates, {"/posts/:id", "/docs/:slug", "/shop/:path"})
        # Templates are never fetched with a guessed value.
        self.assertFalse(any("/posts/" in url for url in self.sent))
        segments = {route.document: route.segments for route in r.client_routes.routes()}
        self.assertEqual(segments.get("/posts/:id"), ["id"])

    def test_no_build_id_means_no_manifest_fetch(self):
        pages = {"http://t.test/": _next_page(None, "/")}
        self._crawl(pages)
        self.assertFalse(any("_buildManifest" in url for url in self.sent))
        self.assertEqual(len(self.sent), 3)   # base, robots.txt, sitemap.xml
        # Negative control: the same page with a build id sends one manifest GET.
        self.sent.clear()
        self._crawl({"http://t.test/": _next_page("b1", "/")})
        # (Its source map, "_buildManifest.js.map", is the source-map probe's own guess.)
        self.assertEqual(sum(url.endswith("_buildManifest.js") for url in self.sent), 1)

    def test_manifest_already_loaded_by_the_page_is_not_fetched_twice(self):
        manifest = "http://t.test/_next/static/b2/_buildManifest.js"
        page = _next_page("b2", "/").replace(
            "</body>", '<script src="/_next/static/b2/_buildManifest.js"></script></body>')
        self._crawl({"http://t.test/": page, manifest: _MANIFEST})
        self.assertEqual(self.sent.count(manifest), 1)



def _gz_text(xml: str) -> str:
    """A gzip body as a transport that kept its bytes one-to-one hands it over."""
    return gzip.compress(xml.encode("utf-8")).decode("latin-1")


class GzipSitemapTests(unittest.TestCase):
    def test_gzipped_urlset_is_read(self):
        parsed = discovery_seeds.parse_sitemap(_gz_text(_urlset("http://t.test/gz-page")))
        self.assertEqual(parsed.page_urls, ["http://t.test/gz-page"])
        self.assertEqual(parsed.skipped, "")

    def test_decompression_bomb_stops_at_the_cap(self):
        bomb = gzip.compress(b"<" + b" " * (discovery_seeds.MAX_SITEMAP_CHARS * 3))
        self.assertLess(len(bomb), 50_000)
        produced: list[int] = []

        class _Recording:
            """The real inflater, recording how many bytes each call produced."""
            def __init__(self, wbits):
                self._inner = _REAL_DECOMPRESSOBJ(wbits)

            def decompress(self, data, max_length=0):
                out = self._inner.decompress(data, max_length)
                produced.append(len(out))
                return out

            def __getattr__(self, name):
                return getattr(self._inner, name)
        with patch("zlib.decompressobj", _Recording):
            parsed = discovery_seeds.parse_sitemap(bomb.decode("latin-1"))
        self.assertIn("decompresses past", parsed.skipped)
        self.assertEqual(parsed.page_urls, [])
        # Inflation itself stops one byte past the cap: the bomb is never expanded.
        self.assertEqual(produced, [discovery_seeds.MAX_SITEMAP_CHARS + 1])
        # Negative control: a body just under the cap decompresses and parses.
        doc = _urlset("http://t.test/a")
        fits = doc + " " * (discovery_seeds.MAX_SITEMAP_CHARS - len(doc))
        self.assertEqual(discovery_seeds.parse_sitemap(_gz_text(fits)).page_urls, ["http://t.test/a"])

    def test_bad_truncated_and_lossy_gzip_are_skipped_with_a_reason(self):
        good = _gz_text(_urlset("http://t.test/a"))
        self.assertIn("not a valid gzip",
                      discovery_seeds.parse_sitemap("\x1f\x8b\x08\x00garbage-not-deflate").skipped)
        self.assertIn("truncated", discovery_seeds.parse_sitemap(good[:len(good) // 2]).skipped)
        lossy = gzip.compress(_urlset("http://t.test/a").encode()).decode("utf-8", errors="replace")
        self.assertIn("bytes are lost", discovery_seeds.parse_sitemap(lossy).skipped)

    def test_crawler_seeds_from_a_gzipped_sitemap(self):
        global_throttle.configure(0)
        pages = {"http://t.test/": "<html>home</html>",
                 "http://t.test/robots.txt": "Sitemap: http://t.test/sitemap.xml.gz\n",
                 "http://t.test/sitemap.xml.gz": _gz_text(_urlset("http://t.test/from-gz"))}

        async def fake_get(_client, method, url, headers=None, **_kw):
            return _Resp(pages.get(url.split("#", 1)[0], ""))
        with patch("httpx.AsyncClient.request", fake_get):
            r = asyncio.run(crawler.crawl("http://t.test/", allowed_hosts=["t.test"], max_depth=0))
        self.assertEqual(r.seed_sources.get("/from-gz"), "sitemap")


class _TextOnly:
    """A stub client's response that carries only `.text` (no bytes)."""
    def __init__(self, text, status=200, headers=None):
        self.text, self.status_code, self.headers = text, status, dict(headers or {})


def _gzip_site(sitemap_response):
    """A fake httpx request: robots names /sitemap.xml.gz, served by `sitemap_response`."""
    async def fake_request(_client, method, url, headers=None, **_kw):
        url = url.split("#", 1)[0]
        if url == "http://t.test/sitemap.xml.gz":
            return sitemap_response()
        if url == "http://t.test/robots.txt":
            return _Resp("Sitemap: http://t.test/sitemap.xml.gz\n")
        return _Resp("<html>home</html>" if url == "http://t.test/" else "")
    return fake_request


class RawGzipBodyTests(unittest.TestCase):
    """A raw application/gzip sitemap: the transport keeps the response bytes, and
    the sitemap parser inflates those rather than the utf-8-decoded text."""
    _RAW = gzip.compress(_urlset("http://t.test/from-raw-gz").encode())

    def _crawl(self, sitemap_response):
        global_throttle.configure(0)
        with patch("httpx.AsyncClient.request", _gzip_site(sitemap_response)):
            return asyncio.run(crawler.crawl("http://t.test/", allowed_hosts=["t.test"], max_depth=0))

    def test_raw_gzip_body_through_the_transport_parses(self):
        r = self._crawl(lambda: httpx.Response(200, content=self._RAW,
                                               headers={"content-type": "application/gzip"},
                                               request=httpx.Request("GET", "http://t.test/sitemap.xml.gz")))
        self.assertEqual(r.seed_sources.get("/from-raw-gz"), "sitemap")
        self.assertFalse([s for s in r.discovery_skipped if "sitemap.xml.gz" in s])

    def test_text_only_stub_keeps_the_lost_bytes_reason(self):
        lossy = self._RAW.decode("utf-8", errors="replace")
        r = self._crawl(lambda: _TextOnly(lossy, headers={"content-type": "application/gzip"}))
        self.assertNotIn("/from-raw-gz", r.seed_sources)
        self.assertTrue([s for s in r.discovery_skipped if "bytes are lost" in s], r.discovery_skipped)

    def test_outcome_carries_the_response_bytes_without_a_copy(self):
        from harness.run_context import standalone_context
        resp = httpx.Response(200, content=self._RAW, request=httpx.Request("GET", "http://t.test/s"))
        stubs = iter([resp, _TextOnly("plain")])

        async def fake_request(_client, method, url, **_kw):
            return next(stubs)

        async def go():
            ctx = standalone_context(["t.test"])
            tt = ctx.target_transport()
            return (await tt.send("GET", "http://t.test/s", capability="crawler"),
                    await tt.send("GET", "http://t.test/t", capability="crawler"))
        global_throttle.configure(0)
        with patch("httpx.AsyncClient.request", fake_request):
            with_bytes, text_only = asyncio.run(go())
        self.assertIs(with_bytes.body_bytes, resp.content)
        self.assertIsNone(text_only.body_bytes)
        self.assertEqual(text_only.body, "plain")

    def test_raw_bomb_still_stops_at_the_cap(self):
        bomb = gzip.compress(b"<" + b" " * (discovery_seeds.MAX_SITEMAP_CHARS * 3))
        produced: list[int] = []

        class _Recording:
            def __init__(self, wbits):
                self._inner = _REAL_DECOMPRESSOBJ(wbits)

            def decompress(self, data, max_length=0):
                out = self._inner.decompress(data, max_length)
                produced.append(len(out))
                return out

            def __getattr__(self, name):
                return getattr(self._inner, name)
        with patch("zlib.decompressobj", _Recording):
            parsed = discovery_seeds.parse_sitemap(bomb.decode("utf-8", errors="replace"), bomb)
        self.assertIn("decompresses past", parsed.skipped)
        self.assertEqual(produced, [discovery_seeds.MAX_SITEMAP_CHARS + 1])
        # Control: the same raw bytes under the cap parse; non-gzip raw bytes leave the text as is.
        self.assertEqual(discovery_seeds.parse_sitemap("", self._RAW).page_urls, ["http://t.test/from-raw-gz"])
        self.assertEqual(discovery_seeds.parse_sitemap(_urlset("http://t.test/p"), b"<?xml").page_urls,
                         ["http://t.test/p"])


class _TemplateDiscovery(SurfaceDiscovery):
    """Discovery with a canned responder: known paths answer 200, the rest 404."""
    def __init__(self, known, **kw):
        super().__init__("http://t.test", allowed_hosts=["t.test"], use_ffuf=False,
                         prefixes=[], nouns=[], collections=[], actions=[], sensitive_files=[], **kw)
        self.known = known
        self.sent: list[str] = []

    async def _probe(self, method, path):
        self.sent.append(path)
        return (200, self.known[path], "") if path in self.known else (404, "", "")


class RouteTemplateDiscoveryTests(unittest.TestCase):
    def test_template_probe_paths(self):
        self.assertEqual(template_probe_paths("/api/posts/:id"), ["/api/posts", "/api/posts/1"])
        self.assertEqual(template_probe_paths("/api/users/:userId/orders/:order_id"),
                         ["/api/users", "/api/users/1/orders/1"])
        self.assertEqual(template_probe_paths("/docs/:slug"), ["/docs"])   # no guessed slug
        self.assertEqual(template_probe_paths("/:locale/home"), [])
        self.assertEqual(template_probe_paths("/static/about"), [])

    def test_discovery_probes_templates_and_mines_real_ids(self):
        known = {"/api/posts": '[{"id": 7, "title": "x"}]', "/api/posts/1": '{"id": 1}',
                 "/api/posts/7": '{"id": 7}', "/docs": "<html>docs</html>"}
        disc = _TemplateDiscovery(known, route_templates=["/api/posts/:id", "/docs/:slug"],
                                  max_probes=200)
        res = asyncio.run(disc.discover())
        paths = {r.path for r in res.routes}
        self.assertIn("/api/posts", paths)
        self.assertIn("/api/posts/1", paths)
        self.assertNotIn("/docs/1", disc.sent)
        self.assertLessEqual(res.probes_sent, 200)
        # Negative control: without the templates none of these is probed.
        bare = _TemplateDiscovery(known, max_probes=200)
        asyncio.run(bare.discover())
        self.assertNotIn("/api/posts", bare.sent)

    def test_templates_respect_the_probe_budget(self):
        templates = [f"/api/c{i}/:id" for i in range(50)]
        disc = _TemplateDiscovery({}, route_templates=templates, max_probes=10)
        res = asyncio.run(disc.discover())
        self.assertLessEqual(res.probes_sent, 10)
        self.assertLessEqual(len(disc.sent), 10)

    def test_role_crawl_passes_crawl_templates_to_discovery(self):
        from harness import role_crawl
        from harness.api_surface_data import SurfaceResult
        from harness.role_crawl import RoleSession
        captured = {}

        async def fake_crawl(base_url, **kw):
            r = crawler.CrawlResult(base_url=base_url)
            r.route_templates = {"/api/posts/:id"}
            return r

        async def fake_discover(self):
            captured["templates"] = list(self.route_templates)
            return SurfaceResult(base_url=self.base_url)

        with patch("harness.crawler.crawl", fake_crawl), \
             patch("harness.api_surface_discovery.SurfaceDiscovery.discover", fake_discover):
            asyncio.run(role_crawl.crawl_roles(
                "http://t.test/", [RoleSession("user", {"Authorization": "Bearer u"})],
                allowed_hosts=["t.test"], active_discovery=True))
        self.assertEqual(captured.get("templates"), ["/api/posts/:id"])


if __name__ == "__main__":
    unittest.main()
