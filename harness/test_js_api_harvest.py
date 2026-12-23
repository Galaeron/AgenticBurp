"""JS API harvest (driver_capture.api_harvest, harness/js_api_harvest.py).

The fixture is a generic loopback SPA. Its shell loads a webpack-style runtime
(`r.p="/static/"`, `r.u` maps chunk 7 and chunk 9 to hashed file names) and a
main bundle that fetches /api/visible on load. No view loads chunk 7 or 9:
  - chunk 7 names `/api/hidden/list?page=` (an HttpClient GET), a POST
    `/api/orders` with a JSON body, and `/api/search`, which answers 400
    "query parameter 'q' is required" until `q` is sent;
  - chunk 9 names `/api/ghost` (the server answers it with the SPA's HTML shell),
    an absolute URL on a second loopback server (not in scope) and
    `/static/logo.png`.
Every path the server does not know is answered with the HTML shell.

Covered, each with a negative control:
  - parsers (no network): webpack 5/4, CRA, Angular `||` maps, Vite's mapDeps,
    literal dynamic imports; candidates with methods and call-site names; the
    error-body reader; an expression the parser does not understand gives none;
  - a real Chromium crawl (PlaywrightDriver.crawl_spa(api_scripts=True)) then
    js_api_harvest.harvest: chunk 7 is fetched, /api/hidden/list is probed once
    with `page` and kept; off (no api_scripts, nothing harvested): neither the
    chunk nor the route is requested;
  - the off-origin URL and the static asset are never fetched or probed (the
    second server sees nothing); a chunk manifest on another origin is not
    fetched; the HTML-shell answer is not kept; the POST call site is listed,
    never sent; error-driven inference learns `q` (control: off, not kept);
  - bounds: a manifest of 30 chunks stops at max_chunks and at max_chunk_bytes;
  - fail closed: active_enabled off, or an empty scope, sends nothing;
  - through build_engagement (caller level): the harvested endpoint reaches
    the worklist with its `page` input; control: the switch off.
"""
import asyncio
import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from harness import cache, config_schema, engagement_builder, global_throttle, js_api_harvest, store
from harness.browser_driver import PlaywrightDriver
from harness.config_model import section_of
from harness.spa_navigation import crawl_spa
from harness.js_api_harvest import HarvestConfig, api_candidates, chunk_urls, inferred_required
from harness.role_crawl import RoleSession
from harness.test_spa_declared_views import _CHROMIUM, _config

TOKEN = "JS-API-HARVEST-TOKEN"
IDENTITY = {"Authorization": f"Bearer {TOKEN}"}
LOW = RoleSession("user", IDENTITY, name="low-user")
_ACTIVE = {"active_enabled": True}


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------

S = "http://app.test/static/js/runtime.js"


def _capture(raw):
    """The typed `driver_capture` section, as the engagement builder receives it."""
    return section_of({"driver_capture": raw}, "driver_capture")


class ChunkUrlsTest(unittest.TestCase):
    def test_webpack5_map_with_public_path(self):
        body = 'r.p="/static/";r.u=e=>"chunks/"+e+"."+{7:"a1",9:"b2"}[e]+".js",r.miniCssF=e=>"x.css"'
        self.assertEqual(chunk_urls(body, S), ["http://app.test/static/chunks/7.a1.js",
                                               "http://app.test/static/chunks/9.b2.js"])

    def test_cra_function_and_block_forms(self):
        self.assertEqual(chunk_urls('o.u=function(e){return"static/js/"+e+"."+{12:"aa"}[e]+".chunk.js"};o.p="/";', S),
                         ["http://app.test/static/js/12.aa.chunk.js"])
        self.assertEqual(chunk_urls('__webpack_require__.u = (chunkId) => {\n return "" + chunkId + "." + '
                                    '{"src_a_js":"h1"}[chunkId] + ".js";\n};', S),
                         ["http://app.test/static/js/src_a_js.h1.js"])

    def test_angular_name_map_and_auto_public_path(self):
        body = 'r.u=e=>(({76:"common"}[e]||e)+"."+{76:"abc",592:"def"}[e]+".js");r.p="auto"'
        self.assertEqual(sorted(chunk_urls(body, S)), ["http://app.test/static/js/592.def.js",
                                                       "http://app.test/static/js/common.abc.js"])

    def test_webpack4_jsonp_script_src(self):
        body = 'function jsonpScriptSrc(e){return o.p+""+({1:"admin"}[e]||e)+"."+{0:"abc",1:"def"}[e]+".js"} o.p="/build/";'
        self.assertEqual(chunk_urls(body, S), ["http://app.test/build/0.abc.js",
                                               "http://app.test/build/admin.def.js"])

    def test_vite_deps_and_literal_dynamic_import(self):
        body = ('const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Admin-x1.js",'
                '"assets/Admin.css"])))=>i.map(i=>d[i]); import("./Lazy-q.js")')
        self.assertEqual(chunk_urls(body, "http://app.test/assets/index-a.js"),
                         ["http://app.test/assets/Admin-x1.js", "http://app.test/assets/Lazy-q.js"])

    def test_control_an_expression_the_parser_does_not_read_gives_nothing(self):
        self.assertEqual(chunk_urls('r.u=e=>e+".js"', S), [])            # no map: no ids
        self.assertEqual(chunk_urls('r.u=e=>f(e)+".js"', S), [])          # a call: never evaluated
        self.assertEqual(chunk_urls('var x = "chunks/7.a1.js";', S), [])  # a bare string is not a manifest


class CandidatesTest(unittest.TestCase):
    BODY = ('this.http.get("/api/hidden/list?page="+e);'
            'fetch("/api/orders",{method:"POST",body:JSON.stringify({item:1,qty:2})});'
            'axios.get(`/api/users/${id}/posts`,{params:{limit:10,offset}});'
            'x="http://other.test/api/ext"; y="/static/logo.png"; z="http://app.test/rest/x";'
            '$.ajax({url:"/svc/q",method:"GET",data:{term:t}});')

    def _by_path(self, **kw):
        return {c.path: c for c in api_candidates(self.BODY, S, origin="http://app.test", **kw)}

    def test_methods_and_call_site_names(self):
        found = self._by_path()
        self.assertEqual(found["/api/hidden/list"].query_names, ["page"])
        self.assertEqual((found["/api/orders"].method, found["/api/orders"].body_names),
                         ("POST", ["item", "qty"]))
        self.assertEqual(found["/api/users/{id}/posts"].query_names, ["limit", "offset"])
        self.assertEqual(found["/svc/q"].query_names, ["term"])     # GET data is the query
        self.assertIn("/rest/x", found)                              # same-origin absolute URL

    def test_control_assets_off_origin_and_excluded_paths_are_not_candidates(self):
        found = self._by_path(exclude={"/rest/x"})
        self.assertNotIn("/static/logo.png", found)
        self.assertFalse([p for p in found if "ext" in p])
        self.assertNotIn("/rest/x", found)

    def test_required_fields_from_error_bodies(self):
        self.assertEqual(inferred_required('{"error":"query parameter \'q\' is required"}'), ["q"])
        self.assertEqual(inferred_required("Missing required parameter: term"), ["term"])
        self.assertEqual(inferred_required('"name" must not be empty'), ["name"])
        self.assertEqual(inferred_required("Something went wrong"), [])


class HarvestConfigTest(unittest.TestCase):
    def test_off_by_default_and_forced_off_by_passive_only(self):
        import yaml
        with open(Path(__file__).resolve().parent / "config.yaml") as f:
            cfg = yaml.safe_load(f)
        dc = cfg["driver_capture"]
        self.assertIs(dc["api_harvest"], False)
        self.assertFalse(HarvestConfig.from_capture_config(dc).enabled)
        self.assertIn("driver_capture.api_harvest", config_schema._PASSIVE_FORCE_OFF_KNOBS)
        self.assertEqual(engagement_builder._harvest_kwargs(_capture(dc)), {})
        self.assertEqual(engagement_builder._harvest_kwargs(_capture(dict(dc, api_harvest=True))),
                         {"api_scripts": True})
        self.assertEqual(HarvestConfig.from_capture_config(dict(dc, api_harvest=True)),
                         HarvestConfig(enabled=True, max_chunks=40, max_chunk_bytes=10_000_000,
                                       max_probes=60, infer_required=False))


# --------------------------------------------------------------------------
# The loopback fixture
# --------------------------------------------------------------------------

_SHELL = ("<!doctype html><html><head><meta charset=\"utf-8\"><title>Shop</title></head>"
          "<body><main id=\"view\">home</main><script src=\"/static/runtime.js\"></script>"
          "<script src=\"/static/main.js\"></script></body></html>")
_RUNTIME = 'var r={};r.p="__PUBLIC__";r.u=function(e){return "chunks/"+e+"."+__MAP__[e]+".js"};'
_MAIN = ('fetch("/api/visible").catch(function(){});'
         'window.openAdmin=function(){var s=document.createElement("script");'
         's.src=r.p+r.u(7);document.head.appendChild(s);};')
_CHUNK7 = ('(function(){var http={get:function(){}};'
           'function list(e){return http.get("/api/hidden/list?page="+e);}'
           'function order(){return fetch("/api/orders",{method:"POST",body:JSON.stringify({item:1})});}'
           'function search(){return fetch("/api/search");}})();')
_CHUNK9 = '(function(){var a="/api/ghost",b="__OFF__/api/external",c="/static/logo.png";})();'


class _Handler(BaseHTTPRequestHandler):
    log: list = []
    off_port = 0
    chunk_map = '{7:"a1b2c3",9:"d4e5f6"}'
    public = "/static/"
    filler = 0                     # bytes of padding in each generated chunk

    def do_GET(self):
        parts = urlsplit(self.path)
        _Handler.log.append(("GET", parts.path, parts.query, self.headers.get("Authorization")))
        path = parts.path
        js = "application/javascript"
        if path == "/static/runtime.js":
            body = _RUNTIME.replace("__PUBLIC__", _Handler.public).replace("__MAP__", _Handler.chunk_map)
            return self._reply(body, js)
        if path == "/static/main.js":
            return self._reply(_MAIN, js)
        if path == "/static/chunks/7.a1b2c3.js":
            return self._reply(_CHUNK7, js)
        if path == "/static/chunks/9.d4e5f6.js":
            return self._reply(_CHUNK9.replace("__OFF__", f"http://127.0.0.2:{_Handler.off_port}"), js)
        if path.startswith("/static/chunks/c"):
            return self._reply(f'var p="/api/gen/{path.rsplit("/", 1)[1].split(".")[0]}";'
                               + " " * _Handler.filler, js)
        if path == "/api/visible":
            return self._reply('{"ok": true}', "application/json")
        if path == "/api/hidden/list":
            return self._reply('[{"id": 1}]', "application/json")
        if path == "/api/search":
            if "q" in parse_qs(parts.query):
                return self._reply('{"results": []}', "application/json")
            return self._reply('{"error": "query parameter \'q\' is required"}', "application/json", 400)
        return self._reply(_SHELL, "text/html")

    def do_POST(self):
        _Handler.log.append(("POST", urlsplit(self.path).path, "", self.headers.get("Authorization")))
        self._reply("{}", "application/json", 201)

    def _reply(self, text, ctype, status=200):
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class _OffHandler(BaseHTTPRequestHandler):
    hits: list = []

    def do_GET(self):
        _OffHandler.hits.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


def _start(owner):
    owner.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    owner.base = f"http://127.0.0.1:{owner.server.server_address[1]}"
    threading.Thread(target=owner.server.serve_forever, daemon=True).start()
    owner.off_server = ThreadingHTTPServer(("127.0.0.2", 0), _OffHandler)
    _Handler.off_port = owner.off_server.server_address[1]
    threading.Thread(target=owner.off_server.serve_forever, daemon=True).start()


def _stop(owner):
    for srv in (owner.server, owner.off_server):
        srv.shutdown()
        srv.server_close()


def _reset():
    _Handler.log.clear()
    _OffHandler.hits.clear()
    _Handler.chunk_map = '{7:"a1b2c3",9:"d4e5f6"}'
    _Handler.public = "/static/"
    _Handler.filler = 0


def _gets(path):
    return [e for e in _Handler.log if e[0] == "GET" and e[1] == path]


@unittest.skipUnless(_CHROMIUM, "headless Chromium is not installed")
class PlaywrightHarvestTest(unittest.TestCase):
    """A real crawl_spa(api_scripts=True), then js_api_harvest.harvest in a run."""

    @classmethod
    def setUpClass(cls):
        _start(cls)

    @classmethod
    def tearDownClass(cls):
        _stop(cls)

    def setUp(self):
        _reset()
        global_throttle.configure(0)

    def _run(self, *, api_scripts=True, gate=_ACTIVE, hosts=("127.0.0.1",), **cfg):
        from harness.run_context import RunContext

        async def run():
            async with RunContext.create(allowed_hosts=list(hosts), gate_config=gate) as ctx:
                engagement_builder.register_role_sessions(ctx, self.base, [LOW])
                crawl = await crawl_spa(
                PlaywrightDriver(), 
                    f"{self.base}/", wait_ms=300, headers=IDENTITY, scope=ctx.scope,
                    gate=ctx.gate, budget=ctx.budget, cancel=ctx.cancel, max_views=4,
                    api_scripts=api_scripts)
                sent_before = list(_Handler.log)
                harvest = await js_api_harvest.harvest_crawl(
                    crawl, start_url=f"{self.base}/", run_context=ctx, headers=IDENTITY,
                    capture_config={"api_harvest": True,
                                    **{f"api_harvest_{k}": v for k, v in cfg.items()}})
                return crawl, harvest, sent_before
        return asyncio.run(run())

    def test_a_lazy_chunk_is_fetched_and_its_route_probed_once_and_kept(self):
        crawl, harvest, before = self._run()
        self.assertFalse([e for e in before if e[1].startswith("/static/chunks/")],
                         "the browser itself loaded a chunk; the fixture is wrong")
        self.assertIn("/static/chunks/7.a1b2c3.js", harvest.chunks_fetched)
        probes = _gets("/api/hidden/list")
        self.assertEqual(len(probes), 1, probes)
        self.assertEqual(probes[0][2], "page=1")
        self.assertEqual(probes[0][3], f"Bearer {TOKEN}")     # as the crawling identity
        kept = [e for e in harvest.exchanges if urlsplit(e["url"]).path == "/api/hidden/list"]
        self.assertEqual(len(kept), 1)
        self.assertIn("js_api_harvest", kept[0]["analyst_note"])
        self.assertIn("/api/hidden/list", crawl.api_harvest["verified"])
        self.assertEqual(crawl.scripts, [])                    # bodies dropped once harvested
        self.assertFalse(_gets("/api/visible")[1:], "a captured route was probed again")

    def test_control_without_kept_scripts_nothing_is_fetched_or_probed(self):
        crawl, harvest, _ = self._run(api_scripts=False)
        self.assertEqual(harvest.scripts, 0)
        self.assertFalse([e for e in _Handler.log if e[1].startswith("/static/chunks/")])
        self.assertEqual(_gets("/api/hidden/list"), [])

    def test_off_origin_assets_and_the_html_shell_are_not_kept_and_writes_never_sent(self):
        _crawl, harvest, _ = self._run()
        self.assertEqual(_OffHandler.hits, [])
        self.assertEqual(_gets("/static/logo.png"), [])
        self.assertEqual(len(_gets("/api/ghost")), 1)          # probed once ...
        ghost = next(p for p in harvest.probes if p["path"] == "/api/ghost")
        self.assertFalse(ghost["kept"])                         # ... and the shell not kept
        self.assertEqual(ghost["reason"], "html_shell")
        self.assertFalse([e for e in harvest.exchanges if "/api/ghost" in e["url"]])
        self.assertFalse([e for e in _Handler.log if e[1] == "/api/orders"])
        self.assertIn({"method": "POST", "path": "/api/orders"},
                      [{"method": w["method"], "path": w["path"]} for w in harvest.write_candidates])

    def test_a_chunk_manifest_on_another_origin_is_not_fetched(self):
        _Handler.public = f"http://127.0.0.2:{_Handler.off_port}/static/"
        _crawl, harvest, _ = self._run(hosts=("127.0.0.1", "127.0.0.2"))
        self.assertEqual(_OffHandler.hits, [])
        self.assertEqual(harvest.chunks_fetched, [])
        self.assertEqual(harvest.chunk_skips.get("off_origin"), 2)

    def test_error_driven_inference_learns_a_required_query_field(self):
        _crawl, harvest, _ = self._run(infer_required=True)
        search = next(p for p in harvest.probes if p["path"] == "/api/search")
        self.assertTrue(search["kept"], search)
        self.assertEqual(search["inferred"], ["q"])
        self.assertEqual([e[2] for e in _gets("/api/search")], ["", "q=1"])

    def test_control_without_inference_the_400_route_is_not_kept(self):
        _crawl, harvest, _ = self._run()
        search = next(p for p in harvest.probes if p["path"] == "/api/search")
        self.assertFalse(search["kept"])
        self.assertEqual(len(_gets("/api/search")), 1)

    def test_a_manifest_of_many_chunks_stops_at_the_count_and_byte_bounds(self):
        _Handler.chunk_map = "{" + ",".join(f'{i}:"h{i}"' for i in range(30)) + "}"
        _Handler.public = "/static/chunks/c"
        _crawl, harvest, _ = self._run(max_chunks=5)
        self.assertEqual(len(harvest.chunks_fetched), 5)
        self.assertEqual(harvest.chunk_skips.get("max_chunks"), 25)
        self.assertEqual(len([e for e in _Handler.log if e[1].startswith("/static/chunks/c")]), 5)
        _reset()
        _Handler.chunk_map = "{" + ",".join(f'{i}:"h{i}"' for i in range(30)) + "}"
        _Handler.public = "/static/chunks/c"
        _Handler.filler = 2000
        _crawl, harvest, _ = self._run(max_chunk_bytes=5000)
        self.assertLessEqual(len(harvest.chunks_fetched), 3)
        self.assertLessEqual(harvest.chunk_bytes, 5000)
        self.assertTrue(harvest.chunk_skips.get("max_chunk_bytes"))

    def test_fail_closed_without_active_enabled_or_scope(self):
        _crawl, harvest, _ = self._run(gate={"active_enabled": False})
        self.assertIn("active_enabled", harvest.refused)
        self.assertFalse([e for e in _Handler.log if e[1].startswith("/static/chunks/")])
        self.assertEqual(_gets("/api/hidden/list"), [])
        self.assertEqual(harvest.probes, [])
        # Still read from what the browser loaded (no traffic). The loaded bundles'
        # only candidate used to be the public path `/static`, which is now an
        # asset folder (never a candidate), so the reading shows in these instead.
        self.assertEqual(harvest.chunks_declared, 2)
        self.assertIn("/static", harvest.asset_folders)
        # An empty scope: the crawl itself loads nothing, and the harvest sends nothing.
        _reset()
        _crawl, harvest, _ = self._run(hosts=())
        self.assertIn("scope", harvest.refused)
        self.assertEqual(_Handler.log, [])


# --------------------------------------------------------------------------
# Through build_engagement (caller level)
# --------------------------------------------------------------------------

@unittest.skipUnless(_CHROMIUM, "headless Chromium is not installed")
class BuildEngagementHarvestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.mkdtemp(prefix="js_api_harvest_")
        cls._orig_store_db, cls._orig_cache = store._DB_PATH, cache._cache
        store._DB_PATH = Path(cls._tmp) / "state.db"
        cache.init_cache(db_path=os.path.join(cls._tmp, "cache.db"))
        _start(cls)
        global_throttle.configure(0)
        cls.on = cls._build({"api_harvest": True})
        cls.off = cls._build({})

    @classmethod
    def tearDownClass(cls):
        _stop(cls)
        store._DB_PATH, cache._cache = cls._orig_store_db, cls._orig_cache
        shutil.rmtree(cls._tmp, ignore_errors=True)

    @classmethod
    def _build(cls, extra):
        from harness.orchestrator_helpers import per_run_gate_config
        from harness.run_context import RunContext
        cfg = _config()
        cfg.setdefault("validators", {})["active_enabled"] = True
        _reset()

        async def build():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=cfg,
                                         gate_config=per_run_gate_config(cfg)) as ctx:
                return await engagement_builder.build_engagement(
                    cls.base, [LOW], allowed_hosts=["127.0.0.1"], crawl_max_pages=4,
                    active_discovery=False, run_context=ctx,
                    driver_capture_config={"enabled": True, "spa_navigation": True,
                                           "wait_ms": 300, "max_views": 4, **extra})
        state, result = asyncio.run(build())
        return state, result, list(_Handler.log)

    def test_the_harvested_endpoint_reaches_the_worklist(self):
        state, result, log = self.on
        self.assertIn("GET /api/hidden/list", state.endpoints)
        entry = next(e for e in state.worklist(limit=200)
                     if e.get("path") == "/api/hidden/list")
        self.assertIn("page", json.dumps(entry))
        spa = next(v for v in result.spa_views if v["principal"] == "low-user")
        self.assertIn("/api/hidden/list", spa["api_harvest"]["verified"])
        self.assertIn("/static/chunks/7.a1b2c3.js", spa["api_harvest"]["chunks_fetched"])
        self.assertEqual(len([e for e in log if e[1] == "/api/hidden/list"]), 1)
        self.assertNotIn("GET /api/ghost", state.endpoints)

    def test_control_the_switch_off_harvests_nothing(self):
        state, result, log = self.off
        self.assertNotIn("GET /api/hidden/list", state.endpoints)
        spa = next(v for v in result.spa_views if v["principal"] == "low-user")
        self.assertNotIn("api_harvest", spa)
        self.assertFalse([e for e in log if e[1].startswith("/static/chunks/")])
        self.assertFalse([e for e in log if e[1] == "/api/hidden/list"])


if __name__ == "__main__":
    unittest.main()
