"""JS API harvest candidates as SurfaceDiscovery seeds (owner, 2026-11-29).

With driver_capture.api_harvest on, a harvested GET candidate that the harvest's
route_exists probe rejects, or that it left unprobed at api_harvest_max_probes,
is handed to active discovery as a seed path (engagement_builder._harvest_seeds
-> role_crawl.crawl_roles(harvest_seed_paths=) -> SurfaceDiscovery(seed_paths=)),
so discovery's own probing and existence rules decide it.

The rules genuinely differ. route_exists keeps only 2xx non-HTML or 401/403.
SurfaceDiscovery._check keeps any answer that is not a 404 or a framework
not-found marker, does not match the calibrated soft-404 signature and is not
its namespace's wildcard answer. The fixture's `/api/zq-internal/ledger` answers
400 with a JSON error (no field name, so inference has nothing to learn): the
harvest rejects it, discovery keeps it.

Fixture: a loopback SPA whose runtime declares a lazy chunk no view loads. The
chunk names the ledger route, `/api/zq-internal/ghost` (the server answers it
with the HTML shell, as every unknown path), an absolute URL on a second
loopback server, and a POST call site. Covered, through build_engagement with a
real Chromium crawl:
  - on: the ledger becomes an endpoint; harvest_seeds records the seeds passed
    and the one kept; discovery reads the harvest's answer instead of sending
    the identical GET again; the ghost is passed and rejected;
  - unprobed at the cap (api_harvest_max_probes 0): the ledger is still seeded
    and kept, and discovery sends its own GET;
  - the bundle's public path (`r.p="/static/"`, the shell loads /static/...)
    is an asset folder: never a candidate, seed or endpoint, while the ledger
    in the same chunk is still kept;
  - controls: the switch off seeds nothing and the ledger is never requested;
    the off-origin URL is never requested or seeded; the POST is never sent.
Unit: discovery_seeds' scope, origin, base path and count rules; the prior
response is read only for the identical request, once.
"""
import asyncio
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from harness import cache, engagement_builder, global_throttle, store
from harness.api_surface_discovery import SurfaceDiscovery
from harness.js_api_harvest import (HarvestConfig, HarvestResult, api_candidates, asset_folders,
                                    chunk_urls, discovery_seeds)
from harness.role_crawl import RoleSession
from harness.test_spa_declared_views import _CHROMIUM, _config

TOKEN = "HARVEST-SEEDS-TOKEN"
LOW = RoleSession("user", {"Authorization": f"Bearer {TOKEN}"}, name="low-user")
LEDGER = "/api/zq-internal/ledger"
GHOST = "/api/zq-internal/ghost"
ORDERS = "/api/zq-internal/orders"

_SHELL = ("<!doctype html><html><head><meta charset=\"utf-8\"><title>Books</title></head>"
          "<body><main id=\"view\">home</main><script src=\"/static/runtime.js\"></script>"
          "<script src=\"/static/main.js\"></script></body></html>")
# The public path is __PUBLIC__: `/assets/` by default; `/static/` for the
# asset-folder test, where the shell (which loads /static/runtime.js) answering a
# probe of `/static` would not match discovery's soft-404 signature
# (SurfaceDiscovery normalizes the probed path out of a body before comparing),
# so discovery would keep `/static` if the harvest offered it as a seed.
_RUNTIME = 'var r={};r.p="__PUBLIC__";r.u=function(e){return "chunks/"+e+"."+{7:"f00d"}[e]+".js"};'
_MAIN = ('fetch("/api/visible").catch(function(){});'
         'window.openBooks=function(){var s=document.createElement("script");'
         's.src=r.p+r.u(7);document.head.appendChild(s);};')
_CHUNK7 = ('(function(){var http={get:function(){}};'
           f'function ledger(){{return http.get("{LEDGER}");}}'
           f'var ghost="{GHOST}", ext="__OFF__/api/zq-external";'
           f'function order(){{return fetch("{ORDERS}",{{method:"POST",body:JSON.stringify({{n:1}})}});}}'
           '})();')


class _Handler(BaseHTTPRequestHandler):
    log: list = []
    off_port = 0
    public = "/assets/"

    def do_GET(self):
        parts = urlsplit(self.path)
        _Handler.log.append(("GET", parts.path, parts.query))
        js = "application/javascript"
        if parts.path == "/static/runtime.js":
            return self._reply(_RUNTIME.replace("__PUBLIC__", _Handler.public), js)
        if parts.path == "/static/main.js":
            return self._reply(_MAIN, js)
        if parts.path == _Handler.public + "chunks/7.f00d.js":
            return self._reply(_CHUNK7.replace("__OFF__", f"http://127.0.0.2:{_Handler.off_port}"), js)
        if parts.path == "/api/visible":
            return self._reply('{"ok": true}', "application/json")
        if parts.path == LEDGER:
            # Not 2xx, not 401/403: route_exists says no. Not a 404 and not the
            # shell: SurfaceDiscovery says the route exists.
            return self._reply('{"error": "invalid request"}', "application/json", 400)
        return self._reply(_SHELL, "text/html")

    def do_POST(self):
        _Handler.log.append(("POST", urlsplit(self.path).path, ""))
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


def _gets(log, path, query=None):
    return [e for e in log if e[0] == "GET" and e[1] == path and (query is None or e[2] == query)]


@unittest.skipUnless(_CHROMIUM, "headless Chromium is not installed")
class BuildEngagementSeedsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.mkdtemp(prefix="harvest_seeds_")
        cls._orig_store_db, cls._orig_cache = store._DB_PATH, cache._cache
        store._DB_PATH = Path(cls._tmp) / "state.db"
        cache.init_cache(db_path=os.path.join(cls._tmp, "cache.db"))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.off_server = ThreadingHTTPServer(("127.0.0.2", 0), _OffHandler)
        _Handler.off_port = cls.off_server.server_address[1]
        threading.Thread(target=cls.off_server.serve_forever, daemon=True).start()
        global_throttle.configure(0)
        cls.on = cls._build({"api_harvest": True})
        cls.unprobed = cls._build({"api_harvest": True, "api_harvest_max_probes": 0})
        cls.off = cls._build({})
        _Handler.public = "/static/"
        try:
            cls.static = cls._build({"api_harvest": True})
        finally:
            _Handler.public = "/assets/"

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.server, cls.off_server):
            srv.shutdown()
            srv.server_close()
        store._DB_PATH, cache._cache = cls._orig_store_db, cls._orig_cache
        shutil.rmtree(cls._tmp, ignore_errors=True)

    @classmethod
    def _build(cls, extra):
        from harness.orchestrator_helpers import per_run_gate_config
        from harness.run_context import RunContext
        cfg = _config()
        cfg.setdefault("validators", {})["active_enabled"] = True
        _Handler.log.clear()
        _OffHandler.hits.clear()

        async def build():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=cfg,
                                         gate_config=per_run_gate_config(cfg)) as ctx:
                return await engagement_builder.build_engagement(
                    cls.base, [LOW], allowed_hosts=["127.0.0.1"], crawl_max_pages=4,
                    active_discovery=True, discovery_max_probes=300, run_context=ctx,
                    driver_capture_config={"enabled": True, "spa_navigation": True,
                                           "wait_ms": 300, "max_views": 4, **extra})
        state, result = asyncio.run(build())
        return state, result, list(_Handler.log), list(_OffHandler.hits)

    def test_the_bundles_public_path_is_not_a_candidate_seed_or_endpoint(self):
        state, result, log, _hits = self.static
        spa = next(v for v in result.spa_views if v["principal"] == "low-user")
        self.assertIn("/static/chunks/7.f00d.js", spa["api_harvest"]["chunks_fetched"])
        self.assertIn("/static", spa["api_harvest"]["asset_folders"])
        self.assertFalse([p for p in spa["api_harvest"]["probes"] if p["path"].startswith("/static")])
        self.assertEqual(_gets(log, "/static"), [])          # never probed by harvest or discovery
        self.assertNotIn("GET /static", state.endpoints)
        # Control: the real seed in the same chunk is still passed and kept.
        self.assertEqual(result.harvest_seeds["kept"], [LEDGER])
        self.assertEqual(result.harvest_seeds["passed"], 2)  # ledger and ghost
        self.assertIn(f"GET {LEDGER}", state.endpoints)

    def test_a_route_the_harvest_rejects_and_discovery_accepts_becomes_an_endpoint(self):
        state, result, log, _hits = self.on
        spa = next(v for v in result.spa_views if v["principal"] == "low-user")
        ledger = next(p for p in spa["api_harvest"]["probes"] if p["path"] == LEDGER)
        self.assertEqual((ledger["status"], ledger["kept"]), (400, False))   # the harvest said no
        self.assertIn(f"GET {LEDGER}", state.endpoints)                        # discovery said yes
        self.assertEqual(result.harvest_seeds["kept"], [LEDGER])
        # Every rejected probe is passed: the ledger and the ghost (the public
        # path `/assets` is an asset folder, never a candidate).
        rejected = [p["path"] for p in spa["api_harvest"]["probes"] if not p["kept"]]
        self.assertEqual(sorted(rejected), sorted([LEDGER, GHOST]))
        self.assertEqual(result.harvest_seeds["passed"], 2)
        self.assertEqual(result.to_dict()["harvest_seeds"], result.harvest_seeds)
        # The ghost (the SPA shell) is passed, and discovery's soft-404 rule rejects it.
        self.assertNotIn(f"GET {GHOST}", state.endpoints)
        self.assertNotIn(GHOST, result.harvest_seeds["kept"])

    def test_discovery_reads_the_harvests_answer_instead_of_resending_it(self):
        _state, result, log, _hits = self.on
        # Both seeds were probed by the harvest with no query: discovery read both.
        self.assertEqual(result.harvest_seeds["responses_reused"], 2)
        # The bare GET: once by the harvest, once by the access-matrix probe that
        # every endpoint gets (role_crawl step 2); never by discovery's seed check.
        self.assertEqual(len(_gets(log, LEDGER, "")), 2, _gets(log, LEDGER))

    def test_a_candidate_left_unprobed_at_the_cap_is_still_decided_by_discovery(self):
        state, result, log, _hits = self.unprobed
        spa = next(v for v in result.spa_views if v["principal"] == "low-user")
        self.assertEqual(spa["api_harvest"]["probes"], [])
        self.assertEqual(spa["api_harvest"]["stopped_by"], "max_probes")
        self.assertIn(f"GET {LEDGER}", state.endpoints)
        self.assertEqual(result.harvest_seeds["kept"], [LEDGER])
        self.assertEqual(result.harvest_seeds["responses_reused"], 0)
        # Discovery's own seed GET, then the matrix probe.
        self.assertEqual(len(_gets(log, LEDGER, "")), 2, _gets(log, LEDGER))

    def test_control_the_switch_off_seeds_nothing(self):
        state, result, log, _hits = self.off
        self.assertNotIn(f"GET {LEDGER}", state.endpoints)
        self.assertEqual(result.harvest_seeds, {})
        self.assertNotIn("harvest_seeds", result.to_dict())
        self.assertEqual(_gets(log, LEDGER), [])          # discovery alone never guesses it
        self.assertFalse([e for e in log if e[1].startswith("/assets/")])

    def test_control_off_origin_is_never_seeded_and_the_write_never_sent(self):
        for state, result, log, hits in (self.on, self.unprobed):
            self.assertEqual(hits, [])                      # the second server saw nothing
            self.assertFalse([p for p in state.endpoints if "zq-external" in p])
            self.assertFalse([e for e in log if e[0] == "POST"])
            self.assertNotIn(f"POST {ORDERS}", state.endpoints)
            self.assertNotIn(ORDERS, result.harvest_seeds["kept"])


class AssetFoldersTest(unittest.TestCase):
    def test_public_path_script_and_chunk_folders(self):
        body = 'var r={};r.p="/static/";r.u=function(e){return "chunks/"+e+"."+{7:"a"}[e]+".js"};'
        url = "http://app.test/static/runtime.js"
        self.assertEqual(asset_folders(body, url, chunk_urls(body, url)), {"/static", "/static/chunks"})
        self.assertEqual(asset_folders('__webpack_require__.p="/pub/"', "http://app.test/main.js"),
                         {"/pub"})
        self.assertEqual(asset_folders("", "http://app.test/assets/index.js",
                                       ["http://app.test/assets/Admin-x1.js"]), {"/assets"})

    def test_control_api_paths_root_and_other_origins_are_not_asset_folders(self):
        body = 'fetch("/api/x");r.p="/";'
        folders = asset_folders(body, "http://app.test/main.js", ["http://cdn.test/js/1.js"])
        self.assertEqual(folders, set())
        cands = {c.path for c in api_candidates(
            'r.p="/static/";r.u=e=>"c/"+e+"."+{1:"a"}[e]+".js";fetch("/api/x");',
            "http://app.test/static/rt.js", origin="http://app.test",
            exclude={"/static", "/static/c"})}
        self.assertIn("/api/x", cands)
        self.assertNotIn("/static", cands)


class DiscoverySeedsTest(unittest.TestCase):
    """js_api_harvest.discovery_seeds: which candidates become seed paths."""

    def _result(self, *seeds, responses=()):
        r = HarvestResult()
        r.seed_candidates = [{"path": p, "why": w} for p, w in seeds]
        r.seed_responses = list(responses)
        return r

    def test_rejected_first_then_unprobed_with_slots_as_id_and_the_cap(self):
        r = self._result(("/api/b", "unprobed"), ("/api/a/{userId}", "rejected"), ("/api/c", "unprobed"))
        paths, _ = discovery_seeds([r], base_url="http://app.test/", in_scope=lambda u: True,
                                   max_seeds=2)
        self.assertEqual(paths, ["/api/a/{id}", "/api/b"])
        self.assertEqual(discovery_seeds([r], base_url="http://app.test", in_scope=lambda u: True,
                                         max_seeds=0)[0], [])

    def test_control_out_of_scope_is_never_a_seed(self):
        r = self._result(("/api/a", "rejected"))
        self.assertEqual(discovery_seeds([r], base_url="http://app.test", max_seeds=10,
                                         in_scope=lambda u: False)[0], [])
        seen = []
        discovery_seeds([r], base_url="http://app.test", max_seeds=10,
                        in_scope=lambda u: seen.append(u) or True)
        self.assertEqual(seen, ["http://app.test/api/a"])

    def test_paths_outside_the_base_path_are_left_out_and_inside_made_relative(self):
        r = self._result(("/app/api/a", "rejected"), ("/other/b", "rejected"))
        paths, _ = discovery_seeds([r], base_url="http://app.test/app/", in_scope=lambda u: True,
                                   max_seeds=10)
        self.assertEqual(paths, ["/api/a"])

    def test_only_the_answer_to_the_url_discovery_will_send_is_handed_over(self):
        hit = {"url": "http://app.test/api/a/1", "session_ref": None, "headers": {}, "outcome": 1}
        miss = {"url": "http://app.test/api/z", "session_ref": None, "headers": {}, "outcome": 2}
        r = self._result(("/api/a/{id}", "rejected"), responses=(hit, miss))
        self.assertEqual(discovery_seeds([r], base_url="http://app.test", in_scope=lambda u: True,
                                         max_seeds=10)[1], [hit])

    def test_max_seeds_comes_from_config(self):
        self.assertEqual(HarvestConfig.from_capture_config({}).max_seeds, 60)
        self.assertEqual(HarvestConfig.from_capture_config({"api_harvest_max_seeds": 3}).max_seeds, 3)
        import yaml
        with open(Path(__file__).resolve().parent / "config.yaml") as f:
            dc = yaml.safe_load(f)["driver_capture"]
        self.assertIs(dc["api_harvest"], False)
        self.assertEqual(dc["api_harvest_max_seeds"], 60)


class PriorResponseTest(unittest.TestCase):
    """SurfaceDiscovery reads a prior answer only in place of the identical GET."""

    def _disc(self, **prior):
        entry = {"url": "http://app.test/api/a", "session_ref": "s1",
                 "headers": {"Accept": "x"}, "outcome": SimpleNamespace(ok=True), **prior}
        return SurfaceDiscovery("http://app.test", allowed_hosts=["app.test"], session_ref="s1",
                                use_ffuf=False, prior_responses=[entry])

    def test_the_identical_request_reads_it_once(self):
        disc = self._disc()
        self.assertIsNotNone(disc._prior_response("GET", "http://app.test/api/a", {"accept": "x"}))
        self.assertIsNone(disc._prior_response("GET", "http://app.test/api/a", {"accept": "x"}))
        self.assertEqual(disc.prior_responses_reused, 1)

    def test_control_any_difference_sends_the_request(self):
        disc = self._disc()
        self.assertIsNone(disc._prior_response("OPTIONS", "http://app.test/api/a", {"accept": "x"}))
        self.assertIsNone(disc._prior_response("GET", "http://app.test/api/a?x=1", {"accept": "x"}))
        self.assertIsNone(disc._prior_response("GET", "http://app.test/api/a", {}))
        self.assertIsNone(self._disc(session_ref="s2")._prior_response(
            "GET", "http://app.test/api/a", {"accept": "x"}))
        disc._follow_redirects = False
        self.assertIsNone(disc._prior_response("GET", "http://app.test/api/a", {"accept": "x"}))
        self.assertEqual(disc.prior_responses_reused, 0)


if __name__ == "__main__":
    unittest.main()
