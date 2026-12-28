"""Hidden inputs through the engagement (harness/hidden_inputs.py), on loopback.

An endpoint reads `preview`, which no page shows; a route wants a two-level body nobody
captured. With the switch on, investigate_engagement finds both and the ordinary template
injection check confirms on them. With it off, the same requests go out as without the
step. The clean twin's look-alike pages give nothing.
"""
import asyncio
import json
import re
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qsl, urlsplit

import yaml

from harness import config_model, engagement, global_throttle, hidden_inputs, hidden_names
from harness.chain_stage_patch import chain_patch
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.orchestrator_chain_discovery import ChainDiscoveryMixin
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.run_journal import RunJournal
from harness.testing_fixtures.clean_twin import Twin
from harness.testing_fixtures.fake_model import FakeModel
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators.factory import SPECS

setUpModule, tearDownModule = module_temp_store()

_MUL = re.compile(r"\{\{(\d+)\*(\d+)\}\}")
_STATS = global_throttle.throttle.stats()


def _render(text):
    return _MUL.sub(lambda m: str(int(m[1]) * int(m[2])), str(text))


class App:
    """The target. `log` lists every request: (method, path with query, Host, body)."""

    def __init__(self):
        self.log, self.items, self.kept_role, self.fail_after_write = [], {"1": self.item()}, None, False
        app = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            wbufsize = 65536        # one packet per answer

            def _any(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                app.log.append((self.command, self.path, self.headers["Host"], raw))
                parts = urlsplit(self.path)
                status, body = app.answer(self.command, parts.path, dict(parse_qsl(parts.query)), raw,
                                          self.headers["Host"], self.headers.get("Authorization"))
                data = (body if isinstance(body, str) else json.dumps(body)).encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html" if isinstance(body, str) else "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _any

            def log_message(self, *args):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    @staticmethod
    def item():
        return {"id": 1, "name": "cup", "note": "blue"}

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def answer(self, method, path, query, raw, host, auth):
        if path == "/report":
            draft = f"<p>Draft {_render(query['preview'])}</p>" if "preview" in query else ""
            return 200, f"<h1>Report</h1>{draft}"
        if path == "/private":
            return (200, "<h1>Mine</h1>" + "<b>x</b>" * ("debug" in query)) if auth else (401, "sign in")
        if path == "/slow":
            time.sleep(0.05)
            return 200, "ok"
        if path in ("/notes", "/grants"):
            try:
                body = json.loads(raw)
                street = body["address"]["street"] if isinstance(body.get("address"), dict) else ""
            except (ValueError, KeyError, AttributeError):
                body, street = (json.loads(raw) if raw[:1] == "{" else {}), ""
            wrong = {} if body.get("title") else {"title": ["This field is required."]}
            if not street:
                wrong["address"] = ({"street": ["This field is required."]} if isinstance(body.get("address"), dict)
                                    else ["Expected an object."])
            if path == "/grants" and "role" not in body:
                wrong["role"] = ["This field is required."]
            return (400, wrong) if wrong else (201, f"<p>Saved {_render(body['title'])}</p>")
        if path.startswith("/items/"):
            item = self.items.get(path[7:])
            if item is None:
                return 404, {"error": "no such item"}
            if method in ("PUT", "PATCH"):
                sent = json.loads(raw)
                if "name" not in sent:
                    return 422, {"errors": [{"field": "name", "message": "is required"}]}
                item.update({k: v for k, v in sent.items() if k in ("name", "note")})
                if self.fail_after_write:
                    return 429, {"error": "slow down"}
            return 200, item
        if path == "/":
            return 200, "<h1>Staff</h1>" if host.startswith("staff.") else "<h1>Shop</h1>"
        return 404, "<p>No such page</p>"


def config(**hidden):
    cfg = yaml.safe_load((Path(__file__).resolve().parent / "config.yaml").read_text(encoding="utf-8"))
    cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
    cfg["engagement"]["hidden_inputs"].update(hidden)
    for name in ("autonomous_discovery", "github_advisories", "kev_check", "package_registry_checks"):
        cfg.setdefault(name, {})["enabled"] = False
    cfg["validators"].update(active_enabled=True, allow_mutating_replay=True, max_mutating_requests_per_finding=20)
    for leg in SPECS:
        if leg != "ssti":
            cfg["validators"].setdefault(leg, {})["enabled"] = False
    return cfg


def state_of(base, *endpoints, answers=()):
    """An engagement state with `endpoints` ("METHOD /path"), as discovery leaves it."""
    state = engagement.EngagementState(host=urlsplit(base).netloc)
    for key in endpoints:
        method, path = key.split(" ")
        state._ep(method, engagement.normalize_path(path)).record_principal_observation(
            "anonymous", role="anonymous", status=200 if method == "GET" else 400, reachable=method == "GET")
        if method == "GET" or "/items/" in path:
            state.record_template(base + path, method, HttpExchange(
                url=base + path, method=method, response_status=200 if method == "GET" else 422,
                response_body=dict(answers).get(path, "")))
    return state


class Loopback(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)
        self.addCleanup(global_throttle.configure, _STATS["rate_per_second"] if _STATS["enabled"] else 0.0,
                        _STATS["burst"] if _STATS["enabled"] else None)
        self.app = App()
        self.addCleanup(self.app.close)

    def discover(self, state, cfg=None, base=None, scope=("127.0.0.1",), sessions=(), feed=None, **kw):
        """One hidden_inputs.discover in a run; (found, report, run)."""
        cfg = cfg or config(enabled=True, bodies=True)

        async def go():
            async with RunContext.create(allowed_hosts=list(scope), config=cfg, gate_config=cfg["validators"]) as run:
                run.route_feed = feed
                for name, headers in sessions:
                    run.sessions.register(name, name, headers, allowed_origins=[self.app.base])
                found, report = await hidden_inputs.discover(
                    state, base or self.app.base, run, config_model.settings_from(cfg).engagement.hidden_inputs, **kw)
                return found, report, run
        return asyncio.run(go())

    def bodies_sent(self, path, method="POST"):
        return [json.loads(raw) for verb, p, _, raw in self.app.log if verb == method and p == path]


class EngagementTests(Loopback):
    ENDPOINTS = ("GET /report", "POST /notes")

    def engage(self, cfg, journal=None):
        base, state = self.app.base, state_of(self.app.base, *self.ENDPOINTS)

        def built(base_url, roles, **kw):
            for role in roles:
                state.ingest_identity(f"rolecrawl:{role.role}", role.role, source="seed")
            return state, SimpleNamespace(auth_bypass_candidates=[], idor_candidates=[], idor_findings=[],
                                          captured=[], endpoints=[], errors=[])
        orch = Orchestrator(cfg)
        orch.engagement_coverage_drive = orch.engagement_coverage_case_drive = True
        orch.run_active_probe = AsyncMock(return_value={
            "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})

        async def go():
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=cfg,
                                         gate_config=cfg["validators"]) as run:
                run.run_journal = journal
                return await orch.investigate_engagement(
                    base, [RoleSession("anonymous", {})], max_nodes=0, step_budget=4, max_chain_rounds=0,
                    run_context=run)
        FakeModel([]).attach(self, orch.ollama)
        with patch("harness.engagement_builder.build_engagement", side_effect=built), \
                chain_patch("shape_precondition_legs", return_value=[]):
            return asyncio.run(go()), state

    def test_a_found_parameter_and_a_learned_body_are_tested_and_confirmed(self):
        result, state = self.engage(config(enabled=True, bodies=True))
        self.assertEqual(result["errors"], [])
        report = result["crawl_loop"]["hidden_inputs"]
        self.assertEqual([(p["endpoint"], p["parameter"]) for p in report["parameters"]], [("GET /report", "preview")])
        self.assertEqual(report["bodies"][0]["fields"], ["title", "address.street"])
        self.assertIn("preview=", state.endpoints["GET /report"].template["query"])
        self.assertEqual(state.endpoints["GET /report"].discovered[0]["chance"], "1 in 2704156")
        confirmed = {key for key, e in state.endpoints.items() for f in e.findings if f.get("confirmed")}
        self.assertEqual(confirmed, {"GET /report", "POST /notes"})

    def test_off_the_same_requests_go_out_as_without_the_step(self):
        def shape():
            return sorted((verb, urlsplit(p).path, tuple(k for k, _ in parse_qsl(urlsplit(p).query)), bool(raw))
                          for verb, p, _, raw in self.app.log)
        result, _ = self.engage(config(bodies=True, vhosts=True))       # the parts' own switches alone
        off = shape()
        self.assertNotIn("hidden_inputs", result["crawl_loop"])
        self.app.log.clear()
        with patch.object(ChainDiscoveryMixin, "_discovery_step_hidden_inputs", new=self._without):
            self.engage(config())
        self.assertEqual(off, shape())
        self.app.log.clear()
        self.engage(config(enabled=True))
        self.assertGreater(len(self.app.log), len(off) + 40)

    @staticmethod
    async def _without(orch, args, disc):
        disc.hidden_inputs = None

    def test_a_resumed_run_does_not_send_its_writes_again(self):
        import tempfile
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            path = Path(folder) / "journal.db"
            journal = lambda: RunJournal(path, "root", "ctx")  # noqa: E731
            with patch.object(hidden_inputs, "discover", wraps=hidden_inputs.discover) as step:
                self.engage(config(enabled=True, bodies=True), journal())
                result, _ = self.engage(config(enabled=True, bodies=True), journal())
            self.assertEqual(step.call_count, 1)
        self.assertEqual(len(result["crawl_loop"]["hidden_inputs"]["parameters"]), 1)
        found = {f"{e['method']} {e['path']}": e["discovered"][0] for e in result["worklist"] if e.get("discovered")}
        self.assertEqual(found["POST /notes"]["fields"], ["title", "address.street"])
        self.assertEqual(found["GET /report"]["parameter"], "preview")


class ParameterTests(Loopback):
    def test_only_what_may_be_sent_is_sent(self):
        state = state_of(self.app.base, "GET /report", "GET /users/logout", "GET /app.css", "GET /gone",
                         answers={"/report": '{"delete": 1, "a b": 2, "colour": 3}'})
        state.endpoints["GET /gone"].record_principal_observation("anonymous", role="anonymous", status=404,
                                                                  reachable=False)
        found, report, run = self.discover(state)
        self.assertEqual({urlsplit(p).path for _, p, _, _ in self.app.log}, {"/report"})
        sent = {k for _, p, _, _ in self.app.log for k, _ in parse_qsl(urlsplit(p).query)}
        self.assertIn("colour", sent)
        self.assertEqual({n for n in sent if hidden_names.held(n)} | (sent & {"delete", "a b"}), set())
        self.assertEqual(report["requests"], len(self.app.log))
        self.assertEqual(run.budget.by_label, {"hidden_params": len(self.app.log)})

    def test_the_operators_switch_admits_action_names(self):
        cfg = config(enabled=True)
        cfg["engagement"]["discovery_state_changing"] = True
        self.discover(state_of(self.app.base, "GET /report", answers={"/report": '{"approve": 1, "delete": 1}'}), cfg)
        sent = {k for _, p, _, _ in self.app.log for k, _ in parse_qsl(urlsplit(p).query)}
        self.assertEqual(sent & {"approve", "delete"}, {"approve"})

    def test_a_page_that_needs_a_login_is_asked_as_its_principal(self):
        state = state_of(self.app.base, "GET /private")
        endpoint = state.endpoints["GET /private"]
        endpoint.record_principal_observation("anonymous", role="anonymous", status=401, reachable=False)
        endpoint.record_principal_observation("alice", role="user", status=200, reachable=True, session_ref="alice")
        found, report, _ = self.discover(state, sessions=[("alice", {"Authorization": "Bearer t"})])
        self.assertEqual([p["parameter"] for p in report["parameters"]], ["debug"])
        self.assertEqual(found[0].exchange["request_headers"], {"Authorization": "Bearer t"})
        self.assertEqual(found[0].exchange["capture_source"], "hidden_inputs")

    def test_the_two_limits_and_the_clock(self):
        pages = [f"GET /report{x}" for x in ("", "s", "z")]
        self.discover(state_of(self.app.base, *pages), config(enabled=True, max_requests_per_endpoint=20))
        self.assertLessEqual(len([1 for _, p, _, _ in self.app.log if p.startswith("/report?")]), 20)
        self.app.log.clear()
        _, report, _ = self.discover(state_of(self.app.base, "GET /report", "GET /"),
                                     config(enabled=True, max_requests=12))
        self.assertEqual((len(self.app.log), report["requests"]), (12, 12))
        self.app.log.clear()
        _, report, _ = self.discover(state_of(self.app.base, "GET /report"), deadline=time.monotonic() - 1)
        self.assertEqual((self.app.log, report["ended"][0]["why"]), ([], "time limit of the investigation reached"))

    def test_a_slow_endpoint_is_left_alone(self):
        with patch.object(hidden_inputs, "SLOW_MS", 20):
            _, report, _ = self.discover(state_of(self.app.base, "GET /slow"))
        self.assertEqual((len(self.app.log), report["ended"][0]["why"]), (1, "the endpoint became slow"))

    def test_nothing_without_active_testing_or_a_run(self):
        cfg = config(enabled=True, bodies=True, vhosts=True)
        cfg["validators"].update(active_enabled=False, allow_mutating_replay=False)
        found, report, _ = self.discover(state_of(self.app.base, "GET /report", "POST /notes"), cfg)
        self.assertEqual((found, self.app.log), ([], []))
        self.assertIn("active_enabled", report["skipped"])
        self.assertEqual(asyncio.run(hidden_inputs.discover(state_of(self.app.base), self.app.base, None, None))[0], [])

    def test_a_guess_becomes_no_route_and_no_server_error_lead(self):
        offered = []
        feed = SimpleNamespace(observe_response=lambda **kw: offered.append(kw))
        with patch.object(App, "answer", lambda app, method, path, query, *_: (500, "Traceback") if "limit" in query
                          else (200, "ok")):
            _, report, run = self.discover(state_of(self.app.base, "GET /report"), feed=feed)
        self.assertEqual([p["parameter"] for p in report["parameters"]], ["limit"])
        self.assertEqual((offered, run.server_errors.findings(), run.server_errors.report()["routes"]), ([], [], []))

    def test_the_found_shape_is_replayed_though_one_was_captured(self):
        state = state_of(self.app.base, "GET /report?sort=name")
        found, _, _ = self.discover(state)
        rc = SimpleNamespace(captured=[])
        hidden_inputs.apply(state, rc, found)
        self.assertRegex(state.endpoints["GET /report"].template["query"], r"^sort=name&preview=\w+$")
        self.assertEqual([c["url"] for c in rc.captured], [found[0].exchange["url"]])


class CleanTwinTests(Loopback):
    """The clean twin's look-alikes give nothing; each page's other form gives its input."""

    def look(self, twin, *keys):
        with twin:
            found, report, _ = self.discover(state_of(twin.base, *keys), base=twin.base)
            self.assertEqual(twin.faults, [])
        return found, report

    def test_safe_pages(self):
        pages = ["wishlist", "offers", "few-filters", "known-filters", "tired"]
        found, report = self.look(Twin(), *[f"GET /{p}?sort=name" for p in pages], "POST /suggestions")
        self.assertEqual((found, report["parameters"]), ([], []))
        self.assertEqual((report["bodies"][0]["fields"], report["bodies"][0]["requests"]), ([], 1))
        self.assertIn("refuse", " ".join(e["why"] for e in report["ended"] if "/tired" in e["at"]))

    def test_the_forms_that_read_an_input(self):
        for name in ("wishlist", "few-filters"):
            with self.subTest(name):
                found, report = self.look(Twin([name]), f"GET /{name}?sort=name")
                self.assertEqual([p["parameter"] for p in report["parameters"]],
                                 [] if name == "wishlist" else ["preview"])
        found, report = self.look(Twin(["suggestions"]), "POST /suggestions")
        self.assertEqual(json.loads(found[0].exchange["request_body"]), {"text": "test"})

    def test_a_server_for_any_name_has_no_virtual_hosts(self):
        cfg = config(enabled=True, vhosts=True)
        with Twin() as twin:
            _, report, _ = self.discover(state_of(twin.base), cfg, base=twin.base,
                                         scope=("127.0.0.1", "staff.shop.example"))
            self.assertEqual((report["vhosts"], len(twin.sent)), ([], 3))


class BodyTests(Loopback):
    def learn(self, *keys, cfg=None):
        return self.discover(state_of(self.app.base, *keys), cfg or config(enabled=True, bodies=True))

    def test_an_accepted_create_is_named_in_the_change_log(self):
        found, report, run = self.learn("POST /notes")
        self.assertEqual(self.bodies_sent("/notes"), [
            {}, {"title": "test", "address": {}}, {"title": "test", "address": {"street": "test"}}])
        self.assertTrue(report["bodies"][0]["left_in_place"])
        entry, = run.change_log.entries()
        self.assertEqual((entry["method"], entry["path"], entry["restore_status"]), ("POST", "/notes", "none_declared"))
        self.assertIn("left in place", entry["restore_detail"])

    def test_a_route_that_asks_for_a_role_gets_nothing_more(self):
        found, report, run = self.learn("POST /grants")
        self.assertEqual((found, self.bodies_sent("/grants")), ([], [{}]))
        self.assertEqual(report["bodies"][0]["never_filled"], ["role"])

    def test_writes_need_the_switch_the_permission_and_the_ceiling(self):
        off = config(enabled=True, bodies=True)
        off["validators"]["allow_mutating_replay"] = False
        low = config(enabled=True, bodies=True)
        low["validators"]["mutating_ceiling_by_check"] = {"hidden_bodies": 1}
        for cfg, sent in ((config(enabled=True), 0), (off, 0), (low, 1)):
            self.app.log.clear()
            _, report, _ = self.learn("POST /notes", "PUT /items/1", cfg=cfg)
            self.assertEqual(len(self.bodies_sent("/notes")), sent)
            self.assertEqual(self.bodies_sent("/items/1", "PUT"), [])   # one write leaves none for the undo
            self.assertEqual([e["at"] for e in report["ended"]], ["bodies"] if cfg is off else [])

    def test_acts_deletes_and_routes_with_a_body_are_never_asked(self):
        state = state_of(self.app.base, "POST /orders/1/cancel", "POST /pay", "POST /users/delete", "DELETE /notes",
                         "POST /session/reset", "POST /notes")
        state.record_template(self.app.base + "/notes", "POST", HttpExchange(
            url=self.app.base + "/notes", method="POST", request_body='{"title": "x"}', response_status=400))
        found, report, _ = self.discover(state)
        self.assertEqual((found, self.app.log), ([], []))

    def test_an_object_is_put_back_as_it_was(self):
        found, report, run = self.learn("PUT /items/1")
        self.assertEqual(self.app.items["1"], App.item())
        self.assertEqual(self.bodies_sent("/items/1", "PUT"), [{}, {"name": "test"}, {"name": "cup", "note": "blue"}])
        self.assertTrue(report["bodies"][0]["restored"])
        self.assertEqual([e["restore_status"] for e in run.change_log.entries()], ["restored", "restore_send"])

    def test_an_object_is_put_back_after_a_throttled_answer_and_past_every_limit(self):
        """The write worked, its answer said 429, and no request is left."""
        self.app.fail_after_write = True
        cfg = config(enabled=True, bodies=True, max_requests=3)     # the read and two PUTs
        _, report, _ = self.learn("PUT /items/1", cfg=cfg)
        self.assertEqual(self.app.items["1"], App.item())
        self.assertIs(report["bodies"][0]["restored"], True)

    def test_an_object_that_cannot_be_wholly_put_back_is_not_written(self):
        for item in ({"id": 1, "name": "cup", "tags": ["a"]}, {"id": 1, "name": "cup", "password": "$2b$x"},
                     {"id": 1, "name": "cup", "note": None}, {"id": 1}):
            self.app.log.clear()
            self.app.items["1"] = dict(item)
            self.learn("PATCH /items/1")
            self.assertEqual((self.bodies_sent("/items/1", "PATCH"), self.app.items["1"]), ([], item))

    def test_a_failed_undo_is_an_error_in_the_change_log(self):
        with patch.object(App, "item", staticmethod(lambda: {})), \
                patch.object(hidden_inputs, "_same", return_value=False), self.assertLogs("harness", "ERROR"):
            self.app.items["1"] = {"id": 1, "name": "cup"}
            _, report, run = self.learn("PUT /items/1")
        self.assertIs(report["bodies"][0]["restored"], False)
        self.assertEqual(len(run.change_log.failed_restores()), 1)


class VirtualHostTests(Loopback):
    CFG = {"enabled": True, "vhosts": True}

    def test_a_second_site_is_found_by_its_name_and_only_names_in_scope_are_sent(self):
        state = state_of(self.app.base, "GET /", answers={
            "/": "<a href='https://staff.shop.example/'><a href='https://evil.example/'>"})
        _, report, run = self.discover(state, config(**self.CFG), scope=("127.0.0.1", "staff.shop.example", "x.shop.example"))
        self.assertEqual([(v["host"], v["named_by"]) for v in report["vhosts"]], [("staff.shop.example", "scope")])
        hosts = {h for _, _, h, _ in self.app.log}
        self.assertNotIn("evil.example", hosts)
        self.assertTrue(all(h.startswith("127.0.0.1") or h.endswith(".shop.example") for h in hosts))

    def test_without_its_own_switch_no_other_name_is_sent(self):
        self.discover(state_of(self.app.base, "GET /"), scope=("127.0.0.1", "staff.shop.example"))
        self.assertEqual({h for _, _, h, _ in self.app.log}, {self.app.base[7:]})

    def test_a_name_from_a_certificate_out_of_scope_is_never_sent(self):
        with patch("harness.run_observations.RunObservations.named_hosts",
                   return_value={"staff.other.example": "certificate"}):
            _, report, _ = self.discover(state_of(self.app.base), config(**self.CFG))
        self.assertEqual((report["vhosts"], self.app.log), ([], []))


if __name__ == "__main__":
    unittest.main()
