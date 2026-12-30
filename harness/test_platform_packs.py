"""validators.platform_packs: every item of every pack found, silent when patched, and silent on look-alikes."""
from __future__ import annotations

import asyncio
import json
import random
import unittest
import urllib.error
import urllib.request
from types import SimpleNamespace
from unittest import mock

from harness import global_throttle, platform_packs
from harness.models import HttpExchange
from harness.platform_packs import PackError
from harness.run_context import RunContext, TypedRequest
from harness.testing_fixtures import platform_pages as pages
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators import platform_packs_validator as check

_store_up, _store_down = module_temp_store()
_pace: dict = {}
PACKS = platform_packs.load()
EVERY = [(pack, item) for pack in PACKS.values() for item in pack.items]


def setUpModule():
    _store_up()
    _pace.update(global_throttle.throttle.stats())
    global_throttle.configure(0)


def tearDownModule():
    global_throttle.configure(_pace["rate_per_second"] if _pace["enabled"] else 0.0, _pace["burst"] if _pace["enabled"] else None)
    _store_down()


def capture(url: str, headers=None) -> HttpExchange:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=20) as r:
            status, got, body = r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        status, got, body = e.code, dict(e.headers), e.read().decode()
    return HttpExchange(url=url, method="GET", request_headers=headers or {}, response_status=status, response_headers=got,
                        response_body=body)


def run(app: LoopbackApp, pack, captures=None, *, limits=None, before=(), active=True, budget=None, advisories=None):
    """(report, findings, addresses the check asked for, the context's evidence as text)."""
    async def go():
        ctx = RunContext.create(run_id="pp", allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": active}, max_requests=budget)
        async with ctx:
            seen = [capture(app.base + "/")] if captures is None else captures
            if captures is None:
                seen += [capture(app.base + at, {"Cookie": "sid=member"}) for item, (at, _, _) in pages.MEMBERS.items()
                         if item.startswith(pack.name)]
            if pack.name == "go" and captures is None:
                seen.append(capture(app.base + "/missing"))
            for url in before:
                await ctx.target_transport().execute(TypedRequest("GET", app.base + url), capability="surface_discovery")
            app.sent.clear()
            app.headers_sent.clear()
            report = await check.check_origin(ctx, app.base, [pack], seen, limits or check.Limits(), lambda _ex: "case",
                                              advisories)
            stored = json.dumps([str(getattr(a, "response_body", a)) for a in ctx.ledger.artifacts()], default=str) \
                if hasattr(getattr(ctx, "ledger", None), "artifacts") else ""
            return report, list(check.finding_records(report)), [p for _, p, _ in app.sent], stored
    return asyncio.run(go())


def wrong_server(pack, item, **kw) -> LoopbackApp:
    key = pages.COOKIES[item.id][2] if item.id in pages.COOKIES else ""
    return pages.server(pack.name, [item.id], key=key, **kw)


def status_of(report, item) -> str:
    return next((t.status for p in report.packs for t in p.tried if t.item.id == item.id), "")


class EveryItemTests(unittest.TestCase):
    def test_every_item_has_an_answer_and_a_control(self):
        self.assertGreaterEqual(len(PACKS), 10)
        for pack, item in EVERY:
            with self.subTest(item=item.id):
                self.assertTrue(item.id in pages.ITEMS or item.id in pages.COOKIES or item.id in pages.MEMBERS)
                self.assertEqual(item.control, platform_packs.CONTROLS[item.proof])

    def test_found_when_wrong_and_silent_when_patched(self):
        for pack, item in EVERY:
            with self.subTest(item=item.id):
                with wrong_server(pack, item) as app:
                    report, found, sent, stored = run(app, pack)
                    self.assertTrue(report.packs[0].recognised, report.to_dict())
                    self.assertEqual(status_of(report, item), "observed" if item.observation else "confirmed", report.to_dict())
                    self.assertEqual({m for m, _, _ in app.sent}, {"GET"})
                self.assertEqual(report.requests, len(sent))
                self.assertLessEqual(len(sent), check.Limits().per_pack)
                finding, result, _ = next(r for r in found if r[0]["platform_item"] == item.id)
                if item.observation:        # told, and nothing that could become a confirmation
                    self.assertEqual((result, finding["severity"], finding["confirmed"]), (None, "info", False))
                    self.assertTrue(finding["summary"].startswith("Observation: "))
                else:
                    self.assertEqual((result.status, finding["severity"]), ("confirmed", item.severity))
                for text in (json.dumps([report.to_dict(), finding, vars(result) if result else {}], default=str), stored):
                    self.assertNotIn(pages.SECRET, text)
        for pack in PACKS.values():
            with self.subTest(patched=pack.name), pages.server(pack.name) as app:
                report, found, _, _ = run(app, pack)
                self.assertEqual({t.item.id for p in report.packs for t in p.tried}, {i.id for i in pack.items})
                self.assertEqual([f for f, _, _ in found], [], report.to_dict())

    def test_a_control_that_answers_the_same_way_stops_every_item(self):
        """Fails for an item whose control is not asked: here every address answers as the item's own."""
        for pack, item in EVERY:
            if item.id not in pages.ITEMS or item.proof == "echo":
                continue
            _, code, kind, body = pages.ITEMS[item.id]
            front = pages.SIGNS[pack.name]
            seen = HttpExchange(url="", method="GET", response_status=200, response_headers=front[0],
                                response_body=pages.FRONT.replace("{extra}", front[1]))
            with self.subTest(item=item.id), pages.quick(lambda *a, c=code, k=kind, b=body, f=front[0]: (
                    c, {**f, "Content-Type": k}, b)) as app:
                seen.url = app.base + "/"
                report, found, _, _ = run(app, pack, [seen])
                self.assertEqual(found, [])
                if report.packs[0].recognised:
                    self.assertEqual(status_of(report, item), "not_held")


class LookAlikeTests(unittest.TestCase):
    def silent(self, app, pack, captures=None):
        with app:
            report, found, sent, _ = run(app, PACKS[pack], captures(app) if captures else None)
        self.assertEqual(found, [], report.to_dict())
        return report, sent

    def test_everything_200(self):
        for pack in PACKS:
            with self.subTest(pack=pack):
                report, _ = self.silent(pages.server(pack, everything=True), pack)
                self.assertEqual(report.answers_everything, bool(report.packs[0].recognised))

    def test_a_platform_behind_a_proxy_that_hides_it_gets_nothing(self):
        for pack, item in EVERY:
            with self.subTest(item=item.id):
                _, sent = self.silent(wrong_server(pack, item, hidden=True), pack.name)
                self.assertEqual(sent, [])

    def test_another_platform_gets_nothing(self):
        _, sent = self.silent(pages.server("rails", ["rails-debug"]), "nextjs")
        self.assertEqual(sent, [])

    def test_a_login_page_with_200(self):
        body = pages.ITEMS["spring-h2-console"][3] + '<input type="password" name="p">'
        self.silent(pages.server("spring_boot", override=lambda m, p, h: (200, {}, body) if p.startswith("/h2") else None), "spring_boot")

    def test_an_installer_that_is_done(self):
        done = {"wordpress": ("/wp-admin/install.php", "<title>WordPress &rsaquo; Installation</title><h1>Already Installed</h1>"),
                "drupal": ("/core/install.php", '<title>Drupal already installed | Drupal</title><body class="install-page">')}
        for pack, (at, body) in done.items():
            with self.subTest(pack=pack):
                self.silent(pages.server(pack, override=lambda m, p, h, at=at, b=body: (200, {}, b) if p == at else None), pack)

    def test_what_an_operations_tool_shows_to_everybody(self):
        """A login page with 200, a public start page, a health address that says UP, an empty list."""
        login = f'<title>Sign in</title><form action="/login">{pages.PASSWORD}</form>'
        shown = {"spring_actuator": {"/actuator/health": '{"status":"UP"}', "/actuator": '{"_links":{"self":{"href":"/actuator"}}}',
                                     "/actuator/httpexchanges": '{"exchanges":[]}', "/actuator/env": login},
                 "grafana": {"/login": login, "/api/search": "[]", "/api/datasources": '{"message":"Unauthorized"}'},
                 "prometheus": {"/-/healthy": "Prometheus Server is Healthy.\n", "/api/v1/status/config": login,
                                "/api/v1/status/flags": pages.ITEMS["prometheus-admin"][3].replace('"true"', '"false"')},
                 "jenkins": {"/script": login, "/api/json": json.dumps({**pages._JENKINS, "jobs": []})},
                 "github_enterprise": {"/api/v3/users": '{"message":"Must authenticate to access this API."}'},
                 "gitlab": {"/-/metrics": login, "/users/sign_in": login, "/api/v4/version": '{"message":"401 Unauthorized"}'},
                 "vault": {"/v1/sys/health": json.dumps(pages._SEAL), "/v1/sys/metrics": '{"errors":["permission denied"]}'}}
        for pack, answers in shown.items():
            with self.subTest(pack=pack):
                self.silent(pages.server(pack, override=lambda m, p, h, a=answers: (200, {}, a[p]) if p in a else None), pack)

    def test_a_blog_post_that_shows_an_actuator_answer(self):
        post = "<html><h1>What Actuator tells</h1><pre>" + pages.ITEMS["actuator-env"][3] + "</pre></html>"
        self.silent(pages.server("spring_actuator", override=lambda m, p, h: (200, {}, post) if p == "/actuator/env" else None),
                    "spring_actuator")

    def test_a_debug_page_without_debugging_and_a_copy_of_one(self):
        copy = pages.ITEMS["django-debug"][3].replace("{token}", "accounts")
        self.silent(pages.server("django", override=lambda m, p, h: (404, {}, copy) if p != "/" else None), "django")
        plain = "<title>Page not found at {}</title><h1>Not Found</h1>"
        self.silent(pages.server("django", override=lambda m, p, h: (404, {}, plain.format(p)) if p != "/" else None), "django")

    def test_a_documentation_copy_as_a_page_is_no_json_answer(self):
        page = "<html><h1>How the API description looks</h1><pre>" + pages.ITEMS["fastapi-description"][3] + "</pre></html>"
        self.silent(pages.server("fastapi", override=lambda m, p, h: (200, {}, page) if p == "/openapi.json" else None), "fastapi")

    def test_a_setting_that_is_off(self):
        body = pages.ITEMS["php-info"][3].replace(">On<", ">Off<")
        with pages.server("php", override=lambda m, p, h: (200, {}, body) if p == "/phpinfo.php" else None) as app:
            report, _, _, _ = run(app, PACKS["php"])
        self.assertEqual([t.status for t in report.packs[0].tried], ["confirmed", "not_seen", "not_seen"])

    def test_a_key_that_looks_like_the_example(self):
        for pack, key in (("flask", "dev1"), ("flask", "Dev"), ("nestjs", "my-secret "), ("nestjs", "my_secret")):
            with self.subTest(key=key):
                self.silent(pages.server(pack, key=key), pack)

    def test_a_middleware_that_ignores_the_header_or_a_page_for_everybody(self):
        self.silent(pages.server("nextjs"), "nextjs")
        self.silent(pages.server("nextjs", override=lambda m, p, h: (200, {}, pages.MEMBER) if p == "/reports" else None), "nextjs")
        # Any value of the header opens the page: that is not this flaw's proof.
        def any_value(m, p, h):
            return (200, {}, pages.MEMBER) if p == "/reports" and "x-middleware-subrequest" in h else None
        self.silent(pages.server("nextjs", override=any_value), "nextjs")

    def test_a_mention_in_a_text_is_one_kind_only(self):
        blog = HttpExchange(url="http://127.0.0.1:9/blog", method="GET", response_status=200, response_headers={},
                            response_body='We use <input type="hidden" name="csrfmiddlewaretoken"> and DEBUG = True')
        self.assertEqual(list(check.signs_of(PACKS["django"], [blog])), ["text"])


class SignedTests(unittest.TestCase):
    def test_every_read_comes_without_a_cookie(self):
        """express-session sets no new cookie for a visitor who brings one, and "/" was asked for before (a control)."""
        for pack, item in EVERY:
            if item.proof != "signed":
                continue
            with self.subTest(item=item.id), wrong_server(pack, item) as app:
                report, _, _, _ = run(app, pack)
                self.assertEqual(status_of(report, item), "confirmed", report.to_dict())
                self.assertEqual([h["cookie"] for (_, path, _), h in zip(app.sent, app.headers_sent)
                                  if "cookie" in h and path == "/"], [])


class ShownTests(unittest.TestCase):
    ITEM, PACK = "wordpress-draft", "wordpress"

    def status(self, wrong=(), captures=None, override=None):
        with pages.server(self.PACK, wrong, override=override) as app:
            report, found, _, _ = run(app, PACKS[self.PACK], captures(app) if captures else None)
        return next(t for t in report.packs[0].tried if t.item.id == self.ITEM), found

    def test_without_a_header(self):
        """The same address without a login, beside an object that does not exist."""
        tried, found = self.status([self.ITEM])
        self.assertEqual((tried.status, tried.facts), ("confirmed", "the page of a logged-in user came without a login"))
        self.assertEqual([f["vulnerability_class"] for f, _, _ in found], ["auth"])
        self.assertEqual(self.status()[0].status, "not_seen")

    def test_a_published_page_or_one_seen_without_a_login_is_nothing(self):
        at, page, _ = pages.MEMBERS[self.ITEM]
        published = page.replace('"draft"', '"publish"')

        def everybody(body):
            return lambda m, p, h: (200, {"Content-Type": pages.JSON}, body) if p == at else None
        self.assertEqual(self.status(override=everybody(published))[0].status, "nothing_to_ask")
        self.assertEqual(self.status(override=everybody(page), captures=lambda app: [
            capture(app.base + "/"), capture(app.base + at)])[0].status, "nothing_to_ask")
        # A draft when it was captured, published since.
        since = lambda m, p, h: (200, {"Content-Type": pages.JSON}, page if "cookie" in h else published) if p == at else None  # noqa: E731
        self.assertEqual(self.status(override=since)[0].status, "not_seen")

    def test_every_object_opens_the_same_page(self):
        at, page, _ = pages.MEMBERS[self.ITEM]
        tried, _ = self.status(override=lambda m, p, h: (200, {"Content-Type": pages.JSON}, page) if "/posts/" in p else None)
        self.assertEqual((tried.status, tried.note), ("not_seen", "a visitor gets this page anyway"))


class VersionTests(unittest.TestCase):
    FILE = [{"ecosystem": "composer", "package": "drupal/core", "ghsa_id": f"GHSA-{n}", "cve_id": cve, "vulnerable_range": r}
            for n, (cve, r) in enumerate([("CVE-2099-0001", ">= 10.0, < 10.1.4"), ("CVE-2099-0002", "< 10.1.1"),
                                          (None, ">= 10.1.0, < 10.2.0"), ("CVE-2099-0004", "< 10.1.0-beta2")])]

    def facts(self, advisories):
        item = next(i for i in PACKS["drupal"].items if i.proof == "version")
        with pages.server("drupal", [item.id]) as app:
            report, found, _, _ = run(app, PACKS["drupal"], advisories=advisories)
        self.assertNotIn(item.id, [f["platform_item"] for f, r, _ in found if r is not None])
        return next(t.facts for t in report.packs[0].tried if t.item.id == item.id)

    def test_compared_with_the_operators_file_only(self):
        from unittest.mock import patch

        from harness.advisory_snapshot import AdvisorySnapshot
        with patch("harness.github_advisories.GitHubAdvisoryClient._lookup_network", side_effect=AssertionError("asked outside")):
            self.assertEqual(self.facts(AdvisorySnapshot(self.FILE)),
                             "version 10.1.1; known flaws exist for it, by its number alone: CVE-2099-0001, GHSA-2; "
                             "1 more could not be compared with this number")
            self.assertIn("no entry of the advisory file", self.facts(AdvisorySnapshot(self.FILE[1:2])))
            self.assertIn("no advisory file is set", self.facts(None))

    def test_ranges(self):
        from harness.advisory_snapshot import range_covers
        for version, vrange, expected in (
                ("1.2.3", "< 1.2.4", True), ("1.2.4", "< 1.2.4", False), ("1.10.0", "< 1.9", False), ("5.1", "< 5.1.3", None),
                ("5.1", "< 5.2", True), ("5.1", ">= 5.1, < 5.2", True), ("5.1", "<= 5.1", None), ("5.1", "< 5.1", False),
                ("5.1.0", "<= 5.1", True), ("5.1.7", ">= 5.1.0, <= 5.1.6", False), ("2.4.4", "< 2.4.4-p2", None),
                ("2.4.4", "= 2.4.4", True), ("3.0.0", "< 2.4.4-p2, < 3", False), ("1.2.3", "", None), ("1.x", "< 2", None)):
            with self.subTest(version=version, range=vrange):
                self.assertIs(range_covers(version, vrange), expected)

    def test_a_number_from_a_header_and_from_two_groups(self):
        pack = platform_packs.parse(DataTests.GOOD.replace("proof: page", "proof: version, observation: true, setting: '^x-v: (\\d+)-(\\d+)$'")
                                    .replace("markers: [a, b]", "markers: ['x-v: ', b]"))
        self.assertEqual(check.read_page(pack.items[0], 200, "b", headers={"X-V": "4-11"}), "version 4.11")
        self.assertIsNone(check.read_page(pack.items[0], 200, "x-v: 4-11 b", headers={}))


class RecognitionTests(unittest.TestCase):
    def test_one_sign_and_a_fixed_address(self):
        docs = '<title>Shop - Swagger UI</title><script>SwaggerUIBundle({})</script>'
        def only(path):
            return lambda m, p, h: (200, {"Server": "uvicorn"}, docs) if p == path or (path == "*" and p != "/") else None
        def seen(app):
            return [HttpExchange(url=app.base + "/", method="GET", response_status=200, response_headers={"Server": "uvicorn"}, response_body="x")]
        with pages.server("fastapi", hidden=True, override=only("/docs")) as app:
            report, _, _, _ = run(app, PACKS["fastapi"], seen(app))
            self.assertIn("/docs answers", report.packs[0].recognised)
        with pages.server("fastapi", hidden=True, override=only("*")) as app:
            report, _, sent, _ = run(app, PACKS["fastapi"], seen(app))
            self.assertEqual((report.packs[0].recognised, len(sent)), ("", 2))


class ManyTurnsTests(unittest.TestCase):
    """Servers that answer by chance, by turns or fail: over several hundred seeds nothing is confirmed."""
    SEEDS = 300

    def setUp(self):
        # The check's secret orders, drawn from a seed: a server that takes turns fits one order in 12,870, and over this
        # many servers a new draw each run would meet it now and then.
        orders = random.Random("orders")
        patcher = mock.patch("harness.validators.random_order.secrets", SimpleNamespace(SystemRandom=lambda: orders))
        patcher.start()
        self.addCleanup(patcher.stop)

    def tries(self, answer, item="go-expvar", pack="go", seen=(), status="confirmed") -> int:
        spec = next(i for i in PACKS[pack].items if i.id == item)

        async def every() -> int:
            # In one event loop: on Windows each opens a pair of local connections, and thousands of loops use them up.
            return sum([await self.one(answer(random.Random(seed)), spec, PACKS[pack], list(seen), status)
                        for seed in range(self.SEEDS)])
        return asyncio.run(every())

    async def one(self, answer, item, pack, seen, wanted) -> bool:
        class Quick:
            origin = "http://127.0.0.1:9"

            async def ask(self, url, note, headers=None, first_bytes=None):
                status, body = answer(url)
                if status is None:
                    raise check.PackEnded("the target did not answer a request")
                return type("Out", (), {"status": status, "body": body, "headers": {}, "artifact": None})()
        try:
            return (await check._PackCheck(Quick(), pack, seen, lambda _u: None).item(item)).status == wanted
        except check.PackEnded:
            return False

    @staticmethod
    def servers(page, refused):
        def chance(share):
            return lambda rng: lambda url: (200, page) if rng.random() < share else refused

        def turns(every):
            def make(rng):
                count = [rng.randrange(every)]

                def answer(_url):
                    count[0] += 1
                    return (200, page) if count[0] % every else refused
                return answer
            return make

        def noise(rng):
            return lambda url: (200, page + str(rng.random())) if rng.random() < .7 else (200, str(rng.random()))
        return {"half": chance(.5), "most": chance(.8), "turns": turns(2), "thirds": turns(3), "all": chance(1.1), "noise": noise}

    def test_a_version_and_a_page_without_a_login(self):
        at, page, _ = pages.MEMBERS["wordpress-draft"]
        seen = [HttpExchange(url="http://127.0.0.1:9" + at, method="GET", request_headers={"Cookie": "a=b"}, response_status=200,
                             response_headers={}, response_body=page)]
        for name, answer in self.servers(page, (401, '{"message":"no"}')).items():
            with self.subTest(proof="shown", server=name):
                self.assertEqual(self.tries(answer, "wordpress-draft", "wordpress", seen), 0)
        for name, answer in self.servers(pages.ITEMS["drupal-version"][3], (404, "")).items():
            with self.subTest(proof="version", server=name):
                self.assertEqual(self.tries(answer, "drupal-version", "drupal", status="observed"), 0)

    def test_chance_turns_noise_and_failures(self):
        page = pages.ITEMS["go-expvar"][3]

        def failing(rng):
            return lambda url: (None, "") if rng.random() < 0.3 else (200, page) if "vars" in url else (404, "")
        for name, answer in self.servers(page, (404, "")).items():
            with self.subTest(server=name):
                self.assertEqual(self.tries(answer), 0)
        self.assertLessEqual(self.tries(failing), 10)      # the flaw is there; a failed read ends the proof
        def right(_rng):
            return lambda url: (200, page) if url.endswith("/debug/vars") else (404, "")
        self.assertEqual(self.tries(right), self.SEEDS)


class LimitTests(unittest.TestCase):
    def test_limits_and_addresses_known_to_be_absent(self):
        with pages.server("php", ["php-info"]) as app:
            report, _, sent, _ = run(app, PACKS["php"], limits=check.Limits(5, 240))
            self.assertEqual(len(sent), 5)
            self.assertIn("limit", report.packs[0].reason)
            _, _, sent, _ = run(app, PACKS["php"], before=["/info.php", "/vendor/composer/installed.json"])
            self.assertNotIn("/info.php", sent)
            self.assertNotIn("/vendor/composer/installed.json", sent)

    def test_a_missing_address_is_asked_for_once(self):
        with pages.server("php") as app:
            _, _, sent, _ = run(app, PACKS["php"])
        self.assertEqual(len(sent), len(set(sent)))
        self.assertIn("/phpinfo.php", sent)

    def test_nothing_is_sent_out_of_scope(self):
        async def go(app):
            async with RunContext.create(run_id="pp", allowed_hosts=["example.test"], gate_config={"active_enabled": True}) as ctx:
                return await check.check_origin(ctx, app.base, [PACKS["php"]], [capture(app.base + "/")], check.Limits(), lambda _e: "c")
        with pages.server("php", ["php-info"]) as app:
            seen = len(app.sent) + 1
            report = asyncio.run(go(app))
            self.assertEqual((len(app.sent), report.requests), (seen, 0))
            self.assertIn("not sent", report.packs[0].reason)

    def test_a_busy_server_ends_the_pack(self):
        with pages.server("php", override=lambda m, p, h: (429, {}, "slow down") if p != "/" else None) as app:
            report, found, sent, _ = run(app, PACKS["php"])
        self.assertEqual((found, len(sent)), ([], 1))

    def test_a_503_in_the_platforms_own_words_is_an_answer_and_any_other_ends_the_pack(self):
        for body, ended in (('{"errors":["Vault is sealed"]}', False), ("<h1>Service Unavailable</h1>", True)):
            with self.subTest(body=body), pages.server("vault", override=lambda m, p, h, b=body: (503, {}, b) if p != "/" else None) as app:
                report, found, _, _ = run(app, PACKS["vault"])
                self.assertEqual((found, "503" in report.packs[0].reason), ([], ended))

    def test_a_dump_is_cut_after_its_first_bytes(self):
        """The server ignores Range and offers far more than is read: the connection is closed."""
        import http.server
        import threading
        written, done = [0], threading.Event()

        class Big(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                try:
                    if "heapdump" in self.path:
                        self.wfile.write(b"JAVA PROFILE 1.0.2\x00")
                    for _ in range(4000):
                        self.wfile.write(b"x" * 65536)
                        written[0] += 65536
                except OSError:
                    pass
                done.set()

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Big)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        async def go():
            async with RunContext.create(run_id="pp", allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True}) as ctx:
                return await ctx.target_transport().execute(
                    TypedRequest("GET", f"http://127.0.0.1:{srv.server_address[1]}/heapdump", first_bytes=64), capability=check.LEG)
        out = asyncio.run(go())
        self.assertEqual((out.status, len(out.body_bytes)), (200, 64))
        self.assertTrue(done.wait(60))
        self.assertLess(written[0], 200_000_000)


class DumpTests(unittest.TestCase):
    DUMP = """
name: spring_boot
label: X
signs: [{kind: cookie, name: JSESSIONID}, {kind: text, pattern: 'Whitelabel'}]
items: [{id: dump, title: t, proof: dump, control: beside_and_known_page, class: platform_exposure, cwe: CWE-528, severity: high,
         fix: f, source: 'https://example.test/', paths: [/heapdump], markers: ['\\AJAVA PROFILE 1\\.0\\.\\d']}]
"""

    def test_a_dump_is_known_by_its_first_bytes(self):
        pack = platform_packs.parse(self.DUMP)
        for body, expected in (("JAVA PROFILE 1.0.2\0" + pages.SECRET * 40, "confirmed"),
                               ("<h1>JAVA PROFILE 1.0.2</h1>", "not_seen")):
            with self.subTest(expected=expected), pages.server(
                    "spring_boot", override=lambda m, p, h, b=body: (200, {}, b) if p == "/heapdump" else None) as app:
                report, found, _, stored = run(app, pack)
                self.assertEqual(report.packs[0].tried[0].status, expected)
                self.assertNotIn(pages.SECRET, stored + json.dumps(report.to_dict()))
                self.assertIn("bytes=0-63", [h.get("range") for h in app.headers_sent])


class EngagementTests(unittest.TestCase):
    """The switch inside a whole engagement: off, the application is sent the same as with the check's code gone."""

    def investigate(self, mode: str, pack: str = "php", wrong=("php-info",), advisories=None):
        from unittest.mock import AsyncMock, patch

        from harness import platform_pack_run
        from harness.orchestrator import Orchestrator
        from harness.role_crawl import RoleSession
        from harness.test_smoke_investigate import _test_config
        with pages.server(pack, wrong) as app:
            cfg = _test_config()
            cfg["server"]["allowed_hosts"] = ["127.0.0.1"]
            cfg["validators"]["active_enabled"] = mode != "passive"
            cfg["validators"]["platform_packs"] = {"enabled": mode in ("on", "passive"), "packs": {pack: True}}
            orch = Orchestrator(cfg)
            if advisories is not None:
                orch.gha_client.snapshot, orch.gha_enabled = advisories, True
            orch.run_active_probe = AsyncMock(return_value={
                "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})

            async def drive():
                async with RunContext.create(run_id=f"pp-{mode}", allowed_hosts=["127.0.0.1"], config=cfg,
                                             gate_config=cfg["validators"]) as ctx:
                    return await orch.investigate_engagement(
                        app.base, [RoleSession("anonymous", {})], max_nodes=0, max_chain_rounds=0, active_discovery=False,
                        seed_exchanges=[capture(app.base + "/")], run_context=ctx)
            with patch.object(platform_pack_run, "run", AsyncMock(return_value=None)) if mode == "gone" else \
                    patch.object(platform_pack_run, "run", platform_pack_run.run):
                result = asyncio.run(drive())
            return result, sorted(app.sent)

    def test_on_off_and_passive(self):
        on, sent_on = self.investigate("on")
        found = [f for f in on["findings"] if f["vulnerability_class"] == "platform_exposure"]
        self.assertTrue(found and all(f["confirmed"] and f["proof_id"] for f in found), on["errors"])
        self.assertTrue(any("phpinfo.php" in p for _, p, _ in sent_on))
        self.assertEqual(on["crawl_loop"]["platform_packs"]["packs"][0]["platform"], "PHP")
        off, sent_off = self.investigate("off")
        self.assertEqual(sent_off, self.investigate("gone")[1])
        self.assertNotIn("platform_packs", off["crawl_loop"])
        passive, sent = self.investigate("passive")
        self.assertFalse([p for _, p, _ in sent if "phpinfo" in p])
        self.assertIn("active_enabled is off", passive["crawl_loop"]["platform_packs"]["reason"])


    def test_the_operators_advisory_file_reaches_the_check(self):
        from harness.advisory_snapshot import AdvisorySnapshot
        result, _ = self.investigate("on", "wordpress", ["wordpress-version"], AdvisorySnapshot([{
            "ecosystem": "composer", "package": "wordpress/wordpress", "cve_id": "CVE-2099-7777", "vulnerable_range": "< 6.1.2"}]))
        told = [f for f in result["findings"] if f.get("platform_item") == "wordpress-version"]
        self.assertEqual([(f["confirmed"], "CVE-2099-7777" in f["evidence"]) for f in told], [(False, True)], result["errors"])


class DataTests(unittest.TestCase):
    def test_the_built_package_holds_the_files(self):
        from harness.test_wheel_contents import platform_pack_patterns
        self.assertEqual(platform_pack_patterns(), ["*.yaml"])

    GOOD = """
name: x
label: X
signs: [{kind: header, name: a}, {kind: cookie, name: b}]
items: [{id: i, title: t, proof: page, control: beside_and_known_page, class: platform_exposure, cwe: CWE-1, severity: low,
         fix: f, source: 'https://example.test/', paths: [/a], markers: [a, b]}]
"""

    def test_a_pack_that_says_too_little_is_refused(self):
        platform_packs.parse(self.GOOD)
        for old, new in (("control: beside_and_known_page, ", ""), ("markers: [a, b]", "markers: [a]"), ("proof: page", "proof: guess"),
                         ("proof: page", "proof: version, setting: '(1)'"), ("proof: page", "proof: version, observation: true"),
                         ("proof: page", "proof: version, observation: true, setting: '(1)', package: a"),
                         (", {kind: cookie, name: b}", ""), ("paths: [/a]", "paths: ['http://other.test/a']"), ("severity: low", "severity: bad")):
            with self.subTest(change=new or old), self.assertRaises((PackError, TypeError)):
                platform_packs.parse(self.GOOD.replace(old, new))

    def test_off_as_shipped_and_each_pack_has_its_switch(self):
        from harness.validators.factory import ValidatorFactory
        self.assertFalse(ValidatorFactory(None).enabled(check.LEG))
        on = ValidatorFactory({"validators": {"platform_packs": {"enabled": True, "packs": dict.fromkeys(PACKS, True)}}})
        self.assertEqual([p.name for p in on.build(check.LEG).packs], sorted(PACKS))
        none = ValidatorFactory({"validators": {"platform_packs": {"enabled": True}}})
        self.assertEqual(none.build(check.LEG).packs, ())


if __name__ == "__main__":
    unittest.main()
