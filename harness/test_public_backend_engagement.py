"""validators.public_backends inside a whole engagement: a real crawl of a loopback shop whose
script names a Supabase project, the result, the journal, and the run with the switch off."""
from __future__ import annotations

import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from harness import global_throttle, public_backend_run, run_journal
from harness import public_backend_settings as settings
from harness.engagement import EngagementState
from harness.engagement_builder import MAX_KEPT_ASIDE, MAX_KEPT_ASIDE_CHARS, _bind_seeds
from harness.models import HttpExchange
from harness.run_context import AddressPins, RunContext, ScopePolicy
from harness.testing_fixtures import public_backends as fake
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.public_backends import Hosted, Names, Table, World
from harness.test_public_backends import ORDER, ROLES, capture

_store_up, _store_down = module_temp_store()
_pace: dict = {}


def setUpModule():
    _store_up()
    _pace.update(global_throttle.throttle.stats())
    global_throttle.configure(0)


def tearDownModule():
    global_throttle.configure(_pace["rate_per_second"] if _pace["enabled"] else 0.0,
                              _pace["burst"] if _pace["enabled"] else None)
    _store_down()


def shop(script: str):
    def handler(method, path, headers, _body):
        path = path.split("?")[0]
        if path == "/":
            return 200, {}, '<html><body><h1>Shop</h1><script src="/main.js"></script></body></html>'
        if path == "/main.js":
            return 200, {"Content-Type": "application/javascript"}, script
        return 404, {}, "not found"
    return LoopbackApp(handler)


class EngagementTests(unittest.TestCase):
    def investigate(self, enabled: bool):
        from harness.orchestrator import Orchestrator
        from harness.test_smoke_investigate import _test_config
        with Hosted(World({"orders": Table(fake.ORDERS)})) as hosted:
            script = f'const c=createClient("{hosted.at(fake.SUPABASE)}","{fake.ANON_KEY}");c.from("orders").select("*")'
            with shop(script) as app:
                cfg = _test_config()
                cfg["server"]["allowed_hosts"] = ["127.0.0.1", fake.SUPABASE]
                cfg["validators"]["active_enabled"] = True
                cfg["validators"]["public_backends"] = {"enabled": enabled, "shared_projects": []}
                orch = Orchestrator(cfg)
                orch.run_active_probe = AsyncMock(return_value={
                    "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
                names = Names()

                async def drive():
                    async with RunContext.create(run_id=f"pb-{enabled}", allowed_hosts=cfg["server"]["allowed_hosts"],
                                                 config=cfg, gate_config=cfg["validators"]) as ctx:
                        ctx.address_pins = AddressPins(names)
                        seed = capture(f"{hosted.at(fake.SUPABASE)}/rest/v1/orders?select=*", [ORDER],
                                       headers={"apikey": fake.ANON_KEY})
                        with patch.object(public_backend_run, "run", side_effect=public_backend_run.run) as ran:
                            found = await orch.investigate_engagement(
                                app.base, ROLES, max_nodes=0, max_chain_rounds=0, active_discovery=False,
                                seed_exchanges=[seed], run_context=ctx)
                        self.assertFalse(getattr(ran.call_args.args[1], "other_origin", None))   # dropped once read
                        return found
                result = asyncio.run(drive())
                return result, sorted(app.sent), list(hosted.asked), names.asked

    def test_on_and_off(self):
        on, app_on, asked, _ = self.investigate(True)
        off, app_off, none_asked, names = self.investigate(False)
        found = [f for f in on["findings"] if f["vulnerability_class"] == "public_backend_exposure"]
        self.assertEqual(len(found), 1, on["errors"])
        self.assertTrue(found[0]["confirmed"])
        self.assertEqual(found[0]["confirmed_by_leg"], "public_backends")
        self.assertTrue(found[0]["proof_id"])
        self.assertTrue(found[0]["url"].startswith(f"http://{fake.SUPABASE}"))
        report = on["crawl_loop"]["public_backends"]
        self.assertEqual(report["requests"], len(asked))
        self.assertEqual(report["projects"][0]["asked"][0]["status"], "confirmed")
        for value in (*fake.STRANGER, ORDER["address"], fake.ALICE_TOKEN):
            self.assertNotIn(value, json.dumps([found, report]))
        # The provider's table never became an endpoint of the application: nothing else asked
        # for it, there or here, and the application was sent the same with the check on and off.
        self.assertTrue(asked and all("/rest/v1/" in path for _, _, path, _ in asked))
        self.assertEqual(app_on, app_off)
        self.assertFalse([p for _, p, _ in app_on if "rest/v1" in p])
        self.assertEqual((none_asked, names), ([], []))
        self.assertNotIn("public_backends", off["crawl_loop"])
        self.assertEqual([f for f in off["findings"] if f["vulnerability_class"] == "public_backend_exposure"], [])


class KeptAsideTests(unittest.TestCase):
    def test_a_capture_of_another_origin_is_kept_only_when_asked_for(self):
        ex = HttpExchange(url=f"http://{fake.SUPABASE}/rest/v1/orders", method="GET", response_body="[]")
        big = ex.model_copy(update={"response_body": "x" * (MAX_KEPT_ASIDE_CHARS + 1)})
        def keep(supplied, kept, *hosts):
            errors: list[str] = []
            self.assertEqual(_bind_seeds(supplied, ROLES, "http://127.0.0.1:9", ScopePolicy(frozenset(hosts)), errors, kept), [])
            self.assertEqual(len(errors), len(supplied))
            return kept
        self.assertEqual(keep([ex, big], [], "127.0.0.1", fake.SUPABASE), [ex])
        self.assertIsNone(keep([ex], None, "127.0.0.1", fake.SUPABASE))
        self.assertEqual(keep([ex], [], "127.0.0.1"), [])                      # a host out of scope
        self.assertEqual(len(keep([ex] * (MAX_KEPT_ASIDE + 5), [], "127.0.0.1", fake.SUPABASE)), MAX_KEPT_ASIDE)

    def test_the_journal_carries_the_settings_and_no_login(self):
        found = settings.Found()
        found.mine(f'createClient("http://{fake.SUPABASE}","{fake.ANON_KEY}");c.from("orders").select();'
                   f'k="{fake.SERVICE_KEY}"', "main.js")
        ex = capture(f"http://{fake.SUPABASE}/rest/v1/orders", [ORDER])
        rc = SimpleNamespace(public_backends=found, other_origin=[ex])
        payload = json.loads(json.dumps(run_journal.discovery_payload(EngagementState(host="x"), rc, ROLES)))
        self.assertNotIn(fake.ALICE_TOKEN, json.dumps(payload))
        self.assertNotIn(fake.SERVICE_KEY, json.dumps(payload))
        _, back = run_journal.restore_discovery(payload, ROLES)
        self.assertEqual(back.public_backends.to_dict(), found.to_dict())
        self.assertNotIn(ORDER["address"], json.dumps(payload))      # a capture of another origin is not written
        self.assertEqual(back.other_origin, [])
        plain = run_journal.discovery_payload(EngagementState(host="x"), SimpleNamespace(), ROLES)
        self.assertFalse({"public_backends", "other_origin"} & set(plain["rc"]))


class ReaderTests(unittest.TestCase):
    def one(self, text: str) -> list[settings.Seen]:
        found = settings.Found()
        found.mine(text, "main.js")
        return found.settled()

    def test_addresses(self):
        for url, kind, name, shared in (
                (f"https://{fake.REF}.supabase.co/rest/v1/orders", settings.SUPABASE, fake.REF, False),
                ("https://shop.europe-west1.firebasedatabase.app/a.json", settings.REALTIME, "shop", False),
                ("https://shop.s3.amazonaws.com/a.png", settings.S3, "shop", False),
                ("https://s3-eu-west-1.amazonaws.com/shop/a.png", settings.S3, "shop", True),
                ("https://shop.storage.googleapis.com/a", settings.GCS, "shop", False),
                ("https://storage.googleapis.com/shop/a", settings.GCS, "shop", True),
                ("https://acct.blob.core.windows.net/box/a", settings.AZURE, "box", False),
                ("https://firebasestorage.googleapis.com/v0/b/shop.appspot.com/o/a", settings.FIREBASE_STORAGE,
                 "shop.appspot.com", True)):
            seen, = self.one(f'<img src="{url}">')
            self.assertEqual((seen.project.kind, seen.project.name, seen.project.shared), (kind, name, shared), url)
        for url in ("https://supabase.co/docs", "https://www.supabase.co/", "https://s3.amazonaws.com/",
                    f"https://{fake.REF}.supabase.co.example/", "https://storage.googleapis.com/storage/v1/b/x",
                    f"https://user@{fake.REF}.supabase.co/"):
            self.assertEqual(self.one(f'"{url}"'), [], url)

    def test_names_are_those_the_script_asks_for(self):
        seen, = self.one(f'x="https://{fake.REF}.supabase.co";c.from("orders").select();Array.from("abc");'
                         'c.storage.from("avatars").upload(f);Buffer.from("zzz").toString();c.from("notes").insert(n)')
        self.assertEqual(seen.names, ["orders", "notes"])

    def test_a_realtime_path_is_asked_as_named_not_above(self):
        at = "https://shop-demo.firebaseio.com"
        for path, name in (("/orders.json", "orders"), ("/orders/41.json", "orders"), ("/shops/x1/orders/41.json", "shops/x1/orders"),
                           (f"/users/{fake.ALICE}.json", "users"), ("/.settings/rules.json", None)):
            project = settings.project_at(at + path)
            self.assertEqual(settings.names_in_address(project, at + path), [name] if name else [], path)
        seen, = self.one(f'x="{at}";onValue(ref(db,`shops/x1/orders/${{id}}`),f)')
        self.assertEqual(seen.names, ["shops/x1/orders"])

    def test_names_of_a_split_application_go_to_its_only_project(self):
        for projects, names in ((1, ["orders"]), (2, [])):
            found = settings.Found()
            for ref in (fake.REF, fake.OTHER_REF)[:projects]:
                found.mine(f'"https://{ref}.supabase.co"', "a.js")
            found.mine('c.from("orders").select()', "b.js")
            self.assertEqual([s.names for s in found.settled()], [names] * projects)

    def test_a_key_goes_to_the_project_it_names(self):
        found = settings.Found()
        found.mine(f'a="https://{fake.REF}.supabase.co",b="https://{fake.OTHER_REF}.supabase.co",k="{fake.ANON_KEY}"', "a.js")
        self.assertEqual({s.project.name: s.key for s in found.settled()}, {fake.REF: fake.ANON_KEY, fake.OTHER_REF: ""})

        found = settings.Found()
        found.mine(f'a="https://{fake.OTHER_REF}.supabase.co",k="{fake.ANON_KEY}"', "a.js")
        self.assertEqual([s.key for s in found.settled()], [""])

    def test_nothing_is_read_unless_switched_on(self):
        for section, on in (({}, False), ({"enabled": False}, False), ({"enabled": True}, True)):
            run = SimpleNamespace(config={"validators": {"public_backends": section}})
            self.assertEqual(settings.collector(run) is not None, on)
        self.assertIsNone(settings.collector(None))

    def test_a_users_token_is_no_project_key(self):
        self.assertEqual(settings.key_kind(fake.ALICE_TOKEN), "")
        self.assertEqual(settings.key_kind(fake.token(role=["anon"])), "")


if __name__ == "__main__":
    unittest.main()
