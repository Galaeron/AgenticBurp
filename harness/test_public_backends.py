"""validators.public_backends: hosted databases and file stores asked as a visitor.

Everything runs on 127.0.0.1 (testing_fixtures/public_backends.py): positives, the safe
look-alikes that stay unconfirmed, scope, limits, and what is kept of an answer.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import global_throttle, public_backend_run, public_backend_settings as settings, store
from harness.models import HttpExchange
from harness.role_crawl import RoleSession
from harness.run_context import AddressPins, RunContext, ScopePolicy, TypedRequest
from harness.run_context_send import WITHHELD, send_failed
from harness.testing_fixtures import public_backends as fake
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.public_backends import File, Hosted, Names, Table, World
from harness.validators import public_backend_validator as check

_store_up, _store_down = module_temp_store()
_pace: dict = {}


def setUpModule():
    _store_up()
    _pace.update(global_throttle.throttle.stats())
    global_throttle.configure(0)         # loopback only: no target to spare


def tearDownModule():
    global_throttle.configure(_pace["rate_per_second"] if _pace["enabled"] else 0.0,
                              _pace["burst"] if _pace["enabled"] else None)
    _store_down()

APP = "http://127.0.0.1:9"        # the application's own origin; nothing is sent to it here
ROLES = [RoleSession("anonymous", {}),
         RoleSession("user", {"Authorization": f"Bearer {fake.ALICE_TOKEN}"}, name="alice"),
         RoleSession("user", {"Authorization": f"Bearer {fake.BOB_TOKEN}"}, name="bob")]
ORDER = fake.ORDERS[1]


def capture(url: str, body, *, who: str = "alice", headers=None, status: int = 200, **kw) -> HttpExchange:
    token = {"alice": fake.ALICE_TOKEN, "bob": fake.BOB_TOKEN}.get(who)
    return HttpExchange(url=url, method="GET", response_status=status,
                        request_headers={**({"Authorization": f"Bearer {token}"} if token else {}), **(headers or {})},
                        response_body=body if isinstance(body, str) else json.dumps(body), **kw)


class Outcome:
    def __init__(self, report, names, ctx, sent):
        self.report, self.names, self.ctx, self.sent = report, names, ctx, sent
        self.records = list(check.finding_records(report)) if report else []

    def of(self, status: str) -> list:
        return [f for f, res, _ in self.records if (res.status if res else "observation") == status]

    @property
    def text(self) -> str:
        """Everything the check hands on."""
        return json.dumps([self.report.to_dict(), [f for f, _, _ in self.records],
                           [vars(r) for _, r, _ in self.records if r]], default=str)


class Base(unittest.TestCase):
    def check(self, world: World, texts, captures, *, hosts=(), shared=(), enabled=True, active=True,
              config=None, roles=None, budget=None) -> Outcome:
        """One run of the check. `texts(hosted)` are script texts, `captures(hosted)` exchanges."""
        with Hosted(world) as hosted:
            origins = {settings.FIRESTORE: hosted.at(fake.FIRESTORE), settings.FIREBASE_STORAGE: hosted.at(fake.FIRE_STORAGE)}
            with patch.dict(settings.ORIGINS, origins):
                found = settings.Found()
                for n, text in enumerate(texts(hosted)):
                    found.mine(text, f"{APP}/main{n}.js")
                rc = SimpleNamespace(public_backends=found, other_origin=captures(hosted))
                return asyncio.run(self._run(rc, hosted, hosts, shared, enabled, active, config(hosted) if config else {}, roles or ROLES, budget))

    @staticmethod
    def owners(*entries):
        """authz.owners for the Supabase project (the fixture's port is part of the key)."""
        return lambda h: {"authz": {"owners": {f"{fake.SUPABASE}:{h.port}": list(entries)}}}

    async def _run(self, rc, hosted, hosts, shared, enabled, active, extra, roles, budget) -> Outcome:
        gate = {"active_enabled": active, "public_backends": {"enabled": enabled, "shared_projects": list(shared)}}
        ctx = RunContext.create(run_id="pb", allowed_hosts=list(hosts), gate_config=gate, max_requests=budget,
                                config={"validators": gate, **extra})
        names = Names()
        ctx.address_pins = AddressPins(names)
        try:
            args = SimpleNamespace(run_context=ctx, roles=roles)
            report = await public_backend_run.run(args, rc, [], lambda _exchange: "case-pb")
            return Outcome(report, names.asked, ctx, list(hosted.asked))
        finally:
            await ctx.aclose()

    # -- Supabase, the most used fixture
    @staticmethod
    def script(names=("orders",), key=fake.ANON_KEY):
        def texts(hosted):
            asked = ";".join(f'c.from("{n}").select("*")' for n in names)
            return [f'const u="{hosted.at(fake.SUPABASE)}",k="{key}";const c=x.createClient(u,k);{asked}']
        return texts

    @staticmethod
    def own(row=ORDER, table="orders", who="alice"):
        return lambda hosted: [capture(f"{hosted.at(fake.SUPABASE)}/rest/v1/{table}?select=*", [row], who=who,
                                       headers={"apikey": fake.ANON_KEY})]

    def supabase(self, table: Table | None, captures=None, *, name="orders", **kw) -> Outcome:
        kw.setdefault("hosts", [fake.SUPABASE])
        world = kw.pop("world", None) or World({name: table})
        return self.check(world, kw.pop("texts", self.script((name,))), captures or self.own(table=name), **kw)

    def assertObservedOnly(self, out: Outcome, *words: str):
        self.assertEqual(out.of("confirmed"), [], out.text)
        for word in words:
            self.assertIn(word, " ".join(f["summary"] for f in out.of("observation")))


class ConfirmTests(Base):
    def test_a_table_without_a_rule_hands_out_alices_row(self):
        out = self.supabase(Table(fake.ORDERS))
        (finding, result, exchange), *rest = [r for r in out.records if r[1] is not None]
        self.assertEqual(rest, [])
        self.assertEqual((result.status, finding["vulnerability_class"]), ("confirmed", check.FINDING_CLASS))
        self.assertIn("orders (fields address, phone of alice's own row)", finding["summary"])
        self.assertTrue(result.baseline_artifact_id and result.attack_artifact_id and result.control_artifact_ids)
        self.assertEqual(len({result.baseline_artifact_id, result.attack_artifact_id, *result.control_artifact_ids}), 4)
        self.assertTrue(exchange.url.startswith(f"http://{fake.SUPABASE}"))
        asked = [p for _, _, p, _ in out.sent]
        self.assertEqual(asked[0], "/rest/v1/orders?id=eq.41&select=*&limit=1")
        self.assertEqual(sum(p == asked[0] for p in asked), 1 + check.REPEATS)
        self.assertEqual(sum("/hx" in p for p in asked), check.REPEATS)

    def test_only_what_a_visitor_gets_is_sent_and_only_reads(self):
        out = self.supabase(Table(fake.ORDERS))
        for method, _, _, headers in out.sent:
            self.assertEqual(method, "GET")
            self.assertEqual((headers["apikey"], headers["authorization"]), (fake.ANON_KEY, f"Bearer {fake.ANON_KEY}"))
            self.assertNotIn("cookie", headers)

    def test_a_publishable_key_goes_in_its_own_header_only(self):
        key = "sb_publishable_" + "made0up0for0tests"
        def texts(hosted):
            return [f'createClient("{hosted.at(fake.SUPABASE)}","{key}");c.from("orders").select()']
        def captures(hosted):
            return [capture(f"{hosted.at(fake.SUPABASE)}/rest/v1/orders", [ORDER], headers={"apikey": key})]
        out = self.supabase(Table(fake.ORDERS), captures, texts=texts)
        self.assertEqual(len(out.of("confirmed")), 1, out.text)
        self.assertEqual({h.get("authorization") for _, _, _, h in out.sent}, {None})

    def test_the_row_may_be_known_from_the_applications_own_answer(self):
        captures = lambda hosted: [capture(f"{APP}/api/orders", {"data": [ORDER]})]
        self.assertEqual(len(self.supabase(Table(fake.ORDERS), captures).of("confirmed")), 1)

    def test_an_account_row(self):
        me = {"id": fake.ALICE, "display_name": "Alice", "phone": "+44 1000 000001"}
        out = self.supabase(Table([me]), lambda h: [capture(f"{APP}/api/me", me)], name="profiles")
        self.assertIn("fields phone", out.of("confirmed")[0]["summary"])

    def test_a_declared_owner_without_a_captured_row(self):
        nothing = lambda hosted: []
        out = self.supabase(Table(fake.ORDERS), nothing, config=self.owners({"path": "/rest/v1/orders/41", "owner": "alice"}))
        self.assertIn("declared in authz.owners", out.of("confirmed")[0]["evidence"])
        self.assertObservedOnly(self.supabase(Table(fake.ORDERS), nothing), "orders, fields")

    def test_a_row_declared_public_or_anothers_is_not_confirmed(self):
        for entry in ({"public": True}, {"owner": "bob"}):
            config = self.owners({"path": "/rest/v1/orders/41", **entry})
            with self.subTest(entry):
                self.assertObservedOnly(self.supabase(Table([ORDER]), config=config))

    def test_firestore(self):
        texts = lambda h: ['initializeApp({apiKey:"%s",projectId:"shop-demo"});getDocs(collection(db,"orders"))' % fake.GOOGLE_KEY]
        captures = lambda h: [capture(f"{APP}/api/orders", [ORDER])]
        go = lambda table, **kw: self.check(World({"orders": table}), texts, captures, hosts=[fake.FIRESTORE], **kw)
        out = go(Table(fake.ORDERS), shared=["firestore/shop-demo"])
        self.assertIn("orders (fields address, phone", out.of("confirmed")[0]["summary"])
        self.assertTrue(all(p.startswith("/v1/projects/shop-demo/databases/(default)/documents/") for _, _, p, _ in out.sent))
        self.assertTrue(all(h["x-goog-api-key"] == fake.GOOGLE_KEY and "key=" not in p for _, _, p, h in out.sent))
        self.assertEqual(go(Table(fake.ORDERS, fake.owner_only), shared=["firestore/shop-demo"]).of("confirmed"), [])

    def test_realtime_database(self):
        texts = lambda h: [f'const c={{databaseURL:"{h.at(fake.REALTIME)}"}};onValue(ref(db,"orders/"+id),f)']
        captures = lambda h: [capture(f"{APP}/api/orders", [ORDER])]
        go = lambda table: self.check(World({"orders": table}), texts, captures, hosts=[fake.REALTIME])
        out = go(Table(fake.ORDERS))
        self.assertEqual(len(out.of("confirmed")), 1, out.text)
        self.assertEqual(out.sent[0][2], "/orders/41.json?shallow=true")
        refused = go(Table(fake.ORDERS, fake.owner_only))
        self.assertEqual(refused.records, [])
        self.assertEqual({p for _, _, p, _ in refused.sent}, {"/orders/41.json?shallow=true", "/orders.json?shallow=true"})


class LookAlikeTests(Base):
    def test_a_public_catalogue(self):
        product = {"id": 7, "title": "Blue lamp", "price": 1299, "material": "brushed steel, 40 cm"}
        out = self.supabase(Table([product]), self.own(product, "products"), name="products")
        self.assertObservedOnly(out, "products, fields id, material, price, title", "readable without a login")

    def test_a_table_with_a_rule_answers_an_empty_list(self):
        out = self.supabase(Table(fake.ORDERS, fake.owner_only))
        self.assertEqual([r for r in out.records if r[1] is None or r[1].confirmed], [], out.text)
        self.assertEqual(out.report.projects[0].asked[0].status, "empty")

    def test_only_the_public_columns_of_a_user(self):
        me = {"id": fake.ALICE, "display_name": "Alice of Testville 1", "avatar_url": "https://img.example/a1.png",
              "phone": "+44 1000 000001"}
        out = self.supabase(Table([me], columns=("id", "display_name", "avatar_url")),
                            lambda h: [capture(f"{APP}/api/me", me)], name="profiles")
        self.assertObservedOnly(out, "no value known to be private")

    def test_an_own_row_with_only_values_anybody_can_see(self):
        row = {"id": 41, "user_id": fake.ALICE, "motto": "ever onwards 1987"}
        for page in (capture(f"{APP}/u/alice", "<h1>Alice</h1><p>ever onwards 1987</p>", who=""),
                     capture(f"{APP}/api/people", [{"motto": "ever onwards 1987"}], who="bob")):
            out = self.supabase(Table([row]), lambda h, page=page: [*self.own(row)(h), page])
            self.assertObservedOnly(out)
        self.assertEqual(len(self.supabase(Table([row]), self.own(row)).of("confirmed")), 1)

    def test_an_admins_answer_does_not_make_a_value_public(self):
        roles = [*ROLES[:2], RoleSession("admin", {"Authorization": f"Bearer {fake.BOB_TOKEN}"}, name="root")]
        captures = lambda h: [*self.own()(h), capture(f"{APP}/api/all", [ORDER], who="bob")]
        self.assertEqual(len(self.supabase(Table(fake.ORDERS), captures, roles=roles).of("confirmed")), 1)
        self.assertEqual(self.supabase(Table(fake.ORDERS), captures).of("confirmed"), [])

    def test_a_row_that_says_it_is_published(self):
        row = {**ORDER, "is_public": True}
        self.assertObservedOnly(self.supabase(Table([row]), self.own(row)))
        # Said in one of the two answers only.
        self.assertObservedOnly(self.supabase(Table([row]), self.own(ORDER)))
        self.assertObservedOnly(self.supabase(Table([row], columns=("id", "user_id", "address")), self.own(row)))

    def test_a_row_that_says_it_is_not_private(self):
        for name, value, confirmed in (("is_private", False, 0), ("hidden", 0, 0), ("private", True, 1)):
            with self.subTest(name=name):
                row = {**ORDER, name: value}
                self.assertEqual(len(self.supabase(Table([row]), self.own(row)).of("confirmed")), confirmed)

    def test_a_declared_owner_and_only_shown_fields(self):
        row = {"id": 41, "display_name": "Alice of Testville 1", "created_at": "Monday, 5 January 2026"}
        config = self.owners({"path": "/rest/v1/orders/41", "owner": "alice"})
        self.assertObservedOnly(self.supabase(Table([row]), lambda h: [], config=config), "orders, fields")

    def test_rows_that_name_alice_and_are_made_to_be_shown(self):
        for row in ({"id": 5, "user_id": fake.ALICE, "product_id": 55121, "stars": 4, "text": "Works well since 2019"},
                    {"id": 6, "user_id": fake.ALICE, "username": "alice_1", "points": 45120, "city": "New Testville"},
                    {"id": 7, "user_id": fake.ALICE, "lead": "How I built a shed in 3 days", "status": "published"}):
            with self.subTest(row):
                self.assertObservedOnly(self.supabase(Table([row]), self.own(row)), "orders, fields")

    def test_the_same_value_in_another_row(self):
        other = {**ORDER, "id": 77}
        self.assertObservedOnly(self.supabase(None, world=World({"orders": Table([other])}, quirk="no_filter")))

    def test_an_answer_given_only_once(self):
        out = self.supabase(None, world=World({"orders": Table(fake.ORDERS)}, quirk="once"))
        self.assertEqual(out.of("confirmed"), [])

    def test_a_row_seen_logged_in_that_names_nobody(self):
        row = {k: v for k, v in ORDER.items() if k != "user_id"}
        self.assertObservedOnly(self.supabase(Table([row]), self.own(row)))

    def test_an_owner_field_with_a_display_name_names_nobody(self):
        me = capture(f"{APP}/api/me", {"id": fake.ALICE, "display_name": "Alice", "email": "alice@tests.example"})
        for owner, found in (("Alice", 0), ("alice@tests.example", 1)):
            row = {"id": 41, "owner": owner, "address": ORDER["address"]}
            out = self.supabase(Table([row]), lambda h, row=row: [me, *self.own(row)(h)])
            self.assertEqual(len(out.of("confirmed")), found, owner)

    def test_same_id_other_values(self):
        other = {**ORDER, "address": "7 Elsewhere Way", "phone": "+44 7000 000007"}
        self.assertObservedOnly(self.supabase(Table([other])))

    def test_an_error_text_with_a_200(self):
        out = self.supabase(None, world=World({"orders": Table(fake.ORDERS)}, quirk="error_200"))
        self.assertEqual(out.records, [])
        self.assertEqual(out.report.projects[0].asked[0].status, "unreadable")

    def test_a_service_that_answers_every_name_alike(self):
        self.assertObservedOnly(self.supabase(None, world=World({"orders": Table(fake.ORDERS)}, quirk="alike")))

    def test_a_service_that_answers_at_random(self):
        # A run passes by chance once in 512: the first answer and all eight after it must fit.
        confirmed = sum(len(self.supabase(None, world=World({"orders": Table(fake.ORDERS)}, quirk="random")).of("confirmed"))
                        for _ in range(6))
        self.assertLessEqual(confirmed, 1)

    def test_another_customers_project_gets_nothing(self):
        texts = lambda h: [f'createClient("{h.at(fake.OTHER_REF + ".supabase.co")}","{fake.ANON_KEY}");c.from("orders").select()']
        out = self.supabase(Table(fake.ORDERS), lambda h: [capture(f"{APP}/api/orders", [ORDER])], texts=texts)
        self.assertEqual((out.sent, out.names), ([], []))
        self.assertObservedOnly(out, fake.OTHER_REF, "not in scope")


FILE_KEY = f"invoices/{fake.ALICE}/2026-01.pdf"
SIGNED = "?X-Amz-Signature=0123456789abcdef"


class FileTests(Base):
    PLACES = {"s3": (fake.S3, "/", ()), "s3 by path": (fake.S3_PATH, "/shop-uploads/", ("s3/shop-uploads",)),
              "google": (fake.GCS, "/shop-uploads/", ("google_storage/shop-uploads",)), "azure": (fake.AZURE, "/shop-uploads/", ())}

    def files(self, world: World, place: str = "s3", *, signed: str = SIGNED, page: str = "", shared=None) -> Outcome:
        host, prefix, names = self.PLACES[place]
        def captures(h):
            address = f"{h.at(host)}{prefix}{FILE_KEY}"
            return [HttpExchange(url=address + signed, method="GET", response_status=200, response_body="%PDF",
                                 response_headers={"ETag": f'"{File().etag}"'}),
                    *([capture(f"{APP}/", page.format(address=address), who="")] if page else [])]
        return self.check(world, lambda h: [], captures, hosts=[host], shared=names if shared is None else shared)

    def test_a_private_file_anybody_can_fetch(self):
        for place in self.PLACES:
            with self.subTest(place):
                out = self.files(World(files={FILE_KEY: File(public=True)}), place)
                self.assertIn("a private .pdf file of alice", out.of("confirmed")[0]["summary"])
                self.assertEqual({m for m, _, p, _ in out.sent if "invoices" in p}, {"HEAD"})
                self.assertNotIn(FILE_KEY, out.text)

    def test_a_private_file_in_the_listing(self):
        for place in self.PLACES:
            with self.subTest(place):
                out = self.files(World(files={"a.png": File(), FILE_KEY: File()}, lists_files=True), place)
                self.assertIn("(listing)", out.of("confirmed")[0]["summary"])
                self.assertTrue(all("max-keys=1" in p or "maxresults=1" in p for m, _, p, _ in out.sent if m == "GET"))

    def test_a_store_that_has_every_file(self):
        out = self.files(World(files={FILE_KEY: File(public=True)}, quirk="alike"))
        self.assertObservedOnly(out)

    def test_a_listing_without_a_known_file_is_an_observation(self):
        out = self.files(World(files={"a.png": File()}, lists_files=True))
        self.assertObservedOnly(out, "the listing of its files")
        self.assertNotIn("a.png", out.text)

    def test_a_public_bucket_for_images(self):
        world = World(files={FILE_KEY: File(public=True)}, lists_files=False)
        self.assertObservedOnly(self.files(world, signed=""))
        self.assertObservedOnly(self.files(world, page='<img src="{address}">'))

    def test_a_refused_file_and_a_replaced_one(self):
        self.assertEqual(self.files(World(files={FILE_KEY: File()})).records, [])
        self.assertObservedOnly(self.files(World(files={FILE_KEY: File(etag="0" * 32, public=True)})))

    def test_firebase_storage(self):
        def captures(h):
            address = f"{h.at(fake.FIRE_STORAGE)}/v0/b/shop-demo.appspot.com/o/{FILE_KEY.replace('/', '%2F')}"
            return [HttpExchange(url=f"{address}?alt=media&token=made-up", method="GET", response_status=200,
                                 response_headers={"ETag": File().etag})]
        for world, found in ((World(files={FILE_KEY: File(public=True)}), 1), (World(files={FILE_KEY: File()}), 0),
                             (World(files={FILE_KEY: File()}, lists_files=True), 1)):
            out = self.check(world, lambda h: [], captures, hosts=[fake.FIRE_STORAGE], shared=["firebase_storage/shop-demo.appspot.com"])
            self.assertEqual(len(out.of("confirmed")), found, out.text)

    def test_supabase_storage_is_asked_by_head_and_never_listed(self):
        def captures(h):
            return [capture(f"{h.at(fake.SUPABASE)}/storage/v1/object/authenticated/{FILE_KEY}", "%PDF",
                            headers={"apikey": fake.ANON_KEY}, response_headers={"ETag": f'"{File().etag}"'})]
        for public in (True, False):
            out = self.check(World(files={FILE_KEY: File(public=public)}), self.script(()), captures, hosts=[fake.SUPABASE])
            self.assertEqual(len(out.of("confirmed")), int(public), out.text)
            self.assertEqual({m for m, *_ in out.sent}, {"HEAD"})


class SecondIdentityTests(Base):
    def both(self, hosted):
        return [*self.own()(hosted), *self.own(fake.ORDERS[2], who="bob")(hosted)]

    def test_bob_reads_alices_row(self):
        out = self.supabase(Table(fake.ORDERS, fake.logged_in), self.both)
        found = [(f, r) for f, r, _ in out.records if r is not None and r.confirmed]
        self.assertTrue(found, out.text)
        self.assertEqual(found[0][0]["vulnerability_class"], "idor")
        self.assertIn("does not entitle", found[0][1].evidence)
        ids = [p.split("id=")[1].split("&")[0] for _, _, p, _ in out.sent if "id=" in p]
        self.assertTrue(all(i.startswith("eq.") and i[3:].isdigit() for i in ids), ids)
        self.assertEqual(len(set(ids)), 3)      # alice's, bob's and one that nobody has

    def test_the_applications_own_login_is_never_sent_to_the_provider(self):
        captures = lambda h: [capture(f"{APP}/api/orders", [ORDER]), capture(f"{APP}/api/orders", [fake.ORDERS[2]], who="bob")]
        out = self.supabase(Table(fake.ORDERS, fake.logged_in), captures)
        self.assertTrue(out.sent)
        self.assertEqual({h["authorization"] for *_, h in out.sent}, {f"Bearer {fake.ANON_KEY}"})

    def test_a_rule_per_owner_holds(self):
        out = self.supabase(Table(fake.ORDERS, fake.owner_only), self.both)
        self.assertEqual(out.of("confirmed") + out.of("supported"), [], out.text)
        self.assertIn(f"Bearer {fake.BOB_TOKEN}", {h.get("authorization") for *_, h in out.sent})

    def test_a_row_shared_with_bob(self):
        config = self.owners({"path": "/rest/v1/orders/41", "owner": "alice", "shared_with": ["bob"]},
                             {"path": "/rest/v1/orders/42", "owner": "bob", "shared_with": ["alice"]})
        self.assertEqual(self.supabase(Table(fake.ORDERS, fake.logged_in), self.both, config=config).of("confirmed"), [])


class ScopeAndLimitTests(Base):
    def test_a_host_outside_the_scope_gets_nothing_not_even_a_lookup(self):
        out = self.supabase(Table(fake.ORDERS), hosts=["supabase.co", "*.supabase.co", "127.0.0.1"])
        self.assertEqual((out.sent, out.names), ([], []))
        self.assertObservedOnly(out, f"add {fake.SUPABASE} to server.allowed_hosts")
        self.assertEqual(out.report.projects[0].guardrail["code"], "scope")

    def test_a_shared_host_needs_the_projects_name_too(self):
        # Another bucket, the bare name, and the same name at another service.
        for named in ("google_storage/another-bucket", "shop-uploads", "s3/shop-uploads"):
            out = FileTests.files(self, World(files={FILE_KEY: File(public=True)}), "google", shared=[named])
            self.assertEqual((out.sent, out.names), ([], []), named)
        self.assertObservedOnly(out, "serves every customer", "add google_storage/shop-uploads to validators.public_backends.shared_projects")
    PLACES = FileTests.PLACES

    def test_a_wider_entry_does_not_make_a_host_the_applications_own(self):
        bucket = settings.project_at(f"http://{fake.S3}/a.png")
        wide = f"*.{fake.S3.partition('.')[2]}"
        self.assertFalse(ScopePolicy(frozenset({wide})).in_scope(bucket.origin))    # such an entry matches nothing today
        run = SimpleNamespace(scope=SimpleNamespace(allowed_hosts=frozenset({wide}), in_scope=lambda url: True))
        self.assertIn("wider entry", check._not_allowed(run, bucket, [])[0])
        self.assertEqual(check._not_allowed(run, bucket, ["s3/shop-uploads"]), ("", None))
        run.scope.allowed_hosts = frozenset({fake.S3})
        self.assertEqual(check._not_allowed(run, bucket, []), ("", None))

    def test_every_address_is_checked_against_the_project(self):
        bucket = settings.project_at("https://storage.googleapis.com/shop-uploads/a.png")
        base = "https://storage.googleapis.com"
        for good in ("/shop-uploads", "/shop-uploads/", "/shop-uploads/a%20b.png", "/shop-uploads/?max-keys=1"):
            self.assertTrue(bucket.admits(base + good), good)
        for bad in ("/", "/other/a.png", "/shop-uploads2/a", "/shop-uploads/../other/a", "/shop-uploads/%2e%2e/other/a",
                    "/shop-uploads/%252e%252e/other", "/shop-uploads%2F..%2Fother", "/shop-uploads/..\\other",
                    "/shop-uploads/..;/other", "//other/shop-uploads"):
            self.assertFalse(bucket.admits(base + bad), bad)
        self.assertFalse(bucket.admits("https://storage.googleapis.com.example/shop-uploads/a"))
        realtime = settings.project_at("https://shop-demo-default-rtdb.firebaseio.com")
        self.assertFalse(realtime.admits(realtime.origin + "/a.json?ns=other"))

    def test_an_address_outside_the_project_is_not_sent(self):
        with patch.object(check.services, "row_url", return_value=f"http://{fake.SUPABASE}:1/rest/v1/orders?ns=x"):
            out = self.supabase(Table(fake.ORDERS))
        self.assertEqual(out.sent, [])
        self.assertIn("outside this project", out.report.projects[0].reason)

    def test_off_or_passive_sends_nothing(self):
        off = self.supabase(Table(fake.ORDERS), enabled=False)
        self.assertEqual((off.report, off.sent, off.names), (None, [], []))
        passive = self.supabase(Table(fake.ORDERS), active=False)
        self.assertEqual((passive.sent, passive.records), ([], []))
        self.assertIn("active_enabled", passive.report.reason)

    def test_a_quota_answer_ends_the_project(self):
        names = ("orders", "invoices", "notes")
        world = World({n: Table(fake.ORDERS, fake.owner_only) for n in names}, quirk="quota", quota_after=1)
        out = self.supabase(None, world=world, texts=self.script(names))
        self.assertEqual(len(out.sent), 2)
        self.assertEqual(out.report.projects[0].status, "not_tested")
        self.assertObservedOnly(out, "was not tested", "limit is reached")

    def test_a_quota_answer_is_not_asked_again(self):
        backoff = {"transport": {"backoff": {"enabled": True, "initial_seconds": 0.01, "max_seconds": 0.01}}}
        out = self.supabase(None, world=World({"orders": Table(fake.ORDERS)}, quirk="quota"), config=lambda h: backoff)
        self.assertEqual(len(out.sent), 1)

    def test_a_quota_answer_ends_the_second_identitys_reads_too(self):
        # 1 the visitor's read, 2 alice's own, 3 the visitor again, 4 bob: refused by the quota.
        out = self.supabase(None, SecondIdentityTests.both.__get__(self),
                            world=World({"orders": Table(fake.ORDERS, fake.logged_in)}, quirk="quota", quota_after=3))
        self.assertEqual(len(out.sent), 4)
        self.assertEqual(out.of("confirmed"), [])

    def test_at_most_twelve_names_and_sixty_requests(self):
        many = [f"t{n}" for n in range(20)]
        out = self.supabase(None, lambda h: [], world=World({n: Table(fake.ORDERS) for n in many}), texts=self.script(many))
        self.assertEqual(len(out.report.projects[0].asked), check.MAX_NAMES)
        self.assertIn("8 further names", out.report.projects[0].reason)
        captures = lambda h: [x for n in many for x in self.own(table=n)(h)]
        out = self.supabase(None, captures, world=World({n: Table(fake.ORDERS) for n in many}), texts=self.script(many))
        self.assertEqual(len(out.sent), check.MAX_REQUESTS)
        self.assertIn("60 requests", out.report.projects[0].reason)

    def test_at_most_three_projects(self):
        def captures(h):
            return [capture(f"{h.at(fake.S3_PATH)}/bucket-{n}/a.png", "", who="") for n in range(5)]
        out = self.check(World(), lambda h: [], captures, hosts=[fake.S3_PATH], shared=[f"s3/bucket-{n}" for n in range(5)])
        self.assertEqual([p.status for p in out.report.projects].count("tested"), check.MAX_PROJECTS)

    def test_the_runs_own_ceiling_holds(self):
        out = self.supabase(Table(fake.ORDERS), budget=3)
        self.assertEqual(len(out.sent), 3)
        self.assertEqual(out.report.projects[0].guardrail["code"], "run_budget")
        self.assertEqual(out.of("confirmed"), [])


class PrivacyTests(Base):
    def test_no_row_reaches_a_finding_the_evidence_or_a_log(self):
        logs: list[str] = []
        handler = logging.Handler()
        handler.emit = lambda record: logs.append(record.getMessage())
        root, level = logging.getLogger(), logging.getLogger().level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            # The visitor's first row is a stranger's; the second identity's reads go the same way.
            out = self.supabase(None, SecondIdentityTests.both.__get__(self), texts=self.script(("orders", "open_orders")),
                                world=World({"orders": Table(fake.ORDERS, fake.logged_in), "open_orders": Table(fake.ORDERS)}))
        finally:
            root.removeHandler(handler)
            root.setLevel(level)
        self.assertTrue(any("open_orders" in p and "id=eq" not in p for *_, p, _ in out.sent), "a stranger's row was asked for")
        with contextlib.closing(store._connect()) as db:
            tables = [r[0] for r in db.execute("select name from sqlite_master where type='table'")]
            kept = "\n".join(repr(tuple(r)) for t in tables for r in db.execute(f'select * from "{t}"'))
        self.assertIn("the answer itself was not stored", kept)
        # The send itself stays on record: what was asked, the status, the size, and that a body is missing.
        blobs = [json.loads(raw) for _, raw in store.iter_evidence_blobs()]
        answers = [b for b in blobs if "status" in b and str(b["body"]).startswith(WITHHELD)]
        self.assertTrue(answers and all(isinstance(a["status"], int) and a["headers"] for a in answers))
        self.assertIn('"bytes": ', kept)
        self.assertIn("/rest/v1/open_orders", kept)
        for value in (*fake.STRANGER, ORDER["address"], ORDER["phone"], "2 Bob Road"):
            for where, text in (("finding", out.text), ("evidence", kept), ("log", "\n".join(logs))):
                self.assertNotIn(value, text, where)

    def test_only_this_check_may_withhold_an_answer(self):
        async def ask(capability: str, hosted) -> tuple[list[str], list[str], list[str]]:
            """What the change log saw, what evidence kept of a single send, and of a burst."""
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"])
            seen: list[str] = []
            ctx.change_log = SimpleNamespace(record_send=lambda **kw: seen.append(kw["response_body"]))
            request = TypedRequest("GET", f"{hosted.app.base}/shop-uploads/?list", answer_note=lambda status, body: "nothing to see")
            kept: list[str] = []
            with patch("harness.store.put_evidence_blob", side_effect=lambda raw: kept.append(raw.decode()) or "ref"):
                try:
                    await ctx.target_transport().execute(request, capability=capability, case_ref="case-x")
                    single, kept[:] = list(kept), []
                    await ctx.target_transport().execute_burst([request, request], capability=capability, case_ref="case-x",
                                                                 sync="last_byte")
                finally:
                    await ctx.aclose()
            return seen[:1], single, kept
        for capability, withheld in ((check.LEG, True), ("cross_identity", False), ("", False)):
            with self.subTest(capability), Hosted(World()) as hosted:
                logged, *stored = asyncio.run(ask(capability, hosted))
                for shown in (logged, *stored):
                    self.assertEqual("AccessDenied" not in "".join(shown), withheld)
                for shown in stored:
                    self.assertEqual(any(WITHHELD in text for text in shown), withheld)

    def test_an_error_text_never_quotes_a_withheld_answer(self):
        call = SimpleNamespace(answer_note=lambda s, b: "", refuse=lambda *a, **kw: a[4])
        self.assertNotIn("Stranger", send_failed(None, call, "http://a.example/", ValueError("bad line: 9 Stranger Street")))
        call.answer_note = None
        self.assertIn("bad line", send_failed(None, call, "http://a.example/", ValueError("bad line")))

    def test_no_observer_of_the_run_is_shown_an_answer(self):
        seen: list[str] = []
        spy = SimpleNamespace(observe=lambda **kw: seen.append("observe"), observe_response=lambda **kw: seen.append("route"),
                              observe_certificate=lambda *a: None, note_asked=lambda method, url, status: None)
        create = RunContext.create
        def with_spies(**kw):
            ctx = create(**kw)
            ctx.change_log = SimpleNamespace(record_send=lambda **kw: seen.append(kw["response_body"]) if kw["response_body"] else None)
            ctx.observations = ctx.route_feed = ctx.server_errors = ctx.self_ownership = spy
            return ctx
        with patch.object(RunContext, "create", side_effect=with_spies):
            out = self.supabase(Table(fake.ORDERS))
        self.assertEqual(len(out.of("confirmed")), 1)
        self.assertEqual(seen, [])

    def test_a_key_that_is_not_public_is_reported_masked_and_never_used(self):
        secret_key, pem = "sb_secret_" + "made0up0for0tests", "-----BEGIN PRIVATE KEY-----\\nMIIEmadeUpForTests" + "A" * 60
        texts = lambda h: [*self.script(key=fake.SERVICE_KEY)(h), f'k="{secret_key}"', f'{{"private_key":"{pem}"}}']
        out = self.supabase(Table(fake.ORDERS), lambda h: [capture(f"{APP}/api/orders", [ORDER])], texts=texts)
        self.assertEqual(out.sent, [])
        found = [f for f, _, _ in out.records if f["vulnerability_class"] == "info_disclosure"]
        self.assertEqual(len(found), 3, out.text)
        self.assertFalse(any(f["confirmed"] for f in found))
        for secret in (fake.SERVICE_KEY, secret_key, "MIIEmadeUpForTests"):
            self.assertNotIn(secret, out.text)
            self.assertNotIn(secret, json.dumps(found))



class TwoSecretsTests(unittest.TestCase):
    def test_two_values_that_look_alike_when_masked_stay_two(self):
        from harness.public_backend_settings import Found
        found, again = Found(), Found()
        for value in ("key-1234567", "key-7654321", "key-1234567"):
            found._secret("a key", value, "main.js")
        again._secret("a key", "key-7654321", "other.js")
        again._secret("a key", "key-0000000", "other.js")
        found.merge(again)
        self.assertEqual([(s.shown, s.source) for s in found.secrets], [("(11 chars)", "main.js")] * 2 + [("(11 chars)", "other.js")])
        self.assertNotIn(found.secrets[0].mark, json.dumps(found.to_dict()))
        read_back = Found.from_dict(found.to_dict())
        read_back.merge(found)
        self.assertEqual(len(read_back.secrets), len(found.secrets))


if __name__ == "__main__":
    unittest.main()
