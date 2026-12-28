"""session_import: three recording formats, what is left out and why, Postman's variables and
authentication, the 200-capture choice, and the command. No secret in any output."""
from __future__ import annotations

import base64
import contextlib
import io
import json
import logging
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from harness import config_model, engagement_builder, session_import
from harness.models import HttpExchange
from harness.path_keys import normalize_path
from harness.session_import_readers import ImportRefused
from harness.testing_fixtures import session_recordings as rec
from harness.testing_fixtures.session_recordings import row

BASE = "http://shop.test:8080"
SCOPE = ["shop.test"]


def load(*files, target=BASE + "/", hosts=SCOPE, **kw):
    return session_import.import_recordings(list(files), target=target, allowed_hosts=hosts, **kw)


def seen(imported, choices=None):
    return session_import.preview(imported, session_import.select(imported, choices))


def run_of(imported, choices=None):
    return session_import.run_inputs(imported, session_import.select(imported, choices))


def left_out(imported, choices=None):
    return {r["reason"]: r["requests"] for r in seen(imported, choices)["left_out"]}


class SameWalkInEveryFormatTests(unittest.TestCase):
    """One walk of a live shop, recorded as HAR, Postman and Burp XML, against a run's own captures."""

    @classmethod
    def setUpClass(cls):
        with rec.shop() as app:
            cls.base = app.base
            cls.rows = rec.walk(app.base)
        cls.files = {"har": rec.har(cls.rows), "burp": rec.burp(cls.rows),
                     "burp, plain text": rec.burp(cls.rows, encoded=False),
                     "postman": rec.postman(cls.rows, cls.base)}

    def _load(self, name):
        return load(self.files[name], target=self.base, hosts=["127.0.0.1"])

    def _bound(self, body):
        """(method, route, principal) of every capture the run's own seed path accepts."""
        from harness.run_context import ScopePolicy
        from harness.server_routes_active import _role_sessions
        errors = []
        seeds = engagement_builder._bind_seeds(
            [HttpExchange(**e) for e in body["seed_exchanges"]], _role_sessions(body["roles"]), self.base,
            ScopePolicy(allowed_hosts=["127.0.0.1"]), errors)
        self.assertEqual(errors, [])
        return Counter((ex.method, normalize_path(ex.url), r.principal_id()) for ex, owners in seeds for _, r in owners)

    def test_the_same_routes_methods_and_identities_as_a_live_run(self):
        # The live run: the captures a crawler holds for the two declared logins.
        roles = [{"role": "anonymous", "headers": {}}] + [
            {"role": "user", "name": u, "headers": {"Cookie": f"sid={rec.SID[u]}"}} for u in ("alice", "bob")]
        live = [HttpExchange(url=r["url"], method=r["method"], request_headers=dict(r["headers"]),
                             request_body=r["body"], response_status=r["status"]).model_dump() for r in self.rows]
        expected = self._bound({"roles": roles, "seed_exchanges": live})
        self.assertEqual(sum(expected.values()), 9)
        for name in self.files:
            with self.subTest(format=name):
                body = run_of(self._load(name), {"identity-1": session_import.Choice("alice"),
                                                 "identity-2": session_import.Choice("bob")})
                self.assertEqual(self._bound(body), expected)
                named = {r.get("name"): r["headers"] for r in body["roles"]}
                self.assertEqual(named["alice"], {"Cookie": f"sid={rec.SID['alice']}; theme=dark"})
                self.assertEqual(named["bob"], {"Cookie": f"sid={rec.SID['bob']}; theme=dark"})
                answers = {e["url"]: e["response_body"] for e in body["seed_exchanges"]}
                self.assertIn("LEDGER-5512", answers[self.base + "/vault/ledger"])
                self.assertIn('"seen_by": "bob"', answers[self.base + "/vault/ledger"])

    def test_no_secret_in_the_preview_the_log_or_the_printed_text(self):
        for name in self.files:
            with self.subTest(format=name), self.assertLogs("harness", logging.DEBUG) as logs:
                imported = self._load(name)
                shown = seen(imported)
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    session_import._print_preview(shown)
                text = json.dumps(shown) + "\n".join(logs.output) + printed.getvalue() + repr(imported.identities)
                for secret in rec.SECRETS:
                    self.assertNotIn(secret, text)
                marks = {i["credentials"][0]["mark"] for i in shown["identities"]}
                self.assertEqual(len(marks), 2)

    def test_the_time_of_a_capture_is_the_recordings(self):
        for name in ("har", "burp"):
            at = [c.exchange.captured_at for c in self._load(name).captures]
            self.assertEqual([round(a) for a in at], [round(r["at"], 0) if name == "har" else int(r["at"]) for r in self.rows])
        self.assertEqual({c.exchange.captured_at for c in self._load("postman").captures}, {None})


class LeftOutTests(unittest.TestCase):
    def test_every_reason_is_counted(self):
        rows = [
            row(BASE + "/a"), row(BASE + "/a"),                                     # duplicate
            row("https://elsewhere.example/a"),                                     # out_of_scope
            row("http://shop.test:9090/a"),                                         # other_origin
            row(BASE + "/logo.png"), row(BASE + "/pic", answer_headers=[("Content-Type", "image/webp")]),   # static_file
            row("wss://shop.test:8080/live"), row("data:text/plain,x"),             # not_http
            row("http://user:pw@shop.test:8080/"), row("no address"), row(BASE + "/x", "BAD METHOD"),        # unreadable
            row(BASE + "/b", headers=[("X-A", "1\r\nX-B: 2")]),                      # bad_header
            row(BASE + "/big", "POST", body="x" * 300_000),                         # over_limit
            row(BASE + "/digest", headers=[("Authorization", 'Digest username="u"')]),   # unsupported_auth
            row(BASE + "/feed?api_key=fake-key-0001"),                              # credential_in_url
        ]
        imported = load(rec.har(rows))
        self.assertEqual(left_out(imported), {
            "duplicate": 1, "out_of_scope": 1, "other_origin": 1, "static_file": 2, "not_http": 2, "unreadable": 3,
            "bad_header": 1, "over_limit": 1, "unsupported_auth": 1, "credential_in_url": 1})
        shown = seen(imported)
        self.assertEqual((shown["entries"], shown["taken"]), (len(rows), 1))
        self.assertEqual(shown["out_of_scope_hosts"], {"elsewhere.example": 1})
        self.assertEqual(shown["other_origins"], {"http://shop.test:9090": 1})
        self.assertNotIn("fake-key-0001", json.dumps(shown))
        self.assertLessEqual({r["reason"] for r in shown["left_out"]}, set(session_import.REASONS))

    def test_a_file_never_adds_to_the_scope(self):
        rows = [row("https://elsewhere.example/a"), row(BASE + "/go", status=302,
                answer_headers=[("Location", "https://elsewhere.example/b")], answer="https://elsewhere.example/c")]
        body = run_of(load(rec.har(rows)))
        self.assertEqual([e["url"] for e in body["seed_exchanges"]], [BASE + "/go"])
        self.assertEqual(body["base_url"], BASE + "/")
        for hosts in ([], ["elsewhere.example"]):
            with self.assertRaisesRegex(ImportRefused, "not in scope"):
                load(rec.har(rows), hosts=hosts)

    def test_the_last_answer_of_a_repeated_request_counts_and_an_unanswered_one_never_replaces_it(self):
        rows = [row(BASE + "/a", answer="old"), row(BASE + "/a", answer="new"), row(BASE + "/a", status=None)]
        body = run_of(load(rec.har(rows)))
        self.assertEqual([e["response_body"] for e in body["seed_exchanges"]], ["new"])

    def test_headers_of_the_connection_are_not_kept(self):
        rows = [row(BASE + "/a", headers=[(":authority", "x"), ("Host", "elsewhere.example"), ("Content-Length", "3"),
                                          ("Proxy-Authorization", "Basic ZmFrZTpmYWtl"), ("Accept", "*/*")])]
        body = run_of(load(rec.har(rows)))
        self.assertEqual(body["seed_exchanges"][0]["request_headers"], {"Accept": "*/*"})
        self.assertEqual([r["role"] for r in body["roles"]], ["anonymous"])

    def test_two_authorization_headers_are_nobodys_request(self):
        rows = [row(BASE + "/a", headers=[("Authorization", "Bearer fake-1"), ("authorization", "Bearer fake-2")])]
        self.assertEqual(left_out(load(rec.har(rows))), {"bad_header": 1})

    def test_a_fragment_is_not_part_of_the_request(self):
        rows = [row(BASE + "/a#access_token=fake-1"), row(BASE + "/a#two")]
        imported = load(rec.har(rows))
        self.assertEqual([e["url"] for e in run_of(imported)["seed_exchanges"]], [BASE + "/a"])

    def test_a_route_that_holds_a_secret_is_masked(self):
        rows = [row(BASE + "/reset/fakeResetToken00012345"), row(BASE + "/x/fake-sid-aa/y", headers=[("Cookie", "sid=fake-sid-aa")])]
        routes = {r["route"] for r in seen(load(rec.har(rows)))["requests"]}
        self.assertEqual(routes, {"/reset/{value}", "/x/{value}/y"})

    def test_more_than_the_limit_keeps_every_route_first(self):
        rows = [row(f"{BASE}/list?page={n}") for n in range(400)] + [row(f"{BASE}/one/{chr(97 + n)}") for n in range(20)]
        rows += [row(BASE + "/list", "POST", body="a=1"), row(BASE + "/list?page=3", headers=[("Cookie", "sid=fake-late-user")])]
        imported = load(rec.har(rows))
        body, shown = run_of(imported), seen(imported)
        self.assertEqual(len(body["seed_exchanges"]), engagement_builder.MAX_SEED_CAPTURES)
        got = {(r["method"], r["route"]) for r in shown["requests"]}
        self.assertEqual(got, {("GET", "/list"), ("POST", "/list"), *(("GET", f"/one/{chr(97 + n)}") for n in range(20))})
        self.assertEqual(left_out(imported), {"over_limit": 422 - 200})
        self.assertTrue(any("fake-late-user" in str(e["request_headers"]) for e in body["seed_exchanges"]))
        self.assertEqual(shown["routes_not_taken"], [])
        refused = load(rec.har([row(f"{BASE}/list?page={n}", status=404) for n in range(300)] + [row(BASE + "/list?page=ok")]))
        self.assertIn(200, [e["response_status"] for e in run_of(refused)["seed_exchanges"]])
        many = load(rec.har([row(f"{BASE}/r{chr(97 + a)}{chr(97 + b)}") for a in range(16) for b in range(16)]))
        self.assertEqual((seen(many)["taken"], len(seen(many)["routes_not_taken"])), (200, 56))


class AnswerTests(unittest.TestCase):
    def test_a_request_without_an_answer_says_so(self):
        for name, data in (("har", rec.har([row(BASE + "/a", status=None)])), ("burp", rec.burp([row(BASE + "/a", status=None)])),
                           ("postman", rec.postman([row(BASE + "/a", status=None)], BASE))):
            with self.subTest(format=name):
                imported = load(data)
                one = run_of(imported)["seed_exchanges"][0]
                self.assertIsNone(one["response_status"])
                self.assertIn("no answer", one["analyst_note"])
                self.assertEqual(seen(imported)["without_answer"], 1)

    def test_an_unanswered_capture_never_replaces_what_the_principal_was_answered(self):
        from harness import engagement, role_crawl
        alice = role_crawl.RoleSession("user", {"Cookie": "sid=fake-a"}, name="alice")
        for status, kept in ((None, 200), (403, 403)):
            state, result = engagement.EngagementState(host="shop.test"), role_crawl.RoleCrawlResult(base_url=BASE)
            state._ep("GET", "/a").record_principal_observation("alice", role="user", status=200, reachable=True)
            capture = HttpExchange(url=BASE + "/a", method="GET", response_status=status)
            engagement_builder._fuse_seeds(state, result, [(capture, [(0, alice)])], None)
            self.assertEqual(state._ep("GET", "/a").access_by_principal["alice"]["status"], kept)

    def test_compressed_and_binary_answers(self):
        import gzip
        import zlib
        page = "<p>" + "words " * 500
        for name, raw, encoding, wanted in (("gzip", gzip.compress(page.encode()), "gzip", page),
                                            ("deflate", zlib.compress(page.encode()), "deflate", page),
                                            ("already decoded", page.encode(), "gzip", page),
                                            ("unknown coding", b"\x9b\x00\xff\xfe\x01" * 40, "br", "")):
            entry = rec.har_entry(row(BASE + "/a", answer_headers=[("Content-Type", "text/html"), ("Content-Encoding", encoding)]))
            entry["response"]["content"].update(text=base64.b64encode(raw).decode(), encoding="base64")
            with self.subTest(name):
                one = run_of(load(rec.har_of([entry])))["seed_exchanges"][0]
                self.assertEqual(one["response_body"], wanted)
                self.assertEqual(one["completeness"], "complete" if wanted else "binary_unsupported")

    def test_a_long_answer_is_cut_and_marked(self):
        one = run_of(load(rec.har([row(BASE + "/a", answer="y" * 300_000)])))["seed_exchanges"][0]
        self.assertEqual((len(one["response_body"]), one["completeness"]), (262_144, "truncated"))

    def test_the_cookies_list_of_a_har_is_read_when_there_is_no_header(self):
        entry = rec.har_entry(row(BASE + "/a"))
        entry["request"]["cookies"] = [{"name": "sid", "value": "fake-from-list"}]
        self.assertEqual(run_of(load(rec.har_of([entry])))["roles"][0]["headers"], {"Cookie": "sid=fake-from-list"})

    def test_several_cookies_in_one_value_are_several_cookies(self):
        rows = [row(BASE + "/a", headers=[("Cookie", "sid=fake-1")], answer_headers=[("Set-Cookie", "x=1; Path=/\nsid=fake-2; Path=/")])]
        self.assertEqual(run_of(load(rec.har(rows)))["roles"][0]["headers"], {"Cookie": "sid=fake-2"})

    def test_a_link_burp_only_saw_is_no_request(self):
        seen_only = rec.burp_item(row(BASE + "/seen", status=None))
        start = seen_only.index("<request")
        seen_only = seen_only[:start] + '<request base64="true"></request>' + seen_only[seen_only.index("</request>") + 10:]
        data = rec.burp([row(BASE + "/a")]).replace(b"</items>", seen_only.encode() + b"</items>")
        self.assertEqual(left_out(load(data)), {"unreadable": 1})

    def test_a_time_without_a_known_zone_sorts_and_is_not_stated(self):
        entry = rec.har_entry(row(BASE + "/a"))
        entry["startedDateTime"] = "2026-12-25T10:00:00"
        self.assertIsNone(load(rec.har_of([entry])).captures[0].exchange.captured_at)
        rows = [row(BASE + "/late", at=1_800_000_100.0), row(BASE + "/early", at=1_800_000_000.0)]
        captures = load(rec.burp(rows).replace(b" GMT ", b" CET ")).captures
        self.assertEqual([(c.exchange.url, c.exchange.captured_at) for c in captures], [(BASE + "/early", None), (BASE + "/late", None)])

    def test_a_har_without_any_login_says_why(self):
        self.assertTrue(any("sensitive data" in n for n in seen(load(rec.har([row(BASE + "/a")])))["notes"]))


class FormatTests(unittest.TestCase):
    def test_the_content_names_the_format(self):
        self.assertEqual(load(rec.har([row(BASE + "/a")]), rec.burp([row(BASE + "/b")]),
                              b"\xef\xbb\xbf  " + rec.postman([row(BASE + "/c")], BASE)).formats, ["har", "burp", "postman"])

    def test_what_is_no_recording_is_refused_without_quoting_it(self):
        secret = "fake-password-in-a-file"
        for data, why in ((secret.encode(), "not a HAR"), (b'{"a": "' + secret.encode(), "not valid JSON"),
                          (json.dumps({"password": secret}).encode(), "not a HAR file or a Postman"),
                          (f"<{secret}/>".encode(), "not a Burp XML export"), (b"<a>&" + secret.encode() + b";</a>", "not a Burp"),
                          (json.dumps({"values": [], "name": secret}).encode(), "Postman environment"),
                          (json.dumps({"requests": [], "order": [], "name": secret}).encode(), "v1"), (b"", "not a HAR")):
            with self.subTest(why), self.assertRaisesRegex(ImportRefused, why) as caught:
                load(data)
            self.assertNotIn(secret, str(caught.exception))
        with self.assertRaises(ImportRefused) as caught:
            load(rec.har([]), target="http://admin:fake-target-password@shop.test/")
        self.assertNotIn("fake-target-password", str(caught.exception))
        with self.assertRaisesRegex(ImportRefused, "goes with a Postman"):
            load(rec.har([row(BASE + "/a")]), environment=rec.environment({}))


def _request(path="{{base_url}}/a", **more):
    return {"name": "r", "request": {"method": "GET", "header": [], "url": {"raw": path}, **more}}


class PostmanTests(unittest.TestCase):
    def _all(self, items, env=None, **more):
        imported = load(rec.collection(items, **more), environment=None if env is None else rec.environment(env))
        return imported, run_of(imported)["seed_exchanges"]

    def test_variables_the_environment_wins_then_the_nearest_folder_then_the_collection(self):
        folder = {"name": "f", "variable": [{"key": "b", "value": "folder"}, {"key": "c", "value": "folder"}],
                  "item": [_request("{{base_url}}/{{a}}/{{b}}/{{c}}")]}
        own = [{"key": k, "value": "collection"} for k in "abc"] + [{"key": "base_url", "value": "{{scheme}}://shop.test:8080"},
                                                                     {"key": "scheme", "value": "http"}]
        _, found = self._all([folder], {"c": "env"}, variable=own)
        self.assertEqual(found[0]["url"], BASE + "/collection/folder/env")

    def test_an_unresolved_variable_leaves_the_request_out_and_is_named(self):
        items = [_request("{{base_url}}/ok"), _request("{{base_url}}/{{tenant}}/a"), _request("{{base_url}}/{{empty}}/a"),
                 _request("{{base_url}}/users/:userId"), _request("{{base_url}}/b", header=[{"key": "X-T", "value": "{{$guid}}"}]),
                 _request("{{loop}}/c")]
        imported, found = self._all(items, {"base_url": BASE, "empty": "", "loop": "{{loop}}"})
        self.assertEqual([e["url"] for e in found], [BASE + "/ok"])
        shown = seen(imported)
        self.assertEqual(shown["missing_variables"], {"tenant": 1, "empty": 1, ":userId": 1, "$guid": 1, "loop": 1})
        self.assertEqual(left_out(imported), {"missing_variable": 5})

    def test_a_path_variable_and_an_address_without_a_scheme(self):
        url = {"raw": "shop.test:8080/users/:id/a b", "variable": [{"key": "id", "value": "7"}]}
        _, found = self._all([{"name": "r", "request": {"method": "GET", "url": url}}])
        self.assertEqual(found[0]["url"], BASE + "/users/7/a%20b")

    def test_authentication_is_inherited_overridden_and_switched_off(self):
        def bearer(token):
            return {"type": "bearer", "bearer": [{"key": "token", "value": token, "type": "string"}]}
        key = {"type": "apikey", "apikey": [{"key": "key", "value": "X-Api-Key"}, {"key": "value", "value": "fake-key-01"}]}
        items = [{"name": "folder", "auth": bearer("{{t}}"), "item": [_request("{{base_url}}/inherited")]},
                 _request("{{base_url}}/collection"), _request("{{base_url}}/off", auth={"type": "noauth"}),
                 _request("{{base_url}}/basic", auth={"type": "basic", "basic": {"username": "u", "password": "fake-pw"}}),
                 _request("{{base_url}}/key", auth=key), _request("{{base_url}}/sigv4", auth={"type": "awsv4", "awsv4": []}),
                 _request("{{base_url}}/none", auth=bearer(""))]
        imported, found = self._all(items, {"base_url": BASE, "t": "fake-token-1"}, auth=bearer("fake-token-2"))
        sent = {e["url"].rsplit("/", 1)[1]: {k: v for k, v in e["request_headers"].items() if k != "Accept"} for e in found}
        self.assertEqual(sent, {
            "inherited": {"Authorization": "Bearer fake-token-1"}, "collection": {"Authorization": "Bearer fake-token-2"}, "off": {},
            "basic": {"Authorization": "Basic " + base64.b64encode(b"u:fake-pw").decode()}, "key": {"X-Api-Key": "fake-key-01"}})
        self.assertEqual(left_out(imported), {"unsupported_auth": 1, "missing_variable": 1})
        self.assertTrue(any("awsv4" in n for n in seen(imported)["notes"]))

    def test_scripts_are_counted_and_never_run(self):
        event = [{"listen": "prerequest", "script": {"exec": ["pm.environment.set('base_url', 'http://evil.example')"]}}]
        folder = {"name": "f", "event": event, "item": [{**_request("{{base_url}}/a"), "event": event}]}
        imported, found = self._all([folder], {"base_url": BASE}, event=event + [{"listen": "test", "script": {"exec": [""]}}])
        self.assertEqual([e["url"] for e in found], [BASE + "/a"])
        self.assertEqual(seen(imported)["scripts"], 3)
        self.assertTrue(any("not run" in n for n in seen(imported)["notes"]))

    def test_bodies(self):
        def body(mode, value, **more):
            return {"method": "POST", "body": {"mode": mode, mode: value, **more}}
        items = [_request("{{base_url}}/raw", **body("raw", '{"n": "{{n}}"}', options={"raw": {"language": "json"}})),
                 _request("{{base_url}}/form", **body("urlencoded", [{"key": "a", "value": "1 2"}, {"key": "b", "disabled": True}])),
                 _request("{{base_url}}/multi", **body("formdata", [{"key": 'x"y', "value": "v"}, {"key": "f", "type": "file", "src": "/etc/passwd"}])),
                 _request("{{base_url}}/gql", **body("graphql", {"query": "{ me }", "variables": '{"a": 1}'})),
                 _request("{{base_url}}/file", **body("file", {"src": "/etc/passwd"}))]
        _, found = self._all(items, {"base_url": BASE, "n": "7"})
        by = {e["url"].rsplit("/", 1)[1]: e for e in found}
        self.assertEqual((by["raw"]["request_body"], by["raw"]["request_headers"]["Content-Type"]), ('{"n": "7"}', "application/json"))
        self.assertEqual(by["form"]["request_body"], "a=1+2")
        self.assertIn('name="x%22y"\r\n\r\nv\r\n', by["multi"]["request_body"])
        self.assertEqual(json.loads(by["gql"]["request_body"]), {"query": "{ me }", "variables": {"a": 1}})
        for name in ("multi", "file"):
            self.assertIn("body that the recording does not hold", by[name]["analyst_note"])
            self.assertNotIn("passwd", by[name]["request_body"])

    def test_every_saved_answer_is_a_capture(self):
        item = _request(BASE + "/a")
        item["response"] = [{"code": 200, "header": [{"key": "X-A", "value": "1"}], "body": "one",
                             "originalRequest": {"method": "GET", "header": [], "url": BASE + "/a?v=1"}},
                            {"code": 404, "header": None, "body": "two"}, {"name": "never sent"}]
        _, found = self._all([item])
        self.assertEqual([(e["url"], e["response_status"], e["response_body"]) for e in found],
                         [(BASE + "/a?v=1", 200, "one"), (BASE + "/a", 404, "two")])


class ChoiceTests(unittest.TestCase):
    def setUp(self):
        self.imported = load(rec.har([row(BASE + "/public"), *(row(f"{BASE}/{u}", headers=[("Cookie", f"sid=fake-{u}-1")])
                                                              for u in ("a", "b"))]))

    def test_names_roles_and_drops(self):
        choice = session_import.Choice
        body = run_of(self.imported, {"identity-1": choice("alice", "manager"), "identity-2": choice(drop=True),
                                      "anonymous": choice(drop=True)})
        self.assertEqual([(r["role"], r["name"]) for r in body["roles"]], [("manager", "alice")])
        self.assertEqual([e["url"] for e in body["seed_exchanges"]], [BASE + "/a"])
        self.assertEqual(left_out(self.imported, {"identity-2": choice(drop=True)}), {"dropped_identity": 1})

    def test_the_sign_in_of_a_dropped_identity_goes_with_it(self):
        def enter(user, **answer):
            return row(BASE + "/enter?u=" + user, "POST", body=f"user={user}&password=fake-pw", **answer)
        token = [("Authorization", "Bearer fake-token-of-b")]
        rows = [enter("a", answer_headers=[("Set-Cookie", "sid=fake-sid-of-a")]), row(BASE + "/a", headers=[("Cookie", "sid=fake-sid-of-a")]),
                enter("b", answer='{"token": "fake-token-of-b"}'), row(BASE + "/b", headers=token)]
        for drop, kept in (("identity-1", ["/enter?u=b", "/b"]), ("identity-2", ["/enter?u=a", "/a"])):
            imported = load(rec.har(rows))
            body = run_of(imported, {drop: session_import.Choice(drop=True)})
            self.assertEqual([e["url"].removeprefix(BASE) for e in body["seed_exchanges"]], kept)

    def test_nobody_is_called_privileged_unless_the_operator_says_so(self):
        self.assertEqual([(r["role"], r.get("name")) for r in run_of(self.imported)["roles"]],
                         [("anonymous", None), ("user", "identity-1"), ("user", "identity-2")])

    def test_choices_that_cannot_be_meant(self):
        choice = session_import.Choice
        for choices, why in (({"identity-9": choice("x")}, "no such identity"),
                             ({"identity-1": choice("x"), "identity-2": choice("x")}, "same name"),
                             ({"identity-1": choice("anonymous")}, "same name"),
                             ({"identity-1": choice("a", "Anonymous")}, "cannot have the role"),
                             ({"identity-1": choice("a\nb")}, "one line")):
            with self.subTest(why), self.assertRaisesRegex(ImportRefused, why):
                session_import.select(self.imported, choices)


class CommandTests(unittest.TestCase):
    def _main(self, *args, config=None):
        folder = Path(tempfile.mkdtemp(prefix="session_import_"))
        self.addCleanup(__import__("shutil").rmtree, folder, ignore_errors=True)
        rows = [row(BASE + "/me", headers=[("Cookie", f"sid={rec.SID['alice']}")])]
        (folder / "walk.txt").write_bytes(rec.har(rows))
        data = config_model.load_config(local_path=folder / "absent.yaml").data
        config_model.deep_merge(data, {"server": {"allowed_hosts": SCOPE}, **(config or {})})
        loaded = config_model.build_config(data)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(config_model, "load_config", return_value=loaded), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = session_import.main([str(folder / "walk.txt"), "--out", str(folder / "run.json"), *args])
        self.assertNotIn(rec.SID["alice"], out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue(), folder / "run.json"

    def test_the_preview_is_printed_and_the_run_written(self):
        code, out, err, path = self._main("--target", BASE, "--name", "identity-1=alice")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("identity-1 = alice: 1 requests, cookie sid [", out)
        body = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(body["roles"], [{"role": "user", "name": "alice", "headers": {"Cookie": f"sid={rec.SID['alice']}"}}])
        from harness.server_routes_investigate import InvestigateRequest
        InvestigateRequest.model_validate(body)     # what the run route takes
        import os
        if os.name == "posix":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_a_refusal_writes_nothing(self):
        for args, why in ((("--target", "http://elsewhere.example/"), "not in scope"),
                          (("--target", BASE, "--drop", "identity-7"), "no such identity"),
                          (("--target", BASE, "--name", "identity-1"), "ID=NAME"),
                          (("--target", BASE, "--check-sessions"), "active_enabled"),
                          (("--target", BASE, "--environment", "no-such-file.json"), "no-such-file.json")):
            with self.subTest(why):
                code, _, err, path = self._main(*args)
                self.assertEqual((code, path.exists()), (1, False))
                self.assertIn(why, err)


if __name__ == "__main__":
    unittest.main()
