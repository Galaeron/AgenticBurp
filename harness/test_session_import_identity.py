"""Whose request is it: session_import_identity on made-up recordings. One user's traffic must
never carry another's name; what the recording does not show stays apart and is said."""
from __future__ import annotations

import base64
import json
import time
import unittest

from harness import session_import
from harness.testing_fixtures import session_recordings as rec
from harness.testing_fixtures.session_recordings import row

BASE = "http://shop.test:8080"
NOW = 1_800_000_000.0


def cookie(text):
    return [("Cookie", text)]


def sets(*lines):
    return [("Set-Cookie", line) for line in lines]


def token(**claims):
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
    return f"{part({'alg': 'none'})}.{part(claims)}.fakesig"


def bearer(text):
    return [("Authorization", "Bearer " + text)]


def load(*rows):
    rows = [{**r, "at": NOW - 1000 + i if r["at"] is None else r["at"]} for i, r in enumerate(rows)]
    return session_import.import_recordings([rec.har(rows)], target=BASE + "/", allowed_hosts=["shop.test"], now=NOW)


def owners(imported):
    """path -> identity, for what the import takes."""
    return {c.exchange.url.removeprefix(BASE): c.owner.key if c.owner else "anonymous" for c in imported.captures}


def body_of(imported):
    return session_import.run_inputs(imported, session_import.select(imported))


def reasons(imported):
    return {r["reason"]: r["requests"] for r in
            session_import.preview(imported, session_import.select(imported))["left_out"]}


class RotationTests(unittest.TestCase):
    def test_a_session_cookie_renewed_by_an_answer_is_one_identity_with_the_latest_value(self):
        imported = load(row(BASE + "/a", headers=cookie("sid=fake-1; theme=dark"), answer_headers=sets("sid=fake-2; Path=/")),
                        row(BASE + "/b", headers=cookie("sid=fake-2"), answer_headers=sets("sid=fake-3; Path=/")),
                        row(BASE + "/late", headers=cookie("sid=fake-2")))
        self.assertEqual(set(owners(imported).values()), {"identity-1"})
        body = body_of(imported)
        # The role and its requests have one and the same Cookie header: a run knows a login by it.
        self.assertEqual([r["headers"] for r in body["roles"]], [{"Cookie": "sid=fake-3; theme=dark"}])
        self.assertEqual({e["request_headers"]["Cookie"] for e in body["seed_exchanges"]}, {"sid=fake-3; theme=dark"})
        # That it is one login is a conclusion: the operator is told.
        [note] = imported.notes
        self.assertIn("cookie sid got a new value 2 time(s) and is taken as one login", note)
        self.assertNotIn("fake-", note)

    def test_a_renewal_that_the_token_itself_shows_needs_no_note(self):
        old, new = (token(sub="alice", exp=int(NOW) + n) for n in (500, 900))
        imported = load(row(BASE + "/a", headers=cookie(f"sid={old}"), answer_headers=sets(f"sid={new}")),
                        row(BASE + "/b", headers=cookie(f"sid={new}")))
        self.assertEqual((set(owners(imported).values()), imported.notes), ({"identity-1"}, []))

    def test_a_change_at_a_sign_in_sign_out_or_switch_of_user_stays_two_identities(self):
        password = '{"username": "bob", "password": "fake-pw"}'
        for name, change in {
                "sign-in": row(BASE + "/enter", "POST", body=password), "sign-out": row(BASE + "/logout"),
                "log-out in two words": row(BASE + "/user/sign-out"), "switch": row(BASE + "/admin/impersonate/7"),
                "magic link": row(BASE + "/magic/fake"), "delegation": row(BASE + "/delegation", "POST"),
                "invitation": row(BASE + "/invite/fake"),
                "callback": row(BASE + "/auth/callback?code=1"), "user named": row(BASE + "/act", "POST", body="user=bob"),
                "user in the address": row(BASE + "/act?as=bob"), "session created": row(BASE + "/sessions", "POST")}.items():
            with self.subTest(name):
                imported = load({**change, "headers": cookie("sid=fake-a"), "answer_headers": sets("sid=fake-b")},
                                row(BASE + "/me", headers=cookie("sid=fake-b")))
                self.assertEqual(owners(imported)["/me"], "identity-2")
                self.assertEqual(len(imported.identities), 2)
                self.assertTrue(any("separate identities" in n for n in imported.notes), imported.notes)

    def test_a_change_no_answer_explains_stays_two_identities(self):
        imported = load(row(BASE + "/a", headers=cookie("sid=fake-1")), row(BASE + "/b", headers=cookie("sid=fake-2")))
        self.assertEqual(owners(imported), {"/a": "identity-1", "/b": "identity-2"})
        self.assertTrue(any("cookie sid has 2 values" in n for n in imported.notes))

    def test_a_request_whose_body_is_missing_explains_nothing(self):
        entries = [rec.har_entry(row(BASE + "/a", "POST", headers=cookie("sid=fake-1"), answer_headers=sets("sid=fake-2"), at=NOW - 9)),
                   rec.har_entry(row(BASE + "/b", headers=cookie("sid=fake-2"), at=NOW - 8))]
        for size, wanted in ((0, 1), (40, 2)):
            entries[0]["request"]["bodySize"] = size
            imported = session_import.import_recordings([rec.har_of(entries)], target=BASE, allowed_hosts=["shop.test"], now=NOW)
            self.assertEqual(len(imported.identities), wanted)

    def test_a_new_token_of_the_same_user_is_one_identity_and_of_another_user_is_not(self):
        first, second = token(sub="alice", iat=1, exp=NOW + 50, jti="a"), token(sub="alice", iat=2, exp=NOW + 99, jti="b")
        imported = load(row(BASE + "/a", headers=bearer(first)), row(BASE + "/b", headers=bearer(second)),
                        row(BASE + "/c", headers=bearer(token(sub="bob", iat=2, exp=NOW + 99))),
                        row(BASE + "/d", headers=bearer(token(iss="x", iat=2, exp=NOW + 99))),
                        row(BASE + "/e", headers=bearer(token(iss="x", iat=3, exp=NOW + 99))))
        self.assertEqual(owners(imported), {"/a": "identity-1", "/b": "identity-1", "/c": "identity-2",
                                            "/d": "identity-3", "/e": "identity-4"})
        self.assertEqual(imported.identities[0].headers(), {"Authorization": "Bearer " + second})

    def test_an_answer_that_hands_out_another_users_token_does_not_join_them(self):
        a, b = token(sub="alice", exp=NOW + 99), token(sub="bob", exp=NOW + 99)
        imported = load(row(BASE + "/x", headers=cookie(f"auth={a}"), answer_headers=sets(f"auth={b}")),
                        row(BASE + "/y", headers=cookie(f"auth={b}")))
        self.assertEqual(owners(imported), {"/x": "identity-1", "/y": "identity-2"})


class GroupingTests(unittest.TestCase):
    def test_two_users_in_one_browser(self):
        imported = load(row(BASE + "/a", headers=cookie("sid=fake-a; device_id=fake-d")),
                        row(BASE + "/b", headers=cookie("sid=fake-b; device_id=fake-d")),
                        row(BASE + "/c", headers=cookie("sid=fake-a")))
        self.assertEqual(owners(imported), {"/a": "identity-1", "/b": "identity-2", "/c": "identity-1"})

    def test_a_key_of_the_application_joins_nobody(self):
        key = ("X-Api-Key", "fake-app-key")
        imported = load(row(BASE + "/before", headers=[key]),
                        row(BASE + "/enter", "POST", headers=[key], body="user=a&password=fake-pw"),
                        row(BASE + "/a", headers=[key, *cookie("sid=fake-a")]), row(BASE + "/a2", headers=[key]),
                        row(BASE + "/logout", headers=[key, *cookie("sid=fake-a")]),
                        row(BASE + "/b", headers=[key, *cookie("sid=fake-b")]), row(BASE + "/b1", headers=[key]))
        found = owners(imported)
        self.assertNotEqual(found["/a"], found["/b"])
        # Before anybody signed in, the key alone is nobody's; between two changes of user it is that user's.
        self.assertNotIn(found["/before"], (found["/a"], found["/b"]))
        self.assertEqual((found["/a2"], found["/b1"]), (found["/a"], found["/b"]))

    def test_a_key_is_not_a_login_even_when_only_one_user_is_recorded(self):
        key = ("X-Api-Key", "fake-app-key")
        found = owners(load(row(BASE + "/before", headers=[key]), row(BASE + "/enter", "POST", headers=[key], body="user=a&password=fake-pw"),
                            row(BASE + "/a", headers=[key, *cookie("sid=fake-a")])))
        self.assertNotEqual(found["/before"], found["/a"])

    def test_a_cookie_two_logins_share_goes_with_the_one_that_was_logged_in(self):
        both = cookie("sid=fake-s")
        found = owners(load(row(BASE + "/a", headers=both + bearer("fake-t1")), row(BASE + "/logout", headers=both + bearer("fake-t1")),
                            row(BASE + "/b", headers=both + bearer("fake-t2")), row(BASE + "/page", headers=both)))
        self.assertEqual((found["/page"], len(set(found.values()))), (found["/b"], 2))

    def test_a_chain_of_credentials_that_ends_at_another_user_joins_nobody(self):
        found = owners(load(row(BASE + "/1", headers=cookie("sid=fake-a; auth=fake-y")), row(BASE + "/2", headers=cookie("auth=fake-y; login=fake-z")),
                            row(BASE + "/3", headers=cookie("login=fake-z; sid=fake-b"))))
        self.assertEqual(len(set(found.values())), 3)

    def test_two_keys_without_anything_else_are_two_identities(self):
        imported = load(row(BASE + "/a", headers=[("X-Api-Key", "fake-1")]), row(BASE + "/b", headers=[("X-Api-Key", "fake-2")]))
        self.assertEqual(owners(imported), {"/a": "identity-1", "/b": "identity-2"})

    def test_a_credential_seen_with_two_logins_says_nothing_about_a_request_that_has_only_it(self):
        imported = load(row(BASE + "/a", headers=cookie("sid=fake-s") + bearer("fake-t1")),
                        row(BASE + "/b", headers=cookie("sid=fake-s") + bearer("fake-t2")), row(BASE + "/c", headers=cookie("sid=fake-s")))
        self.assertEqual(len(set(owners(imported).values())), 3)

    def test_one_login_with_a_cookie_and_a_token_is_one_identity_and_binds(self):
        imported = load(row(BASE + "/page", headers=cookie("sid=fake-s")),
                        row(BASE + "/api", headers=cookie("sid=fake-s") + bearer("fake-t")),
                        row(BASE + "/refused", headers=cookie("sid=fake-s"), status=401, answer="no"))
        body = body_of(imported)
        self.assertEqual(len(imported.identities), 1)
        both = {"Cookie": "sid=fake-s", "Authorization": "Bearer fake-t"}
        self.assertEqual([r["headers"] for r in body["roles"]], [both])
        self.assertTrue(all(e["request_headers"] == both for e in body["seed_exchanges"]))
        # Refused without the token: that says nothing about the login that has one.
        self.assertEqual([e["response_status"] for e in body["seed_exchanges"]], [200, 200, None])

    def test_requests_without_credentials_stay_anonymous(self):
        imported = load(row(BASE + "/a", headers=cookie("theme=dark; csrftoken=fake-c")), row(BASE + "/b", headers=[("X-CSRF-Token", "fake")]),
                        row(BASE + "/c", headers=cookie("sid=")), row(BASE + "/d", headers=cookie("sid=fake-s")))
        found = owners(imported)
        self.assertEqual([found[p] for p in ("/a", "/b", "/c", "/d")], ["anonymous"] * 3 + ["identity-1"])
        self.assertEqual([e["request_headers"].get("Cookie") for e in body_of(imported)["seed_exchanges"]],
                         [None, None, None, "sid=fake-s"])

    def test_a_login_cookie_with_an_unusual_name_is_known_by_the_sign_in_that_set_it(self):
        imported = load(row(BASE + "/enter", "POST", body="user=a&password=fake-pw", answer_headers=sets("zz=fake-z; HttpOnly", "lang=en")),
                        row(BASE + "/a", headers=cookie("zz=fake-z; lang=en")))
        self.assertEqual(owners(imported), {"/enter": "anonymous", "/a": "identity-1"})
        self.assertEqual(imported.identities[0].headers(), {"Cookie": "zz=fake-z; lang=en"})
        self.assertEqual([c["kind"] for c in imported.identities[0].shown()], ["cookie zz"])    # lang is no login

    def test_a_session_id_kept_through_a_second_sign_in_belongs_to_the_last_user(self):
        def enter(user):
            return row(BASE + "/login?u=" + user, "POST", headers=cookie("sid=fake-s"), body=f"username={user}&password=fake-pw")
        imported = load(enter("alice"), row(BASE + "/alices", headers=cookie("sid=fake-s")), enter("bob"),
                        row(BASE + "/bobs", headers=cookie("sid=fake-s")))
        self.assertEqual(owners(imported), {"/login?u=bob": "identity-1", "/bobs": "identity-1"})
        self.assertEqual(reasons(imported), {"before_sign_in": 2})
        # Control: a refused sign-in changes nobody.
        failed = {**enter("bob"), "status": 401}
        kept = load(row(BASE + "/alices", headers=cookie("sid=fake-s")), failed, row(BASE + "/still", headers=cookie("sid=fake-s")))
        self.assertIn("/alices", owners(kept))

    def test_a_recording_out_of_order_is_read_by_its_times(self):
        imported = load(row(BASE + "/b", headers=cookie("sid=fake-2"), at=NOW - 5),
                        row(BASE + "/a", headers=cookie("sid=fake-1"), answer_headers=sets("sid=fake-2"), at=NOW - 9))
        self.assertEqual(imported.identities[0].headers(), {"Cookie": "sid=fake-2"})
        self.assertEqual([c.exchange.url for c in imported.captures], [BASE + "/a", BASE + "/b"])


class ExpiryTests(unittest.TestCase):
    def _expired(self, *rows):
        imported = load(*rows)
        return imported, [i.expired for i in imported.identities]

    def test_a_cookie_past_its_date_is_named_and_its_identity_not_used(self):
        for name, attributes in (("max-age", "Max-Age=60"), ("expires", "Expires=" + time.strftime(
                "%a, %d %b %Y %H:%M:%S GMT", time.gmtime(NOW - 100)))):
            with self.subTest(name):
                imported, expired = self._expired(
                    row(BASE + "/r", headers=cookie("sid=fake-0"), answer_headers=sets(f"sid=fake-1; {attributes}")),
                    row(BASE + "/a", headers=cookie("sid=fake-1")), row(BASE + "/b", headers=cookie("sid=fake-live")))
                self.assertRegex(expired[0], r"^cookie sid: expired 20\d\d-")
                self.assertEqual(expired[1], "")
                body = body_of(imported)
                self.assertEqual([r["name"] for r in body["roles"]], ["identity-2"])
                self.assertEqual([e["url"] for e in body["seed_exchanges"]], [BASE + "/b"])
                self.assertEqual(reasons(imported), {"expired_identity": 2})

    def test_a_cookie_with_time_left_or_renewed_is_used(self):
        for line in ("sid=fake-1; Max-Age=99999", "sid=fake-1; Expires=Fri, 01-Jan-2100 00:00:00 GMT", "sid=fake-1"):
            _, expired = self._expired(row(BASE + "/r", headers=cookie("sid=fake-0"), answer_headers=sets(line)))
            self.assertEqual(expired, [""], line)
        _, expired = self._expired(row(BASE + "/r", headers=cookie("sid=fake-0"), answer_headers=sets("sid=fake-1; Max-Age=60")),
                                   row(BASE + "/s", headers=cookie("sid=fake-1"), answer_headers=sets("sid=fake-1; Max-Age=99999")))
        self.assertEqual(expired, [""])

    def test_a_jwt_past_its_date(self):
        for headers in (bearer(token(sub="a", exp=NOW - 1)), cookie("auth=" + token(sub="a", exp=NOW - 1)),
                        [("X-Auth-Token", token(sub="a", exp=int(NOW) - 1))]):
            _, expired = self._expired(row(BASE + "/a", headers=headers))
            self.assertIn("JWT", expired[0])
            self.assertIn("expired 20", expired[0])
        for exp in (NOW + 60, "soon", True, None):
            _, expired = self._expired(row(BASE + "/a", headers=bearer(token(sub="a", exp=exp))))
            self.assertEqual(expired, [""], exp)

    def test_a_session_the_target_took_back_has_ended_unless_it_is_used_after(self):
        for line in ("sid=; Path=/", "sid=x; Max-Age=0", "sid=deleted; Expires=Thu, 01 Jan 1970 00:00:00 GMT"):
            _, expired = self._expired(row(BASE + "/bye", headers=cookie("sid=fake-1"), answer_headers=sets(line)))
            self.assertIn("taking it back", expired[0], line)
        _, expired = self._expired(row(BASE + "/bye", headers=cookie("sid=fake-1"), answer_headers=sets("sid=; Path=/")),
                                   row(BASE + "/on", headers=cookie("sid=fake-1")))
        self.assertEqual(expired, [""])


if __name__ == "__main__":
    unittest.main()
