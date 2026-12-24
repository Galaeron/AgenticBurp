"""validators.csrf.other_session_token: a token given to one user, tried in another's session."""
import asyncio
import hashlib
import re
import unittest
from urllib.parse import parse_qs

from harness import global_throttle
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators import factory

setUpModule, tearDownModule = module_temp_store()

ANN, BOB = {"Cookie": "sid=ann"}, {"Cookie": "sid=bob"}


def token(sid):
    return hashlib.sha256(f"t:{sid}".encode()).hexdigest()[:20]


def app(kind):
    """`pool` accepts any token it ever gave out; `bound` only the session's own; `shape`
    accepts anything of the right length."""
    def handler(method, raw, headers, body):
        sid = (re.search(r"sid=(\w+)", headers.get("cookie", "")) or [None, ""])[1]
        if not sid:
            return 401, {}, "sign in"
        if method == "GET":
            shown = "" if kind == "no_form" else f"<input type='hidden' name='csrf' value='{token(sid)}'>"
            meta = f"<meta name='csrf-token' content='{token(sid)}'>" if kind == "header" else ""
            return 200, {"Content-Type": "text/html"}, f"<html>{meta}<form>{shown}<input name='nick'></form></html>"
        given = (headers.get("x-csrf-token", "") if kind == "header"
                 else (parse_qs(body or "").get("csrf") or [""])[0])
        good = {"bound": given == token(sid), "shape": len(given) == 20}.get(kind, given in (token("ann"), token("bob")))
        return (200, {}, "saved") if good else (403, {}, "bad token")
    return LoopbackApp(handler)


class OtherSessionTokenTests(unittest.TestCase):
    def leg(self, kind, *, on=True, writes=True, limit=3, bob=True):
        global_throttle.configure(0)
        with app(kind) as target:
            ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={
                "active_enabled": True, "allow_mutating_replay": writes, "max_mutating_requests_per_finding": limit})
            ctx.sessions.register("ann", "ann", ANN, allowed_origins=[target.base])
            if bob:
                ctx.sessions.register("bob", "bob", BOB, allowed_origins=[target.base])
            header = kind == "header"
            leg = factory.build_validator("csrf", run_context=ctx, config={
                "server": {"allowed_hosts": ["127.0.0.1"]},
                "validators": {"csrf": {"other_session_token": True} if on else {}}})
            result = asyncio.run(leg.validate(
                Finding(vulnerability_class="csrf", confidence=0.4, severity="medium", summary="s", evidence="e",
                        suggested_test="t", basis="derived", finding_id="f"),
                HttpExchange(url=target.base + "/profile", method="POST", request_headers={
                    **ANN, "Content-Type": "application/x-www-form-urlencoded",
                    **({"X-CSRF-Token": token("ann")} if header else {})},
                    request_body="nick=ann" if header else f"nick=ann&csrf={token('ann')}",
                    response_status=200, response_body="saved")))
            self.posts = [b for m, _p, b in target.sent if m == "POST"]
        return result

    def test_a_token_any_user_can_supply_is_an_observation(self):
        for kind in ("pool", "header"):
            with self.subTest(kind):
                result = self.leg(kind)
                self.assertEqual(("not_confirmed", False), (result.status, result.confirmed))
                self.assertIn("not tied to the session", result.summary)
                self.assertIn("made-up token: HTTP 403; another user's token: HTTP 200", result.evidence)
                self.assertEqual(3, len(self.posts))
                self.assertNotIn(token("bob"), result.summary + result.evidence)

    def test_off_by_default(self):
        result = self.leg("pool", on=False)
        self.assertNotIn("OBSERVATION", result.summary)
        self.assertEqual(1, len(self.posts))

    def test_controls_that_prove_nothing(self):
        for kind, kw, why, posts in (
                ("bound", {}, "another user's token: HTTP 403", 3),
                ("shape", {}, "a made-up token is not refused", 2),
                ("no_form", {}, "gave no other identity a token", 1),
                ("pool", {"bob": False}, "no other signed-in identity", 1)):
            with self.subTest(kind, **kw):
                result = self.leg(kind, **kw)
                self.assertNotIn("OBSERVATION", result.summary)
                self.assertIn(why, result.evidence)
                self.assertEqual(posts, len(self.posts))

    def test_it_stays_inside_the_write_gate(self):
        self.leg("pool", writes=False)
        self.assertEqual([], self.posts)
        result = self.leg("pool", limit=1)
        self.assertEqual(1, len(self.posts))
        self.assertNotIn("OBSERVATION", result.summary)
        self.assertIn("another user's token was not", result.evidence)


if __name__ == "__main__":
    unittest.main()
