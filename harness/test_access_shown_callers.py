"""A refusal sent with a 200 is not access, through the production caller.

Every case drives ``Orchestrator.analyze`` in active mode against NoisyDenials, a
loopback application whose denials are all 200s with a fresh request id. The secure
twin must not confirm; the vulnerable twin of the same route must. Only the model is
canned: one finding of the class under test for the analysed URL."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from harness import (cache, evidence_ledger, global_throttle, identity_headers, principals,
                     safety_gate, store)
from harness.access_shown import access_shown, agrees_with_pair, refusal
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.test_cross_identity_ownership_gate import HOST, _CannedModel, _config
from harness.testing_fixtures.noisy_denials import NoisyDenials, sign

# Wordings no refusal list knows: the control reads must decide, not the vocabulary.
_WORDINGS = ("You are not allowed to see this", "Nur fuer Berechtigte bestimmt")


def captured(exchanges):
    """Every run opened inside has `exchanges` as its captured traffic."""
    real = RunContext.__init__

    def init(run, *a, **kw):
        real(run, *a, **kw)
        run.experiment_context = {"captured": exchanges}
    return patch.object(RunContext, "__init__", init)


class _CallerCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="shown_")
        self._orig = (store._DB_PATH, cache._cache)
        store._DB_PATH = Path(self._tmp) / "state.db"
        cache.init_cache(db_path=os.path.join(self._tmp, "cache.db"))
        safety_gate.reset_default_gate()
        evidence_ledger.reset_default_ledger()
        identity_headers.clear(HOST)
        stats = global_throttle.throttle.stats()
        self._throttle = ((stats["rate_per_second"] if stats["enabled"] else 0.0),
                          (stats["burst"] if stats["enabled"] else None))
        global_throttle.configure(0)

    def tearDown(self):
        global_throttle.configure(*self._throttle)
        identity_headers.clear(HOST)
        safety_gate.reset_default_gate()
        store._DB_PATH, cache._cache = self._orig
        shutil.rmtree(self._tmp, ignore_errors=True)

    def app(self, **kw) -> NoisyDenials:
        app = NoisyDenials(**kw)
        app.__enter__()
        self.addCleanup(app.__exit__)
        return app

    def analyze(self, app, path, cls, *, token="alice-token", identities=(), owner="", shared_with=(),
                keep=(), method="GET", body="", settings=None):
        """Capture the request over real HTTP, then analyze it. `keep` names the
        registered validators that stay; cross_identity arms itself."""
        url = app.base + path
        for name, tok, role in identities:
            identity_headers.set_identity(HOST, name, {"Authorization": f"Bearer {tok}"}, role)
        cfg = _config()
        cfg["validators"].update(settings or {})
        orch = Orchestrator(cfg)
        model = _CannedModel(url, cls)
        orch.ollama = model
        for agent in getattr(orch.agent_manager, "agents", {}).values():
            agent.ollama = model
        orch.analysis_pipeline.ollama_client = model
        if hasattr(orch.coordinator, "ollama"):
            orch.coordinator.ollama = model
        registry = orch.validator_registry
        registry.validators = {k: v for k, v in registry.validators.items() if k in keep}
        self.assertEqual(set(registry.validators), set(keep))
        if owner or shared_with:
            ledger = principals.OwnershipLedger()
            ledger.declare(url, **({"owner": owner} if owner else {}),
                           **({"shared_with": set(shared_with)} if shared_with else {}))
            registry.set_ownership(ledger)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if body:
            headers["Content-Type"] = "application/json"
        r = httpx.request(method, url, headers=headers, content=body or None)
        app.sent.clear()
        exchange = HttpExchange(url=url, method=method, request_headers=headers, request_body=body,
                                response_status=r.status_code, response_headers=dict(r.headers),
                                response_body=r.text)
        return asyncio.run(orch.analyze(exchange, force_agents=["idor"], bypass_cache=True))

    def outcome(self, resp, validator):
        """(confirmed by the leg, any finding confirmed, what the leg said)."""
        reports = [v for v in resp.validation_reports if v.validator == validator]
        self.assertTrue(reports, [(v.validator, v.summary) for v in resp.validation_reports])
        findings = [f for r in resp.agent_reports for f in r.findings]
        return (any(v.confirmed for v in reports), any(f.confirmed for f in findings),
                [(v.status, v.control_outcome, v.summary) for v in reports])

    def assert_confirmed(self, resp, validator):
        leg, finding, said = self.outcome(resp, validator)
        self.assertTrue(leg and finding, said)

    def assert_not_confirmed(self, resp, validator):
        leg, finding, said = self.outcome(resp, validator)
        self.assertFalse(leg or finding, said)
        return said


class ObjectAccessTests(_CallerCase):
    BOB = (("bob", "bob-token", "user"),)

    def test_a_refusal_with_a_200_is_not_a_crossing(self):
        for path in ("/api/orders/7", "/orders/7"):
            for wording in _WORDINGS:
                with self.subTest(path=path, wording=wording):
                    resp = self.analyze(self.app(wording=wording), path, "idor", identities=self.BOB,
                                        owner="alice")
                    self.assert_not_confirmed(resp, "cross_identity")

    def test_a_capture_that_is_itself_a_refusal_is_no_reference(self):
        # bob's own refused read is the capture and carol is refused the same way. A
        # wording no list knows needs bob registered: then neither may see the order.
        carol = (("carol", "carol-token", "user"),)
        for path in ("/api/orders/7", "/orders/7"):
            for wording, who in zip(_WORDINGS, (carol, carol + self.BOB)):
                with self.subTest(path=path, wording=wording):
                    resp = self.analyze(self.app(wording=wording), path, "idor", token="bob-token",
                                        identities=who, owner="alice")
                    self.assert_not_confirmed(resp, "cross_identity")

    def test_the_vulnerable_twin_still_confirms(self):
        for path in ("/api/orders/7", "/orders/7"):
            with self.subTest(path=path):
                app = self.app(vulnerable=True)
                self.assert_confirmed(self.analyze(app, path, "idor", identities=self.BOB, owner="alice"),
                                      "cross_identity")

    def test_without_the_absent_object_control_nothing_confirms(self):
        from harness.validators.cross_identity_validator import CrossIdentityValidator

        async def unanswered(self, exchange, ident, attempt, granted, tally):
            tally.absent_tried, tally.absent_why = True, "budget"
        with patch.object(CrossIdentityValidator, "_absent_read", unanswered):
            resp = self.analyze(self.app(vulnerable=True), "/orders/7", "idor", identities=self.BOB,
                                owner="alice")
        said = self.assert_not_confirmed(resp, "cross_identity")
        self.assertNotIn("control_held", [s[1] for s in said])

    def test_admin_function(self):
        who = (("bob", "bob-token", "user"), ("root", "root-token", "admin"))
        for vulnerable in (False, True):
            for wording in _WORDINGS:
                with self.subTest(vulnerable=vulnerable, wording=wording):
                    resp = self.analyze(self.app(vulnerable=vulnerable, wording=wording), "/admin/users",
                                        "broken_access_control", identities=who, shared_with=("root",))
                    (self.assert_confirmed if vulnerable else self.assert_not_confirmed)(resp, "cross_identity")


class AbsentObjectControlTests(_CallerCase):
    """The extra read of an object that does not exist, against a plain application."""
    ORDER = "Order 7 for alice, 12 Orchard Lane, lamp and desk, total 912.40"

    def run_case(self, absent, *, order=ORDER, settings=None):
        """alice and bob both get `order` for /orders/7; `absent` is the answer (or the
        exception) for any other order."""
        from harness.testing_fixtures.loopback_app import LoopbackApp

        def handler(method, path, headers, body):
            if not headers.get("authorization"):
                return 401, {}, "Please log in"
            if path == "/orders/7":
                return 200, {}, order
            if absent is None:
                raise ConnectionError("dropped")
            return absent[0], {}, absent[1]
        app = LoopbackApp(handler)
        app.server.handle_error = lambda *a: None
        app.__enter__()
        self.addCleanup(app.__exit__)
        resp = self.analyze(app, "/orders/7", "idor", owner="alice",
                            identities=(("bob", "bob-token", "user"),))
        return resp, app

    def test_a_page_that_ignores_the_id_does_not_confirm(self):
        shell = "<html><head><title>Shop</title></head><body><div id='root'></div></body></html>"
        resp, _app = self.run_case((200, shell), order=shell)
        said = self.assert_not_confirmed(resp, "cross_identity")
        self.assertNotIn("control_held", [s[1] for s in said])

    def test_a_real_crossing_confirms_whatever_an_absent_object_answers(self):
        for absent in ((404, "Not Found"), (403, "Forbidden"), (200, "Order not found"),
                       (200, '{"success": false}'), (302, ""), (500, "Internal error")):
            with self.subTest(absent=absent):
                resp, _app = self.run_case(absent)
                self.assert_confirmed(resp, "cross_identity")

    def test_an_unanswered_control_is_inconclusive(self):
        for absent in (None, (429, "Too many requests"), (503, "Unavailable")):
            with self.subTest(absent=absent):
                resp, _app = self.run_case(absent)
                said = self.assert_not_confirmed(resp, "cross_identity")
                self.assertNotIn("control_held", [s[1] for s in said])
                self.assertIn("INCONCLUSIVE", said[0][2])

    def test_the_control_spends_the_run_budget_and_its_refusal_is_inconclusive(self):
        from harness.run_context import RunContext
        for allowed, confirmed in ((2, False), (4, True)):
            with self.subTest(allowed=allowed):
                runs = []
                real = RunContext.create

                def create(*a, _n=allowed, **kw):
                    runs.append(real(*a, **{**kw, "max_requests": _n}))
                    return runs[-1]
                with patch.object(RunContext, "create", side_effect=create):
                    resp, app = self.run_case((404, "Not Found"))
                self.assertEqual(sum(r.budget.used for r in runs), len(app.sent))
                if confirmed:
                    self.assert_confirmed(resp, "cross_identity")
                    self.assertEqual(len([p for _m, p, _b in app.sent if p != "/orders/7"]), 1)
                else:
                    said = self.assert_not_confirmed(resp, "cross_identity")
                    self.assertNotIn("control_held", [s[1] for s in said])
                    self.assertIn("INCONCLUSIVE", said[0][2])


class StatusRefusalTests(_CallerCase):
    def test_two_readers_refused_with_403_are_not_a_crossing(self):
        from harness.testing_fixtures.loopback_app import LoopbackApp

        def handler(method, path, headers, body):
            if not headers.get("authorization"):
                return 401, {}, "Please log in"
            if headers["authorization"] == "Bearer alice-token":
                return 200, {}, "Order 7 for alice, 12 Orchard Lane"
            return 403, {}, "You may not see this order"
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        resp = self.analyze(app, "/orders/7", "idor", token="bob-token",
                            identities=(("carol", "carol-token", "user"),), owner="alice")
        self.assert_not_confirmed(resp, "cross_identity")


class JwtForgeryTests(_CallerCase):
    TOKEN = {"sub": "alice", "role": "user"}

    def run_case(self, **kw):
        return self.analyze(self.app(**kw), "/api/account", "jwt", token=sign(self.TOKEN), keep=("jwt_forge",))

    def test_a_bad_token_refused_with_a_200_is_not_accepted(self):
        for wording in _WORDINGS:
            with self.subTest(wording=wording):
                self.assert_not_confirmed(self.run_case(wording=wording), "jwt_forge")

    def test_a_token_refused_now_gives_no_reference(self):
        # The captured token has expired: every token gets the same 200 refusal.
        app = self.app(wording=_WORDINGS[1])
        resp = self.analyze(app, "/api/account", "jwt", token=sign(self.TOKEN, b"another key"),
                            keep=("jwt_forge",))
        said = self.assert_not_confirmed(resp, "jwt_forge")
        self.assertNotIn("control_held", [s[1] for s in said])

    def test_a_different_200_refusal_per_forgery_is_an_observation(self):
        from harness.testing_fixtures.loopback_app import LoopbackApp
        good = sign(self.TOKEN)

        def handler(method, path, headers, body):
            token = headers.get("authorization", "").removeprefix("Bearer ")
            if not token:
                return 200, {}, "Bitte anmelden"
            if token == good:
                return 200, {}, "Konto von Alice, IBAN DE44 5001, Guthaben 311 Euro"
            return 200, {}, "Verfahren nicht erlaubt" if token.endswith(".") else "Unterschrift passt nicht"
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        self.assert_not_confirmed(self.analyze(app, "/api/account", "jwt", token=good, keep=("jwt_forge",)),
                                  "jwt_forge")

    def test_a_bad_token_page_in_the_layout_is_not_the_account_page(self):
        # No token: 401. A bad token: 200, the account page's layout and an unknown wording.
        from harness.testing_fixtures.loopback_app import LoopbackApp
        good = sign(self.TOKEN)
        layout = " ".join(f"Bereich{i} Verweis{i * 7}" for i in range(60))

        def handler(method, path, headers, body):
            token = headers.get("authorization", "").removeprefix("Bearer ")
            if not token:
                return 401, {}, layout + " Bitte anmelden"
            return 200, {}, layout + (" Konto Alice, IBAN DE44" if token == good else " Unterschrift passt nicht")
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        self.assert_not_confirmed(self.analyze(app, "/api/account", "jwt", token=good, keep=("jwt_forge",)),
                                  "jwt_forge")

    def test_the_vulnerable_twin_still_confirms(self):
        self.assert_confirmed(self.run_case(vulnerable=True), "jwt_forge")

    def test_a_forgery_accepted_where_garbage_gets_a_200_refusal_confirms(self):
        from harness.testing_fixtures.loopback_app import LoopbackApp
        good = sign(self.TOKEN)

        def handler(method, path, headers, body):
            token = headers.get("authorization", "").removeprefix("Bearer ")
            if token == good or token.endswith("."):   # alg:none is honoured
                return 200, {}, "Konto von Alice, IBAN DE44 5001, Guthaben 311 Euro"
            return 200, {}, "Unterschrift passt nicht" if token else "Bitte anmelden"
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        self.assert_confirmed(self.analyze(app, "/api/account", "jwt", token=good, keep=("jwt_forge",)),
                              "jwt_forge")



class AccountTests(_CallerCase):
    MUTATING = {"allow_mutating_replay": True, "mutating_ceiling_by_check": {"auth_sequence": 4}}
    BODY = '{"username": "alice", "password": "Str0ng-Pw-7731"}'

    def run_case(self, path, cls, app, login=True):
        seen = [{"url": app.base + "/login", "method": "POST", "request_body": self.BODY,
                 "request_headers": {"Content-Type": "application/json"}}]
        with captured(seen if login else []):   # the run has seen this application's login
            return self.analyze(app, path, cls, token="", keep=("auth_sequence",), method="POST",
                                body=self.BODY, settings=self.MUTATING)

    def test_a_request_id_is_no_enumeration(self):
        app = self.app()
        self.assert_not_confirmed(self.run_case("/login", "username_enumeration", app), "auth_sequence")
        self.assertLessEqual(len(app.sent), 3)

    def test_the_enumerating_twin_still_confirms(self):
        app = self.app(vulnerable=True)
        self.assert_confirmed(self.run_case("/login", "username_enumeration", app), "auth_sequence")

    def test_a_password_refused_with_a_200_is_not_accepted(self):
        for wording in (*_WORDINGS, "Passwort zu kurz"):
            with self.subTest(wording=wording):
                self.assert_not_confirmed(
                    self.run_case("/register", "weak_password", self.app(wording=wording)), "auth_sequence")

    def test_the_weak_twin_still_confirms(self):
        self.assert_confirmed(
            self.run_case("/register", "weak_password", self.app(vulnerable=True)), "auth_sequence")

    def test_a_session_that_anyone_gets_is_no_login(self):
        from harness.testing_fixtures.loopback_app import LoopbackApp

        def handler(method, path, headers, body):
            if path == "/register":
                return 200, {}, "<p>Vielen Dank</p>"
            return 200, {"Set-Cookie": "session=abcdef0123456789"}, "Seite"
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        self.assert_not_confirmed(self.run_case("/register", "weak_password", app), "auth_sequence")

    def test_a_page_that_does_not_say_created_needs_the_login(self):
        from harness.testing_fixtures.loopback_app import LoopbackApp
        for accepts in (True, False):
            for login in (True, False):
                accounts = {}

                def handler(method, path, headers, body, _known=accounts, _accepts=accepts):
                    fields = json.loads(body or "{}")
                    user, password = fields.get("username"), fields.get("password")
                    if path == "/register":
                        if _accepts:
                            _known[user] = password
                        return 200, {}, "<p>Vielen Dank</p>" if _accepts else "<p>Passwort zu kurz</p>"
                    if _known.get(user) == password:
                        return 200, {"Set-Cookie": "session=abcdef0123456789"}, "Willkommen"
                    return 200, {}, "Falsch"
                app = LoopbackApp(handler)
                app.__enter__()
                self.addCleanup(app.__exit__)
                with self.subTest(accepts=accepts, login=login):
                    resp = self.run_case("/register", "weak_password", app, login=login)
                    (self.assert_confirmed if accepts and login else self.assert_not_confirmed)(
                        resp, "auth_sequence")



class OAuthPkceTests(_CallerCase):
    PATH = ("/authorize?response_type=code&client_id=web&state=abcdefgh1234&redirect_uri="
            "https%3A%2F%2Fshop.test%2Fcb")

    def run_case(self, exchanges):
        app = self.app()
        seen = [{"url": app.base + "/token", "method": "POST", "response_status": 200,
                 "response_body": '{"access_token": "x"}', "request_headers": {}, **e} for e in exchanges]
        with captured(seen):
            return self.analyze(app, self.PATH, "oauth", token="", keep=("oauth",))

    CODE = "grant_type=authorization_code&code=1&client_id=web"

    def test_missing_pkce_alone_is_an_observation(self):
        cases = {"nothing captured": [], "client secret": [{"request_body": self.CODE + "&client_secret=s"}],
                 "basic": [{"request_body": self.CODE, "request_headers": {"Authorization": "Basic d2ViOnM="}}],
                 "another client": [{"request_body": self.CODE.replace("web", "other")}],
                 "refused exchange": [{"request_body": self.CODE, "response_status": 401}]}
        for label, exchanges in cases.items():
            with self.subTest(label):
                said = self.assert_not_confirmed(self.run_case(exchanges), "oauth_validator")
                self.assertIn("PKCE", said[0][2])

    def test_a_missing_or_short_state_is_an_observation(self):
        for state in ("", "&state=abc"):
            with self.subTest(state=state):
                app = self.app()
                path = self.PATH.replace("&state=abcdefgh1234", state) + "&code_challenge=x"
                said = self.assert_not_confirmed(
                    self.analyze(app, path, "oauth", token="", keep=("oauth",)), "oauth_validator")
                self.assertTrue(said[0][2].startswith("OBSERVATION"), said)
                self.assertIn("State Parameter", said[0][2])

    def test_missing_pkce_on_a_public_client_confirms(self):
        self.assert_confirmed(self.run_case([{"request_body": self.CODE}]), "oauth_validator")


class StoredTemplateTests(_CallerCase):
    BODY = '{"display": "user.name"}'

    def run_case(self, page):
        """`page(display, n)` renders /page, where `display` is the saved setting and
        `n` counts the saves so far."""
        from harness.testing_fixtures.loopback_app import LoopbackApp
        from harness.validators.ssti_validator import SstiValidator
        state = {"display": "user.name", "saves": 0, "reads": 0}

        def handler(method, path, headers, body):
            if method == "POST":
                state["display"] = json.loads(body)["display"]
                state["saves"] += 1
                return 200, {}, "saved"
            state["reads"] += 1
            return 200, {}, page(state)
        app = LoopbackApp(handler)
        app.__enter__()
        self.addCleanup(app.__exit__)
        init = SstiValidator.__init__

        def with_page(leg, **kw):
            init(leg, **{**kw, "readback_urls": [app.base + "/page"]})
        with patch.object(SstiValidator, "__init__", with_page):
            resp = self.analyze(app, "/settings", "ssti", keep=("ssti",), method="POST", body=self.BODY,
                                settings={"allow_mutating_replay": True, "mutating_ceiling_by_check": {"ssti": 2}})
        self.assertEqual(state["display"], "user.name")
        checks = [v for v in resp.validation_reports if v.validator == "ssti"]
        self.assertLessEqual(len([s for s in app.sent if s[0] == "POST"]), 2 * len(checks))   # plant, restore
        return resp

    def test_a_new_number_on_the_page_is_no_evaluation(self):
        pages = {"an order total that stays": lambda s: "Total 8633" if s["saves"] > 1 else "Total 12",
                 "digits in a hash": lambda s: "ref a8633f" if s["display"] == "89*97" else "ref 1",
                 "part of a longer number": lambda s: "18,633 visits" if s["display"] == "89*97" else "3 visits",
                 "a counter passing by": lambda s: f"visit {8631 + s['reads']}"}
        for label, page in pages.items():
            with self.subTest(label):
                self.assert_not_confirmed(self.run_case(page), "ssti")

    def test_an_evaluated_setting_still_confirms(self):
        self.assert_confirmed(self.run_case(
            lambda s: "By 8633, today" if s["display"] == "89*97" else "By Peter, today"), "ssti")


class EnumerationNoiseTests(unittest.TestCase):
    """The comparison alone, over thousands of noisy answers."""

    def _differs(self, answer):
        """What enum_differs says of five answers, sent in the leg's order."""
        from types import SimpleNamespace
        from harness.validators import auth_sequence_accounts as accounts
        from harness.validators.auth_sequence_support import _mask_echo

        def reply(user):
            return SimpleNamespace(status_code=200, text=answer(user))
        invalid, valid = reply("nouser_1a2b3c4d"), reply("alice")
        case = SimpleNamespace(vstatus=200, istatus=200, valid_user="alice", control_user="nouser_9f8e7d6c",
                               vmask=_mask_echo(valid.text, "alice"), r_control=None, r_again=None,
                               imask=_mask_echo(invalid.text, "nouser_1a2b3c4d"))
        if accounts.enum_differs(case):
            case.r_control = reply(case.control_user)
            if accounts.enum_differs(case):
                case.r_again = reply("alice")
        return accounts.enum_differs(case)

    def _answers(self, rng, oracle=False):
        clock, form = [1_766_000_000 + rng.random() * 1e6], rng.choice((json.dumps, str))

        def answer(user):
            clock[0] += rng.random() * 0.3
            message = "Wrong password." if oracle and user == "alice" else "That name and password do not match."
            stamp = round(clock[0], rng.choice((0, 1, 2, 3, 6, 7)))
            request = "".join(rng.choice("0123456789abcdef") for _ in range(16))
            return form({"status": "error", "message": message, "time": stamp,
                                                  "request": request})
        return answer

    def test_a_clock_and_a_request_id_never_differ(self):
        import random
        for seed in range(4000):
            self.assertIsNot(self._differs(self._answers(random.Random(seed))), True, seed)

    def test_a_different_message_still_differs(self):
        import random
        found = sum(self._differs(self._answers(random.Random(seed), oracle=True)) is True for seed in range(1000))
        self.assertGreater(found, 950)

    def test_a_rotating_word_that_agrees_by_chance(self):
        # One of 20 tips: without the second answer for the existing account about 5% confirm.
        import random
        tips = [f"tip{chr(97 + i)}" for i in range(20)]
        confirmed = 0
        for seed in range(4000):
            rng = random.Random(seed)
            confirmed += self._differs(lambda user, r=rng: json.dumps({"error": "no", "tip": r.choice(tips)})) is True
        self.assertLess(confirmed / 4000, 0.01)

    def test_a_short_number_that_agrees_by_chance(self):
        # `took` is 1 to 9: two unknown accounts often agree and the existing one does not.
        import random
        confirmed = 0
        for seed in range(4000):
            rng = random.Random(seed)
            confirmed += self._differs(lambda user, r=rng: json.dumps({"error": "no", "took": r.randint(1, 9)})) is True
        self.assertEqual(confirmed, 0)


class RuleTests(unittest.TestCase):
    def test_refusals(self):
        for body in ('{"success": false}', '{"error": "x", "requestId": "1"}', '{"status": "denied", "id": 4}',
                     '{"message": "Access denied", "requestId": "a1"}', "Not allowed",
                     "<title>Access denied</title>" + "<p>layout</p>" * 60):
            self.assertTrue(refusal(200, body), body[:60])

    def test_an_object_that_mentions_a_refusal_is_not_one(self):
        for body in ('{"id": 3, "title": "Access denied when printing", "state": "open"}',
                     '{"error": null, "data": {"id": 3}}', '{"status": "ok", "errors": [], "rows": [1]}',
                     "<h1>Ticket 3</h1><p>" + "printer text " * 40 + "says access denied</p>"):
            self.assertEqual(refusal(200, body), "", body[:60])

    def test_markers_decide_over_a_shared_layout(self):
        layout = " ".join(f"navigation{i}" for i in range(60))
        granted, denied, missing = (f"{layout} iban DE44 total 912", f"{layout} nein danke", f"{layout} nichts da")
        self.assertTrue(access_shown((200, granted), (200, granted), [(200, missing)]))
        self.assertFalse(access_shown((200, denied), (200, granted), [(200, missing)]))
        self.assertFalse(access_shown((200, missing), (200, missing), [(200, missing)]))

    def test_a_reference_that_is_a_refusal_shows_nothing(self):
        for granted in ((403, "Order 7 for alice"), (200, '{"success": false, "id": 7}'), (429, "Order 7 for alice")):
            self.assertFalse(access_shown((200, granted[1].replace("false", "true")), granted), granted)

    def test_agrees_with_pair(self):
        def body(n, text="wrong"):
            return json.dumps({"error": text, "requestId": n})
        self.assertIs(agrees_with_pair(body("c3f"), body("a1"), body("b27")), True)
        self.assertIs(agrees_with_pair(body("c3f", "no such user"), body("a1"), body("b27")), False)
        self.assertIs(agrees_with_pair("same", "same", "same"), True)
        self.assertIsNone(agrees_with_pair("x", "one two three", "7;8;9;10;11"))


if __name__ == "__main__":
    unittest.main()
