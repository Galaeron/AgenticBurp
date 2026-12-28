"""graphql leg with validators.graphql.suggestions on: names from "Did you mean" errors, the
credential question asked with them, and every page that must stay unconfirmed (P04)."""
import asyncio
import base64
import json
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import yaml

from harness import global_throttle
from harness.graphql_document import document_is_query_only
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.graphql_server import WORDINGS, answer
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators import graphql_credentials as gc
from harness.validators import graphql_suggestions as gs
from harness.validators.base import proves_finding_class
from harness.validators.factory import ValidatorFactory
from harness.validators.graphql_validator import INTROSPECTION, GraphqlValidator

setUpModule, tearDownModule = module_temp_store()

HASH = "$2b$12$" + "a" * 53
JSON = {"Content-Type": "application/json"}


def types(password=HASH, **query):
    return {"Query": {"users": ("User", [{}]), "shops": ("Shop", [{}]), "version": "1.0", **query},
            "User": {"name": "ann", "passwordHash": password}, "Shop": {"title": "north"}}


def app(schema=None, *, reply=None, library="graphql-js", get=True):
    """A GraphQL address. `reply(query, document)` may replace an answer: a dict, or (status, headers, text)."""
    schema = schema or types()

    def handler(method, raw, headers, body):
        if method == "GET" and not get:
            return 405, {}, "POST only"
        query = json.loads(body)["query"] if method == "POST" else parse_qs(urlsplit(raw).query)["query"][0]
        out = answer(query, schema, library=library)
        out = reply(query, out) if reply else out
        if isinstance(out, tuple):
            return out
        return (400 if "data" not in out else 200), JSON, json.dumps(out)
    return LoopbackApp(handler)


def open_app(schema, *, reply=None):
    """The same address with introspection on: it describes `schema`."""
    def field(name, value):
        kind = ({"kind": "LIST", "ofType": {"kind": "OBJECT", "name": value[0]}} if isinstance(value, tuple)
                else {"kind": "SCALAR", "name": "String"})
        return {"name": name, "args": [], "type": kind}
    described = {"queryType": {"name": "Query"}, "mutationType": None, "types": [
        {"kind": "OBJECT", "name": on, "fields": [field(n, v) for n, v in fields.items()]}
        for on, fields in schema.items()]}

    def describe(query, out):
        out = {"data": {"__schema": described}} if "__schema" in query else out
        return reply(query, out) if reply else out
    return app(schema, reply=describe)


def queries(target):
    """Every GraphQL document the target was sent, in order."""
    return [json.loads(body)["query"] if method == "POST" else parse_qs(urlsplit(raw).query)["query"][0]
            for method, raw, body in ((m, p, b if isinstance(b, str) else (b or b"").decode())
                                      for m, p, b in target.sent)]


class SuggestionLegTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)
        # The run waits out a 429 or 503; how long is not what these tests are about.
        quick = mock.patch.object(global_throttle, "BACKOFF_BASE_SECONDS", 0.01)
        quick.start()
        self.addCleanup(quick.stop)

    def run_leg(self, target, *, on=True, sends=30, mutating=False, ceiling=None, label="graphql", headers=None,
                login=""):
        gate = {"active_enabled": True, "allow_mutating_replay": mutating}
        if ceiling is not None:
            gate["mutating_ceiling_by_check"] = {"graphql": ceiling}
        # The default half-second poll would make each of the many servers here slow to stop.
        target.thread = threading.Thread(target=target.server.serve_forever, args=(0.02,), daemon=True)
        with target:
            self.ctx = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=gate)
            if headers:
                self.ctx.sessions.register("ann", "ann", headers, allowed_origins=[target.base])
            self.finding = Finding(vulnerability_class=label, confidence=0.4, severity="low", summary="s",
                                   evidence="e", suggested_test="t", basis="derived", finding_id="f")
            self.leg = GraphqlValidator(run_context=self.ctx, suggestions=on, max_suggestion_sends=sends)
            result = asyncio.run(self.leg.validate(
                self.finding, HttpExchange(
                    url=target.base.replace("//", "//" + login) + "/graphql", method="GET", request_headers=headers or {})))
        for query in queries(target):
            self.assertTrue(document_is_query_only(query)[0], query)
        return result

    def assert_not_tested(self, result):
        self.assertIn(result.status, ("inconclusive", "skipped"), result.summary)
        self.assertFalse(result.confirmed)

    def test_a_readable_credential_field_confirms(self):
        target = app()
        result = self.run_leg(target)
        self.assertEqual((True, "high", 0.95), (result.confirmed, result.severity, result.confidence), result.summary)
        self.assertIn("users{passwordHash}", result.summary)
        self.assertNotIn(HASH, result.summary + result.evidence + result.raw_output)
        self.assertNotIn("introspection is enabled", (result.summary + result.evidence).lower())
        self.assertEqual({"GET"}, {m for m, _, _ in target.sent})
        # Three different exchanges of this run: the made-up name, the accepted query, the proof.
        roles = [result.baseline_artifact_id, result.attack_artifact_id, *result.control_artifact_ids]
        self.assertEqual(3, len(set(roles) - {""}), roles)
        self.assertEqual("{users{passwordHash}}", [q for q in queries(target) if q.endswith("{passwordHash}}")][-1])

    def test_every_wording_is_read_and_a_library_without_suggestions_gives_nothing(self):
        for library in WORDINGS:
            with self.subTest(library):
                result = self.run_leg(app(library=library))
                self.assertEqual(library != "graphql-java", result.confirmed, result.summary)
                if library == "graphql-java":
                    self.assertEqual("not_confirmed", result.status)
                    self.assertIn("suggested no field name", result.evidence)

    def test_an_empty_or_masked_field_is_an_observation(self):
        for password in (None, "", "********"):
            with self.subTest(password=password):
                result = self.run_leg(app(types(password)))
                self.assertEqual(("not_confirmed", True), (result.status, result.observation), result.summary)
                self.assertIn("users.passwordHash", result.summary)
                self.assertIn("none returned a value", result.evidence)

    def test_a_token_counts_only_when_it_is_another_accounts(self):
        def schema(root, *records):
            return {"Query": {root: ("User", list(records))}, "User": {"name": "x", "token": None, "password": None}}
        mine, other = {"token": "tok-ann-81b2"}, {"token": "tok-bob-77c3"}
        cases = ((schema("users", mine, other), True), (schema("me", mine), False), (schema("viewer", mine), False),
                 (schema("users", mine), False),
                 (schema("me", {"password": "hunter2"}), True))
        for types_, proved in cases:
            for on, make in ((True, app), (False, open_app)):
                with self.subTest(types_["Query"], suggestions=on):
                    result = self.run_leg(make(types_), on=on)
                    self.assertEqual("high" if proved else "" if on else "low", result.severity, result.summary)
                    self.assertEqual(not proved, gc.OWN_TOKEN in result.evidence, result.evidence)
                    self.assertNotIn("tok-", result.summary + result.evidence)

    def test_an_anonymous_caller_owns_no_list_of_sessions(self):
        def schema(*tokens):
            return {"Query": {"sessions": ("Session", [{"token": t} for t in tokens])}, "Session": {"token": None}}
        both = ("tok-ann-81b2", "tok-bob-77c3")
        cases = (("no credential", both, None, True), ("a cookie", both, {"Cookie": "sid=1f2e"}, False),
                 ("a key header", both, {"X-Api-Key": "k-1f2e"}, False),
                 ("one guest token", both[:1], None, False))
        for name, tokens, headers, proved in cases:
            for on, make in ((True, app), (False, open_app)):
                with self.subTest(name, suggestions=on):
                    result = self.run_leg(make(schema(*tokens)), on=on, headers=headers)
                    self.assertEqual("high" if proved else "" if on else "low", result.severity, result.summary)
                    self.assertEqual(not proved, gc.OWN_TOKEN in result.evidence, result.evidence)
        # A login in the address is refused by the run's transport before anything is sent.
        target = app(schema(*both))
        self.assertFalse(self.run_leg(target, login="ann:pw@").confirmed)
        self.assertEqual([], target.sent)

    def test_a_value_the_request_carried_is_no_proof(self):
        headers = {"Authorization": "Bearer hunter2-of-ann"}
        for value, proved in (("hunter2-of-ann", False), ("hunter2-of-bob", True)):
            for on, make in ((True, app), (False, open_app)):
                with self.subTest(value, suggestions=on):
                    result = self.run_leg(make(types(value)), on=on, headers=headers)
                    self.assertEqual("high" if proved else "" if on else "low", result.severity, result.summary)
                    self.assertEqual(not proved, gc.CARRIED in result.evidence)

    def test_a_placeholder_is_named_by_its_rule_on_both_paths(self):
        for value, high in (("[REDACTED]", False), ("hunter2", True)):
            with self.subTest(value, path="suggestions"):
                result = self.run_leg(app(types(value)))
                self.assertEqual(high, result.confirmed, result.summary)
                self.assertNotIn(value, result.summary + result.evidence)
                self.assertEqual(not high, gc.PLACEHOLDER in result.evidence)
            with self.subTest(value, path="schema"):
                result = self.run_leg(open_app(types(value)), on=False)
                self.assertEqual("high" if high else "low", result.severity, result.summary)
                self.assertNotIn(value, result.summary + result.evidence)
                self.assertEqual(not high, gc.PLACEHOLDER in result.evidence)

    def test_names_the_caller_may_not_read(self):
        for where in ("users", "passwordHash"):
            with self.subTest(where):
                schema = types()
                schema["Query" if where == "users" else "User"][where] = (
                    PermissionError("Forbidden") if where == "passwordHash" else ("User", []))
                self.assertEqual("not_confirmed", self.run_leg(app(schema)).status)

    def test_off_sends_what_was_sent_before(self):
        target = app()
        result = self.run_leg(target, on=False, mutating=True)
        self.assertEqual("not_confirmed", result.status)
        self.assertEqual(["{__typename}", INTROSPECTION, INTROSPECTION], queries(target))
        self.assertEqual(["GET", "GET", "POST"], [m for m, _, _ in target.sent])
        self.assertEqual("", result.evidence)
        config = yaml.safe_load(Path(__file__).with_name("config.yaml").read_text("utf-8"))
        self.assertIs(False, config["validators"]["graphql"]["suggestions"])
        shipped = ValidatorFactory(config).build("graphql")
        self.assertEqual((False, 30), (shipped.suggestions, shipped.max_suggestion_sends))
        config["validators"]["graphql"].update(suggestions=True, max_suggestion_sends=500)
        raised = ValidatorFactory(config).build("graphql")
        self.assertEqual((True, 60), (raised.suggestions, raised.max_suggestion_sends))

    def test_an_open_schema_is_not_asked_for_suggestions(self):
        schema = {"queryType": {"name": "Query"}, "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [{"name": "version", "type": {"kind": "SCALAR"}}]}]}
        target = app(reply=lambda q, out: {"data": {"__schema": schema}} if "__schema" in q else out)
        self.assertEqual("low", self.run_leg(target).severity)
        self.assertEqual(2, len(target.sent))

    def test_a_page_that_echoes_recovers_nothing(self):
        def echo(shape):
            def reply(query, out):
                words = gs._WORD.findall(query)
                if "__schema" in query or "__typename" in query:
                    return out
                return {"errors": [{"message": f'Cannot query field "{w}" on type "Query". Did you mean "{shape(w)}"?'}
                                   for w in words]}
            return reply
        for shape, why in ((lambda w: w, "made-up field"), (lambda w: w[:-1], "made-up field")):
            result = self.run_leg(app(reply=echo(shape)))
            self.assertEqual("not_confirmed", result.status, result.summary)
            self.assertIn(why, result.summary)
            self.assertIn("nothing was recovered", result.evidence)
            self.assertFalse(result.observation)

        def quiet_control(query, out):      # silent on the made-up name, then repeats the probe
            return echo(lambda w: w)(query, out) if "usersq" in query else out
        def drop(query, out):
            got = quiet_control(query, out)
            if "usersq" in query:
                got["errors"] = [e for e in got["errors"] if "zqx" not in e["message"]]
            return got
        result = self.run_leg(app(reply=drop))
        self.assertIn("repeats the text that was sent", result.summary)
        self.assertEqual("not_confirmed", result.status)

    def test_an_echo_after_a_filled_field_takes_the_proof_back(self):
        schema = types(customers=("Shop", [{}]))

        def reply(query, out):
            if query.startswith("{customers{") and "zqx" in query:
                return {"errors": [{"message": f'Cannot query field "{gs._WORD.findall(query)[-1]}" on type "Shop". '
                                               f'Did you mean "title"?'}]}
            return out
        self.assertTrue(self.run_leg(app(schema)).confirmed)
        result = self.run_leg(app(schema, reply=reply))
        self.assertEqual("not_confirmed", result.status, result.summary)
        self.assertIn("nothing was recovered", result.evidence)

    def test_a_page_that_accepts_any_field_recovers_nothing(self):
        def reply(query, out):
            if "__schema" in query:
                return out
            return {"data": {w: {"passwordHash": HASH, "__typename": "User"} for w in gs._WORD.findall(query)}
                    | {"__typename": "Query"}}
        target = app(reply=reply)
        result = self.run_leg(target)
        self.assertEqual("not_confirmed", result.status)
        self.assertIn("does not check names", result.evidence)
        self.assertEqual(1, sum("zqx" in q for q in queries(target)))

    def test_an_ordinary_api_with_a_did_you_mean_text(self):
        def handler(body):
            return lambda method, raw, headers, sent: (200, JSON, json.dumps(body))
        for body in ({"message": "No result. Did you mean \"users\"?", "suggestions": ["users"]},
                     {"errors": [{"message": 'No result for usersq. Did you mean "users"?'}]},
                     {"errors": ['Cannot query field "usersq" on type "Query". Did you mean "users"?']}):
            for mutating in (False, True):
                with self.subTest(body=body, mutating=mutating):
                    result = self.run_leg(LoopbackApp(handler(body)), mutating=mutating, ceiling=20)
                    self.assertFalse(result.confirmed)
                    self.assertNotIn("Observation", result.summary)

    def test_refused_throttled_and_expired_answers_are_not_tested(self):
        login = {"errors": [{"message": "Session has expired, please log in"}], "data": None}
        coded = {"errors": [{"message": "no", "extensions": {"code": "UNAUTHENTICATED"}}], "data": None}
        nulled = {"errors": [{"message": "Unauthorized"}], "data": {"users": None}}
        answers = {"401": (401, JSON, json.dumps(login)), "403": (403, JSON, '{"errors":[{"message":"no"}]}'),
                   "429": (429, JSON, '{"errors":[{"message":"slow down"}]}'), "503": (503, {}, "down"),
                   "login page": (302, {"Location": "/login"}, ""), "html": (200, {}, "<form>log in</form>"),
                   "expired": login, "coded": coded, "nulled": nulled}
        # From the made-up name on, from the first root words, at the object, at the credential field.
        for stage in ("zqx", "usersq", "{users{__typename}}", "{users{passwordHash}}"):
            for name, bad in answers.items():
                with self.subTest(stage=stage, answer=name):
                    self.assert_not_tested(self.run_leg(
                        app(reply=lambda q, out, s=stage, b=bad: b if s in q else out)))

    def test_an_endpoint_that_refuses_everything_is_not_tested(self):
        body = json.dumps({"errors": [{"message": "no"}]})
        # A throttled answer parks the origin, so the slow statuses are asked once.
        for status, mutating in ((401, False), (401, True), (403, True), (429, True), (503, True)):
            with self.subTest(status=status, mutating=mutating):
                self.assert_not_tested(self.run_leg(
                    LoopbackApp(lambda *a, s=status: (s, JSON, body)), mutating=mutating, ceiling=20))

    def test_an_undecided_introspection_answer_is_no_negative_on_or_off(self):
        def says(message, **extra):
            return {"errors": [{"message": message, **extra}]}
        cases = {(401, "no"): False, (403, "no"): False, (429, "slow down"): False, (503, "down"): False,
                 (200, "Session has expired"): False, (200, "GraphQL introspection is not allowed"): True,
                 (400, 'Cannot query field "__schema" on type "Query".'): True}
        for (status, message), negative in cases.items():
            for on in (False, True):
                with self.subTest(status=status, message=message, on=on):
                    result = self.run_leg(LoopbackApp(
                        lambda *a, s=status, m=message: (s, JSON, json.dumps(says(m)))),
                        on=on, mutating=True, ceiling=20)
                    if negative and not on:
                        self.assertEqual("not_confirmed", result.status, result.summary)
                    elif not negative:
                        self.assertEqual("inconclusive", result.status, result.summary)
                        self.assertNotIn("is refused at", result.summary)
        self.assertEqual("not_confirmed", self.run_leg(app(types(None)), mutating=True, ceiling=20).status)

    def test_a_schema_query_that_was_held_is_not_called_empty(self):
        target = open_app(types(), reply=lambda q, out: (429, JSON, '{"errors":[{"message":"slow"}]}')
                          if q == "{users{passwordHash}}" else out)
        result = self.run_leg(target, on=False)
        self.assertEqual("low", result.severity)
        self.assertIn("not decided: users: HTTP 429", result.evidence)

    def test_one_refused_field_does_not_hide_another(self):
        schema = types(currentUser=("Admin", [{}]))
        schema["Admin"] = {"password": PermissionError("Unauthorized")}
        self.assertTrue(self.run_leg(app(schema)).confirmed)

    def test_a_name_that_needs_an_argument_does_not_hide_another(self):
        schema = types()
        schema["User"]["token"] = "x"

        def reply(query, out):
            if query.startswith("{users{") and " token" in query.replace("{", " ") and "zqx" not in query:
                return {"errors": [{"message": 'Field "token" argument "id" of type "ID!" is required, '
                                               'but it was not provided.'}]}
            return out
        result = self.run_leg(app(schema, reply=reply))
        self.assertIn("users{passwordHash}", result.summary)
        self.assertNotIn("token", result.summary)

    def test_the_send_limit_holds_and_the_run_counts_each_send(self):
        for sends in (0, 1, 3, 6, 7):
            with self.subTest(sends=sends):
                target = app()
                result = self.run_leg(target, sends=sends)
                self.assertEqual(2 + sends, len(target.sent))
                self.assertEqual(len(target.sent), self.ctx.budget.used)
                self.assert_not_tested(result)
                self.assertIn("max_suggestion_sends", result.summary)
        crowded = {"Query": {}, "User": {n: None for n in ("password", "secret", "apiKey", "token")}}
        crowded["Query"] = {n: ("User", [{}]) for n in gs.ROOT_WORDS}
        target = app(crowded, reply=lambda q, out: {"errors": [{"message": "needs an argument"}]}
                     if q.endswith("}}") and "zqx" not in q and "__typename" not in q else out)
        self.run_leg(target, sends=1000)
        self.assertLessEqual(len(target.sent), 2 + gs.HARD_MAX_SENDS)
        self.assertGreater(len(target.sent), 2 + gs.DEFAULT_SENDS)

    def test_a_field_named_like_an_action_is_listed_and_not_asked(self):
        target = app(types(usersReset=("User", [{}]), logoutUser=("User", [{}])),
                     reply=lambda q, out: {"errors": [{"message": 'Cannot query field "usersq" on type "Query". '
                                                                  'Did you mean "logoutUser"?'}]}
                     if "usersq" in q else out)
        result = self.run_leg(target)
        self.assertIn("logoutUser", result.evidence)
        self.assertFalse([q for q in queries(target) if "logout" in q])

    def test_a_post_only_server_needs_the_write_gate_and_its_ceiling(self):
        refused = app(get=False)
        self.assertEqual("skipped", self.run_leg(refused).status)
        self.assertEqual({"GET"}, {m for m, _, _ in refused.sent})
        short = app(get=False)
        result = self.run_leg(short, mutating=True)
        self.assert_not_tested(result)
        self.assertEqual("ceiling_reached", result.guardrail["code"])
        self.assertEqual(1, sum(m == "POST" for m, _, _ in short.sent))
        allowed = app(get=False)
        self.assertTrue(self.run_leg(allowed, mutating=True, ceiling=20).confirmed)
        self.assertLessEqual(sum(m == "POST" for m, _, _ in allowed.sent), 20)

    def test_get_still_works_when_the_run_refuses_the_post(self):
        target = app()
        self.assertTrue(self.run_leg(target, mutating=False).confirmed)
        result = self.run_leg(app(types(None)))
        self.assertEqual(("not_confirmed", "partial_coverage"), (result.status, result.control_outcome))
        self.assertIn("not asked over POST", result.summary)
        self.assertIn("users.passwordHash", result.summary)

    def test_a_finding_that_claims_introspection_is_not_proved_by_it(self):
        result = self.run_leg(app(), label="GraphQL Introspection")
        self.assertTrue(result.confirmed)
        self.assertFalse(proves_finding_class(self.leg, result, self.finding))
        result = self.run_leg(app())
        self.assertTrue(proves_finding_class(self.leg, result, self.finding))


class CredentialValueTests(unittest.TestCase):
    """graphql_credentials.judge, which both paths of the leg use."""

    def judge(self, *values, name="password", root="users"):
        return gc.judge(root, [{name: v} for v in values], (name,))

    def test_a_placeholder_is_not_a_credential(self):
        for value in ("[REDACTED]", "redacted", "hidden", "Masked", "null", "none", "N/A", "removed", "<secret>",
                      "&lt;secret&gt;", "aaaaaaaa", "0000", "********", "••••", "xxxx-xxxx", "sk-****9f2a", "${PASSWORD}",
                      "not available", "Password", "abc123...", "  "):
            with self.subTest(value):
                self.assertEqual(set(), self.judge(value).proved)

    def test_a_real_value_counts_however_short(self):
        for value in ("secret1", "hunter2", "Summer", "p*ss.word", "xavier", HASH, "abab"):
            with self.subTest(value):
                self.assertEqual({"password"}, self.judge(value).proved)

    def test_one_word_for_every_record_does_not_count(self):
        read = self.judge("private", "private", "private")
        self.assertEqual((set(), [f"users.password: {gc.SAME_WORD}"]), (read.proved, read.notes))
        for values in (("secret1", "secret1"), ("private", "hunter2"), ("private", None)):
            self.assertEqual({"password"}, self.judge(*values).proved, values)

    def test_a_placeholder_beside_a_real_value_does_not_hide_it(self):
        self.assertEqual({"password"}, self.judge("[REDACTED]", "hunter2").proved)


class OwnValueTests(unittest.TestCase):
    def proved(self, root, name, *values, carried=()):
        return bool(gc.judge(root, [{name: v} for v in values], (name,), gc.Carried(carried)).proved)

    def test_which_fields_are_tokens(self):
        for name in ("token", "accessToken", "refresh_token", "authToken", "resetToken", "apiKey", "api_key"):
            self.assertFalse(self.proved("currentUser", name, "v-1a2b"), name)
            self.assertTrue(self.proved("users", name, "v-1a2b", "v-3c4d"), name)
        for name in ("password", "passwordHash", "otpSecret", "totp_secret", "privateKey", "clientSecret"):
            self.assertTrue(self.proved("currentUser", name, "v-1a2b"), name)

    def test_roots_about_the_caller(self):
        for root in ("me", "getMe", "viewer", "currentUser", "currentuser", "mySessions", "sessions", "login",
                     "apiKeys", "my_tokens"):
            self.assertFalse(self.proved(root, "token", "v-1a2b", "v-3c4d"), root)
        for root in ("users", "allUsers", "members", "myriadUsers", "customers", "monkeys"):
            self.assertTrue(self.proved(root, "token", "v-1a2b", "v-3c4d"), root)

    def test_what_the_request_carried(self):
        for text in ("sid=v-1a2b3c4d; a=b", "Basic " + base64.b64encode(b"ann:v-1a2b3c4d").decode(),
                     "http://t/graphql?k=v%2D1a2b3c4d", '{"password": "v-1a2b3c4d"}'):
            self.assertFalse(self.proved("users", "password", "v-1a2b3c4d", carried=[text]), text)
        self.assertTrue(self.proved("users", "password", "ann", carried=["Bearer xannx"]))
        # The caller's own token beside another account's: the other one is the proof.
        self.assertTrue(self.proved("users", "token", "v-1a2b", "v-3c4d", carried=["Bearer v-1a2b"]))


class ReadingTests(unittest.TestCase):
    def names(self, message, query="{usersq zqxa}"):
        return gs.suggested({"errors": [{"message": message}]}, query, "zqxa")

    def test_lists_of_one_to_five_names(self):
        start = 'Cannot query field "usersq" on type "Query".'
        for tail, names in ((' Did you mean "a"?', ["a"]), (' Did you mean "a" or "b"?', ["a", "b"]),
                            (' Did you mean "a", "b", or "c"?', ["a", "b", "c"]),
                            (' Did you mean "a", "b", "c", "d", or "e"?', list("abcde")), ("", [])):
            self.assertEqual(names, self.names(start + tail))

    def test_what_is_not_a_field_suggestion_is_not_read(self):
        for message in ('Cannot query field "usersq" on type "Node". Did you mean to use an inline fragment on "User"?',
                        'Field "users" of type "[User]" must have a selection of subfields. Did you mean "users { ... }"?',
                        'Unknown argument "usersq" on field "Query.x". Did you mean "a"?',
                        'Cannot query field "other" on type "Query". Did you mean "a"?',
                        'Did you mean "a"?', 'Cannot query field "usersq" on type "Query". Did you mean "a b"?',
                        'Cannot query field "usersq" on type "Query". Did you mean "__type"?',
                        'Cannot query field "usersq" on type "Query". Did you mean "' + "a" * 90 + '"?', None, 5):
            self.assertEqual([], self.names(message), message)

    def test_at_most_twenty_names_are_listed(self):
        found = gs.Recovered(roots=[f"n{i}" for i in range(25)])
        self.assertEqual(20, found.listed().count("n") - found.listed().count("and"))
        self.assertTrue(found.listed().endswith("and 5 more"))

    def test_the_words_are_misspelt_and_the_queries_are_reads(self):
        words = gs.ROOT_WORDS + gs.FIELD_WORDS
        self.assertFalse({gs.misspelt(w) for w in words} & set(words))
        self.assertNotEqual(gs._made_up(), gs._made_up())
        self.assertEqual([0, 60, 30], [gs.send_limit(v) for v in (-1, 61, 30)])

    def test_an_unsent_query_names_its_guardrail(self):
        out = SimpleNamespace(ok=False, executed=False, outcome="budget_exhausted", status=None, body="",
                              guardrail={"code": "run_budget"}, artifact=None)
        with self.assertRaises(gs._Held) as held:
            gs._graphql(out)
        self.assertTrue(held.exception.final)
        self.assertEqual("run_budget", held.exception.guardrail["code"])


if __name__ == "__main__":
    unittest.main()
