"""Proof by delay end to end: the three checks over the real transport against loopback pages
that wait on a virtual clock (testing_fixtures/waiting_engines.py), so nothing sleeps."""
import asyncio
import itertools
import json
import random
import re
import sqlite3
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qsl, unquote, urlsplit

from harness import global_throttle, origin_quiet, run_context_destination, timing_proof, transport_burst, wire_raw
from harness.config_model import ConfigError, parse_config
from harness.config_schema import resolve_operating_profile
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, TypedRequest
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.testing_fixtures.waiting_engines import install, script_wait, shell_wait, sql_wait, waited
from harness.validators import timing_case
from harness.validators.base import ValidationResult
from harness.validators.factory import ValidatorFactory

setUpModule, tearDownModule = module_temp_store()

SQL, NOSQL, COMMAND = ("inband_injection", "sqli"), ("nosql", "nosql"), ("command_injection", "command_injection")
CHECKS = (SQL, NOSQL, COMMAND)
SAME = (200, {}, "<p>saved</p>")


def quiet_engine(wait):
    """A page that shows nothing of what its engine does, errors included."""
    def handler(method, raw, headers, body):
        value = dict(parse_qsl(urlsplit(raw).query, keep_blank_values=True)).get("q")
        if value is None:
            value = (json.loads(body)["q"] if body else unquote(urlsplit(raw).path.rsplit("/", 1)[-1]))
        try:
            waited(0.05 + wait(str(value)))
        except (ValueError, sqlite3.Error):
            waited(0.05)
        return SAME
    return handler


ENGINES = {
    "mysql number": (SQL, "/p?q=5", lambda v: sql_wait(f"select * from items where id = {v}")),
    "mysql text": (SQL, "/p?q=lamp", lambda v: sql_wait(f"select * from items where name = '{v}'")),
    "mysql like": (SQL, "/p?q=am", lambda v: sql_wait(f"select * from items where name like '%{v}%'")),
    "postgres number": (SQL, "/p?q=5", lambda v: sql_wait(f"select * from items where id = {v}", "postgres")),
    "postgres text": (SQL, "/p?q=lamp", lambda v: sql_wait(f"select * from items where name = '{v}'", "postgres")),
    "oracle number": (SQL, "/p?q=5", lambda v: sql_wait(f"select * from items where id = {v}", "oracle")),
    "oracle text": (SQL, "/p?q=lamp", lambda v: sql_wait(f"select * from items where name = '{v}'", "oracle")),
    "postgres like": (SQL, "/p?q=am", lambda v: sql_wait(f"select * from items where name like '%{v}%'", "postgres")),
    "sql path": (SQL, "/item/5", lambda v: sql_wait(f"select * from items where id = {v}")),
    "script number": (NOSQL, "/p?q=5", lambda v: script_wait(f"this.id == {v}")),
    "script single": (NOSQL, "/p?q=lamp", lambda v: script_wait(f"this.name == '{v}'")),
    "script double": (NOSQL, "/p?q=lamp", lambda v: script_wait(f'this.name == "{v}"')),
    "script path": (NOSQL, "/item/5", lambda v: script_wait(f"this.id == {v}")),
    "shell bare": (COMMAND, "/p?q=lamp", lambda v: shell_wait(f"stock {v} home")),
    "shell quoted": (COMMAND, "/p?q=lamp", lambda v: shell_wait(f"stock '{v}' home")),
}


class Served(unittest.TestCase):
    """One server for the class; `app(handler)` gives it a new page."""

    @classmethod
    def setUpClass(cls):
        cls.page = [None]
        cls.server = LoopbackApp(lambda *request: cls.page[0](*request)).__enter__()
        cls.addClassCleanup(cls.server.__exit__)

    def setUp(self):
        global_throttle.configure(0)

    def app(self, handler):
        self.page[0] = handler
        self.server.sent.clear()
        return self.server


class Base(Served):
    def setUp(self):
        super().setUp()
        self.clock = install(self)

    @staticmethod
    def context(*, ceiling=20, mutating=False, max_requests=None):
        return RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=max_requests, gate_config={
            "active_enabled": True, "allow_mutating_replay": mutating,
            "mutating_ceiling_by_check": {name: ceiling for name, _ in CHECKS}})

    def check(self, app, path, check, *, ctx=None, method="GET", body="", **timing):
        leg, label = check
        config = {"validators": {"active_enabled": True, "oob_callbacks_enabled": False,
                                 "timing_proof": {"enabled": True, **timing}}}
        finding = Finding(vulnerability_class=label, confidence=0.4, severity="high", summary="s", evidence="e",
                          suggested_test="t", basis="derived", finding_id="f-1")
        exchange = HttpExchange(url=app.base + path, method=method, request_body=body,
                                request_headers={"Content-Type": "application/json"} if body else {},
                                response_status=200, response_body=SAME[2])
        self.ctx = ctx or self.context()
        validator = ValidatorFactory(config, allowed_hosts=["127.0.0.1"]).build(leg, run_context=self.ctx)
        return asyncio.run(validator.validate(finding, exchange))

    def assert_quiet(self, result):
        self.assertFalse(result.confirmed, result.evidence)


def asked_to_wait(app):
    """The requests of `app` that carry a statement."""
    return [unquote(p + b).replace("+", " ") for _, p, b in app.sent if "sleep" in unquote(p + b).lower()
            or "RECEIVE_MESSAGE" in p]


class FoundTests(Base):
    def test_each_engine_is_found_by_its_own_check_only(self):
        for name, (owner, path, wait) in ENGINES.items():
            app = self.app(quiet_engine(wait))
            for check in CHECKS:
                with self.subTest(engine=name, check=check[0]):
                    result = self.check(app, path, check)
                    self.assertEqual(result.confirmed, check == owner, result.summary)

    def test_what_a_confirmation_says(self):
        app = self.app(quiet_engine(ENGINES["mysql text"][2]))
        result = self.check(app, "/p?q=lamp", SQL)
        self.assertEqual((result.finding_class, result.mechanism_classes), ("sqli", ("sqli",)))
        self.assertIn("proven by delay", result.summary)
        self.assertIn("MySQL, quoted text", result.evidence)
        proof = json.loads(result.raw_output)
        self.assertLessEqual(len(proof["requests"]), 24)
        ids = {result.baseline_artifact_id, result.attack_artifact_id, *result.control_artifact_ids}
        self.assertNotIn("", ids)
        self.assertEqual(len(ids), 2 + timing_proof.ROUNDS)

    def test_the_twin_differs_in_the_delay_and_the_random_word_only(self):
        app = self.app(quiet_engine(ENGINES["shell bare"][2]))
        self.assertTrue(self.check(app, "/p?q=lamp", COMMAND).confirmed)
        sent = [text for text in asked_to_wait(app) if "$(" in text]
        self.assertEqual(len(sent), 1 + 3 * timing_proof.ROUNDS)
        self.assertEqual(len({len(text) for text in sent}), 1)
        self.assertEqual(len(set(sent)), len(sent), "a cache could answer a repeated address")


class StatementTests(unittest.TestCase):
    def test_every_statement_keeps_its_length_and_only_waits(self):
        for kind in (timing_case.SQL, timing_case.NOSQL, timing_case.COMMAND):
            for statement in timing_case.statements(kind, "5"):
                with self.subTest(statement.label):
                    for longest in range(2, 11):
                        texts = [statement.text("5", d, longest) for d in range(longest + 1)]
                        self.assertEqual(len({len(t) for t in texts}), 1)
                    self.assertNotRegex(texts[0], r"\{[a-z]\}")
                    if kind == timing_case.SQL:
                        self.assertNotIn(";", texts[0])
                    self.assertNotRegex(texts[0], r"(?i)insert|update|delete|drop|union|curl|>|rm ")

    def test_a_value_is_never_read_as_a_template(self):
        text = timing_case.statements(timing_case.COMMAND, "{d}{n}")[0].text("{d}{n}", 4, 4)
        self.assertTrue(text.startswith("{d}{n}$(sleep $((5 - 1))"), text)


def _page(seconds, answer=lambda n, value: SAME):
    """A safe page: it takes `seconds(request number, value)` and reads nothing."""
    count = itertools.count()

    def handler(method, raw, headers, body):
        n, value = next(count), dict(parse_qsl(urlsplit(raw).query)).get("q", "")
        waited(seconds(n, value))
        return answer(n, value)
    return handler


def _cached():
    seen = set()

    def seconds(n, value):
        new = value not in seen
        seen.add(value)
        return 3.0 if new and value != "5" else 0.05
    return seconds


def _capped(limit):
    def seconds(n, value):
        try:
            return min(limit, 0.05 + sql_wait(f"select * from items where id = {value}"))
        except sqlite3.Error:
            return 0.05
    return seconds


def _safe_pages():
    rng = random.Random(8)
    refused = (403, {}, "<p>blocked</p>")
    return {
        "slow": _page(lambda n, v: 2.6),
        "jittery": _page(lambda n, v: rng.choice((0.05, 1.0, 2.1, 4.1))),
        "slower with every request": _page(lambda n, v: 0.05 * n),
        "slower for longer input": _page(lambda n, v: 0.05 + 0.05 * len(v)),
        "a fixed delay for any quote sign": _page(lambda n, v: 4.05 if "'" in v or "(" in v else 0.05),
        "a filter that answers slowly": _page(lambda n, v: 4.0 if "sleep" in v.lower() else 0.05,
                                              lambda n, v: refused if "sleep" in v.lower() else SAME),
        "a second request served from a cache": _page(_cached()),
        "429 after ten requests": _page(lambda n, v: 0.05, lambda n, v: (429, {}, "") if n >= 10 else SAME),
        "the statement echoed": _page(lambda n, v: 0.05, lambda n, v: (200, {}, f"<p>{v}</p>")),
        "one that caps its answer time": _page(_capped(1.0)),
    }


class SafePageTests(Base):
    def test_none_confirms(self):
        for name in _safe_pages():
            for check in CHECKS:
                with self.subTest(page=name, check=check[0]):
                    self.assert_quiet(self.check(self.app(_safe_pages()[name]), "/p?q=5", check))

    def test_undecided_is_reported_as_not_tested(self):
        for name in ("slow", "one that caps its answer time"):
            with self.subTest(name):
                result = self.check(self.app(_safe_pages()[name]), "/p?q=5", SQL)
                self.assertEqual((result.status, result.control_outcome), ("not_confirmed", "partial_coverage"))
                self.assertIn("not tested", result.summary)
                self.assertIn("not tested", result.limitation)

    def test_a_slow_page_is_sent_no_statement(self):
        app = self.app(_safe_pages()["slow"])
        self.check(app, "/p?q=5", SQL)
        self.assertEqual(asked_to_wait(app), [])

    def test_the_first_error_ends_the_input(self):
        for status in (501, 503, 429):
            with self.subTest(status):
                def answer(n, value):
                    return (status, {}, "") if "SLEEP" in value else SAME
                app = self.app(_page(lambda n, v: 0.05, answer))
                result = self.check(app, "/p?q=5", SQL)
                self.assertEqual(len(asked_to_wait(app)), 1)
                self.assertEqual(result.control_outcome, "partial_coverage")

    def test_an_engine_behind_pages_that_show_its_errors_as_500(self):
        def handler(method, raw, headers, body):
            waited(0.05)
            value = dict(parse_qsl(urlsplit(raw).query)).get("q", "")
            if "SLEEP(" in value:
                return 500, {}, ""      # function sleep(integer) does not exist
            waited(ENGINES["postgres number"][2](value) if value.isdigit() or "pg_sleep" in value else 0)
            return SAME
        result = self.check(self.app(handler), "/p?q=5", SQL)
        self.assertTrue(result.confirmed, result.summary)
        self.assertIn("PostgreSQL", result.evidence)

    def test_three_500s_end_the_input(self):
        app = self.app(_page(lambda n, v: 0.05, lambda n, v: (500, {}, "") if "SLEEP" in v.upper()
                             or "RECEIVE_MESSAGE" in v else SAME))
        result = self.check(app, "/p?q=5", SQL)
        self.assertEqual(len(asked_to_wait(app)), 3)
        self.assertEqual(result.control_outcome, "partial_coverage")

    def test_a_server_under_strain_is_left_alone(self):
        def handler(method, raw, headers, body):
            waited(0.05)
            return (503, {}, "") if "sleep" in raw.lower() else SAME
        app = self.app(handler)
        self.check(app, "/p?q=5&r=6", SQL)
        self.assertEqual(len(asked_to_wait(app)), 1)


def _numbers(text, pattern=r"\d+"):
    return [int(n) for n in re.findall(pattern, text)] or [0]


# What a harmless page may take its own wait from: each reads its input as a setting.
READINGS = {
    "first number": lambda t: _numbers(t)[0],
    "last number": lambda t: _numbers(t)[-1],
    "digits only": lambda t: int("".join(re.findall(r"\d", t)) or 0),
    "sum": lambda t: sum(_numbers(t)),
    "biggest number": lambda t: max(_numbers(t)),
    "smallest number": lambda t: min(_numbers(t)),
    "last signed number": lambda t: abs(_numbers(t, r"-?\d+")[-1]),
    "signed sum": lambda t: sum(_numbers(t, r"-?\d+")),
}


class OwnWaitSettingTests(unittest.TestCase):
    """A page that waits for a number found in its input has no flaw."""

    def examined(self, kind, value, reading, unit, longest):
        texts = timing_case.statements(kind, value)
        short, long = timing_proof.delays(longest)
        steps = timing_proof.examine(len(texts), short, long, 24)
        ask = next(steps)
        try:
            while True:
                text = value if ask.statement is None else texts[ask.statement].text(value, int(ask.delay), long)
                ask = steps.send(timing_proof.Sample(ask.delay, 0.05 + reading(text) * unit))
        except StopIteration as end:
            return end.value

    def test_no_reading_is_proven(self):
        for (name, reading), kind, value, unit, longest in itertools.product(
                READINGS.items(), (timing_case.SQL, timing_case.NOSQL, timing_case.COMMAND),
                ("5", "abc", "", "5s", "0", "1"), (1.0, 0.001), (2, 4, 7, 10)):
            with self.subTest(reading=name, kind=kind, value=value, unit=unit, longest=longest):
                for _ in range(5):
                    self.assertNotEqual(self.examined(kind, value, reading, unit, longest).verdict,
                                        timing_proof.PROVEN)


class LimitTests(Base):
    def test_off_sends_what_it_sent_before(self):
        for check in CHECKS:
            with self.subTest(check[0]):
                app = self.app(quiet_engine(lambda v: 0))
                result = self.check(app, "/p?q=5", check, enabled=False)
                self.assertEqual(asked_to_wait(app), [])
                self.assertNotIn("Proof by delay", result.summary)
                off = len(app.sent)
                app.sent.clear()
                self.check(app, "/p?q=5", check)
                self.assertGreater(len(app.sent), off)
        self.assertFalse(ValidatorFactory(None).build("nosql").timing.enabled, "the shipped default")

    def test_the_settings_have_limits(self):
        for key, value in (("max_delay_seconds", 11), ("max_delay_seconds", 1), ("max_requests_per_input", 18),
                           ("max_inputs", 0)):
            with self.subTest(key=key, value=value), self.assertRaises(ConfigError):
                config = {"validators": {"timing_proof": {key: value}}}
                parse_config(config)
                ValidatorFactory(config)

    def test_the_passive_profile_switches_it_off(self):
        config = {"validators": {"timing_proof": {"enabled": True}}}
        self.assertIs(resolve_operating_profile(config, "passive-only")["validators"]["timing_proof"]["enabled"], False)

    def test_a_delay_is_never_above_ten_seconds(self):
        app = self.app(quiet_engine(ENGINES["shell bare"][2]))
        point = timing_case.Point("q", "lamp", lambda text: (app.base + "/p?q=" + text, ""))
        settings = timing_case.TimingSettings(True, 60, 24, 5)
        seen = []
        proof = timing_case.TimingProof(timing_case.COMMAND, "command_injection", "command_injection", settings,
                                        self.context(), SimpleNamespace(finding_id="f"),
                                        HttpExchange(url=app.base + "/p?q=lamp", method="GET"))

        async def send(method, point, texts, ask, case):
            seen.append(ask.delay or 0)
            return timing_proof.Sample(ask.delay, 0.1 + (ask.delay or 0))
        proof._send = send
        asyncio.run(proof._case("GET", point))
        self.assertEqual(max(seen), 10)

    def test_a_run_tests_a_limited_number_of_inputs_and_none_twice(self):
        app = self.app(quiet_engine(lambda v: 0))
        result = self.check(app, "/p?a=5&b=6&c=7", SQL, max_inputs=2)
        self.assertEqual({text.split("=")[0] for text in asked_to_wait(app)}, {"/p?a"})
        self.assertIn("max_inputs", result.summary)
        self.assertEqual(len(self.ctx.timing_inputs), 2)
        app.sent.clear()
        self.check(app, "/p?a=5&b=6", SQL, ctx=self.ctx, max_inputs=2)
        self.assertEqual(asked_to_wait(app), [])

    def test_the_budget_spent_in_the_middle(self):
        app = self.app(quiet_engine(ENGINES["shell bare"][2]))
        self.assertTrue(self.check(app, "/p?q=lamp", COMMAND).confirmed)
        needed = len(app.sent)
        for less in (3, 8, 14):
            with self.subTest(less=less):
                app.sent.clear()
                result = self.check(app, "/p?q=lamp", COMMAND, ctx=self.context(max_requests=needed - less))
                self.assert_quiet(result)
                self.assertEqual(len(app.sent), needed - less)
                self.assertIn("not tested", result.summary)

    def test_writes(self):
        wait = ENGINES["shell bare"][2]
        for method, mutating, ceiling, words in (
                ("POST", False, 20, "allow_mutating_replay"), ("POST", True, 10, "write ceiling"),
                ("PUT", True, 20, "store the statement"), ("DELETE", True, 20, "store the statement")):
            with self.subTest(method=method, mutating=mutating, ceiling=ceiling):
                app = self.app(quiet_engine(wait))
                proof = self._proof(app, method, self.context(mutating=mutating, ceiling=ceiling))
                cases, why = asyncio.run(proof._cases([self._point(app)]))
                self.assertEqual((cases, app.sent), ([], []))
                self.assertIn(words, why)
        app = self.app(quiet_engine(wait))
        ctx = self.context(mutating=True)
        cases, why = asyncio.run(self._proof(app, "POST", ctx)._cases([self._point(app)]))
        self.assertEqual([c.verdict for c in cases], [timing_proof.PROVEN], why)
        self.assertLessEqual(len(app.sent), 20)

    @staticmethod
    def _point(app):
        return timing_case.Point("body parameter 'q'", "lamp", lambda t: (app.base + "/p", json.dumps({"q": t})))

    @staticmethod
    def _proof(app, method, ctx):
        exchange = HttpExchange(url=app.base + "/p", method=method, request_body='{"q": "lamp"}',
                                request_headers={"Content-Type": "application/json"})
        return timing_case.TimingProof(timing_case.COMMAND, "command_injection", "command_injection",
                                       timing_case.TimingSettings(True), ctx,
                                       SimpleNamespace(finding_id="f-1"), exchange)

    def test_a_sign_in_is_never_asked_to_wait(self):
        app = self.app(lambda *a: SAME)
        validator = ValidatorFactory({"validators": {"timing_proof": {"enabled": True}}}).build(
            "nosql", run_context=self.context(mutating=True))
        for path, asked in (("/login", False), ("/search", True)):
            app.sent.clear()
            exchange = HttpExchange(url=app.base + path, method="POST",
                                    request_body='{"username": "ann", "password": "x"}',
                                    request_headers={"Content-Type": "application/json"})
            result = ValidationResult("nosql", "not_confirmed", "nosql", summary="s")
            asyncio.run(validator._by_delay(SimpleNamespace(finding_id=path), exchange, [("body", "username")], [],
                                            result))
            self.assertEqual(bool(asked_to_wait(app)), asked, path)

    def test_a_path_gets_no_percent_sign(self):
        app = self.app(quiet_engine(lambda v: 0))
        result = self.check(app, "/item/ab12", SQL)
        self.assertTrue(asked_to_wait(app))
        self.assertIn("path segment 'ab12': not shown", result.summary)

    def test_the_origin_is_held_for_the_whole_case(self):
        held = []

        def wait(value):
            held.append(self.server.base in origin_quiet._holders)
            return shell_wait(f"stock {value} home")
        app = self.app(quiet_engine(wait))
        self.assertTrue(self.check(app, "/p?q=lamp", COMMAND).confirmed)
        self.assertEqual((held[-18:], origin_quiet._holders), ([True] * 18, {}))


def elsewhere(coroutine):
    """Run it in a thread and event loop of its own, as another job of the harness would be."""
    done = {}

    def work():
        done["result"] = asyncio.run(coroutine)
    thread = threading.Thread(target=work)
    thread.start()
    return thread, done


class SendTests(Served):
    """The transport's part: real sockets, real time, and only lower bounds."""

    @staticmethod
    def context():
        return RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True})

    @staticmethod
    async def get(ctx, url, wait=0.0):
        return await ctx.target_transport().execute(TypedRequest("GET", url, wait_seconds=wait), capability="nosql")

    def test_the_time_is_the_targets_and_not_the_queues(self):
        def handler(*_):
            time.sleep(0.15)
            return SAME
        app, ctx = self.app(handler), self.context()

        async def go():
            global_throttle.configure(2, burst=1)
            try:
                started = time.perf_counter()
                outcomes = [await self.get(ctx, app.base + "/") for _ in range(3)]
                return outcomes, (time.perf_counter() - started) * 1000
            finally:
                global_throttle.configure(0)
        outcomes, whole = asyncio.run(go())
        times = [o.elapsed_ms for o in outcomes]
        self.assertGreaterEqual(min(times), 140)
        # Two waits of half a second each lie between the requests, outside every time.
        self.assertLess(sum(times), whole - 700)

    def test_opening_the_connection_is_outside_the_time(self):
        app, ctx = self.app(lambda *_: SAME), self.context()
        connect = run_context_destination._CancelSafeBackend.connect_tcp

        async def slow_connect(*args, **kwargs):
            await asyncio.sleep(0.4)
            return await connect(*args, **kwargs)

        async def go():
            started = time.perf_counter()
            outcome = await self.get(ctx, app.base + "/")
            return outcome.elapsed_ms, (time.perf_counter() - started) * 1000
        with mock.patch.object(run_context_destination._CancelSafeBackend, "connect_tcp", slow_connect):
            elapsed, whole = asyncio.run(go())
        self.assertLess(elapsed, whole - 380)

    def test_the_answer_may_take_the_delay_longer(self):
        def handler(*_):
            time.sleep(0.6)
            return SAME
        app, ctx = self.app(handler), self.context()
        ctx.timeout = 0.2
        self.assertTrue(asyncio.run(self.get(ctx, app.base + "/", 20.0)).ok)

    def test_a_cancel_ends_a_waiting_request(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def handler(*_):
            release.wait(20)
            return SAME
        app, ctx = self.app(handler), self.context()
        app.server.handle_error = lambda *_: None      # it writes to a connection that is gone

        async def go():
            task = asyncio.ensure_future(self.get(ctx, app.base + "/", 10.0))
            while not app.sent:
                await asyncio.sleep(0.01)
            ctx.cancel.cancel("test")
            return await task
        outcome = asyncio.run(go())
        self.assertFalse(release.is_set())
        self.assertEqual((outcome.ok, outcome.executed), (False, True))

    def test_no_answer_is_resent(self):
        app = self.app(lambda *_: (429, {"Retry-After": "0"}, ""))
        ctx = self.context()
        ctx.config = {"transport": {"backoff": {"enabled": True, "max_retries": 2}}}
        asyncio.run(self.get(ctx, app.base + "/"))
        self.assertEqual(len(app.sent), 1)

    def test_one_request_in_flight_while_a_case_runs(self):
        app, ctx = self.app(lambda *_: SAME), self.context()
        origin = app.base

        async def go():
            async with origin_quiet.quiet(origin, wait_seconds=5) as held:
                self.assertTrue(held)
                jobs = [elsewhere(self.get(self.context(), origin + "/other")), elsewhere(self.burst(origin + "/race"))]
                for _ in range(3):
                    self.assertTrue((await self.get(ctx, origin + "/mine")).ok)
                    await asyncio.sleep(0.05)
                during = [p for _, p, _ in app.sent]
            for thread, _ in jobs:
                await asyncio.to_thread(thread.join, 30)
            return during, *(done["result"] for _, done in jobs)
        during, other, burst = asyncio.run(go())
        self.assertEqual(during, ["/mine"] * 3)
        self.assertTrue(other.ok and all(o.ok for o in burst))

    async def burst(self, url):
        return await self.context().target_transport().execute_burst(
            [TypedRequest("GET", url) for _ in range(3)], capability="race_condition_validator")

    def test_every_burst_counts_as_one_for_its_whole_length(self):
        """No case can begin between the copies of a race check, however they are sent."""
        origin, ctx, seen = "http://127.0.0.1:9", self.context(), []
        url = origin + "/race"

        async def note(*_args, **_kwargs):
            seen.append(origin_quiet._in_flight[origin])
        prepared = [SimpleNamespace(prepared=(TypedRequest("POST", url), None))]
        race = SimpleNamespace(exchange=SimpleNamespace(url=url), n=2, method="POST", headers={}, content="",
                               unanswered=[], refusals=[], case_ref="")
        factory = ValidatorFactory(None)

        async def go():
            with mock.patch.object(transport_burst, "execute_burst", note):
                await ctx.target_transport().execute_burst([TypedRequest("GET", url)], capability="x")
            for name in ("_send_raw_h1", "_send_h2_single_packet"):
                with mock.patch.object(wire_raw, name, note):
                    await (wire_raw.send_raw_h1(ctx, "GET", url) if "raw" in name else
                           wire_raw.send_h2_single_packet(ctx, [wire_raw.WireRequest("GET", url)]))
            leg = factory.build("race_condition", run_context=ctx)
            with mock.patch.object(leg, "_fire_together", note):
                await leg._release(prepared, None)
            leg = factory.build("toctou", run_context=ctx)

            async def no_h2(*_):
                return None
            with mock.patch.object(leg, "_fire_h2", no_h2), mock.patch.object(leg, "_race_fire_one", note):
                await leg._race_burst(race)
            leg = factory.build("business_flow", run_context=ctx)
            with mock.patch.object(leg, "_send", note):
                await leg._race_sends(None, "POST", url, None, 2)
        asyncio.run(go())
        self.assertEqual(seen, [1] * 8)

    def test_an_origin_in_use_is_not_taken(self):
        async def go():
            ctx = self.context()
            async with origin_quiet.together(ctx, "http://127.0.0.1:9/x"):
                async with origin_quiet.quiet("http://127.0.0.1:9", wait_seconds=0.05) as held:
                    first = held
            async with origin_quiet.quiet("http://127.0.0.1:9", wait_seconds=0.05) as held:
                return first, held
        self.assertEqual(asyncio.run(go()), (False, True))
        self.assertEqual((dict(origin_quiet._in_flight), origin_quiet._holders), ({}, {}))

    def test_a_send_that_waits_for_a_case_ends_with_the_run(self):
        app, ctx = self.app(lambda *_: SAME), self.context()

        async def go():
            async with origin_quiet.quiet(app.base, wait_seconds=5):
                thread, done = elsewhere(self.get(ctx, app.base + "/"))
                await asyncio.sleep(0.1)
                ctx.cancel.cancel("test")
                await asyncio.to_thread(thread.join, 30)
                return done["result"]
        outcome = asyncio.run(go())
        self.assertEqual((outcome.outcome, outcome.executed, app.sent), ("cancelled", False, []))


class CancelledCaseTests(Base):
    def test_a_cancel_during_a_delay_ends_the_case(self):
        ctx = self.context()

        def wait(value):
            seconds = shell_wait(f"stock {value} home")
            if seconds:
                ctx.cancel.cancel("test")
            return seconds
        app = self.app(quiet_engine(wait))
        result = self.check(app, "/p?q=lamp", COMMAND, ctx=ctx)
        self.assert_quiet(result)
        self.assertIn("cancelled", result.summary)
        self.assertEqual(len(asked_to_wait(app)), 1)


if __name__ == "__main__":
    unittest.main()
