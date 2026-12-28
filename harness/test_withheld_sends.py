"""No request carries a placeholder of a sanitised capture (withheld_values.py).

Each flow that builds requests from sanitised captures, through its real caller against a
loopback server that records what arrives: the issue retest, an experiment whose create
request was recorded by self_ownership, one whose create request came from the access
matrix's draft, and a capture restored from a run journal. Each once with a session that has
the withheld field's live value (it is sent, never the placeholder) and once without (the
request is not sent and the result names the field). Then the channels beside the shared
transport, and the rule itself."""
import asyncio
import contextlib
import io
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from harness import (access_matrix, admitted_socket, identity_headers, issue_retest, issues, run_context,
                     run_journal, security, store, test_experiment_cycle as cycle, test_experiment_inferred as inferred,
                     wire_raw, withheld_values)
from harness.models import Finding, HttpExchange
from harness.role_crawl import RoleSession
from harness.run_context_requests import TypedRequest
from harness.test_browser_context_close import _chromium_available
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.validators.base import ValidationResult
from harness.validators.sqlmap import SqlmapValidator

setUpModule, tearDownModule = module_temp_store()

SECRET = security.SECRET_VALUE_PLACEHOLDER
LIVE = {"Authorization": "Bearer live-alice", "Cookie": "csrf_token=live-token; theme=dark"}


BaseModelInit = HttpExchange.__init__


class Target:
    """Records every request; 200 only for alice's live session with her live token."""

    def __init__(self, test: unittest.TestCase):
        self.received: list[tuple[str, dict, str]] = []
        self.fixed = False
        target = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                headers = {k.lower(): v for k, v in self.headers.items()}
                target.received.append((self.path, headers, body))
                known = headers.get("authorization") == LIVE["Authorization"] and "live-token" in body + self.path
                known = known and not target.fixed or (self.path == "/me" and headers.get("authorization") == LIVE["Authorization"])
                out = b"ok" if known else b"refused"
                self.send_response(200 if known else 403)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)

    def carried(self) -> str:
        return json.dumps(self.received)


def _run(target, **sessions):
    run = run_context.RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=50,
                                        gate_config=cycle._GATE)
    for name, headers in sessions.items():
        run.sessions.register(name, name, headers, allowed_origins=[target.base])
    return run


class ReplayValidator:
    """Replays the recorded request as its session: 200 confirms, a refusal is a held control."""
    name, version, active = "replay", "", True

    def bind(self, ctx):
        self.ctx = ctx
        return self

    async def validate(self, finding, exchange):
        ref, headers = self.ctx.sessions.bind_headers(exchange.request_headers)
        out = await self.ctx.target_transport().execute(
            TypedRequest(exchange.method, exchange.url, headers=headers, body=exchange.request_body or None),
            capability="replay", session_ref=ref)
        if not out.ok:
            return ValidationResult(self.name, "error", "idor", summary=f"{out.outcome} {out.error}")
        good = out.status == 200
        return ValidationResult(self.name, "confirmed" if good else "not_confirmed", "idor",
                                summary=f"{out.outcome} {out.error}",
                                control_outcome="" if good else "control_held")


class RetestTests(unittest.TestCase):
    def setUp(self):
        temp_store(self, loop_guard="")
        self.target = Target(self)
        self.addCleanup(identity_headers.clear)

    def test_a_token_in_the_body_alone_is_enough(self):
        """No credential header, so no session rule stops it: only the withheld field does."""
        with patch.object(HttpExchange, "__init__", lambda ex, **kw: BaseModelInit(ex, **{**kw, "request_headers": {}})):
            record = self._retest(principal="")
        self.assertEqual((record.outcome, self.target.received), (issue_retest.COULD_NOT_TEST, []))
        self.assertIn("body field csrf_token", record.reason)

    def _retest(self, *, body='{"note": "x", "csrf_token": "old-token"}', principal="alice", transport=None, **kwargs):
        captured = HttpExchange(url=f"{self.target.base}/note?session=old", method="POST", request_body=body,
                                request_headers={"Authorization": "Bearer old-alice", "Content-Type": "application/json"},
                                response_status=200, response_body="ok", capture_id="cap-1")
        recorded = store.record_observation(captured)
        member = {"url": captured.url, "method": "POST", "vulnerability_class": "idor", "severity": "high",
                  "confidence": 0.9, "summary": "s", "evidence": "e", "suggested_test": "", "basis": "derived",
                  "confirmed": True, "validator": "replay", "finding_id": "f-1", "case_id": "", "run_id": "r",
                  "principal_id": principal, "exchange_id": recorded["exchange_id"]}
        registry = SimpleNamespace(validators={"replay": ReplayValidator()}, active_enabled=True,
                                   bind_run_context=lambda validators, ctx: [v.bind(ctx) for v in validators])
        issue = issues.group_findings_into_issues([member])[0]
        return asyncio.run(issue_retest.retest_issue(
            issue, registry=registry, allowed_hosts=["127.0.0.1"],
            config={"validators": {"active_enabled": True, "allow_mutating_replay": True},
                    "transport": transport or {}}, **kwargs))

    LIVE = {**LIVE, "Cookie": LIVE["Cookie"] + "; session=live-session"}

    def test_without_a_live_session_nothing_is_sent_and_the_fields_are_named(self):
        record = self._retest()
        self.assertEqual(self.target.received, [])
        self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)
        for named in ("not tested", "header Authorization", "URL parameter session", "body field csrf_token", "'alice'"):
            self.assertIn(named, record.reason)

    def test_the_principals_registered_session_gives_every_field_its_live_value(self):
        identity_headers.set_identity(issues._host_of(self.target.base), "alice", self.LIVE)
        record = self._retest()
        self.assertEqual((record.outcome, record.reason), (issue_retest.STILL_PRESENT, "the validator confirmed it again"))
        checked, (path, headers, body) = self.target.received   # the session check, then the validator's request
        self.assertEqual((checked[0], checked[1]["authorization"], checked[2]), (path, "Bearer live-alice", ""))
        self.assertEqual((path, headers["authorization"], json.loads(body)),
                         ("/note?session=live-session", "Bearer live-alice", {"note": "x", "csrf_token": "live-token"}))
        # Really fixed: the same request, refused to a session whose own page still answers.
        self.target.fixed = True
        record = self._retest(transport={"session_probe": {"path": "/me"}})
        self.assertEqual((record.outcome, record.reason),
                         (issue_retest.FIXED, "the validator reached the case and its control held"))
        self.assertNotIn("REDACTED", self.target.carried())

    def test_another_principals_session_does_not_stand_in(self):
        identity_headers.set_identity(issues._host_of(self.target.base), "bob", self.LIVE)
        self.assertEqual(self._retest().outcome, issue_retest.COULD_NOT_TEST)
        self.assertEqual(self.target.received, [])
        # Session headers given to this retest are the operator's statement of whose they are.
        self.assertEqual(self._retest(principal="", session_headers=self.LIVE).outcome, issue_retest.STILL_PRESENT)

    def test_one_field_without_a_live_value_is_enough_to_not_send(self):
        record = self._retest(session_headers=self.LIVE, body='{"note": "x", "password": "old"}')
        self.assertEqual((record.outcome, self.target.received), (issue_retest.COULD_NOT_TEST, []))
        self.assertIn("body field password", record.reason)
        self.assertNotIn("Authorization", record.reason)

    def test_a_check_that_builds_a_placeholder_itself_never_reads_fixed(self):
        real = ReplayValidator.validate

        async def also_sends_one(validator, finding, exchange):
            await validator.ctx.target_transport().execute(
                TypedRequest("GET", f"{self.target.base}/?token={SECRET}"), capability="replay")
            return await real(validator, finding, exchange)
        self.target.fixed = True
        with patch.object(ReplayValidator, "validate", also_sends_one):
            record = self._retest(session_headers=self.LIVE)
        self.assertEqual(record.outcome, issue_retest.COULD_NOT_TEST)
        self.assertIn("URL parameter token", record.reason)
        self.assertNotIn("REDACTED", self.target.carried())

    def test_the_session_file_and_the_command_line(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "session.txt"
            path.write_text("Authorization: Bearer a:b\n\nCookie: x=1\n", encoding="utf-8")
            self.assertEqual(issue_retest.read_session_headers(str(path)), {"Authorization": "Bearer a:b", "Cookie": "x=1"})
            seen = {}

            async def retest(target, issue, **kwargs):
                seen.update(kwargs)
                return {"outcome": issue_retest.FIXED}
            with patch.object(issue_retest, "run_retest", retest), contextlib.redirect_stdout(io.StringIO()):
                issue_retest.main(["--target", "http://t.invalid/", "--issue", "i", "--session-headers", str(path)])
            self.assertEqual(seen["session_headers"]["Cookie"], "x=1")
            path.write_text("no colon here\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                issue_retest.read_session_headers(str(path))


class ExperimentTests(cycle._CycleCase):
    """The create request an experiment replays, recorded from a run or drafted from the matrix."""

    def _tokens(self, on: bool):
        """Give every registered session a csrf_token cookie of its own."""
        real = run_context.SessionManager.register

        def register(manager, session_id, principal_id, headers=None, **kwargs):
            if on and headers:
                headers = {**headers, "Cookie": f"csrf_token=live-{principal_id}"}
            return real(manager, session_id, principal_id, headers, **kwargs)
        return patch.object(run_context.SessionManager, "register", register)

    def test_a_create_recorded_by_self_ownership(self):
        dumps = json.dumps
        for live in (False, True):
            with self.subTest(live=live), self._tokens(live), patch.object(inferred, "json", SimpleNamespace(
                    dumps=lambda body: dumps({**body, "csrf_token": "seeded"}))):
                out = inferred.InferredExpectationTests._run(self, allow_cross=True)
            after = [json.loads(b[3]) for b in out.app.bodies[out.seeded:] if b[0] == "POST"]
            self.assertNotIn(SECRET, repr(out.app.bodies))
            if live:
                self.assertEqual(after, [{"title": "my own note", "csrf_token": f"live-{who}"} for who in ("alice", "bob")])
                self.assertEqual(out.result["completed"][0]["outcome"], "confirmed")
            else:
                self.assertEqual(after, [])
                self.assertIn("body field csrf_token", repr(out.result))
                self.assertNotIn("negative", repr(out.result["completed"]))

    def test_a_create_drafted_from_the_access_matrix(self):
        # What the draft proposes for the type, as an operator's answer hands it on.
        ep = SimpleNamespace(method="POST", path="/api/notes", capture_variants=[], key="POST /api/notes",
                             template={"body": json.dumps({"title": "t", "csrf_token": "seen"})})
        drafted: dict = {"mechanics": {}}
        access_matrix._draft_mechanics(drafted, ep, "create")
        body = drafted["mechanics"]["create"]["body"]
        self.assertEqual(body, {"title": "t", "csrf_token": SECRET})   # precondition: the draft is sanitised
        expectation = cycle._note_expectation(object="note")
        expectation["create"] = {**expectation["create"], "body": body}
        for live in (False, True):
            with self.subTest(live=live), self._tokens(live):
                bundle = self._cycle(self._app(allow_cross=False), expectations=[expectation])
            sent = [json.loads(b[3]) for b in bundle.app.bodies if b[0] == "POST"]
            if live:
                self.assertEqual([b["csrf_token"] for b in sent], ["live-alice", "live-bob"])
                self._assert_cycle(bundle)
            else:
                self.assertEqual(sent, [])
                self.assertEqual(bundle.result["completed"], [])
                self.assertIn("body field csrf_token", repr(bundle.result))


class JournalTests(unittest.IsolatedAsyncioTestCase):
    async def _resumed(self, extra: dict, role_now: dict):
        """A capture of alice's, journaled, restored for a resumed run whose alice has
        `role_now`, and sent as that run sends a capture."""
        target = Target(self)
        first = RoleSession("user", {"Authorization": "Bearer first-login"}, name="alice")
        captured = HttpExchange(url=f"{target.base}/?a=live-token", method="GET", response_status=200,
                                request_headers={**first.headers, **extra})
        packed = json.loads(json.dumps(run_journal.pack_exchange(captured, [first])))
        now = RoleSession("user", role_now, name="alice")
        restored = run_journal.unpack_exchange(packed, [now])
        async with _run(target, alice=role_now) as run:
            ref, headers = run.sessions.bind_headers(restored["request_headers"])
            out = await run.target_transport().execute(TypedRequest("GET", restored["url"], headers=headers),
                                                       capability="replay", session_ref=ref or "alice")
            self.ref = ref
            return target, out, run.withheld_refusals

    async def test_a_withheld_header_takes_the_roles_value_after_the_resume(self):
        target, out, refusals = await self._resumed(
            {"X-Api-Key": "old-key-1234"}, {"Authorization": "Bearer live-alice", "X-Api-Key": "live-key-1234"})
        self.assertEqual((out.status, refusals), (200, []))
        self.assertEqual(target.received[0][1]["x-api-key"], "live-key-1234")
        self.assertEqual(self.ref, "alice")   # the restored capture is recognised as alice's own request

    async def test_without_one_the_capture_is_not_sent(self):
        target, out, refusals = await self._resumed({"X-Api-Key": "old-key-1234"}, {"Authorization": "Bearer live-alice"})
        self.assertEqual((out.outcome, target.received), ("blocked", []))
        self.assertIn("header X-Api-Key", out.error)
        self.assertEqual(len(refusals), 1)

    async def test_control_a_capture_with_nothing_withheld_is_sent_as_it_was(self):
        target, out, refusals = await self._resumed({"X-Tenant": "acme"}, {"Authorization": "Bearer live-alice"})
        self.assertEqual((out.status, target.received[0][1]["x-tenant"], refusals), (200, "acme", []))


class ChannelTests(unittest.IsolatedAsyncioTestCase):
    async def test_raw_socket_and_burst_sends_refuse_a_placeholder(self):
        target = Target(self)
        marked = f"{target.base}/?token={SECRET}"
        async with _run(target) as run:
            raw = await wire_raw.send_raw_h1(run, "GET", marked, capability="replay")
            self.assertIn("URL parameter token", raw.outcomes[0].error)
            with self.assertRaisesRegex(admitted_socket.SocketRefused, "URL parameter token"):
                admitted_socket.open_socket(run, marked, capability="replay", timeout=2)
            burst = await run.target_transport().execute_burst([TypedRequest("GET", marked)] * 2, capability="replay")
            self.assertEqual({o.outcome for o in burst}, {"blocked"})
            self.assertEqual(target.received, [])
            # Control: the same sends without one reach the target.
            await wire_raw.send_raw_h1(run, "GET", target.base + "/?token=x", capability="replay")
            admitted_socket.open_socket(run, target.base, capability="replay", timeout=2).close()
            self.assertEqual(len(target.received), 1)

    async def test_a_filled_burst_carries_the_live_value(self):
        target = Target(self)
        async with _run(target, alice=LIVE) as run:
            request = TypedRequest("POST", target.base + "/", body=f"csrf_token={SECRET}&a=1",
                                   headers={"Content-Type": "application/x-www-form-urlencoded"})
            burst = await run.target_transport().execute_burst([request] * 2, capability="replay", session_ref="alice")
        self.assertEqual([o.status for o in burst], [200, 200])
        self.assertEqual({body for _, _, body in target.received}, {"csrf_token=live-token&a=1"})

    async def test_sqlmap_is_not_launched_on_a_placeholder(self):
        finding = Finding(vulnerability_class="sqli", confidence=0.5, summary="s", evidence="e", suggested_test="", basis="derived")
        validator = SqlmapValidator(allowed_hosts=["shop.invalid"])
        with patch.object(SqlmapValidator, "_request_step_gate", side_effect=AssertionError("reached the scan")) as gate:
            result = await validator._validate_request(finding, HttpExchange(
                url="http://shop.invalid/?q=1", method="GET", request_headers={"Cookie": security.REDACTED_PLACEHOLDER}), None, {})
            self.assertEqual(result.status, "skipped")
            self.assertIn("header Cookie", result.limitation)
            with self.assertRaisesRegex(AssertionError, "reached the scan"):   # control
                await validator._validate_request(finding, HttpExchange(url="http://shop.invalid/?q=1", method="GET"), None, {})
            gate.assert_called_once()

    @unittest.skipUnless(_chromium_available(), "headless Chromium is not installed")
    async def test_a_browser_visit_as_a_withheld_identity_is_not_sent(self):
        from harness.browser_driver import PlaywrightDriver
        target = Target(self)
        async with _run(target) as run:
            for headers, sent in (({"Cookie": security.REDACTED_PLACEHOLDER}, 0), ({"Cookie": "sid=live"}, 1)):
                await PlaywrightDriver().visit(target.base + "/page", wait_ms=50, headers=headers, run_context=run)
                self.assertEqual(len([p for p, _, _ in target.received if p == "/page"]), sent)


class FillTests(unittest.TestCase):
    def test_each_place_a_redactor_leaves_a_placeholder(self):
        exchange = HttpExchange(
            url="https://t.invalid/a?q=1&token=abc", method="POST", response_status=200,
            request_headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2ln", "Cookie": "sid=1", "Accept": "*/*"},
            request_body=json.dumps({"user": {"session_id": "s", "name": "n"}, "items": [{"api_key": "k"}]}))
        clean = security.sanitized_exchange(exchange)
        reason = withheld_values.withheld_reason(clean.url, clean.request_headers, clean.request_body)
        for named in ("header Authorization", "header Cookie", "URL parameter token", "body field session_id", "body field api_key"):
            self.assertIn(named, reason)
        self.assertNotIn("Accept", reason)
        live = {"Authorization": "Bearer now", "Cookie": "token=t%2F1; session-id=s2", "X-Api-Key": "k2"}
        out = withheld_values.fill(clean.url, clean.request_headers, clean.request_body, live)
        self.assertEqual((out.reason, out.url), ("", "https://t.invalid/a?q=1&token=t%252F1"))
        self.assertEqual(out.headers, {"Authorization": "Bearer now", "Cookie": live["Cookie"], "Accept": "*/*"})
        self.assertEqual(json.loads(out.body), {"user": {"session_id": "s2", "name": "n"}, "items": [{"api_key": "k2"}]})

    def test_form_bodies_url_encoded_placeholders_and_unnamed_text(self):
        live = {"Cookie": "csrf_token=a b"}
        form = security.redact_secrets_in_body("csrf_token=old&q=1' OR '1'='1")
        self.assertEqual(withheld_values.fill("http://t.invalid/", {}, form, live).body, "csrf_token=a%20b&q=1' OR '1'='1")
        encoded = withheld_values.fill("http://t.invalid/?csrf_token=%5BREDACTED-SECRET%5D", {}, None, live)
        self.assertEqual(encoded.url, "http://t.invalid/?csrf_token=a%20b")
        self.assertIn("part of the body", withheld_values.withheld_reason("http://t.invalid/", {}, f"<x>{SECRET}</x>"))

    def test_a_session_that_holds_a_placeholder_itself_has_no_live_value(self):
        out = withheld_values.fill("http://t.invalid/", {"Cookie": SECRET}, None, {"Cookie": security.REDACTED_PLACEHOLDER})
        self.assertEqual(out.missing, ["header Cookie"])

    def test_a_request_without_a_placeholder_is_returned_as_it_is(self):
        for body in (None, "", "a=[REDACTED]&b=redacted", '{"a":  1}'):   # "[REDACTED]" is a target's own mask
            headers = {"Cookie": "sid=1", "X-Note": "REDACTED"}
            out = withheld_values.fill("http://t.invalid/?x=redacted", headers, body, {"Cookie": "sid=2"})
            self.assertEqual((out.url, out.headers, out.body, out.missing, out.filled),
                             ("http://t.invalid/?x=redacted", headers, body, [], []))


    def test_a_reason_names_the_first_fields_and_counts_the_rest(self):
        body = "&".join(f"{'n' * 200}{i}={SECRET}" for i in range(12))
        reason = withheld_values.withheld_reason("http://t.invalid/", {}, body)
        self.assertIn("2 more was withheld", reason)
        self.assertLess(len(reason), 1200)
        two = withheld_values.withheld_reason("http://t.invalid/", {}, f"a={SECRET}&b={SECRET}")
        self.assertIn("value of body field a, body field b was withheld", two)

    def test_a_line_splits_at_its_first_separator(self):
        live = {"Cookie": "csrf_token=v 1"}
        for body, sent in ((f"csrf_token={SECRET}", "csrf_token=v%201"), (f"csrf_token=a:{SECRET}", "csrf_token=v%201"),
                           (f"  csrf_token :\t{SECRET}", "  csrf_token :\tv 1"),
                           (f"a=1&csrf-token = {SECRET}\nx", "a=1&csrf-token = v%201\nx")):
            self.assertEqual(withheld_values.fill("http://t.invalid/", {}, body, live).body, sent)
        for body in (f"={SECRET}", f" : {SECRET}", SECRET, f"csrf_token{SECRET}=x"):
            out = withheld_values.fill("http://t.invalid/", {}, body, live)
            self.assertEqual((out.body, out.missing), (body, ["part of the body"]))


_MB = 1_000_000


class HostileTextTests(unittest.TestCase):
    """About 1 MB of captured text per shape: answered in time, never with an exception."""
    BODIES = {
        "blanks": (" " * (_MB // 3) + "x") * 3 + SECRET,
        "blanks before a separator": "a" + " " * _MB + "=" + SECRET,
        "blanks after a separator": "a=" + " " * _MB + SECRET,
        "tabs": ("\t" * (_MB // 3) + "x") * 3 + SECRET,
        "ampersands": "&" * _MB + SECRET,
        "escaped ampersands": "&amp;" * (_MB // 5) + SECRET,
        "newlines": "\n" * _MB + SECRET,
        "carriage returns": "\r" * _MB + SECRET,
        "separators": ":=" * (_MB // 2) + SECRET,
        "many placeholders": "&".join(f"a{i}={SECRET}" for i in range(_MB // 26)),
        "many lines": "\n".join(f"a{i}: {SECRET}" for i in range(_MB // 26)),
        "many placeholders in JSON": json.dumps({f"a{i}": SECRET for i in range(_MB // 30)}),
        "nested lists": "[" * (_MB // 2) + f'"{SECRET}"' + "]" * (_MB // 2),
        "3,000 nested lists": "[" * 3000 + f'"{SECRET}"' + "]" * 3000,
        "nested objects": '{"a":' * (_MB // 6) + f'"{SECRET}"' + "}" * (_MB // 6),
        "unclosed lists": "[" * _MB + SECRET,
        "a long name": "n" * _MB + "=" + SECRET,
        "a long name in JSON": json.dumps({"n" * _MB: SECRET}),
        "percent signs": "%41" * (_MB // 3) + "=" + SECRET,
    }
    URLS = {
        "long path": "/" + "a" * _MB + f"?t={SECRET}",
        "many parameters": "/?" + "&".join(f"a{i}={SECRET}" for i in range(_MB // 26)),
        "many separators": "/?" + "&" * _MB + SECRET,
        "semicolons and equals": "/?" + ";=" * (_MB // 2) + SECRET,
        "a long name": "/?" + "n" * _MB + "=" + SECRET,
        "blanks": "/?" + " " * _MB + "=" + SECRET,
    }

    def _in_time(self, url, headers, body):
        started = time.monotonic()
        out = withheld_values.fill(url, headers, body, {"Cookie": "csrf_token=v"})
        reason = out.reason
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertTrue(out.missing)
        self.assertLess(len(reason), 1200)
        return out

    def test_bodies(self):
        for shape, body in self.BODIES.items():
            with self.subTest(shape):
                out = self._in_time("http://t.invalid/", {}, body)
                if "nested" in shape:
                    self.assertEqual((out.missing, out.body), (["part of the body"], body))

    def test_urls_and_headers(self):
        for shape, path in self.URLS.items():
            with self.subTest(shape):
                self._in_time("http://t.invalid" + path, {}, None)
        self._in_time("http://t.invalid/", {f"X-H{i}": SECRET for i in range(_MB // 30)}, None)
        self._in_time("http://t.invalid/", {"X-" + "n" * _MB: " " * _MB + SECRET}, None)

    def test_the_run_transport_refuses_a_deeply_nested_body_and_sends_a_flat_one(self):
        target = Target(self)

        async def go():
            async with _run(target, alice=LIVE) as run:
                async def send(body):
                    return await run.target_transport().execute(TypedRequest(
                        "POST", target.base + "/a", headers={"Content-Type": "application/json"}, body=body),
                        session_ref="alice", capability="replay")
                return (await send("[" * 3000 + f'"{SECRET}"' + "]" * 3000),
                        await send(json.dumps([{"csrf_token": SECRET}])))
        nested, flat = asyncio.run(go())
        self.assertEqual((nested.outcome, flat.outcome, flat.status), ("blocked", "ok", 200))
        self.assertIn("part of the body", nested.error)
        self.assertEqual([body for _, _, body in target.received], ['[{"csrf_token": "live-token"}]'])


if __name__ == "__main__":
    unittest.main()
