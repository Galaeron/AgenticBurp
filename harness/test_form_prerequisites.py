"""BN-2: a form that only accepts a value the server issued just before
(transport.form_prerequisites, off by default).

The store takes a note only with an unspent challenge: GET /api/challenge returns an id, a
question and the answer in clear, and each id is good for one post. The captured flow is that
GET, then the post. Replayed as captured every post fails, so the write leg reaches no verdict;
with the first step sent again before each post it does. Driven through the real registry
dispatch of write_integrity, and through the run's transport for the other body shapes."""
import json
import re
import unittest
from types import SimpleNamespace

from harness import form_prerequisites as fp
from harness.models import HttpExchange
from harness.run_context import TypedRequest
from harness.test_write_integrity import _Fixture, _Store
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()

_NOTE = {"author": "alice@example.test", "text": "hello", "challengeId": 1, "question": "25"}


class _ChallengeStore(_Store):
    """Notes need an unspent challenge. "hidden" keeps the answer out of the challenge."""

    def do_GET(self):
        path = self.path.split("?")[0]
        if path not in ("/api/challenge", "/form"):
            return super().do_GET()
        self.server.received.append(("GET", self.path, self.caller()))
        self.server.issued += 1
        n = self.server.issued
        self.server.live[n] = str(20 + n)
        if path == "/form":
            page = f'<form method=post><input name="csrf_token" value="tok-{n}"></form>'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            return self.wfile.write(page)
        doc = {"challengeId": n, "question": f"20+{n}", "answer": str(20 + n)}
        if "hidden" in self.server.modes:
            doc.pop("answer")
        return self.reply(200, doc)

    def do_POST(self):
        if self.path == "/form":
            text = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            self.server.received.append(("POST", self.path, self.caller()))
            self.server.bodies.append(text)
            token = re.search(r"csrf_token=tok-(\d+)", text)
            fresh = token and self.server.live.pop(int(token.group(1)), None)
            return self.reply(200 if fresh else 403, {})
        return super().do_POST()

    def rules(self, coll, data, objs, oid=None):
        if coll == "notes" and oid is None:
            answer = self.server.live.pop(data.get("challengeId"), None)
            if answer is None or data.get("question") != answer:
                return 500, {"error": "wrong challenge"}
        return super().rules(coll, data, objs, oid)


class FormFirstStepTests(_Fixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.server.RequestHandlerClass = _ChallengeStore
        self.server.issued, self.server.live = 100, {}

    def captured(self, *, answer=True):
        shown = {"challengeId": 1, "question": "3*8+1", **({"answer": "25"} if answer else {})}
        return [
            # A read that only happens to hold one of the submitted values is not a first step.
            HttpExchange(url=self.origin + "/api/profile", method="GET", response_status=200,
                         response_body=json.dumps({"author": "alice@example.test", "id": 1})),
            HttpExchange(url=self.origin + "/api/challenge", method="GET", response_status=200,
                         response_body=json.dumps(shown)),
            HttpExchange(url=self.origin + "/api/notes", method="POST", request_body=json.dumps(_NOTE),
                         response_status=201),
        ]

    async def attempts(self, *, on=True, cases=4, captured=None):
        """The same finding dispatched as separate cases of one run."""
        reg, run = self.build()
        run.config["transport"] = {"form_prerequisites": on} if on else {}
        run.experiment_context = {"captured": self.captured() if captured is None else captured}
        results = []
        async with run:
            for n in range(cases):
                finding, ex = self.capture("forged_authorship", "/api/notes", _NOTE)
                finding.finding_id = f"case-{n}"
                leg = next(v for v in reg.bind_run_context(reg.for_finding(finding, ex), run)
                           if v.name == "write_integrity")
                results.append(await leg.validate(finding, ex))
        return results

    def challenges(self):
        return [p for m, p, _ in self.server.received if (m, p) == ("GET", "/api/challenge")]

    async def test_a_form_whose_posts_all_failed_gets_its_first_step(self):
        results = await self.attempts(cases=3)
        # Two cases post it as captured and fail; the third fetches a challenge per post.
        self.assertEqual([r.status for r in results], ["inconclusive", "inconclusive", "confirmed"],
                         [r.summary for r in results])
        posts = [b for b in self.server.bodies if "challengeId" in b]
        self.assertEqual([b["challengeId"] for b in posts], [1, 1, 101, 102])
        self.assertEqual([b["question"] for b in posts], ["25", "25", "121", "122"])
        self.assertEqual(len(self.challenges()), 2)
        self.assertIn("restore_succeeded=true", results[2].evidence)

    async def test_off_by_default_sends_nothing_more(self):
        results = await self.attempts(on=False)
        self.assertEqual({r.status for r in results}, {"inconclusive"})
        self.assertEqual(self.challenges(), [])

    async def test_a_held_control_stays_held(self):
        self.server.modes.add("bind_author")
        results = await self.attempts(cases=3)
        self.assertEqual(results[2].status, "not_confirmed", results[2].summary)

    async def test_an_answer_the_server_does_not_return_is_not_guessed(self):
        self.server.modes.add("hidden")
        results = await self.attempts(captured=self.captured(answer=False))
        self.assertEqual({r.status for r in results}, {"inconclusive"})
        self.assertEqual({b["question"] for b in self.server.bodies}, {"25"})

    async def test_no_captured_first_step_changes_nothing(self):
        flow = self.captured()
        for captured in ([flow[0], flow[2]], [flow[2], flow[1]], []):   # none, after the post, no flow
            with self.subTest(captured=len(captured)):
                results = await self.attempts(captured=captured)
                self.assertEqual({r.status for r in results}, {"inconclusive"})
                self.assertEqual(self.challenges(), [])

    async def test_a_form_token_from_a_page_and_who_may_use_it(self):
        _reg, run = self.build()
        run.config["transport"] = {"form_prerequisites": True}
        run.experiment_context = {"captured": [
            HttpExchange(url=self.origin + "/form", method="GET", response_status=200,
                         response_body='<form><input type=hidden name=csrf_token value="tok-1"></form>'),
            HttpExchange(url=self.origin + "/form", method="POST", request_body="csrf_token=tok-1&note=x",
                         response_status=200)]}

        async def post(capability, case, body="csrf_token=tok-1&note=y"):
            got = await run.executor().execute(TypedRequest(
                "POST", self.origin + "/form", headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=body), capability=capability, session_ref="a", case_ref=case)
            return got.status
        async with run:
            self.assertEqual([await post("write_integrity", "one"), await post("write_integrity", "two")], [403, 403])
            # A case that already posted it as captured keeps to that: its sends stay comparable.
            self.assertEqual(await post("write_integrity", "one"), 403)
            self.assertEqual(await post("write_integrity", "three"), 200)
            self.assertEqual(self.server.bodies[-1], "csrf_token=tok-101&note=y")
            # The check that tests the token itself, and a payload put in the field, are left alone.
            self.assertEqual(await post("csrf", "four"), 403)
            self.assertEqual(await post("write_integrity", "five", "csrf_token=payload&note=y"), 403)
            self.assertEqual(self.server.bodies[-1], "csrf_token=payload&note=y")

    def test_only_one_form_with_no_success_is_retried(self):
        steps, route = fp.FormSteps(), ("POST", "http://a.test", "/f")
        steps.note(route, 500)
        steps.note(route, 201)
        steps.note(route, 500)
        steps.note(route, 429)
        self.assertFalse(steps.wants(route, ("write_integrity", "c")))

    def test_a_key_sent_twice_is_not_rebuilt(self):
        step = fp.Step("http://a.test/c", (("challengeId", "challengeId"),), (), (("challengeId", 1),))
        request = TypedRequest("POST", "http://a.test/f", body='{"challengeId": 1, "listId": 1, "listId": 2}')
        self.assertIsNone(fp._filled(request, step, {"challengeId": 9}))
        single = TypedRequest("POST", "http://a.test/f", body='{"challengeId": 1, "listId": 1}')
        self.assertEqual(json.loads(fp._filled(single, step, {"challengeId": 9}).body),
                         {"challengeId": 9, "listId": 1})

    def test_a_csrf_header_takes_the_fresh_token(self):
        ctx = SimpleNamespace(experiment_context={"captured": [
            {"url": "http://a.test/api/csrf", "method": "GET", "response_status": 200,
             "response_body": '{"token": "t-1"}'},
            {"url": "http://a.test/f", "method": "POST", "request_body": '{"a": 1}',
             "request_headers": {"X-CSRF-Token": "t-1"}}]})
        request = TypedRequest("POST", "http://a.test/f", headers={"x-csrf-token": "t-1"}, body='{"a": 1}')
        step = fp.find_step(ctx, request)
        self.assertEqual(fp._filled(request, step, {"token": "t-2"}).headers, {"x-csrf-token": "t-2"})
        self.assertIsNone(fp.find_step(ctx, TypedRequest("POST", "http://a.test/f", body='{"a": 1}')))


if __name__ == "__main__":
    unittest.main()
