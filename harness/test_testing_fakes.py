"""The test seams: fake transport, fake model, temporary store
and the per-test server app (harness/testing_fixtures)."""
from __future__ import annotations

import asyncio
import unittest
from unittest import mock

import httpx

from harness.testing_fixtures.fake_model import FakeModel
from harness.testing_fixtures.fake_store import temp_store
from harness.testing_fixtures.fake_transport import FakeTarget


class _Cleanups:
    """A stand-in test whose cleanups run when the caller says (to check the
    fakes put everything back)."""

    def __init__(self):
        self.cleanups = []

    def addCleanup(self, fn, *args, **kwargs):
        self.cleanups.append((fn, args, kwargs))

    def run(self):
        while self.cleanups:
            fn, args, kwargs = self.cleanups.pop()
            fn(*args, **kwargs)


async def _get(url, **kwargs):
    async with httpx.AsyncClient(trust_env=False) as client:
        return await client.get(url, **kwargs)


class FakeTargetTests(unittest.TestCase):
    def test_answers_and_records_every_send(self):
        target = FakeTarget(lambda r: (200, {"path": r.url.path})).install(self)
        reply = asyncio.run(_get("http://t.test/a?x=1", headers={"X-Probe": "1"}))
        self.assertEqual(reply.json(), {"path": "/a"})
        self.assertEqual(target.paths(), ["/a"])
        self.assertEqual(target.sends[0].headers["X-Probe"], "1")
        self.assertEqual(target.hosts(), {"t.test"})

    def test_shorthand_replies(self):
        replies = iter([401, "text", b"bytes", [1], (302, "", {"Location": "/b"})])
        FakeTarget(lambda r: next(replies)).install(self)
        got = [asyncio.run(_get("http://t.test/")) for _ in range(5)]
        self.assertEqual([r.status_code for r in got], [401, 200, 200, 200, 302])
        self.assertEqual((got[1].text, got[2].text, got[3].json()), ("text", "bytes", [1]))
        self.assertEqual(got[4].headers["location"], "/b")

    def test_the_client_layer_still_runs_above_it(self):
        # Cookies and redirects are the client's: a Set-Cookie comes back on the
        # next send, and a redirect is followed through the fake.
        def responder(r):
            if r.url.path == "/login":
                return httpx.Response(302, headers={"Set-Cookie": "sid=s1", "Location": "/home"})
            return 200, r.headers.get("cookie", "")

        target = FakeTarget(responder).install(self)

        async def go():
            async with httpx.AsyncClient(trust_env=False, follow_redirects=True) as client:
                return await client.get("http://t.test/login")
        self.assertEqual(asyncio.run(go()).text, "sid=s1")
        self.assertEqual(target.paths(), ["/login", "/home"])

    def test_a_raised_fault_reaches_the_caller_and_is_recorded(self):
        def refuse(r):
            raise httpx.ConnectError("refused", request=r)
        target = FakeTarget(refuse).install(self)
        with self.assertRaises(httpx.ConnectError):
            asyncio.run(_get("http://t.test/x"))
        self.assertEqual(target.paths(), ["/x"])

    def test_async_responder(self):
        async def responder(r):
            await asyncio.sleep(0)
            return "late"
        FakeTarget(responder).install(self)
        self.assertEqual(asyncio.run(_get("http://t.test/")).text, "late")

    def test_a_run_sends_through_it(self):
        target = FakeTarget(lambda r: "ok")
        run = target.run(self, ["t.test"])

        async def go():
            return await run.default_client().get("http://t.test/run")
        self.assertEqual(asyncio.run(go()).text, "ok")
        self.assertEqual(target.paths(), ["/run"])

    def test_put_back_when_the_test_ends(self):
        original = httpx.AsyncHTTPTransport.handle_async_request
        scope = _Cleanups()
        FakeTarget().install(scope)
        self.assertIsNot(httpx.AsyncHTTPTransport.handle_async_request, original)
        scope.run()
        self.assertIs(httpx.AsyncHTTPTransport.handle_async_request, original)

    def test_control_a_client_with_its_own_transport_is_not_intercepted(self):
        target = FakeTarget(lambda r: "fake").install(self)

        async def go():
            transport = httpx.MockTransport(lambda r: httpx.Response(200, text="own"))
            async with httpx.AsyncClient(transport=transport) as client:
                return await client.get("http://t.test/")
        self.assertEqual(asyncio.run(go()).text, "own")
        self.assertEqual(target.sends, [])


# The fake server stands for one of the operator's own.
_OWN = {"own_hosts": ["fake-ollama"]}


class FakeModelTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        from harness import circuit_breaker as cb
        from harness import ollama_client as oc
        previous = cb._registry
        cb._registry = None
        self.addCleanup(setattr, cb, "_registry", previous)
        sleep = mock.patch.object(oc, "_backoff_sleep", mock.AsyncMock())
        sleep.start()
        self.addCleanup(sleep.stop)

    async def test_scripted_replies_in_order_then_the_default(self):
        model = FakeModel([{"findings": [1]}, {"verdict": "x"}])
        client = model.client(self, access=_OWN)
        self.assertEqual(await client.chat_json("m1", "sys", "first"), {"findings": [1]})
        self.assertEqual(await client.chat_json("m2", "sys", "second"), {"verdict": "x"})
        self.assertEqual(await client.chat_json("m1", "sys", "third"), {"findings": []})
        self.assertEqual(model.calls, 3)
        self.assertEqual(model.models(), ["m1", "m2", "m1"])
        self.assertEqual(model.prompts(), ["first", "second", "third"])

    async def test_counts_tokens_as_the_client_does(self):
        model = FakeModel(prompt_tokens=7, completion_tokens=3)
        client = model.client(self, access=_OWN)
        await client.chat_json("m", "sys", "a")
        await client.chat_json("m", "sys", "b")
        self.assertEqual((model.prompt_tokens, model.completion_tokens), (14, 6))
        totals = client.metrics_snapshot()["totals"]
        self.assertEqual((totals["calls"], totals["prompt_tokens"], totals["completion_tokens"]),
                         (2, 14, 6))

    async def test_a_transport_fault_fails_the_call(self):
        from harness.ollama_client import OllamaError
        model = FakeModel([lambda request, body: httpx.ConnectError("down", request=request)] * 9)
        client = model.client(self, access=_OWN, transient_retries=1)
        with self.assertRaises(OllamaError):
            await client.chat_json("m", "sys", "u")
        self.assertEqual(model.calls, 2, "one attempt plus one retry")

    async def test_unparseable_content_is_the_clients_problem(self):
        from harness.ollama_client import OllamaError
        model = FakeModel(["not json"] * 9)
        client = model.client(self, access=_OWN, transient_retries=0)
        with self.assertRaises(OllamaError):
            await client.chat_json("m", "sys", "u")

    async def test_put_back_when_the_test_ends(self):
        from harness import ollama_client as oc
        scope = _Cleanups()
        real = httpx.AsyncClient
        FakeModel().client(scope, access=_OWN)
        self.assertIsNot(oc.httpx, httpx)
        self.assertIs(httpx.AsyncClient, real, "other modules' httpx is untouched")
        scope.run()
        self.assertIs(oc.httpx, httpx)


class TempStoreTests(unittest.TestCase):
    def _finding(self, url):
        from harness import store
        from harness.models import Finding, HttpExchange
        exchange = HttpExchange(url=url, method="GET", request_headers={}, request_body="",
                                response_status=200, response_headers={}, response_body="")
        store.persist_findings(exchange, "a", [Finding(
            vulnerability_class="sqli", confidence=0.8, summary="s", evidence="e",
            suggested_test="t", basis="derived")])

    def test_writes_land_in_the_temporary_database_and_the_store_is_put_back(self):
        from harness import store
        original = store._DB_PATH
        scope = _Cleanups()
        path = temp_store(scope)
        self.assertEqual(store._DB_PATH, path)
        self.assertNotEqual(path, original)
        self._finding("https://fake-store.test/x")
        self.assertTrue(path.exists())
        self.assertEqual(len(store.all_host_findings("https://fake-store.test/x")), 1)
        scope.run()
        self.assertEqual(store._DB_PATH, original)
        self.assertFalse(path.parent.exists(), "the folder is removed")

    def test_two_tests_do_not_share_rows(self):
        from harness import store
        first = _Cleanups()
        temp_store(first)
        self._finding("https://fake-store.test/x")
        first.run()
        second = _Cleanups()
        temp_store(second)
        try:
            self.assertEqual(store.all_host_findings("https://fake-store.test/x"), [])
        finally:
            second.run()

    def test_the_loop_guard_refuses_a_store_call_on_the_event_loop(self):
        from harness import store
        temp_store(self)

        async def on_loop():
            return store.all_host_findings("https://fake-store.test/")

        async def off_loop():
            return await asyncio.to_thread(store.all_host_findings, "https://fake-store.test/")
        with self.assertRaises(store.StoreCallOnEventLoop):
            asyncio.run(on_loop())
        self.assertEqual(asyncio.run(off_loop()), [])     # control

    def test_record_mode_and_off(self):
        from harness import store
        temp_store(self, loop_guard="record")

        async def on_loop():
            return store.all_host_findings("https://fake-store.test/")
        asyncio.run(on_loop())
        self.assertTrue(store._LOOP_GUARD_HITS)
        off = _Cleanups()
        temp_store(off, loop_guard="")
        try:
            asyncio.run(on_loop())                          # no raise
        finally:
            off.run()


class ServerAppFixtureTests(unittest.TestCase):
    def setUp(self):
        temp_store(self, loop_guard="")

    def test_each_app_has_its_own_server_and_token(self):
        from harness.testing_fixtures.server_app import auth_client, make_app, server_of
        a, b = make_app(), make_app()
        self.assertIsNot(server_of(a), server_of(b))
        self.assertNotEqual(server_of(a)._mutation_token(), server_of(b)._mutation_token())
        client = auth_client(a)
        self.assertEqual(client.get("/health/details").status_code != 401, True)
        self.assertEqual(auth_client(b).get("/health/details").status_code != 401, True)
        # Control: a's token does not open b, and no token opens neither.
        self.assertEqual(auth_client(b, headers={
            "Authorization": f"Bearer {server_of(a)._mutation_token()}"}).get("/health/details").status_code, 401)
        self.assertEqual(auth_client(a, authorized=False).get("/health/details").status_code, 401)

    def test_the_token_is_not_published_by_default(self):
        from harness.testing_fixtures.server_app import make_app
        published = []
        make_app()
        make_app(publish_token=published.append)
        self.assertEqual(len(published), 1)

    def test_endpoint_by_name(self):
        from harness.testing_fixtures.server_app import endpoint, make_app
        app = make_app()
        self.assertEqual(endpoint(app, "engagement_investigate").__name__, "engagement_investigate")
        with self.assertRaises(LookupError):
            endpoint(app, "no_such_route")


if __name__ == "__main__":
    unittest.main()
