"""A run that starts from a recording: the real orchestrator and server against a loopback shop,
with only the model silenced. The recorded logins confirm a cross-identity read, and the run
reaches a page that no link and no guess shows."""
from __future__ import annotations

import asyncio
import json
import logging
import shutil
import tempfile
import unittest
from collections import Counter
from unittest import mock

from harness import global_throttle, session_import, store
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.run_context import RunContext
from harness.server_routes_active import _role_sessions
from harness.testing_fixtures import session_recordings as rec
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.server_app import auth_client, make_app, server_of, set_section
from harness.testing_fixtures.session_recordings import row
from harness.test_pipeline_gate import _gate_config, _install_silent_model

setUpModule, tearDownModule = module_temp_store()

PATH = "/ui/api/session-import"
ALLOWED = ["127.0.0.1"]
NAMES = {"identity-1": session_import.Choice("alice"), "identity-2": session_import.Choice("bob")}
ALONE = {"identity-1": session_import.Choice("alice"), "identity-2": session_import.Choice(drop=True)}


def unthrottled(test):
    stats = global_throttle.throttle.stats()
    test.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                    stats["burst"] if stats["enabled"] else None)
    global_throttle.configure(0)


class RunFromARecordingTests(unittest.TestCase):
    def setUp(self):
        unthrottled(self)

    def _run(self, *, vulnerable=True, choices=NAMES, seeds=True):
        """(result, the paths the shop was asked for by each user) of a run on the shop."""
        with rec.shop(vulnerable) as app:
            imported = session_import.import_recordings([rec.har(rec.walk(app.base))], target=app.base, allowed_hosts=ALLOWED)
            body = session_import.run_inputs(imported, session_import.select(imported, choices))
            app.sent.clear()
            app.headers_sent.clear()
            config = _gate_config()
            config["authz"] = {"owners": {app.base.split("//")[1]: [
                {"path": "/orders/101", "owner": "alice"}, {"path": "/orders/202", "owner": "bob"}]}}
            orch = Orchestrator(config)
            _install_silent_model(orch)
            orch.run_active_probe = mock.AsyncMock(return_value={
                "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})

            async def go():
                async with RunContext.create(allowed_hosts=ALLOWED, config=config,
                                             gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                    return await orch.investigate_engagement(
                        body["base_url"], _role_sessions(body["roles"]), max_nodes=8, step_budget=4, max_chain_rounds=0,
                        active_discovery=False, run_context=run,
                        seed_exchanges=body["seed_exchanges"] if seeds else [])
            result = asyncio.run(go())
            asked = Counter()
            for (_, path, _), headers in zip(app.sent, app.headers_sent, strict=True):
                user = next((u for u, sid in rec.SID.items() if sid in headers.get("cookie", "")), "nobody")
                asked[(user, path.split("?")[0])] += 1
        return result, asked

    @staticmethod
    def _confirmed(result):
        return {f["confirmed_by_leg"] for ep in result["worklist"] if ep["path"].startswith("/orders/")
                for f in ep.get("findings") or [] if f.get("confirmed")
                and any(w in f["vulnerability_class"].lower() for w in ("idor", "bola", "authorization"))}

    @staticmethod
    def _seen_by(result, path):
        return {who for ep in result["worklist"] if ep["path"] == path for who in ep["access_by_principal"]}

    def test_the_recorded_users_confirm_a_cross_identity_read_and_the_hidden_page_is_reached(self):
        result, asked = self._run()
        self.assertIn("cross_identity", self._confirmed(result), result.get("errors"))
        # Each user's own requests are sent again with that user's session, and only then the other's.
        self.assertGreater(asked[("alice", "/orders/101")], 0)
        self.assertGreater(asked[("bob", "/orders/101")], 0)
        self.assertGreater(asked[("bob", "/vault/ledger")], 0)
        # Only bob opened the hidden page in the recording: swapped or merged identities would name alice.
        self.assertEqual(self._seen_by(result, "/vault/ledger"), {"bob"})

    def test_without_the_recorded_requests_the_same_logins_never_find_the_page(self):
        result, asked = self._run(seeds=False)
        self.assertEqual(self._seen_by(result, "/vault/ledger"), set())
        self.assertNotIn("/vault/ledger", {path for _, path in asked})

    def test_one_identity_alone_confirms_nothing(self):
        result, asked = self._run(choices=ALONE)
        self.assertNotIn("cross_identity", self._confirmed(result))
        self.assertEqual({path for who, path in asked if who == "bob"}, set())

    def test_a_shop_that_refuses_the_other_user_stays_unconfirmed(self):
        result, asked = self._run(vulnerable=False)
        self.assertEqual(self._confirmed(result), set())
        self.assertGreater(asked[("bob", "/orders/101")], 0)    # it was asked


class RouteTests(unittest.TestCase):
    def setUp(self):
        unthrottled(self)
        from harness.testing_fixtures.fake_run import stub_marker_start_check
        stub_marker_start_check(self)
        folder = tempfile.mkdtemp(prefix="session_import_run_")     # a started run writes its manifest
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        self.app = make_app({"server": {"allowed_hosts": ALLOWED}, "runs": {"output_dir": folder}})
        self.srv = server_of(self.app)
        self.client = auth_client(self.app)

    def _post(self, app, rows=None, **more):
        rows = rec.walk(app.base) if rows is None else rows
        app.sent.clear()
        return self.client.post(PATH, json={"target": app.base + "/", "files": [rec.har(rows).decode()], **more})

    def test_the_preview_holds_no_secret_and_sends_nothing(self):
        with rec.shop() as app:
            rows = rec.walk(app.base)
            with self.assertLogs(level=logging.DEBUG) as logs:
                logging.getLogger("harness").debug("begin")
                reply = self._post(app, rows)
            self.assertEqual(app.sent, [])
        self.assertEqual(reply.status_code, 200, reply.text[:500])
        self.assertIsNone(reply.json()["run"])
        self.assertEqual(reply.json()["preview"]["taken"], 9)
        for secret in rec.SECRETS:
            self.assertNotIn(secret, reply.text + "\n".join(logs.output))
        from harness.api_models import SessionImportReply
        SessionImportReply.model_validate(reply.json())

    def test_nothing_of_the_recording_is_stored(self):
        with rec.shop() as app:
            self._post(app, include_run=True)
        store._DB_PATH.parent.mkdir(exist_ok=True)
        for path in store._DB_PATH.parent.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                for secret in (*rec.SECRETS, "LEDGER-5512"):
                    self.assertNotIn(secret.encode(), data, path.name)

    def test_the_run_part_starts_a_run(self):
        seen = {}

        async def investigate(base_url, roles, **kwargs):
            seen.update(base_url=base_url, roles=roles, seeds=kwargs["seed_exchanges"])
            return {"findings": []}
        self.srv.orchestrator.validator_registry.set_active_enabled(True)
        with rec.shop() as app, mock.patch.object(self.srv.orchestrator, "investigate_engagement", investigate):
            reply = self._post(app, include_run=True, identities={
                "identity-1": {"name": "alice"}, "identity-2": {"drop": True}}).json()
            with self.client:
                started = self.client.post("/engagement/127.0.0.1/investigate", json=reply["run"])
                self.assertEqual(started.status_code, 200, started.text[:300])
                from harness.testing_fixtures.polling import wait_until
                wait_until(lambda: "seeds" in seen, timeout=60)
        self.assertEqual([(r.role, r.name) for r in seen["roles"]], [("anonymous", None), ("user", "alice")])
        self.assertEqual(len(seen["seeds"]), 5)      # bob's sign-in goes with him
        self.assertNotIn(rec.SID["bob"], str(seen))

    def test_the_token_and_the_scope(self):
        with rec.shop() as app:
            body = {"target": app.base, "files": [rec.har([row(app.base + "/")]).decode()]}
        bare = auth_client(self.app, authorized=False)
        self.assertEqual(bare.post(PATH, json=body).status_code, 401)
        reply = self.client.post(PATH, json={**body, "target": "http://elsewhere.example/"})
        self.assertEqual(reply.status_code, 422)
        self.assertIn("not in scope", reply.json()["detail"])

    def test_a_refused_request_is_not_quoted(self):
        secret = "fake-password-in-a-request"
        for body in ({"target": "http://127.0.0.1/", "files": secret}, {"target": "http://127.0.0.1/", "files": [secret]},
                     {"target": "http://127.0.0.1/", "files": ['{"a": "' + secret + '"}']}, [secret], {"files": [], secret: 1},
                     {"target": "http://127.0.0.1/", "files": ["x"], "identities": {secret: {"drop": secret}}}):
            with self.assertLogs(level=logging.DEBUG) as logs:
                logging.getLogger("harness").debug("begin")
                reply = self.client.post(PATH, json=body)
            self.assertEqual(reply.status_code, 422)
            self.assertNotIn(secret, reply.text + "\n".join(logs.output))

    def test_a_request_past_the_limit_is_refused(self):
        with mock.patch("harness.server_routes_import.MAX_REQUEST_BYTES", 1000):
            self.assertEqual(self.client.post(PATH, content=b"x" * 5000).status_code, 413)

    # ---- do the sessions still work? ----
    def _checked(self, app, probe, *, rows=None, armed=True, dead=()):
        self.srv.orchestrator.validator_registry.set_active_enabled(armed)
        set_section(self.srv, "transport", {"session_probe": probe} if probe else {})
        self.srv.orchestrator.config["transport"] = {"session_probe": probe} if probe else {}
        rows = rec.walk(app.base) if rows is None else rows
        with mock.patch.dict(rec.SID, {u: "fake-ended-session" for u in dead}):
            return self._post(app, rows, check_sessions=True)

    def test_one_request_for_each_identity_and_a_refused_one_is_dropped(self):
        with rec.shop() as app:
            reply = self._checked(app, {"path": "/me", "expect_status": 200}, dead=["alice"])
            self.assertEqual(reply.status_code, 200, reply.text[:300])
            self.assertEqual(app.sent, [("GET", "/me", "")] * 2)
        found = reply.json()["preview"]
        self.assertEqual([(i["session"].split(":")[0], i["kept"]) for i in found["identities"]], [("refused", False), ("works", True)])
        self.assertIn({"reason": "expired_identity", "requests": 2, "text": session_import.REASONS["expired_identity"]}, found["left_out"])

    def test_without_a_named_page_nothing_is_sent_and_the_answer_is_not_known(self):
        with rec.shop() as app:
            found = self._checked(app, None).json()["preview"]
            self.assertEqual(app.sent, [])
        self.assertEqual([(i["session"].split(":")[0], i["kept"]) for i in found["identities"]], [("not known", True)] * 2)

    def test_an_identity_that_ended_by_its_own_dates_is_not_asked(self):
        with rec.shop() as app:
            rows = [row(app.base + "/r", headers=[("Cookie", "sid=fake-0")], at=1000.0,
                        answer_headers=[("Set-Cookie", f"sid={rec.SID['alice']}; Max-Age=60")])]
            found = self._checked(app, {"path": "/me"}, rows=rows).json()["preview"]
            self.assertEqual(app.sent, [])
        self.assertIn("expired 1970", found["identities"][0]["expired"])

    def test_passive_mode_refuses_the_check_and_not_the_import(self):
        with rec.shop() as app:
            self.assertEqual(self._checked(app, {"path": "/me"}, armed=False).status_code, 403)
            self.assertEqual(app.sent, [])
            self.assertEqual(self._post(app).status_code, 200)


class SeedPathTests(unittest.TestCase):
    def test_the_page_script_sets_text_only(self):
        from harness import server_routes_ui
        script = (server_routes_ui.UI_DIR / "start_import.js").read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "console."):
            self.assertNotIn(sink, script)

    def test_the_import_of_a_run_is_json(self):
        with rec.shop() as app:
            imported = session_import.import_recordings([rec.har(rec.walk(app.base))], target=app.base, allowed_hosts=ALLOWED)
        body = session_import.run_inputs(imported, session_import.select(imported))
        self.assertEqual(json.loads(json.dumps(body)), body)


if __name__ == "__main__":
    unittest.main()
