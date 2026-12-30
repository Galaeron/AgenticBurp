"""The checks of encrypted values and parsers through investigate_engagement's coverage drive: a finding with the switch on,
and with it off the requests of a run without the check."""
import asyncio
import re
import unittest
from unittest import mock
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

from harness import run_context, test_param_dispatch_caller as caller
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.orchestrator_helpers import per_run_gate_config
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.testing_fixtures.clean_twin_ciphers import judged, seal, wrapped
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.two_servers import TwoServers
from harness.validators.factory import SPECS

setUpModule, tearDownModule = module_temp_store()


async def _no_wait(*_a, **_kw):
    return None


class DriveCase(unittest.TestCase):
    LEG = ""
    PACE: dict = {"seconds_between_requests": 0.0}

    def drive(self, path, answer, on, *, body="", leg_config=None, front=None):
        """(the confirmed classes, the requests that came), for a site that answers with `answer(method, path, headers, body)`."""
        front = dict(front or {})
        steps = front.pop("steps", 4)
        http2, roles, status = front.pop("http2", False), front.pop("roles", [RoleSession("anonymous", {})]), front.pop("status", 200)
        config = caller._config()
        config.setdefault("ollama", {}).update(transient_retries=0)     # no model answers here
        owners = front.pop("owners", None)
        if http2:
            config.setdefault("transport", {})["http2"] = True
        pair = TwoServers(answer=answer, **front)
        self.addCleanup(pair.close)
        if owners:
            config["authz"] = {**config.get("authz", {}), "owners": {urlsplit(pair.base).netloc: owners}}
        validators = config["validators"]
        for name in SPECS:
            if name != self.LEG:
                validators.setdefault(name, {})["enabled"] = False
        if on is not None:
            validators[self.LEG] = {**validators.get(self.LEG, {}), **self.PACE, **(leg_config or {}), "enabled": on}
        seed = HttpExchange(url=pair.base + path, method="GET", request_headers=roles[0].headers, response_status=status, response_body=body)

        async def go():
            orch = Orchestrator(config)
            orch.engagement_coverage_drive = True
            orch.run_active_probe = AsyncMock(return_value={
                "iterative_result": {"stop_reason": "gave_up", "findings": []}, "integration": {}})
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config=per_run_gate_config(config, orch.validator_registry)) as run:
                return await orch.investigate_engagement(pair.base, roles, max_nodes=0, step_budget=steps,
                                                         max_chain_rounds=0, discovery_max_pages=2, discovery_max_probes=5,
                                                         run_context=run, seed_exchanges=[seed])
        with caller.chain_patch("shape_precondition_legs", return_value=[]), \
                mock.patch.object(run_context.global_throttle, "acquire_origin", _no_wait), \
                mock.patch.object(run_context.global_throttle, "acquire", _no_wait):
            result = asyncio.run(go())
        found = {f["vulnerability_class"] for f in result["findings"] if f["confirmed"]}
        return found, [(m, re.sub(r"[0-9a-f]{12,}", "*", p)) for m, p in pair.seen]

    def off_is_unchanged(self, path, answer, body="", front=None):
        runs = [self.drive(path, answer, on, body=body, front=front) for on in (None, False)]
        with mock.patch.dict(SPECS):
            SPECS.pop(self.LEG)
            runs.append(self.drive(path, answer, None, body=body, front=front))
        self.assertTrue(runs[0][1])
        self.assertEqual([found for found, _ in runs], [set()] * 3)
        self.assertEqual(runs[0][1], runs[1][1])
        self.assertEqual(runs[0][1], runs[2][1])


class PaddingOracleDriveTests(DriveCase):
    LEG = "padding_oracle"
    PATH = "/link?t=" + seal(b"order=17")

    @staticmethod
    def site(tells):
        def answer(method, path, headers, body):
            parts = urlsplit(path)
            return judged(parse_qs(parts.query).get("t", [""])[0], tells=tells) if parts.path == "/link" else None
        return answer

    def test_on_a_finding_and_none_for_the_look_alike(self):
        self.assertEqual(self.drive(self.PATH, self.site(True), True)[0], {"padding_oracle"})
        found, sent = self.drive(self.PATH, self.site(False), True)
        self.assertEqual(found, set())
        self.assertGreater(len(sent), len(self.drive(self.PATH, self.site(False), False)[1]))      # it did ask

    def test_off_the_same_requests_go_out(self):
        self.off_is_unchanged(self.PATH, self.site(True))


class WeakCipherDriveTests(DriveCase):
    LEG = "weak_cipher"
    PATH = "/make?name=kim"

    @staticmethod
    def site(weak):
        def answer(method, path, headers, body):
            parts = urlsplit(path)
            return (200, "next: " + wrapped(parse_qs(parts.query).get("name", [""])[0], weak=weak)) if parts.path == "/make" else None
        return answer

    def test_on_a_finding_and_none_for_the_look_alike(self):
        self.assertEqual(self.drive(self.PATH, self.site(True), True)[0], {"weak_cipher"})
        self.assertEqual(self.drive(self.PATH, self.site(False), True)[0], set())

    def test_off_the_same_requests_go_out(self):
        self.off_is_unchanged(self.PATH, self.site(True))


class PseudoHeadersDriveTests(DriveCase):
    LEG = "pseudo_headers"
    PATH = "/admin/pay"

    def front(self, uses):
        def refuse(head):
            return next(v for k, v in head if k == ":path").startswith("/admin") and ("cookie", "s=ann") not in head
        return {"guard": refuse, "address": lambda head: ("x", [v for k, v in head if k == ":path"][uses]), "http2": True,
                "roles": [RoleSession("kim", {"Cookie": "s=kim"}), RoleSession("ann", {"Cookie": "s=ann"})], "status": 403}

    @staticmethod
    def site(method, path, headers, body):
        if path != "/admin/pay":
            return None
        return 200, "payroll of the staff: smith 4100 jones 3900 brown 5200 miller 4700 davis 3650 wilson 6100"

    def test_on_a_finding_and_none_for_the_look_alike(self):
        self.assertEqual(self.drive(self.PATH, self.site, True, front=self.front(-1))[0], {"pseudo_header_bypass"})
        self.assertEqual(self.drive(self.PATH, self.site, True, front=self.front(0))[0], set())

    def test_off_the_same_requests_go_out(self):
        self.off_is_unchanged(self.PATH, self.site, front=self.front(-1))


class ParserDisagreementDriveTests(DriveCase):
    LEG = "parser_disagreement"
    PACE: dict = {}
    PATH = "/orders/41"
    ORDERS = {"41": '{"id": 41, "customer": "kim", "total": 12, "town": "Leeds"}', "42": '{"id": 42, "customer": "ann", "total": 99, "town": "York"}'}

    def front(self):
        return {"roles": [RoleSession("user", {"Cookie": "s=kim"}, name="kim"), RoleSession("user", {"Cookie": "s=ann"}, name="ann")],
                "owners": [{"path": "/orders/41", "owner": "kim"}, {"path": "/orders/42", "owner": "ann"}]}

    def site(self, flawed):
        def answer(method, path, headers, body):
            if not path.startswith("/orders/4"):
                return None
            named, used = path.split("/")[2][:2], re.sub(r"%2f", "/", path).rsplit("/", 1)[-1]
            who = {k.lower(): v for k, v in headers}.get("cookie")
            allowed = {"s=kim": "41", "s=ann": "42"}.get(who)
            if allowed != (named if flawed else used):
                return 403, '{"error": "forbidden"}'
            return (200, self.ORDERS[used]) if used in self.ORDERS else (404, '{"error": "none"}')
        return answer

    def test_on_a_finding_and_none_for_the_look_alike(self):
        self.assertEqual(self.drive(self.PATH, self.site(True), True, body=self.ORDERS["41"], front=self.front())[0], {"parser_disagreement"})
        found, sent = self.drive(self.PATH, self.site(False), True, body=self.ORDERS["41"], front=self.front())
        self.assertEqual(found, set())
        self.assertTrue(any("..%2f" in path for _, path in sent), sent)

    def test_off_the_same_requests_go_out(self):
        self.off_is_unchanged(self.PATH, self.site(True), body=self.ORDERS["41"], front=self.front())


class AccessBypassDriveTests(DriveCase):
    """A page one identity is refused is judged whichever identity the drive asks as."""
    LEG = "access_bypass"
    PATH = "/admin/pay"
    PACE: dict = {}
    KIM, ANN = RoleSession("user", {"Cookie": "s=kim"}, name="kim"), RoleSession("staff", {"Cookie": "s=ann"}, name="ann")

    @staticmethod
    def site(flawed):
        def answer(method, path, headers, body):
            named = path if flawed else path.replace("/%2e", "")
            if not path.replace("/%2e", "").startswith("/admin/pay"):
                return None
            if named.startswith("/admin") and {k.lower(): v for k, v in headers}.get("cookie") != "s=ann":
                return 403, "you may not see this page"
            if path not in ("/admin/pay", "/%2e/admin/pay"):
                return None
            return 200, "payroll of the staff: smith 4100 jones 3900 brown 5200 miller 4700 davis 3650 wilson 6100"
        return answer

    def test_whichever_identity_comes_first(self):
        same = RoleSession("user", {"Cookie": "s=ann"}, name="ann")
        for allowed in (self.ANN, same):        # another role, and another account of the same role
            for roles, status in (([self.KIM, allowed], 403), ([allowed, self.KIM], 200)):
                with self.subTest(first=roles[0].name, role=allowed.role):
                    front = {"roles": roles, "status": status}
                    self.assertTrue(self.drive(self.PATH, self.site(True), True, front=front)[0])
                    self.assertEqual(self.drive(self.PATH, self.site(False), True, front=front)[0], set())


if __name__ == "__main__":
    unittest.main()
