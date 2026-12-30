"""The desync checks as a whole, without sockets, against servers with no flaw that answer by chance, by turns or not at all.
The wrong answers are the worst ones: for the random address, or with the marker, that the check waits for just then."""
import asyncio
import contextlib
import random
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlsplit

from harness import wire_raw
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_run import make_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import desync_leg, request_capture_validator
from harness.validators.desync_http2_validator import DesyncHttp2Validator
from harness.validators.desync_leg import DesyncSettings
from harness.validators.desync_length_validator import DesyncLengthValidator
from harness.validators.request_capture_validator import RequestCaptureValidator
from harness.wire_raw import WireResponse

setUpModule, tearDownModule = module_temp_store()
SEEDS = 300
# The checks draw their orders themselves, so a count differs from run to run. Measured with 15,000 to 30,000 tries: at most
# 0.6 in 1,000 for the server that fits best; 4 of 300 would come up less than once in 10,000 runs.
MOST = 3
PAGE = "the shop shows apples pears plums cherries grapes lemons limes figs dates and nuts for sale today"


class _Connection:
    """A kept connection to a server that errs as `errs()` says: "wrong", "none" (no answer) or "" (as it should)."""

    def __init__(self, world, screen):
        self.world, self.screen, self.usable = world, screen, True

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        self.usable = False

    async def empty(self):
        return 0

    async def renew(self):
        """A new connection to the same server, which goes on erring as before."""
        self.usable = True

    async def send(self, request, *, hidden=(), held=b"", hold=0.0):
        world = self.world
        path = urlsplit(request.url).path
        world.last = [urlsplit(h.url).path for h in hidden] or world.last
        if path != "/cart":
            world.last = [path]
        # The first reads teach the check how the server answers; a server that errs there is not judged at all.
        err = world.errs() if world.count >= 4 and (request.method == "POST" or not world.forms) else ""
        world.count += 1
        shown = "".join(v for k, v in request.headers if k in ("User-Agent", "Referer"))
        marks = urlsplit(request.url).query
        world.marks = marks or (path if path != "/cart" else world.marks)
        answer = WireResponse(200, [], f"{PAGE} {shown if world.shows else ''}".encode()) if path == "/cart" else WireResponse(404, [], f"nothing at {path}".encode())
        if request.method == "POST":
            answer = WireResponse(200, [], b"thanks")
        if err == "wrong":
            text = f"{PAGE} {world.marks}" if world.marked else f"nothing at {world.last[0]}"
            answer = WireResponse(200 if world.marked and path == "/cart" else 404, [], text.encode())
        if any(k == "Connection" and v == "close" for k, v in request.headers):
            self.usable = False
        got = None if err == "none" else self.screen(answer) if self.screen else answer
        return SimpleNamespace(executed=True, response=got, error="" if got else "timeout", outcomes=[None], dispatch={"early": bool(held)})


class ChanceTests(unittest.TestCase):
    def confirmed(self, check, errs, *, marked=False, shows=False, forms=False):
        count = 0
        run = make_run(gate_config={"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {check.name: 20}},
                       config={"transport": {"http2": True}, "engagement": {"practice_targets": ["127.0.0.1"]}})
        for seed in range(SEEDS):
            world = SimpleNamespace(errs=errs(random.Random(seed)), count=0, last=["/x"], marks="", marked=marked, shows=shows, forms=forms)
            self.world = world
            finding = Finding(vulnerability_class=check.finding_class, severity="high", confidence=0.5, summary="s", evidence="e",
                              suggested_test="t", basis="derived", finding_id=f"f{seed}")
            run.probed_inputs.clear()
            leg = check(allowed_hosts=["127.0.0.1"], run_context=run, settings=DesyncSettings(
                seconds_between_rounds=0.0, ignored_length=check.name == "desync_length" and seed % 2 == 0, early_answer=True))
            result = asyncio.run(leg.validate(finding, HttpExchange(url="http://127.0.0.1/cart", method="GET", response_status=200, response_body=PAGE)))
            self.sent += world.count
            count += result.status == "confirmed"
        return count

    def confirmed_with(self, p):
        self.sent = 0
        with self.replaced():
            return self.confirmed(DesyncLengthValidator, lambda rng: lambda: "wrong" if rng.random() < p else "", forms=True)

    def replaced(self):
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(desync_leg, "KeptConnection", lambda run, **kw: _Connection(self.world, kw.get("screen"))))
        stack.enter_context(mock.patch.object(request_capture_validator, "_WAITS", (0.0,) * 7))
        stack.enter_context(mock.patch.object(wire_raw, "real_network", lambda run: True))
        return stack

    def none_confirms(self, check, *kinds):
        def chance(p, silent=0.0):
            def make(rng):
                def one():
                    drawn = rng.random()
                    return "wrong" if drawn < p else "none" if drawn < p + silent else ""
                return one
            return make

        def turns(n):
            def make(rng):
                at = [rng.randrange(n)]

                def one():
                    at[0] += 1
                    return "wrong" if at[0] % n == 0 else ""
                return one
            return make
        servers = {"seldom": chance(0.1), "often": chance(0.4), "mostly": chance(0.7), "with failing reads": chance(0.2, 0.1),
                   **{f"every {n}th": turns(n) for n in (2, 3, 4, 5, 7)}}
        self.sent = 0
        with self.replaced():
            for kind in kinds:
                for name, errs in servers.items():
                    with self.subTest(name, check=check.name, **kind):
                        self.assertLessEqual(self.confirmed(check, errs, **kind), MOST)
        self.assertGreater(self.sent, 15 * SEEDS)        # the checks did run

    def test_http2(self):
        self.none_confirms(DesyncHttp2Validator, {})

    def test_length(self):
        self.none_confirms(DesyncLengthValidator, {})

    def test_length_when_only_forms_are_answered_wrongly(self):
        # The best case for a wrong verdict: every ordinary read is right. 6 of 6 and 0 of 5 by chance is at most 1 in 1,900.
        got = [self.confirmed_with(p) for p in (0.4, 0.55, 0.7)]
        self.assertLessEqual(max(got), MOST, got)

    def test_capture(self):
        self.none_confirms(RequestCaptureValidator, {"marked": True, "shows": True})

    def test_queue(self):
        self.none_confirms(RequestCaptureValidator, {"marked": True})


if __name__ == "__main__":
    unittest.main()
