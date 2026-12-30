"""validators.pseudo_headers: what confirms, what only looks like it, what is never sent, and what chance gives (P26)."""
import asyncio
import random
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlsplit

from harness import run_context
from harness.models import Finding, HttpExchange
from harness.testing_fixtures.fake_run import make_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.two_servers import TwoServers
from harness.validators import pseudo_headers_validator
from harness.validators.pseudo_headers_validator import MOST_REQUESTS, PseudoHeadersValidator, forms
from harness.wire_raw import KeptConnection, Pseudo, WireRequest

setUpModule, tearDownModule = module_temp_store()
SECRET = "payroll of the staff: smith 4100 jones 3900 brown 5200 miller 4700 davis 3650 wilson 6100"
OTHER = "localhost"


async def _no_wait(*_a, **_kw):
    return None


def values(head, name):
    return [v for k, v in head if k == name]


def first_path(head):
    return values(head, ":path")[0]


def last_path(head):
    return values(head, ":path")[-1]


def joined(head):
    """The path of the address a server puts together from scheme, authority and path."""
    at = values(head, ":path")[-1]
    return urlsplit(at if "://" in at else f"{values(head, ':scheme')[0]}://{values(head, ':authority')[0]}{at}").path


def guard(read):
    """A front server that lets only ann see /admin, by its own reading of the path."""
    return lambda head: read(head).startswith("/admin") and "s=ann" not in "".join(values(head, "cookie"))


def site(method, path, headers, body):
    plain = path.split("?")[0]
    if plain == "/admin/pay":
        return 200, SECRET
    return (200, "welcome to the shop, see our apples and pears") if plain == "/" else (404, "nothing here")


def address(read):
    return lambda head: (values(head, ":authority")[0], read(head))


class PseudoCase(unittest.TestCase):
    def pair(self, **kw):
        pair = TwoServers(answer=kw.pop("answer", site), **kw)
        self.addCleanup(pair.close)
        return pair

    def run_for(self, pair, *, reference=True, http2=True, hosts=("127.0.0.1",), captured=()):
        run = make_run(hosts, config={"transport": {"http2": http2}}, max_requests=10 ** 6)
        origins = [pair.base, *captured]
        run.sessions.register("kim", "kim", {"Cookie": "s=kim"}, allowed_origins=origins)
        if reference:
            run.sessions.register("ann", "ann", {"Cookie": "s=ann"}, allowed_origins=origins)
        run.experiment_context = {"captured": [HttpExchange(url=u + "/", method="GET") for u in captured]}
        return run

    def judge(self, pair, *, path="/admin/pay", method="GET", status=403, run=None, close=True, cookie="s=kim", **kw):
        run = run or self.run_for(pair, **kw)
        finding = Finding(vulnerability_class="pseudo_header_bypass", severity="high", confidence=0.5, summary="s", evidence="e",
                          suggested_test="t", basis="derived", finding_id="f1")
        exchange = HttpExchange(url=pair.base + path, method=method, request_headers={"Cookie": cookie}, response_status=status)

        async def go():
            with mock.patch.object(run_context.global_throttle, "acquire_origin", _no_wait), \
                    mock.patch.object(run_context.global_throttle, "acquire", _no_wait):
                try:
                    return await PseudoHeadersValidator(allowed_hosts=[], run_context=run,
                                                        seconds_between_requests=0.0).validate(finding, exchange)
                finally:
                    if close:
                        await run.aclose()
        return asyncio.run(go())


class PseudoHeadersTests(PseudoCase):
    FLAWS = ((":path twice, the page last", first_path, last_path), (":path twice, the page first", last_path, first_path),
             (":path with a whole address", last_path, joined), (":scheme with an address", last_path, joined),
             (":authority with a path", last_path, joined))

    def test_each_form_confirms(self):
        for label, checks, uses in self.FLAWS:
            with self.subTest(label):
                def asks(head, uses=uses, label=label):     # only this disagreement: the others are answered as the start page
                    got = uses(head)
                    raw = (":scheme" if "scheme" in label else ":authority" if "authority" in label else ":path")
                    odd = "/admin" in "".join(values(head, raw)) or "ann" in "".join(values(head, "cookie"))
                    return values(head, ":authority")[0].split("/")[0], got if odd else "/"
                pair = self.pair(guard=guard(checks), address=asks)
                result = self.judge(pair)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn(label, result.summary)
                self.assertTrue(result.baseline_artifact_id and result.attack_artifact_id and result.control_artifact_ids)
                self.assertNotIn(SECRET[:30], result.summary + result.evidence)

    def test_host_and_authority(self):
        """The rule stands on one host name only, and the server behind uses the other header."""
        for checked, used in ((":authority", "host"), ("host", ":authority")):
            def name(head, field):
                return (values(head, field) or values(head, ":authority"))[0]

            def rule(head, checked=checked):
                return guard(last_path)(head) and name(head, checked).startswith("127.0.0.1")

            def asks(head, used=used):
                return name(head, used), last_path(head)

            def answer(method, path, headers, body):
                return site(method, path, headers, body) if dict(headers)["host"].startswith("127.0.0.1") else (404, "no such site")
            pair = self.pair(guard=rule, address=asks, answer=answer)
            other = pair.base.replace("127.0.0.1", OTHER)
            result = self.judge(pair, hosts=("127.0.0.1", OTHER), captured=[other])
            self.assertEqual(result.status, "confirmed", result.summary)
            self.assertIn("Host", result.summary)
            # The other name serves the page to everybody: that is no disagreement.
            pair = self.pair(guard=rule, address=asks)
            result = self.judge(pair, hosts=("127.0.0.1", OTHER), captured=[pair.base.replace("127.0.0.1", OTHER)])
            self.assertEqual(result.status, "not_confirmed", result.summary)

    def test_look_alikes_stay_unconfirmed(self):
        def everything(method, path, headers, body):
            return 200, SECRET
        for name, kw in (
                ("both read the same path", dict(guard=guard(last_path), address=address(last_path))),
                ("both read the whole address", dict(guard=guard(joined), address=address(joined))),
                ("the forms are reset", dict(guard=lambda h: guard(first_path)(h) or guard(last_path)(h), address=address(first_path))),
                ("the header is ignored: always the start page", dict(guard=guard(last_path), address=address(lambda h: "/"))),
                ("every address gives the same page", dict(guard=guard(last_path), address=address(joined), answer=everything)),
                ("a refusal with 200", dict(guard=guard(first_path), address=address(last_path), answer=lambda m, p, h, b: (
                    (200, "you may not see this page, please log in") if p.startswith("/admin") and ("cookie", "s=ann") not in h
                    else site(m, p, h, b)))),
                ("another page", dict(guard=guard(first_path), address=address(last_path), answer=lambda m, p, h, b: (
                    (200, "a list of public holidays and opening hours of the office") if ("cookie", "s=ann") not in h and p != "/"
                    else site(m, p, h, b))))):
            with self.subTest(name):
                result = self.judge(self.pair(**kw))
                self.assertEqual(result.status, "not_confirmed", result.summary)

    def test_without_a_reference_it_is_a_lead(self):
        result = self.judge(self.pair(guard=guard(first_path), address=address(last_path)), reference=False)
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("Lead", result.summary)

    def test_a_capture_of_the_allowed_identity_is_asked_as_the_refused_one(self):
        result = self.judge(self.pair(guard=guard(first_path), address=address(last_path)), cookie="s=ann", status=200)
        self.assertEqual(result.status, "confirmed", result.summary)
        result = self.judge(self.pair(address=address(last_path)))
        self.assertEqual(result.status, "skipped", result.summary)      # nobody is refused

    def test_nothing_is_sent_where_it_does_not_apply(self):
        pair = self.pair(guard=guard(first_path), address=address(last_path))
        for kw in (dict(method="POST"), dict(path="/"), dict(path="/admin/delete"), dict(http2=False)):
            self.assertEqual(self.judge(pair, **kw).status, "skipped", kw)
        self.assertEqual((pair.seen, pair.refused), ([], 0))
        self.assertEqual(self.judge(self.pair(flaws="no_http2")).status, "inconclusive")

    def test_the_number_of_requests(self):
        pair = self.pair(guard=guard(last_path), address=address(last_path))
        self.judge(pair)
        self.assertEqual(len(pair.seen) + pair.refused, 9)
        pair = self.pair(guard=guard(first_path), address=address(last_path))
        self.assertEqual(self.judge(pair).status, "confirmed")
        self.assertEqual(len(pair.seen) + pair.refused, 22)
        self.assertLessEqual(22, MOST_REQUESTS)

    def test_chance_and_turns(self):
        """Servers without the flaw that show the page now and then: each fits the first look and must fail the repeats."""
        pair = SimpleNamespace(base="http://127.0.0.1:9")
        run = self.run_for(pair)
        texts = {"page": (200, SECRET), "no": (403, "you may not see this page"), "start": (200, "welcome to the shop")}
        for name, p in [("chance", p) for p in (0.1, 0.3, 0.5, 0.7, 0.9)] + [("turns", 2), ("turns", 3), ("noise", 0.5)]:
            got = 0
            for seed in range(300):
                rng, count, orders = random.Random(f"{name} {p} {seed}"), [0], random.Random(f"order {seed}")

                async def get(sends, path, pseudo=None, session=None, rng=rng, count=count, name=name, p=p):
                    count[0] += 1
                    if session or (count[0] <= 4):
                        return (*(texts["page"] if session else texts["no"] if path == sends.path else (404, "nothing here")), None)
                    if name == "turns":
                        return (*texts["page" if count[0] % p == 0 else "no"], None)
                    if name == "noise" and rng.random() < 0.2:
                        return 0, "", None
                    return (*texts["page" if rng.random() < p else "no"], None)
                with mock.patch.object(pseudo_headers_validator._Sends, "get", get), \
                        mock.patch.object(pseudo_headers_validator, "artifact_id_of", lambda out: ""), \
                        mock.patch("harness.validators.random_order.secrets", SimpleNamespace(SystemRandom=lambda orders=orders: orders)):
                    got += self.judge(pair, run=run, close=False).status == "confirmed"
            self.assertEqual(got, 0, (name, p))

    def test_shipped_off(self):
        import yaml
        from harness.testing_fixtures.dispatch import _CONFIG
        from harness.validators.factory import ValidatorFactory
        self.assertFalse(ValidatorFactory(yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))).enabled("pseudo_headers"))


class NamedAddressTests(PseudoCase):
    """wire_raw.Pseudo: every address a header names passes scope, policy and gate before anything goes out."""

    def test_the_addresses(self):
        url = "http://a.example/x?y=1"
        self.assertEqual(Pseudo().named(url), [url])
        for form in forms(url, ["b.example"]):
            pseudo = form.pseudo("/x?y=1")
            paths = {urlsplit(u).path for u in pseudo.named(url)}
            self.assertIn("/x", paths, form.label)
            self.assertEqual(any("b.example" in u for u in pseudo.named(url)), bool(form.other), form.label)

    def send(self, pseudo, *, run_kw=None, method="GET", patch=None, body=b""):
        pair = self.pair()
        run = self.run_for(pair, **(run_kw or {}))
        port = urlsplit(pair.base).port
        pseudo = pseudo(port) if callable(pseudo) else pseudo

        async def go():
            with mock.patch.object(run_context.global_throttle, "acquire_origin", _no_wait):
                if patch:
                    patch(run)
                async with KeptConnection(run, capability="pseudo_headers", case_ref="f1", http2=True, session_ref="kim") as at:
                    got = await at.send(WireRequest(method, pair.base + "/", (), body), pseudo=pseudo)
                left = run.budget.used if hasattr(run.budget, "used") else None
                await run.aclose()
                return got, left
        got, _ = asyncio.run(go())
        return got, pair

    def test_a_named_address_that_is_not_allowed_stops_the_send(self):
        outside = "out.example"
        cases = [Pseudo(authority=(outside,)), Pseudo(host=outside), Pseudo(path=(f"http://{outside}/x",)),
                 Pseudo(path=("/", f"http://{outside}/x")), Pseudo(scheme=(f"http://{outside}/x?",)), Pseudo(authority=("127.0.0.1", outside)),
                 lambda port: Pseudo(authority=(f"127.0.0.1:{port}@{outside}",)), Pseudo(scheme=("ftp",)), Pseudo(path=("/a\r\nb",)),
                 lambda port: Pseudo(host=f"127.0.0.1:{port + 1}"), Pseudo(path=("/a b",))]
        for case in cases:
            with self.subTest(case):
                got, pair = self.send(case)
                self.assertFalse(got.executed)
                self.assertEqual(pair.seen, [])

    def test_a_form_that_servers_join_differently_stops_the_send(self):
        h = "h.example"
        paths = (f"@{h}/", f"//{h}/", f".{h}/a", f"\\\\{h}/", f"/\\{h}/", f":80@{h}/", f"https:{h}/", f"https:/{h}/", f"http:///{h}/", "*", "?a=1")
        cases = [Pseudo(path=(p,)) for p in paths] + [Pseudo(path=("/", p)) for p in paths]
        cases += [Pseudo(scheme=(v,)) for v in ("http:", "https:/", "http://", f"//{h}/", f"http:{h}/")]
        cases += [cls for v in (f"@{h}", f"/{h}", f".{h}", f"\\{h}", f":80@{h}", f"127.0.0.1\\{h}", f"127.0.0.1#{h}")
                  for cls in (Pseudo(authority=(v,)), Pseudo(host=v))]
        for pseudo in cases:
            with self.subTest(pseudo):
                got, pair = self.send(pseudo)
                self.assertFalse(got.executed)
                self.assertEqual(pair.seen, [])

    def test_a_captured_path_with_two_slashes_is_skipped(self):
        for path in ("//h.example/admin", "/a\\b"):
            got = asyncio.run(PseudoHeadersValidator(run_context=make_run()).validate(
                Finding(vulnerability_class="pseudo_header_bypass", confidence=0.5, severity="medium", summary="", evidence="", suggested_test="", basis="derived"),
                HttpExchange(url="http://127.0.0.1:9" + path, method="GET")))
            self.assertEqual(got.status, "skipped")
            self.assertIn("different addresses", got.summary)

    def test_policy_and_gate_are_asked_about_the_named_address(self):
        def policy(run):
            old = run.target_policy
            run.target_policy = SimpleNamespace(
                denial_reason=lambda url, headers=(): "excluded" if "/closed" in url else old.denial_reason(url, headers))

        def gate(run):
            old = run.gate.authorize
            run.gate.authorize = lambda **kw: SimpleNamespace(allowed=False, reason="no") if "/closed" in kw["url"] else old(**kw)
        for patch in (policy, gate):
            got, pair = self.send(Pseudo(path=("/", "/closed")), patch=patch)
            self.assertEqual((got.executed, pair.seen), (False, []))
            self.assertTrue(self.send(Pseudo(path=("/", "/open")), patch=patch)[0].executed)

    def test_only_reads_and_only_http2(self):
        self.assertFalse(self.send(Pseudo(path=("/x",)), method="POST")[0].executed)
        self.assertFalse(self.send(Pseudo(path=("/x",)), body=b"a")[0].executed)
        got, pair = self.send(Pseudo(path=("/x",)))
        self.assertEqual((got.executed, pair.seen), (True, [("GET", "/x")]))


if __name__ == "__main__":
    unittest.main()
