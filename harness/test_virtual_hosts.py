"""Other sites at the same address (harness/virtual_hosts.py), against servers in memory, and
the rule the run's transport applies to every host name (run_context_send.host_name_refusal)."""
import asyncio
import datetime
import random
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

from harness import global_throttle, virtual_hosts
from harness.answer_difference import Answer
from harness.run_context import RunContext, TypedRequest
from harness.run_observations import RunObservations, certificate_names
from harness.testing_fixtures.fake_store import module_temp_store
from harness.virtual_hosts import candidate_names, examine, linked_hosts, random_host

setUpModule, tearDownModule = module_temp_store()

NAME = "admin.shop.example"


def examined(site, name=NAME):
    """examine() against `site(host) -> text | (status, text[, headers])`; (proof, hosts asked)."""
    asked = []

    async def ask(host, is_random):
        asked.append((host, is_random))
        got = site(host)
        got = (200, got) if isinstance(got, str) else got
        return Answer(got[0], got[1], got[2] if len(got) > 2 else {}, (host, host.partition(".")[0]))
    return asyncio.run(examine(name, ask)), asked


class ExamineTests(unittest.TestCase):
    def test_a_site_of_its_own_is_proved(self):
        proof, asked = examined(lambda h: "<h1>Staff</h1>" if h == NAME else "<h1>Shop</h1>")
        self.assertEqual((proof["host"], proof["with_name"], proof["with_random_names"]), (NAME, 12, 12))
        self.assertEqual({h.partition(".")[2] for h, _ in asked}, {"shop.example"})
        self.assertEqual({h for h, is_random in asked if not is_random}, {NAME})

    def test_servers_that_answer_any_name_give_nothing(self):
        for site in (lambda h: "<h1>Shop</h1>", lambda h: f"<h1>Welcome to {h}</h1>",
                     lambda h: f"<p>no tenant {h.partition('.')[0]}</p>", lambda h: f"<p>{h.partition('.')[0][:3]}</p>",
                     lambda h: (301, "", {"location": f"https://{h}/"}), lambda h: (421, "misdirected"),
                     lambda h: f"<p>{random.random()}</p>"):
            self.assertIsNone(examined(site)[0])
        for _ in range(200):
            self.assertIsNone(examined(lambda h: random.choice(["<p>a</p>", "<p>b</p>"]))[0])

    def test_a_refusal_for_the_name_is_no_site(self):
        proof, asked = examined(lambda h: (403, "no") if h == NAME else "shop")
        self.assertEqual((proof, len(asked)), (None, 4))

    def test_the_random_name_of_a_short_name_is_below_it(self):
        self.assertTrue(random_host("shop.example").endswith(".shop.example"))
        self.assertTrue(random_host(NAME).endswith(".shop.example"))
        self.assertNotEqual(random_host(NAME), NAME)


class CandidateTests(unittest.TestCase):
    def names(self, entries, named=None, base="http://shop.example:8080/"):
        run = RunContext.create(allowed_hosts=entries)
        return candidate_names(base, entries, named or {}, run.scope.in_scope)

    def test_only_names_in_scope(self):
        found = self.names(["shop.example", "admin.shop.example"],
                           {"evil.example": "certificate", "admin.shop.example": "link", "10.0.0.1": "link"})
        self.assertEqual(found, {"admin.shop.example": "scope"})

    def test_a_scope_entry_for_another_port_is_another_service(self):
        self.assertEqual(self.names(["shop.example", "admin.shop.example:9000"]), {})

    def test_addresses_words_and_the_site_itself_are_no_candidates(self):
        self.assertEqual(self.names(["shop.example", "127.0.0.1", "localhost", "::1"]), {})

    def test_links_name_hosts(self):
        text = "<a href='https://a.shop.example/x'> //b.shop.example:81/ http://user@c.example/ https://d.example.evil@"
        self.assertEqual(linked_hosts(text), ["a.shop.example", "b.shop.example"])


class ObservedNameTests(unittest.TestCase):
    def test_a_redirect_and_a_certificate_name_hosts(self):
        seen = RunObservations()
        seen.observe(method="GET", url="http://shop.example/", status=302,
                     headers={"Location": "https://login.shop.example/in"}, body_fn=str)
        stream = SimpleNamespace(get_extra_info=lambda what: SimpleNamespace(getpeercert=lambda binary_form: _certificate()))
        for _ in range(2):
            seen.observe_certificate("https://shop.example/", SimpleNamespace(extensions={"network_stream": stream}))
        seen.observe_certificate("https://b.example/", SimpleNamespace(extensions={}))
        self.assertEqual(seen.named_hosts(), {"login.shop.example": "redirect", "staff.shop.example": "certificate"})

    def test_a_certificate_without_names_is_ignored(self):
        self.assertEqual(certificate_names(_certificate()), ["staff.shop.example"])
        with self.assertRaises(ValueError):
            certificate_names(b"\x30\x00")


def _certificate() -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([])
    day = datetime.datetime(2026, 1, 1)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(day).not_valid_after(day + datetime.timedelta(days=9000))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("staff.shop.example"),
                                                        x509.DNSName("*.shop.example")]), critical=False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))


class TransportRuleTests(unittest.TestCase):
    """What reaches a server: the Host header of every request a run sends for a host name."""

    def setUp(self):
        hosts = self.hosts = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hosts.append(self.headers["Host"])
                self.send_response(302)
                self.send_header("Location", "/next")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        stats = global_throttle.throttle.stats()
        self.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                        stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)

    def send(self, host, scope=("127.0.0.1", NAME), session=False, config=None, **kw):
        async def go():
            async with RunContext.create(allowed_hosts=list(scope), config=config) as run:
                run.sessions.register("a", "a", {"Authorization": "Bearer t"}, allowed_origins=[self.url])
                return await run.target_transport().execute(
                    TypedRequest("GET", self.url, host_name=host, **kw), capability="hidden_vhosts",
                    session_ref="a" if session else None)
        return asyncio.run(go())

    def test_a_name_in_scope_is_the_host_header_and_no_redirect_is_followed(self):
        out = self.send(NAME)
        self.assertEqual((out.status, self.hosts), (302, [NAME]))

    def test_an_ordinary_request_keeps_its_own_host(self):
        self.send("")
        self.assertEqual(self.hosts, [self.url[7:-1]] * 6)      # and follows its redirects

    def test_what_is_never_sent(self):
        for host, kw in (("other.shop.example", {}), ("evil.example", {"random_name": True}),
                         ("x.y.shop.example", {"random_name": True}), ("bad host", {}), (NAME.upper(), {}),
                         (NAME + ":80", {}), ("a\r\nX: y.shop.example", {"random_name": True}), ("localhost", {}),
                         (NAME, {"session": True})):
            with self.subTest(host, **kw):
                self.assertFalse(self.send(host, **kw).executed)
        self.assertFalse(self.send("x.example", scope=("127.0.0.1", "shop.example"), random_name=True).executed)
        self.assertFalse(self.send("x.agency.gov", scope=("127.0.0.1", "y.agency.gov"), random_name=True).executed)
        self.assertEqual(self.hosts, [])

    def test_a_random_name_in_the_domain_of_a_scope_entry_is_sent(self):
        self.assertTrue(self.send("bcdfg.shop.example", random_name=True).executed)
        self.assertEqual(self.hosts, ["bcdfg.shop.example"])

    def test_the_target_policy_sees_the_name(self):
        terms = {"engagement_terms": {"excluded_hosts": [NAME]}}
        self.assertFalse(self.send(NAME, config=terms).executed)
        self.assertEqual(self.hosts, [])
        self.assertTrue(self.send("", config=terms).executed)


if __name__ == "__main__":
    unittest.main()
