"""Practice targets (engagement.practice_targets): which address is one, and that the run's transport asks at every
send and every redirect of a check that may run there only. Real sockets on 127.0.0.1."""
from __future__ import annotations

import asyncio
import http.server
import threading
import unittest
from pathlib import Path
from unittest import mock

import yaml

from harness import practice_targets
from harness.run_context import AddressPins, RunContext, TypedRequest
from harness.run_context_requests import binary_request
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import upload_probe_files as files

setUpModule, tearDownModule = module_temp_store()
LEG = "upload_active"
GATE = {"active_enabled": True, "allow_mutating_replay": True, "mutating_ceiling_by_check": {LEG: 20}}


class _Server:
    """Keeps (method, host name, path, body) of every request; /away?to=... redirects."""

    def __enter__(self):
        seen = self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                seen.append((self.command, self.headers["Host"].rsplit(":", 1)[0], self.path, body))
                away = self.path.partition("?to=")[2]
                self.send_response(302 if away else 200)
                if away:
                    self.send_header("Location", away)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
            do_GET = do_POST = _serve

            def log_message(self, *args):
                pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def hosts(self):
        return [host for _, host, _, _ in self.seen]


def _run(listed=("127.0.0.1",), resolver=lambda host: "127.0.0.1", hosts=("127.0.0.1", "shop.test", "other.test")):
    run = RunContext.create(allowed_hosts=list(hosts), gate_config=GATE, config={"engagement": {"practice_targets": list(listed)}})
    run.address_pins = AddressPins(resolver)
    return run


def _get(run, *urls, leg=LEG, redirects=0):
    async def go():
        return [await run.target_transport().execute(TypedRequest("GET", url), capability=leg, max_redirects=redirects)
                for url in urls]
    return asyncio.run(go())


class TheRule(unittest.TestCase):
    def test_which_address_counts(self):
        run = _run(["shop.test", {"host": "Lab.test.", "resettable": True}, "10.0.0.7", "127.0.0.1"])
        for url, counts, reset in (
                ("http://127.0.0.1:81/a", True, False), ("http://[::1]/", False, False), ("http://127.0.0.2/", False, False), ("https://shop.test/", True, False),
                ("http://SHOP.test./", True, False), ("http://lab.test:8080/", True, True), ("http://10.0.0.7/", True, False),
                ("http://localhost/", False, False), ("http://a.shop.test/", False, False), ("http://shop.test.evil.example/", False, False),
                ("http://shop.test@other.test/", False, False), ("http://127.1/", False, False), ("http://10.0.0.8/", False, False),
                ("file:///etc/hosts", False, False), ("", False, False), ("http://[bad/", False, False)):
            with self.subTest(url=url):
                self.assertEqual(practice_targets.is_practice_target(run, url), counts)
                self.assertEqual(practice_targets.can_be_reset(run, url), reset)
                self.assertEqual(bool(practice_targets.refusal(run, url)), not counts)

    def test_loopback_does_not_count_by_itself(self):
        with _Server() as s:
            url = f"http://127.0.0.1:{s.port}/"
            for listed in ([], ["shop.test"]):
                self.assertIn("no practice target", _get(_run(listed), url)[0].error)
            self.assertEqual(s.seen, [])
            self.assertTrue(_get(_run(["127.0.0.1"]), url)[0].ok)

    def test_a_listed_name_needs_the_address_pin(self):
        run = _run(["shop.test", "127.0.0.1"])
        run.address_pins = None
        self.assertIn("pin_connect_address", practice_targets.refusal(run, "http://shop.test/"))
        self.assertEqual(practice_targets.refusal(run, "http://127.0.0.1/"), "")

    def test_shipped_empty_and_strictly_read(self):
        shipped = yaml.safe_load((Path(practice_targets.__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        self.assertEqual(shipped["engagement"]["practice_targets"], [])
        from harness.config_schema import validate_config
        self.assertFalse([e for e in validate_config(shipped).errors if "practice" in e])

        def problems(value):
            return practice_targets.config_problems({"engagement": {"practice_targets": value}})
        self.assertEqual(problems(["shop.test", "::1", {"host": "lab.test", "resettable": True}]), [])
        for bad in ("*.test", "*", "http://shop.test", "shop.test:80", "shop.test/a", "10.0.0.0/8", "127.1", "", 7, None,
                    {"host": "a.test", "reset": True}, {"host": "a.test", "resettable": "yes"}, {"resettable": True}):
            with self.subTest(bad=bad):
                self.assertEqual(len(problems([bad])), 1)
                shipped["engagement"]["practice_targets"] = [bad]
                self.assertTrue(any("practice" in str(e) for e in validate_config(shipped).errors))
        self.assertEqual(len(problems("shop.test")), 1)


class EverySend(unittest.TestCase):
    def test_listed_goes_out_and_unlisted_does_not_even_when_it_is_loopback(self):
        with _Server() as s:
            run = _run(["shop.test"])
            good, bad = _get(run, f"http://shop.test:{s.port}/", f"http://other.test:{s.port}/")
            self.assertTrue(good.ok)
            self.assertFalse(bad.executed)
            self.assertIn("no practice target", bad.error)
            self.assertEqual(s.hosts(), ["shop.test"])

    def test_another_check_is_not_held(self):
        with _Server() as s:
            self.assertTrue(_get(_run(), f"http://other.test:{s.port}/", leg="cors")[0].ok)

    def test_a_redirect_to_another_host_is_not_followed(self):
        with _Server() as s:
            start = f"http://shop.test:{s.port}/away?to=http://other.test:{s.port}/there"
            out = _get(_run(["shop.test"]), start, redirects=3)[0]
            self.assertFalse(out.ok)
            self.assertEqual(s.hosts(), ["shop.test"])
            _get(_run(["shop.test"]), start, redirects=3, leg="cors")
            self.assertEqual(s.hosts(), ["shop.test", "shop.test", "other.test"])       # the control: others follow it

    def test_a_name_that_changes_its_address_stays_at_the_first(self):
        answers = iter(["127.0.0.1", "127.0.0.9", "127.0.0.9"])
        with _Server() as s:
            url = f"http://shop.test:{s.port}/"
            first, second = _get(_run(["shop.test"], lambda host: next(answers)), url, url)
            self.assertTrue(first.ok and second.ok)
            self.assertEqual(len(s.seen), 2)
            self.assertEqual(next(answers), "127.0.0.9")        # asked once only

    def test_without_the_question_in_the_transport_the_send_would_go_out(self):
        with _Server() as s, mock.patch.object(practice_targets, "send_refusal", lambda *a: ""):
            self.assertTrue(_get(_run(), f"http://other.test:{s.port}/")[0].ok)


class BinaryBodies(unittest.TestCase):
    def test_the_bytes_arrive_and_policy_reads_their_text(self):
        data = files.photo()[0] + files.archive("zip", {"a.txt": b"a", "../b.txt": b"b"})
        with _Server() as s:
            run = _run()

            async def go():
                return await run.target_transport().execute(
                    binary_request("POST", f"http://127.0.0.1:{s.port}/up", {"Content-Type": "image/jpeg"}, data), capability=LEG, case_ref="f1")
            self.assertTrue(asyncio.run(go()).ok)
            self.assertEqual(s.seen[0][3], data)

    def test_bytes_that_are_not_what_policy_read_are_not_sent(self):
        with _Server() as s:
            run = _run()
            request = TypedRequest("POST", f"http://127.0.0.1:{s.port}/up", body="harmless", raw_body=b"something else")

            async def go():
                return await run.target_transport().execute(request, capability=LEG, case_ref="f1")
            out = asyncio.run(go())
            self.assertFalse(out.ok or out.executed)
            self.assertIn("not sent", out.error)
            self.assertEqual(run.gate.mutating_headroom("f1", LEG)[1], 0)       # and no write was counted
            self.assertEqual(s.seen, [])

    def test_a_body_the_run_changed_is_not_sent_and_raises_nothing(self):
        from types import SimpleNamespace

        from harness import withheld_values
        from harness.validators.send_failures import SendFailures

        def fill(url, headers, body, live):
            return SimpleNamespace(missing=(), reason="", url=url, headers=headers, body=body.replace("old", "new") if body else body)
        with _Server() as s, mock.patch.object(withheld_values, "fill", fill):
            run = _run()
            request = binary_request("POST", f"http://127.0.0.1:{s.port}/up", {}, b"old\xff\x00")

            async def go():
                return await run.target_transport().execute(request, capability=LEG, case_ref="f1")
            out = asyncio.run(go())
            self.assertEqual((out.outcome, s.seen), ("blocked", []))
            failures = SendFailures(attempted=1)
            failures.outcome("POST /up", out)
            self.assertEqual(failures.result("x", "y", "z").status, "blocked")


class HarmlessFiles(unittest.TestCase):
    def test_archives_go_one_level_up_at_most(self):
        for name in ("../../a.txt", "/a.txt", "C:a.txt", "..\\a.txt", "a/../../b.txt", "../", ".."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                files.archive("tar", {name: b"x"})
        with self.assertRaises(ValueError):
            files.archive("tar", {"a.txt": b"x"}, ("l.txt", "passwd"))

    def test_a_place_is_found_in_its_own_picture_only(self):
        (one, here), (two, there), (none, nowhere) = files.photo(), files.photo(), files.photo(False)
        self.assertTrue(files.same_place(one, here) and files.same_place(two, there))
        self.assertFalse(files.same_place(one, there) or files.same_place(none, nowhere))

    def test_a_file_never_holds_the_result_it_would_print(self):
        for language in files.LANGUAGES:
            c = files.Computed()
            self.assertNotIn(str(c.a * c.b), c.text(language) + c.plain() + c.script())


if __name__ == "__main__":
    unittest.main()
