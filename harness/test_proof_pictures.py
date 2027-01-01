"""Pictures of the page that proved a browser finding, in a real Chromium against a page of
this test: off by default, no extra request, secrets covered or no picture, kept only for a
proof and deleted with the evidence. And recorded tool output as asciinema files."""
from __future__ import annotations

import asyncio
import hashlib
import json
import struct
import tempfile
import threading
import unittest
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from harness import browser_driver, evidence_ledger, proof_pictures, store, terminal_recording
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, bind_case
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.testing_fixtures.server_app import auth_client, make_app
from harness.tool_artifacts import record_tool_exchange
from harness.validators.browser_xss_validator import BrowserXssValidator

setUpModule, tearDownModule = module_temp_store()    # a server app opens the cache too
SECRET = "session-Secret-0042"
CASE = "case-picture"


class _Site(BaseHTTPRequestHandler):
    """/x shows `q` unescaped and `extra`, a piece of page the test chooses."""
    hits: list[str] = []
    extra = ""

    def do_GET(self):
        type(self).hits.append(self.path)
        query = parse_qs(urlsplit(self.path).query)
        body = f"<body style='background:#fff'>{type(self).extra}<p>{query.get('q', [''])[0]}</p></body>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def pixels(png: bytes) -> tuple[int, int, set[bytes]]:
    """(width, height, the colours) of an 8-bit RGB(A) PNG without interlacing."""
    width, height, depth, kind = struct.unpack(">IIBB", png[16:26])
    size, at, data = {2: 3, 6: 4}[kind], 8, b""
    assert depth == 8
    while at < len(png):
        length, name = struct.unpack(">I4s", png[at:at + 8])
        data += png[at + 8:at + 8 + length] if name == b"IDAT" else b""
        at += 12 + length
    raw, row, colours, stride = zlib.decompress(data), bytearray(width * size), set(), width * size + 1
    for y in range(height):
        filtered, before, line = raw[y * stride], row, bytearray(raw[y * stride + 1:(y + 1) * stride])
        for x in range(len(line)):
            left, up = line[x - size] if x >= size else 0, before[x]
            corner = before[x - size] if x >= size else 0
            guess = left + up - corner
            paeth = min((left, up, corner), key=lambda v: abs(guess - v))
            line[x] = (line[x] + (0, left, up, (left + up) // 2, paeth)[filtered]) & 255
        row = line
        colours.update(bytes(line[x:x + 3]) for x in range(0, len(line), size))
    return width, height, colours


@unittest.skipUnless(chromium_available(), NOT_INSTALLED)
class PictureTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp_store(self, loop_guard="")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        _Site.hits, _Site.extra = [], ""

    async def prove(self, extra="", *, headers=None, **section):
        """(result, the run, the digests of the pictures kept) of one real XSS check."""
        _Site.hits, _Site.extra = [], extra
        gate = {"active_enabled": True}
        run = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=gate, config={
            "validators": gate, "evidence_pictures": {"enabled": True, **section}})
        run.pacing_exempt = True
        self.addAsyncCleanup(run.aclose)
        check = bind_case(BrowserXssValidator(wait_ms=200, run_context=run), CASE)
        result = await check.validate(
            Finding(vulnerability_class="xss", confidence=0.5, summary="s", evidence="e", suggested_test="t",
                    basis="derived"),
            HttpExchange(url=f"{self.base}/x?q=1", method="GET", request_headers=headers or {}, response_status=200))
        return result, run, self.kept()

    @staticmethod
    def kept():
        events = evidence_ledger.ledger_from_store(CASE).events_for(CASE)
        return [e.data["response_blob"] for e in events if (e.data or {}).get("tool") == proof_pictures.TOOL]

    async def test_off_takes_none_and_on_sends_no_further_request(self):
        result, _, kept = await self.prove(enabled=False)
        self.assertTrue(result.confirmed)
        self.assertEqual(kept, [])
        without = [urlsplit(h).path for h in _Site.hits]
        result, _, kept = await self.prove()
        self.assertTrue(result.confirmed)
        self.assertEqual(len(kept), 1)
        self.assertEqual([urlsplit(h).path for h in _Site.hits], without)
        picture = store.get_evidence_blob(kept[0])
        self.assertTrue(proof_pictures.is_picture(picture))
        self.assertEqual(hashlib.sha256(picture).hexdigest(), kept[0])

    async def test_fields_and_known_secrets_are_black_in_the_picture(self):
        """Red text and a red field: covered, no red is left. The control keeps its red."""
        red = "<b style='color:#f00;font-size:40px'>{}</b>"
        _, _, [covered] = await self.prove(
            red.format(f"id {SECRET}") + "<input type=password value=x style='background:#f00;width:300px;height:60px'>",
            headers={"Cookie": f"sid={SECRET}; a=b"})
        _, _, colours = pixels(store.get_evidence_blob(covered))
        self.assertNotIn(b"\xff\x00\x00", colours)
        self.assertIn(b"\x00\x00\x00", colours)
        _, _, kept = await self.prove(red.format("nothing secret"), headers={"Cookie": f"sid={SECRET}; a=b"})
        self.assertIn(b"\xff\x00\x00", pixels(store.get_evidence_blob(kept[-1]))[2])

    async def test_no_picture_when_a_secret_shape_is_left_on_the_page(self):
        result, _, kept = await self.prove("<p>api_key=AKx81mmQpq77zzTT19</p>")
        self.assertTrue(result.confirmed)
        self.assertEqual(kept, [])

    async def test_size_and_number_are_limited(self):
        self.assertEqual((await self.prove(max_bytes=100))[2], [])
        self.assertEqual((await self.prove(max_per_run=0))[2], [])

    async def test_a_page_that_proves_nothing_leaves_no_picture(self):
        _, run, _ = await self.prove()
        before, blobs = self.kept(), len(list(store.iter_evidence_blobs()))
        obs = await browser_driver.PlaywrightDriver().visit(
            f"{self.base}/x?q=<script>console.log('other')</script>", wait_ms=100, scope=run.scope, gate=run.gate,
            budget=run.budget, run_context=run)
        self.assertTrue(proof_pictures.is_picture(obs.picture))     # taken, and dropped with the observation
        self.assertEqual((self.kept(), len(list(store.iter_evidence_blobs()))), (before, blobs))

    async def test_it_is_served_with_the_token_only_and_only_if_it_is_a_picture(self):
        _, _, [digest] = await self.prove()
        other = store.put_evidence_blob(b"{}")

        def get(name, **kwargs):
            return auth_client(app, **kwargs).get(f"/evidence/pictures/{name}")
        app = await asyncio.to_thread(make_app)
        answer = await asyncio.to_thread(get, digest)
        self.assertEqual((answer.status_code, answer.headers["content-type"], answer.content),
                         (200, "image/png", store.get_evidence_blob(digest)))
        self.assertEqual((await asyncio.to_thread(lambda: get(digest, authorized=False))).status_code, 401)
        for name in (other, "0" * 64, "x"):
            self.assertEqual((await asyncio.to_thread(get, name)).status_code, 404)


class RefusalTests(unittest.IsolatedAsyncioTestCase):
    """What the real page above cannot show: a page that hides a secret from the search, or changes."""

    @staticmethod
    def page(texts, *, found=1):
        async def next_text(**_):
            return texts.pop(0) if len(texts) > 1 else texts[0]

        async def count():
            return found

        async def shot(**kwargs):
            return proof_pictures.PNG + b"x"
        async def session(page):
            return SimpleNamespace(send=drawn, detach=count)

        async def drawn(*_):
            return {"strings": ["BODY", texts[0]], "documents": [{"nodes": {"parentIndex": [-1], "nodeName": [0], "attributes": [[]]},
                                                                  "layout": {"nodeIndex": [0], "text": [1]}}]}
        return SimpleNamespace(locator=lambda s: SimpleNamespace(inner_text=next_text), context=SimpleNamespace(new_cdp_session=session),
                               get_by_text=lambda s: SimpleNamespace(count=count), screenshot=shot)

    async def test_each_doubt_means_no_picture(self):
        for texts, found, why in ((["a"], 1, ""), ([f"a {SECRET}"], 1, ""), ([f"a {SECRET}"], 0, "could not be covered"),
                                  (["a", "b"], 1, "changed"), (["password=hunter2hunter2"], 1, "looks like a secret")):
            with self.subTest(texts=texts, found=found):
                picture, said = await proof_pictures._covered_picture(self.page(list(texts), found=found), {SECRET}, 100)
                self.assertEqual(bool(picture), not why)
                self.assertIn(why, said)

    @unittest.skipUnless(chromium_available(), NOT_INSTALLED)
    async def test_a_secret_the_page_draws_in_another_way(self):
        """A real page each. The control: the same page with another word gives a picture."""
        from playwright.async_api import async_playwright
        half = len(SECRET) // 2
        shadow = "<div id=h></div><script>h.attachShadow({mode:'%s'}).innerHTML='<p>WORD</p>'</script>"
        pages = {"open shadow": shadow % "open", "closed shadow": shadow % "closed", "style": "<style>p::before{content:'WORD'}</style><p>a</p>",
                 "list sign": "<style>li::marker{content:'WORD'}</style><ul><li>a</li></ul>", "missing picture": "<img src=x alt='WORD' width=300 height=40>"}
        covered = {"text": "<p>WORD</p>", "field": "<input value='WORD'>", "unseen sign": "<p>HALF&#8203;REST</p>", "parts": "<p><b>HALF</b><i>REST</i></p>"}
        async with async_playwright() as p:
            browser = await p.chromium.launch()
            try:
                page = await browser.new_page()
                for name, text in (pages | covered).items():
                    for word in (SECRET, "x" * len(SECRET)):
                        with self.subTest(page=name, word=word):
                            await page.set_content(text.replace("WORD", word).replace("HALF", word[:half]).replace("REST", word[half:]))
                            picture, said = await proof_pictures._covered_picture(page, {SECRET}, 10**6)
                            self.assertEqual(bool(picture), name in covered or word != SECRET, said)
                            if name in covered and word == SECRET:
                                self.assertNotEqual(picture, await page.screenshot(type="png", full_page=False))
            finally:
                await browser.close()

    def test_the_parts_of_a_credential_are_known(self):
        import base64
        basic = base64.b64encode(b"alice1:pass-word-1").decode()
        found = proof_pictures.secrets_of({"Authorization": f"Basic {basic}", "Cookie": f"sid={SECRET}; x=1", "Accept": "text/html"})
        self.assertLessEqual({SECRET, basic, "pass-word-1", "alice1"}, found)
        self.assertNotIn("text/html", found)


class RecordingTests(unittest.TestCase):
    OUTPUT = f"\x1b[31mfound\x1b[0m\x1b]52;c;aGk=\x07 one\r\nAuthorization: Bearer {SECRET}-abcdefgh\n\x1b]0;title\x07two\u202e"

    def check(self, text, command="$ tool --url x"):
        header, *events = map(json.loads, text.splitlines())
        self.assertEqual((header["version"], header["width"] > 0, header["height"] > 0), (2, True, True))
        self.assertIn("the times are not real", header["title"])
        self.assertEqual([e[1] for e in events], ["o"] * len(events))
        self.assertEqual([e[0] for e in events], sorted(e[0] for e in events))
        shown = "".join(e[2] for e in events)
        self.assertIn(command, shown)
        self.assertIn("found one", shown)
        for sign in ("\x1b", "\x07", "\u202e", SECRET, "aGk="):
            self.assertNotIn(sign, shown)

    def test_the_stored_record_of_a_finding(self):
        temp_store(self)
        run = SimpleNamespace(run_id="r", config=None)
        record_tool_exchange(run, CASE, tool="tool", url="https://h.test/", request={"command": ["tool", "--url", "x"]},
                             response={"stdout": self.OUTPUT}, complete=True)
        [text] = terminal_recording.of_finding(CASE)
        self.check(text)

    def test_a_saved_result_and_an_audit_log(self):
        record = {"command": "tool --url x", "output_head": self.OUTPUT}
        with tempfile.TemporaryDirectory() as folder:
            one, many, out = Path(folder) / "a.json", Path(folder) / "b.jsonl", Path(folder) / "out"
            one.write_text(json.dumps({"runs": [record, {"command": "x"}, {"stdout": "no command"}]}), encoding="utf-8")
            many.write_text(json.dumps(record) + "\n" + json.dumps(record) + "\n", encoding="utf-8")
            for source, count in ((one, 1), (many, 2)):
                self.assertEqual(terminal_recording.main(["--file", str(source), "--out", str(out)]), 0)
                self.assertEqual(len(list(out.iterdir())), count)
                self.check((out / "tool-run-1.cast").read_text(encoding="utf-8"))
            one.write_text("{}", encoding="utf-8")
            self.assertEqual(terminal_recording.main(["--file", str(one), "--out", str(out)]), 1)


class DeletionTests(unittest.TestCase):
    def test_a_host_wipe_deletes_the_picture_with_the_evidence(self):
        temp_store(self)
        from harness.testing_fixtures.report_site import HOST, ReportSite
        site = ReportSite()
        found = site.finding("xss", "/a", proven=True)
        run = SimpleNamespace(run_id="run-1", config=None, pictures_kept=0)
        run.run = run
        obs = SimpleNamespace(picture=proof_pictures.PNG + b"x")
        from unittest import mock
        with mock.patch("harness.tool_artifacts.case_run", return_value=(run, found.case_id)):
            digest = proof_pictures.keep(run, obs, url=site.url("/a"))
        self.assertEqual((obs.picture, store.get_evidence_blob(digest)), (b"", proof_pictures.PNG + b"x"))
        self.assertTrue(evidence_ledger.verify_ledger(check_blobs=True)["ok"])
        store.wipe_engagement(HOST)
        self.assertFalse(store.get_evidence_blob(digest))


if __name__ == "__main__":
    unittest.main()
