"""session_import on files made to hurt it: each is refused or read within a bound, never a crash,
and no error quotes it. Time limits are wide: they tell linear from quadratic, not fast from slow."""
from __future__ import annotations

import base64
import gzip
import json
import logging
import time
import tracemalloc
import unittest

from harness import session_import, session_import_readers
from harness.session_import_readers import MAX_BODY, MAX_ENTRIES, MAX_FILE_BYTES, ImportRefused
from harness.testing_fixtures import session_recordings as rec
from harness.testing_fixtures.session_recordings import row

BASE = "http://shop.test:8080"
SLOW = 90.0


def load(data, **kw):
    return session_import.import_recordings([data], target=BASE, allowed_hosts=["shop.test"], **kw)


def reasons(imported):
    return {r["reason"]: r["requests"] for r in
            session_import.preview(imported, session_import.select(imported))["left_out"]}


class HostileFileTests(unittest.TestCase):
    def setUp(self):
        self.began = time.monotonic()
        self.addCleanup(lambda: self.assertLess(time.monotonic() - self.began, SLOW))

    def test_deep_nesting(self):
        for data in (b'{"log": {"entries": ' + b"[" * 900_000 + b"]" * 900_000 + b"}}", b'{"a":' * 500_000 + b"1" + b"}" * 500_000):
            with self.assertRaisesRegex(ImportRefused, "nested too deeply"):
                load(data)
        with self.assertRaises(ImportRefused):
            load(b"<items>" + b"<a>" * 200_000 + b"</a>" * 200_000 + b"</items>")

    def test_folders_in_folders(self):
        item = {"name": "r", "request": BASE + "/deep"}
        for _ in range(200):
            item = {"name": "f", "item": [item]}
        self.assertEqual(reasons(load(rec.collection([item, {"name": "r", "request": BASE + "/a"}]))), {"unreadable": 1})

    def test_one_string_of_fifty_megabytes(self):
        data = rec.har([row(BASE + "/a", answer="z" * (MAX_FILE_BYTES - 2000))])
        self.assertLessEqual(len(data), MAX_FILE_BYTES)
        one = load(data).captures[0].exchange
        self.assertEqual((len(one.response_body), one.completeness), (MAX_BODY, "truncated"))
        with self.assertRaisesRegex(ImportRefused, "larger than 50 MB"):
            load(data + b" " * 2100)

    def test_a_million_tiny_entries(self):
        imported = load(b'{"log": {"entries": [' + b"{}," * 999_999 + b"{}]}}")
        self.assertEqual(imported.entries, 1_000_000)
        self.assertEqual(reasons(imported), {"over_limit": 1_000_000 - MAX_ENTRIES, "unreadable": MAX_ENTRIES})
        imported = load(b'{"item": [' + b"{}," * 999_999 + b"{}]}")
        self.assertEqual(reasons(imported)["over_limit"], 1_000_000 - MAX_ENTRIES)
        imported = load(b"<items>" + b"<item/>" * 1_000_000 + b"</items>")
        self.assertEqual(reasons(imported), {"over_limit": 1_000_000 - MAX_ENTRIES, "unreadable": MAX_ENTRIES})

    def test_more_structure_than_memory_should_hold(self):
        for data in (b'{"log": {"entries": [' + b"{}," * 5_000_000 + b"{}]}}", b'{"a": [' + b'"b",' * 9_000_000 + b"1]}",
                     b"<items>" + b"<a/>" * 5_000_000 + b"</items>"):
            with self.assertRaisesRegex(ImportRefused, "more structure"):
                load(data)

    def test_a_full_recording_of_twenty_thousand_users(self):
        rows = [row(f"{BASE}/a?n={n}", headers=[("Cookie", f"sid=fake-{n}; device_id=fake-d")]) for n in range(MAX_ENTRIES)]
        imported = load(rec.har(rows))
        self.assertEqual(len(imported.identities), MAX_ENTRIES)
        shown = session_import.preview(imported, session_import.select(imported))
        self.assertEqual(shown["taken"], 200)

    def test_wrong_types_everywhere(self):
        good = rec.har_entry(row(BASE + "/good", "POST", body="a=1", at=1.0))
        wrong = (None, True, 7, -1.5, "text", [], [1], [None], {}, {"name": 1}, [{"name": "a"}], [{"name": 1, "value": 2}])
        entries = list(wrong)

        def places(node, path=()):
            if isinstance(node, dict):
                for key, value in node.items():
                    yield (*path, key)
                    yield from places(value, (*path, key))
        for path in places(good):
            for value in wrong:
                bad = json.loads(json.dumps(good))
                at = bad
                for key in path[:-1]:
                    at = at[key]
                at[path[-1]] = value
                entries.append(bad)
        imported = load(rec.har_of([*entries, good]))
        self.assertGreater(len(entries), 300)
        self.assertIn(BASE + "/good", {c.exchange.url for c in imported.captures})
        session_import.run_inputs(imported, session_import.select(imported))
        item = {"name": "r", "event": [{"script": {"exec": ["x"]}}], "variable": [{"key": "a", "value": "b"}],
                "request": {"method": "POST", "url": {"raw": BASE + "/a/:id", "variable": [{"key": "id", "value": "1"}]},
                            "header": [{"key": "A", "value": "b"}], "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "t"}]},
                            "body": {"mode": "graphql", "graphql": {"query": "q", "variables": "{}"}}},
                "response": [{"code": 200, "header": [], "body": "x", "originalRequest": {"method": "GET", "url": BASE + "/a"}}]}
        items = list(wrong)
        for path in places(item):
            for value in wrong:
                bad = json.loads(json.dumps(item))
                at = bad
                for key in path[:-1]:
                    at = at[key]
                at[path[-1]] = value
                items.append(bad)
        self.assertTrue(load(rec.collection(items, auth=7, variable="x", event={})).captures)
        for value in wrong:
            with self.subTest(top=value), self.assertRaises(ImportRefused):
                load(json.dumps(value).encode())

    def test_a_dtd_is_refused_unless_it_is_burps_own(self):
        rows = [row(BASE + "/a", answer="<!DOCTYPE html><p>a page</p>")]
        for encoded in (True, False):       # a page's own <!DOCTYPE> is text
            self.assertEqual(load(rec.burp(rows, encoded=encoded)).captures[0].exchange.response_body, rows[0]["answer"])
        laughs = '<!DOCTYPE items [<!ENTITY a "ha"><!ENTITY b "&a;&a;&a;">]>'
        for dtd in (laughs, '<!DOCTYPE items SYSTEM "http://evil.example/x.dtd">', '<!DOCTYPE items [<!ENTITY x SYSTEM "file:///etc/passwd">]>',
                    "<!DOCTYPE items [<!ELEMENT items (item*)> %remote; ]>", "<!-- c -->" + laughs, rec.BURP_DTD + laughs, "<!ENTITY a 'b'>"):
            with self.subTest(dtd[:60]), self.assertRaisesRegex(ImportRefused, "DTD|not a Burp"):
                load(rec.burp(rows, dtd=dtd))
        with self.assertRaises(ImportRefused):
            load(rec.burp(rows, dtd=laughs).decode().encode("utf-16"))

    def test_a_compressed_bomb_stops_at_the_limit(self):
        bomb = base64.b64encode(gzip.compress(b"A" * 50_000_000)).decode()
        entry = rec.har_entry(row(BASE + "/a", answer_headers=[("Content-Encoding", "gzip"), ("Content-Type", "text/plain")]))
        entry["response"]["content"].update(text=bomb, encoding="base64")
        entries = []
        for n in range(420):
            one = json.loads(json.dumps(entry))
            one["request"]["url"] = f"{BASE}/a?n={n}"
            entries.append(one)
        imported = load(rec.har_of(entries))
        sizes = [len(c.exchange.response_body) for c in imported.captures]
        self.assertEqual(max(sizes), MAX_BODY)
        self.assertLessEqual(sum(sizes), session_import_readers.MAX_BODIES)
        self.assertEqual({c.exchange.completeness for c in imported.captures}, {"truncated"})

    def test_unpacking_never_holds_the_whole_bomb(self):
        bomb = gzip.compress(b"A" * 150_000_000)
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        text, state = session_import_readers.body_reader(bomb, "text/plain", "gzip")(MAX_BODY)
        self.assertEqual((len(text), state), (MAX_BODY, "truncated"))
        self.assertLess(tracemalloc.get_traced_memory()[1], 20_000_000)

    def test_a_line_break_or_control_character_in_a_header_leaves_the_request_out(self):
        for name, value in (("X-A", "1\r\nX-B: 2"), ("X-A", "1\n2"), ("X-A", "1\r2"), ("X-A\r\nX-B", "1"), ("X A", "1"), ("", "1"),
                            ("X-A", "\x00"), ("Host", "a\r\nX-B: 2"), ("Cookie", "sid=1\r\nX-B: 2")):
            with self.subTest(name=name, value=value):
                self.assertEqual(reasons(load(rec.har([row(BASE + "/a", headers=[(name, value)])]))), {"bad_header": 1})
        self.assertEqual(reasons(load(rec.har([row(BASE + "/a", answer_headers=[("X-A", "1\r\nX-B: 2")])]))), {"bad_header": 1})
        folded = rec.burp([row(BASE + "/a", headers=[("X-A", "1\r\n X-B: 2")])])
        self.assertEqual(reasons(load(folded)), {"bad_header": 1})
        item = {"request": {"method": "GET", "url": BASE + "/a", "header": [{"key": "X-A", "value": "{{v}}"}]}}
        self.assertEqual(reasons(load(rec.collection([item]), environment=rec.environment({"v": "1\r\nX-B: 2"}))), {"bad_header": 1})
        item["request"] = {"method": "GET", "url": BASE + "/{{v}}"}
        self.assertEqual(reasons(load(rec.collection([item]), environment=rec.environment({"v": "1\r\nX-B: 2"}))), {"unreadable": 1})
        for url in (BASE + "/a\r\nX: y", BASE + "/a b"):
            self.assertEqual(reasons(load(rec.har([row(url)]))), {"unreadable": 1})

    def test_many_header_lines_and_cookies(self):
        many = [("X-A", "b")] * 400_000
        for data in (rec.har([row(BASE + "/a", headers=many)]), rec.burp([row(BASE + "/a", headers=many)]),
                     rec.har([row(BASE + "/a", answer_headers=many)])):
            self.assertEqual(reasons(load(data)), {"over_limit": 1})
        for cookies in (50_000, 21):
            jar = "; ".join(f"session{n}=fake" for n in range(cookies))
            self.assertEqual(reasons(load(rec.har([row(BASE + "/a", headers=[("Cookie", jar)])]))), {"over_limit": 1})

    def test_variables_that_name_each_other_do_not_grow_without_end(self):
        def item(name):
            return {"request": {"method": "GET", "url": BASE + "/" + name, "header": [{"key": "X-A", "value": "{{" + name + "}}"}]}}
        for leaf in ("x" * 50, "{{gone}}", "{{v0}}"):
            values = {f"v{n}": f"{{{{v{n + 1}}}}}" * 5_000 for n in range(9)} | {"v9": leaf}
            imported = load(rec.collection([item("v0"), item("v8")]), environment=rec.environment(values))
            self.assertEqual(reasons(imported), {"missing_variable": 2}, leaf)
        values = {"big": "y" * 60_000, "v0": "{{big}}{{big}}"}     # v0 is past what one value may hold
        self.assertEqual(reasons(load(rec.collection([item("v0")]), environment=rec.environment(values))), {"missing_variable": 1})
        for times, taken in ((1000, 0), (4, 416)):      # one request too long; all of them together too long
            body = {"method": "POST", "url": BASE + "/a", "body": {"mode": "raw", "raw": "{{big}}" * times}}
            imported = load(rec.collection([{"request": body}] * 1_000), environment=rec.environment(values))
            self.assertEqual(reasons(imported)["over_limit"], 1_000 - taken)

    def test_text_for_a_terminal_has_no_control_character(self):
        name = "\x1b[2Jevil\n"
        with self.assertLogs("harness", logging.INFO) as logs:
            imported = load(rec.collection([{"request": BASE + "/{{" + name + "}}"},
                                            {"request": {"url": BASE + "/a", "auth": {"type": name}}}]))
        text = json.dumps(session_import.preview(imported, session_import.select(imported)), ensure_ascii=False) + str(logs.output)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\\u001b", text)
        self.assertIn("?[2Jevil", text)


if __name__ == "__main__":
    unittest.main()
