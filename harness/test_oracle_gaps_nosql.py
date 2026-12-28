"""Oracle gaps (nosql): two misses the leg had on a real NoSQL backend.

1. A route parameter fed into a server-side JavaScript filter (`$where`) was never
   probed: a GET whose only input is an id-like path segment was skipped unsent.
   The leg now sends equal-length JavaScript boolean suffixes on the segment and
   confirms only when true and false split (true wider, false like a missing id),
   the neutral suffixes answer like the captured id, and both repeat.
2. A write whose backend rejects `$eq` ("unrecognised operator") read as "plain
   strings". `{"$in": [v]}`, with the captured value v, proves the operator is
   evaluated while no object but the captured one can match. A backend that accepts
   only a negated operator is not detected on a write: showing it would change every
   other object.

Every probe goes through the run transport to a loopback fixture; controls: a
plain-string route, a punctuation-stripping echo route, a write backend that
rejects any object value, and the mutating ceiling.
"""
import asyncio
import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

import harness.coverage_manifest as cm
from harness.coverage_evidence_case import EvidenceCase, evidence_for
from harness.testing_fixtures.leg_fault import bound_test_names, outcomes_with_leg_severed
from harness import global_throttle
from harness.control_outcome import PARTIAL_COVERAGE, covers_case
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.validators.nosql_validator import NosqlValidator, path_id_segments
from harness.testing_fixtures.fake_store import module_temp_store

_REVIEWS = [{"shop": "s1001", "product": 1, "text": "fine"},
            {"shop": "s1001", "product": 1, "text": "good"},
            {"shop": "s2002", "product": 2, "text": "meh"}]
_NOTES = [{"id": "n-1", "message": "a"}, {"id": "n-2", "message": "b"},
          {"id": "n-3", "message": "c"}]
_QUOTED = re.compile(r"^(.*)' (\|\||&&) '(\w+)'=='(\w+)$")
_BARE = re.compile(r"^(\d+) (\|\||&&) (\d+)==(\d+)$")

# Its tests reach the store (a RunContext's ledger and proof writes, the exchange
# cache) without a temp_store of their own: a temporary one for the whole module.
setUpModule, tearDownModule = module_temp_store()


def _bool(left: bool, op: str, a: str, b: str) -> bool:
    return (left or a == b) if op == "||" else (left and a == b)


class _Backend(BaseHTTPRequestHandler):
    sent: list = []
    changed: set = set()    # the ids of the notes a PATCH updated

    def _reply(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).sent.append(("GET", self.path, ""))
        path = urlsplit(self.path).path
        parts = path.split("/")
        raw = unquote(parts[3]) if len(parts) > 3 else ""
        if path.startswith("/q/shops/"):
            # $where: "this.shop == '" + raw + "'"
            if "'" not in raw:
                rows = [r for r in _REVIEWS if r["shop"] == raw]
            else:
                m = _QUOTED.match(raw)
                if not m:
                    return self._reply(500, {"error": "SyntaxError: unexpected string"})
                rows = [r for r in _REVIEWS if _bool(r["shop"] == m[1], m[2], m[3], m[4])]
            return self._reply(200, {"data": rows})
        if path.startswith("/n/products/"):
            # $where: "this.product == " + raw
            if raw.isdigit():
                rows = [r for r in _REVIEWS if r["product"] == int(raw)]
            else:
                m = _BARE.match(raw)
                if not m:
                    return self._reply(500, {"error": "ReferenceError"})
                rows = [r for r in _REVIEWS
                        if _bool(r["product"] == int(m[1]), m[2], m[3], m[4])]
            return self._reply(200, {"data": rows})
        if path.startswith("/plain/shops/"):
            return self._reply(200, {"data": [r for r in _REVIEWS if r["shop"] == raw]})
        if path.startswith("/strip/orders/"):
            clean = re.sub(r"[^\w-]", "", raw)
            return self._reply(200, {"orderId": clean, "data": [
                r for r in _REVIEWS if r["shop"] == clean]})
        return self._reply(404, {"error": "not found"})

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode() if length else ""
        type(self).sent.append(("PATCH", self.path, raw))
        doc = json.loads(raw or "{}")
        key, message = doc.get("id"), doc.get("message")
        path = urlsplit(self.path).path
        if isinstance(key, dict):
            if path == "/api/rejecting":
                return self._reply(500, {"error": "Cast to string failed"})
            op = next(iter(key), "")
            if op == "$ne":
                hits = [n for n in _NOTES if n["id"] != key["$ne"]]
            elif op == "$in" and path == "/api/notes":
                hits = [n for n in _NOTES if n["id"] in key["$in"]]
            else:
                return self._reply(500, {"error": f"Unrecognized operator: {op}"})
        else:
            hits = [n for n in _NOTES if n["id"] == key]
        type(self).changed |= {n["id"] for n in hits}
        updated = [dict(n, message=message) for n in hits]
        return self._reply(200, {"modified": len(hits), "original": hits, "updated": updated})

    def log_message(self, *args):
        pass


class OracleGapNosqlTests(EvidenceCase):
    @classmethod
    def setUpClass(cls):
        global_throttle.configure(0)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Backend)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=5)

    def run_leg(self, method, path, *, body="", response="{}", ceiling=15, mutating=True):
        finding = Finding(vulnerability_class="NoSQL Injection", confidence=0.5,
                          severity="high", summary="s", evidence="e", suggested_test="t",
                          basis="derived", finding_id="f-nosql-gap")
        exchange = HttpExchange(
            url=self.base + path, method=method,
            request_headers={"Content-Type": "application/json"} if body else {},
            request_body=body, response_status=200, response_body=response)
        gate = {"active_enabled": True, "allow_mutating_replay": mutating,
                "mutating_ceiling_by_check": {"nosql": ceiling} if ceiling else {}}
        config = {"server": {"allowed_hosts": ["127.0.0.1"]},
                  "validators": {"enabled": True, "active_enabled": True}}

        async def run():
            _Backend.sent, _Backend.changed = [], set()
            async with RunContext.create(allowed_hosts=["127.0.0.1"], config=config,
                                         gate_config=gate) as ctx:
                leg = NosqlValidator(allowed_hosts=["127.0.0.1"], run_context=ctx)
                return await leg.validate(finding, exchange), list(_Backend.sent)
        return asyncio.run(run())

    # -- path segments ------------------------------------------------------------

    def test_id_like_segments_are_found_and_versions_are_not(self):
        def segs(path):
            return path_id_segments(HttpExchange(url="http://h" + path, method="GET"))
        self.assertEqual(segs("/rest/products/1/reviews"), [3])
        self.assertEqual(segs("/rest/track/c208-5ba28e7db5120c47"), [3])
        self.assertEqual(segs("/api/v1/users"), [])
        self.assertEqual(segs("/api/users/profile"), [])
        self.assertEqual(path_id_segments(HttpExchange(url="http://h/a/1", method="POST")), [])

    @evidence_for(**cm.caller_evidence("nosql_confirm"))
    def test_quoted_where_on_a_string_path_id_is_confirmed(self):
        result, sent = self.run_leg("GET", "/q/shops/s1001/reviews",
                                    response=json.dumps({"data": _REVIEWS[:2]}))
        self.record_observation({"status": result.status, "requests": len(sent)})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("single-quoted", result.summary)
        self.assertGreaterEqual(result.confidence, 0.9)
        self.assertTrue(all(m == "GET" and p.startswith("/q/shops/") for m, p, _ in sent))
        self.assertLessEqual(len(sent), 24)

    def test_unquoted_where_on_a_numeric_path_id_is_confirmed(self):
        result, _ = self.run_leg("GET", "/n/products/2/reviews")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("unquoted", result.summary)

    @evidence_for(**cm.caller_evidence("nosql_control"))
    def test_control_plain_string_route_is_a_negative(self):
        result, sent = self.run_leg("GET", "/plain/shops/s1001/reviews")
        self.record_observation({"status": result.status, "requests": len(sent)})
        self.assertTrue(sent)
        self.assertEqual((result.status, result.control_outcome), ("not_confirmed", ""),
                         result.summary)
        self.assertIn("did not split", result.summary)

    def test_control_punctuation_stripping_echo_is_not_confirmed(self):
        result, _ = self.run_leg("GET", "/strip/orders/s1001-0042abc")
        self.assertFalse(result.confirmed, result.summary)
        self.assertEqual(result.status, "not_confirmed")

    # -- writes whose backend rejects $eq ----------------------------------------

    # Every PATCH below may change the captured note n-2 and nothing else.
    def test_patch_with_eq_rejected_confirms_through_in_control(self):
        body = json.dumps({"id": "n-2", "message": "mine"})
        captured = json.dumps({"modified": 1, "original": [_NOTES[1]], "updated": []})
        result, sent = self.run_leg("PATCH", "/api/notes", body=body, response=captured)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("{'$in': [v]}", result.summary)
        self.assertEqual(_Backend.changed, {"n-2"})
        self.assertFalse([b for _, _, b in sent if "$ne" in b])
        self.assertTrue(all(m == "PATCH" for m, _, _ in sent))
        self.assertLessEqual(len(sent), 10)

    def test_a_patch_backend_that_takes_only_ne_is_not_widened_and_not_confirmed(self):
        body = json.dumps({"id": "n-2", "message": "mine"})
        captured = json.dumps({"modified": 1, "original": [_NOTES[1]], "updated": []})
        result, sent = self.run_leg("PATCH", "/api/widen-only", body=body, response=captured)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(_Backend.changed, {"n-2"})
        self.assertEqual({json.dumps(json.loads(b)["id"]) for _, _, b in sent},
                         {'"n-2"', '{"$in": ["n-2"]}', '{"$hx": ["n-2"]}'})

    def test_control_backend_rejecting_every_object_is_a_negative(self):
        body = json.dumps({"id": "n-2", "message": "mine"})
        captured = json.dumps({"modified": 1, "original": [_NOTES[1]], "updated": []})
        result, sent = self.run_leg("PATCH", "/api/rejecting", body=body, response=captured)
        self.assertTrue(sent)
        # `message` is a value the write stores, so it is not probed: not a clean negative.
        self.assertEqual((result.status, result.control_outcome), ("not_confirmed", PARTIAL_COVERAGE),
                         result.summary)
        self.assertFalse(covers_case(result.control_outcome))
        self.assertIn("message not tested", result.summary)
        self.assertEqual(_Backend.changed, {"n-2"})

    def test_control_write_ceiling_below_one_verdict_sends_nothing(self):
        body = json.dumps({"id": "n-2", "message": "mine"})
        result, sent = self.run_leg("PATCH", "/api/notes", body=body, ceiling=5)
        self.assertEqual(sent, [])
        self.assertEqual(result.status, "skipped")
        self.assertIn("mutating_ceiling_by_check.nosql", result.summary)

    def test_control_mutating_replay_off_sends_no_write(self):
        body = json.dumps({"id": "n-2", "message": "mine"})
        result, sent = self.run_leg("PATCH", "/api/notes", body=body, mutating=False)
        self.assertEqual([s for s in sent if s[0] == "PATCH"], [])
        self.assertFalse(result.confirmed)

    # --- Fault injection: a bound aspect must notice a disconnected leg ---------
    def test_bound_aspects_fail_when_the_leg_is_disconnected(self):
        names = bound_test_names(type(self))
        self.assertEqual(len(names), 2, f"bound tests went missing: {names}")
        for name, outcome in outcomes_with_leg_severed(type(self), names).items():
            with self.subTest(test=name):
                self.assertNotEqual(outcome, "passed",
                                    f"{name} still passes with the leg disconnected: not evidence")


if __name__ == "__main__":
    unittest.main()
