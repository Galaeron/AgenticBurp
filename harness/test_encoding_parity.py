"""Encoding parity (batch D): a write refused in its captured encoding, retried as form or
multipart only after a benign write in that encoding read back as the captured one did.

The loopback store binds three encodings with its own parsers (json.loads, parse_qsl plus a
bracket decoder, and the stdlib email parser for multipart, so the harness's encoder is
checked by code it does not share). Its modes:

  json_only_rules (default)  the JSON schema refuses role="admin", a boolean privilege and a
                             negative number; the form/multipart binder stores them (the flaw)
  strict                     the same rules for every encoding (the correct server)
  json_lax                   no rules at all: the JSON attack already lands
  reject_form / reject_multipart   that encoding answers 415
  flat_binder                form/multipart keep "meta[color]" as a literal key (binds nested
                             keys differently)

Every test asserts the store is back at its seed afterwards (every write restored).
"""
import email
import email.policy
import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlencode

from harness import global_throttle, safety_gate
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext
from harness.validators import body_encoding
from harness.validators.client_trust_validator import ClientTrustValidator
from harness.validators.registry import ValidatorRegistry
from harness.validators.sequence_validator import SequenceValidator

_PRIV_VALUES = {"role": "admin", "roles": "admin", "account_type": "admin", "privilege": "admin"}


def _seed():
    return {"items": {1: {"id": 1, "name": "desk", "quantity": 2}},
            "profiles": {1: {"id": 1, "name": "ann", "role": "user"}}}


def _unbracket(pairs):
    out = {}
    for name, value in pairs:
        m = re.fullmatch(r"([^\[\]]+)\[([^\[\]]+)\]", name)
        if m:
            out.setdefault(m.group(1), {})[m.group(2)] = value
        else:
            out[name] = value
    return out


def _typed(tree):
    """A typed binder: a decimal text becomes a number."""
    if isinstance(tree, dict):
        return {k: _typed(v) for k, v in tree.items()}
    return int(tree) if isinstance(tree, str) and re.fullmatch(r"-?\d+", tree) else tree


class _Store(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def route(self):
        parts = [p for p in self.path.split("?")[0].split("/") if p]
        coll = parts[1] if len(parts) >= 2 and parts[0] == "api" else None
        oid = int(parts[2]) if len(parts) == 3 and parts[2].isdigit() else None
        return coll, oid

    def parsed(self):
        """(encoding, tree) or (encoding, None) when refused."""
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode()
        ct = self.headers.get("Content-Type") or ""
        modes = self.server.modes
        if ct.startswith("application/json"):
            return "json", json.loads(raw or "{}")
        if ct.startswith("application/x-www-form-urlencoded"):
            if "reject_form" in modes:
                return "form", None
            pairs = parse_qsl(raw, keep_blank_values=True)
        elif ct.startswith("multipart/form-data"):
            if "reject_multipart" in modes:
                return "multipart", None
            msg = email.message_from_bytes(f"Content-Type: {ct}\r\n\r\n{raw}".encode(),
                                           policy=email.policy.HTTP)
            pairs = [(p.get_param("name", header="content-disposition"), p.get_content().rstrip("\r\n"))
                     for p in msg.iter_parts()]
            self.server.multipart.append((ct, [n for n, _ in pairs]))
        else:
            return "?", None
        tree = dict(pairs) if "flat_binder" in modes else _unbracket(pairs)
        return ("form" if "form" in ct else "multipart"), _typed(tree)

    def violates(self, enc, data):
        modes = self.server.modes
        if "json_lax" in modes or (enc != "json" and "strict" not in modes):
            return False
        for k, v in data.items():
            if _PRIV_VALUES.get(k) == v or v is True and k.startswith("is"):
                return True
            if isinstance(v, int) and not isinstance(v, bool) and v < 0:
                return True
        return False

    def write(self, method):
        coll, oid = self.route()
        enc, data = self.parsed()
        self.server.received.append((method, self.path, enc, data))
        if coll not in self.server.data:
            return self.reply(404, {"error": "no route"})
        if data is None:
            return self.reply(415, {"error": "unsupported media type"})
        if self.violates(enc, data):
            return self.reply(400, {"error": "schema validation failed"})
        objs = self.server.data[coll]
        if method == "POST" and oid is None:
            self.server.next_id += 1
            objs[self.server.next_id] = {**data, "id": self.server.next_id}
            return self.reply(201, {"data": objs[self.server.next_id]})
        if oid not in objs:
            return self.reply(404, {"error": "not found"})
        objs[oid] = {**objs[oid], **data, "id": oid} if method == "PATCH" else {**data, "id": oid}
        return self.reply(200, {"data": objs[oid]})

    def do_POST(self):
        self.write("POST")

    def do_PUT(self):
        self.write("PUT")

    def do_PATCH(self):
        self.write("PATCH")

    def do_GET(self):
        coll, oid = self.route()
        self.server.received.append(("GET", self.path, "", None))
        obj = (self.server.data.get(coll) or {}).get(oid)
        return self.reply(200, {"data": obj}) if obj else self.reply(404, {"error": "not found"})

    def do_DELETE(self):
        coll, oid = self.route()
        self.server.received.append(("DELETE", self.path, "", None))
        objs = self.server.data.get(coll) or {}
        if oid not in objs or oid == 1:
            return self.reply(404 if oid not in objs else 403, {"error": "no"})
        del objs[oid]
        return self.reply(204)


class _Fixture(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        global_throttle.configure(0)
        srv = self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Store)
        srv.data, srv.received, srv.modes, srv.multipart, srv.next_id = _seed(), [], set(), [], 100
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.origin = f"http://127.0.0.1:{srv.server_port}"
        self.runs = []

    async def asyncTearDown(self):
        for run in self.runs:
            await run.aclose()
        safety_gate.reset_default_gate()
        self.server.shutdown()
        self.server.server_close()

    # -- what was sent and left behind ------------------------------------------------

    def other_encoding_writes(self):
        return [(m, p, enc, d) for m, p, enc, d in self.server.received if enc in ("form", "multipart")]

    def other_encoding_attacks(self):
        return [w for w in self.other_encoding_writes() if isinstance(w[3], dict)
                and (w[3].get("role") == "admin" or any(isinstance(v, int) and v < 0 for v in w[3].values()))]

    def assert_restored(self):
        self.assertEqual(self.server.data, _seed(), "the store was not returned to its seed state")

    def mutating_writes(self):
        return [r for r in self.server.received if r[0] != "GET"]


class _WriteIntegrityFixture(_Fixture):
    def build(self, *, parity=True, ceiling=16):
        cfg = {"validators": {"active_enabled": True, "allow_mutating_replay": True,
                              "write_integrity": {"enabled": True,
                                                  "restore_routes": ["DELETE /api/items/{id}"]},
                              "encoding_parity": {"enabled": parity}},
               "server": {"allowed_hosts": ["127.0.0.1"]}}
        gate = {"active_enabled": True, "allow_mutating_replay": True,
                "mutating_ceiling_by_check": {"write_integrity": ceiling}}
        run = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=120, config=cfg,
                                gate_config=gate)
        self.runs.append(run)
        run.sessions.register("a", "alice", {"Authorization": "Bearer a"}, allowed_origins=[self.origin])
        return ValidatorRegistry(cfg), run

    async def dispatch(self, cls, body, method="POST", path="/api/items", **kw):
        reg, run = self.build(**kw)
        finding = Finding(vulnerability_class=cls, confidence=0.7, summary="write check",
                          evidence="capture", suggested_test="read back", basis="derived")
        ex = HttpExchange(url=self.origin + path, method=method, request_body=json.dumps(body),
                          request_headers={"Authorization": "Bearer a", "Content-Type": "application/json"})
        legs = [v for v in reg.bind_run_context(reg.for_finding(finding, ex), run) if v.name == "write_integrity"]
        self.assertTrue(legs)
        self.assertEqual(legs[0].encoding_parity, kw.get("parity", True))
        async with run:
            result = await legs[0].validate(finding, ex)
        self.assertEqual(run.change_log.failed_restores(), [])
        return result


class WriteIntegrityCreateTests(_WriteIntegrityFixture):
    async def test_role_refused_as_json_stored_as_form_is_confirmed_with_both_encodings(self):
        result = await self.dispatch("mass_assignment_create", {"name": "pen", "note": "hi"})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(result.finding_class, "mass_assignment_create")
        self.assertTrue(result.summary.startswith("Mass assignment at create"), result.summary)
        self.assertIn("refused as JSON (HTTP 400), stored as form", result.summary)
        self.assertIn("encoding_parity=JSON: attack refused (HTTP 400) | form: parity passed", result.evidence)
        self.assertTrue(self.other_encoding_attacks())
        self.assert_restored()

    async def test_control_the_correct_server_holds_in_every_encoding(self):
        self.server.modes.add("strict")
        result = await self.dispatch("mass_assignment_create", {"name": "pen", "note": "hi"})
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(result.control_outcome, "control_held")
        self.assertIn("form: parity passed; attack not_confirmed", result.evidence)
        self.assertIn("multipart: parity passed; attack not_confirmed", result.evidence)
        self.assert_restored()

    async def test_a_negative_price_refused_as_json_stored_as_form_is_confirmed(self):
        result = await self.dispatch("business_rule_tamper", {"name": "pen", "price": 5})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertTrue(result.summary.startswith("Business-rule tampering"), result.summary)
        self.assertIn("stored as form", result.summary)
        self.assert_restored()

    async def test_form_rejected_on_the_benign_write_is_not_retried_in_form(self):
        self.server.modes |= {"reject_form", "reject_multipart"}
        result = await self.dispatch("mass_assignment_create", {"name": "pen", "note": "hi"})
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("form: parity failed (the benign create returned HTTP 415)", result.evidence)
        self.assertEqual(self.other_encoding_attacks(), [])
        self.assert_restored()

    async def test_a_binder_that_binds_nested_keys_differently_is_not_retried(self):
        self.server.modes.add("flat_binder")
        result = await self.dispatch("mass_assignment_create",
                                     {"name": "pen", "meta": {"color": "red"}})
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("parity failed (the benign write bound differently: meta.color", result.evidence)
        self.assertEqual(self.other_encoding_attacks(), [])
        self.assertEqual(len(self.other_encoding_writes()), 2, "one benign create per encoding, no attack")
        self.assert_restored()

    async def test_an_attack_confirmed_in_json_is_never_retried(self):
        self.server.modes.add("json_lax")
        result = await self.dispatch("mass_assignment_create", {"name": "pen", "note": "hi"})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertNotIn("encoding_parity", result.evidence)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assert_restored()

    async def test_multipart_with_a_correct_boundary_and_content_type(self):
        self.server.modes.add("reject_form")
        result = await self.dispatch("mass_assignment_create", {"name": "pen", "note": "hi"})
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("stored as multipart", result.summary)
        self.assertIn("form: parity failed", result.evidence)
        self.assertTrue(self.server.multipart)
        for ct, names in self.server.multipart:
            self.assertRegex(ct, r"^multipart/form-data; boundary=\S+$")
            self.assertIn("name", names)
        self.assertIn("role", self.server.multipart[-1][1])
        self.assert_restored()

    async def test_with_the_switch_off_nothing_changes(self):
        result = await self.dispatch("mass_assignment_create", {"name": "pen", "note": "hi"}, parity=False)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertNotIn("encoding_parity", result.evidence)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assertEqual(len(self.mutating_writes()), 3)   # control, its delete, attack (refused)
        self.assert_restored()

    async def test_the_ceiling_counts_the_extra_writes(self):
        self.server.modes.add("strict")
        result = await self.dispatch("mass_assignment_create", {"name": "pen", "note": "hi"}, ceiling=6)
        # The captured case spent 3 (control, its delete, the refused attack); one more
        # encoding needs 4 (two creates and their deletes): 6 pays for none.
        self.assertIn("form: not tried (mutating headroom 3 < 4", result.evidence)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assert_restored()

    async def test_a_ceiling_for_one_more_encoding_tries_only_one(self):
        self.server.modes.add("strict")
        result = await self.dispatch("mass_assignment_create", {"name": "pen", "note": "hi"}, ceiling=8)
        self.assertIn("form: parity passed", result.evidence)
        self.assertIn("multipart: not tried (mutating headroom", result.evidence)
        self.assertEqual({w[2] for w in self.other_encoding_writes()}, {"form"})
        self.assert_restored()


class WriteIntegrityUpdateTests(_WriteIntegrityFixture):
    async def test_update_tamper_refused_as_json_stored_as_form_then_restored(self):
        result = await self.dispatch("business_rule_tamper", {"quantity": 2}, method="PATCH",
                                     path="/api/items/1")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("stored as form", result.summary)
        self.assertIn("Original value restored and verified", result.summary)
        self.assert_restored()

    async def test_control_update_tamper_on_a_correct_server_holds(self):
        self.server.modes.add("strict")
        result = await self.dispatch("business_rule_tamper", {"quantity": 2}, method="PATCH",
                                     path="/api/items/1")
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("multipart: parity passed; attack HTTP 400", result.evidence)
        self.assert_restored()


class _GateFixture(_Fixture):
    def gate(self, check, ceiling):
        safety_gate.reset_default_gate()
        safety_gate.get_default_gate({"active_enabled": True, "allow_mutating_replay": True,
                                      "allowed_hosts": ["127.0.0.1"],
                                      "mutating_ceiling_by_check": {check: ceiling}})


class ClientTrustTests(_GateFixture):
    async def check(self, *, parity=True, ceiling=7):
        self.gate("client_trust", ceiling)
        ex = HttpExchange(url=self.origin + "/api/profiles/1", method="PUT",
                          request_body=json.dumps({"name": "ann", "role": "user"}),
                          request_headers={"Content-Type": "application/json"})
        finding = Finding(vulnerability_class="client-side controls", confidence=0.5, summary="x",
                          evidence="capture", suggested_test="tamper", basis="derived")
        leg = ClientTrustValidator(allowed_hosts=["127.0.0.1"], encoding_parity=parity)
        self.assertTrue(leg.applies(finding, ex))
        return await leg.validate(finding, ex)

    async def test_role_refused_as_json_stored_as_form_is_confirmed_and_written_back(self):
        result = await self.check()
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(result.finding_class, "business_logic")
        self.assertIn("refused as JSON (HTTP 400), stored as form", result.summary)
        self.assertIn("written back to role='user' and the read-back verified it", result.summary)
        self.assert_restored()

    async def test_control_a_correct_server_holds(self):
        self.server.modes.add("strict")
        result = await self.check()
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("form: parity passed; every tamper refused or not stored", result.evidence)
        self.assert_restored()

    async def test_switch_off_and_a_low_ceiling_send_nothing_more(self):
        off = await self.check(parity=False)
        self.assertEqual(off.status, "not_confirmed", off.summary)
        self.assertEqual(self.other_encoding_writes(), [])
        low = await self.check(ceiling=4)
        self.assertIn("not tried (needs 5 mutating sends", low.evidence)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assert_restored()


class SequenceTests(_GateFixture):
    async def check(self, *, parity=True, ceiling=6):
        self.gate("sequence", ceiling)
        ex = HttpExchange(url=self.origin + "/api/profiles/1", method="PUT", request_body="",
                          request_headers={"Authorization": "Bearer a"})
        finding = Finding(vulnerability_class="mass_assignment", confidence=0.5, summary="x",
                          evidence="capture", suggested_test="flip", basis="derived")
        leg = SequenceValidator(allowed_hosts=["127.0.0.1"], encoding_parity=parity)
        return await leg.validate(finding, ex)

    async def test_read_built_write_refused_as_json_stored_as_form(self):
        result = await self.check()
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertTrue(result.summary.startswith("Mass-assignment / privilege escalation confirmed"))
        self.assertIn("stored as form", result.summary)
        self.assertIn("restore_succeeded=true", result.evidence)
        self.assert_restored()

    async def test_control_a_correct_server_holds_and_the_ceiling_bounds_the_retry(self):
        self.server.modes.add("strict")
        held = await self.check()
        self.assertEqual(held.status, "not_confirmed", held.summary)
        self.assertIn("multipart: parity passed; attack HTTP 400", held.summary)
        self.server.received.clear()
        low = await self.check(ceiling=2)
        self.assertIn("form: not tried (needs 4 mutating sends", low.summary)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assert_restored()


class BodyEncodingTests(unittest.TestCase):
    def test_a_flat_tree_encodes_byte_for_byte_as_before(self):
        tree = {"a": "1 2", "b": "x&y", "n": 5}
        self.assertEqual(body_encoding.encode(tree, "form").body, urlencode(tree))
        self.assertEqual(body_encoding.encode(tree, "json").body, json.dumps(tree))

    def test_bracket_notation_for_nested_keys_and_arrays(self):
        enc = body_encoding.encode({"a": {"b": 1}, "c": ["x", "y"]}, "form")
        self.assertEqual(parse_qsl(enc.body), [("a[b]", "1"), ("c[]", "x"), ("c[]", "y")])
        self.assertEqual(body_encoding.parse(enc.body, enc.content_type),
                         ("form", {"a": {"b": "1"}, "c": ["x", "y"]}))

    def test_multipart_parses_with_the_stdlib_parser(self):
        enc = body_encoding.encode({"name": "pen", "a": {"b": "q\"z"}}, "multipart")
        self.assertRegex(enc.content_type, r"^multipart/form-data; boundary=-+agbParity[0-9a-f]+$")
        msg = email.message_from_bytes(f"Content-Type: {enc.content_type}\r\n\r\n{enc.body}".encode(),
                                       policy=email.policy.HTTP)
        got = [(p.get_param("name", header="content-disposition"), p.get_content().rstrip("\r\n"))
               for p in msg.iter_parts()]
        self.assertEqual(got[0], ("name", "pen"))
        self.assertEqual(got[1][1], 'q"z')
        self.assertEqual(body_encoding.parse(enc.body, enc.content_type)[1]["name"], "pen")

    def test_trees_a_form_cannot_spell_are_reported(self):
        for tree in ({"a": True}, {"a": None}, {"a": {}}, {"a": []}, {"a": [{"b": 1}]}, {"a[b]": "1"}):
            self.assertTrue(body_encoding.fidelity(tree, "form"), tree)
            self.assertTrue(body_encoding.fidelity(tree, "multipart"), tree)
            self.assertEqual(body_encoding.fidelity(tree, "json"), "", tree)
        self.assertEqual(body_encoding.fidelity({"a": {"b": 1}, "c": ["x"], "d": -1.5}, "form"), "")

    def test_the_switch_is_off_by_default(self):
        from harness.validators.encoding_parity import enabled
        reg = ValidatorRegistry({"validators": {"allow_mutating_replay": True}})
        self.assertFalse(enabled({}))
        self.assertFalse(enabled({"encoding_parity": {"enabled": "yes"}}))
        for name in ("sequence", "client_trust", "write_integrity"):
            if name in reg.validators:
                self.assertFalse(reg.validators[name].encoding_parity, name)
        import yaml
        from pathlib import Path
        cfg = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        self.assertIs(cfg["validators"]["encoding_parity"]["enabled"], False)


if __name__ == "__main__":
    unittest.main()
