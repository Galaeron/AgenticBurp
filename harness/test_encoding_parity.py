"""Encoding parity (encoding_parity): a write refused in its captured encoding, retried as form or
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
from harness.testing_fixtures.fake_run import bind_run
from harness.testing_fixtures.fake_store import module_temp_store
from harness.validators import body_encoding
from harness.validators.client_trust_validator import ClientTrustValidator
from harness.validators.registry import ValidatorRegistry
from harness.validators.sequence_validator import SequenceValidator

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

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
    restore_routes = ["DELETE /api/items/{id}"]

    def build(self, *, parity=True, ceiling=16):
        cfg = {"validators": {"active_enabled": True, "allow_mutating_replay": True,
                              "write_integrity": {"enabled": True,
                                                  "restore_routes": list(self.restore_routes)},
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
    def bind(self, leg, check, ceiling):
        """`leg` on a run whose gate allows writes, `check`'s ceiling as given (None: no entry)."""
        cfg = {"active_enabled": True, "allow_mutating_replay": True}
        if ceiling is not None:
            cfg["mutating_ceiling_by_check"] = {check: ceiling}
        bind_run(self, leg, gate_config=cfg)
        return leg


class ClientTrustTests(_GateFixture):
    async def check(self, *, parity=True, ceiling=7):
        ex = HttpExchange(url=self.origin + "/api/profiles/1", method="PUT",
                          request_body=json.dumps({"name": "ann", "role": "user"}),
                          request_headers={"Content-Type": "application/json"})
        finding = Finding(vulnerability_class="client-side controls", confidence=0.5, summary="x",
                          evidence="capture", suggested_test="tamper", basis="derived")
        leg = self.bind(ClientTrustValidator(allowed_hosts=["127.0.0.1"], encoding_parity=parity),
                        "client_trust", ceiling)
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
        ex = HttpExchange(url=self.origin + "/api/profiles/1", method="PUT", request_body="",
                          request_headers={"Authorization": "Bearer a"})
        finding = Finding(vulnerability_class="mass_assignment", confidence=0.5, summary="x",
                          evidence="capture", suggested_test="flip", basis="derived")
        leg = self.bind(SequenceValidator(allowed_hosts=["127.0.0.1"], encoding_parity=parity),
                        "sequence", ceiling)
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


# -- O7 (owner questions 28, 31, 32) ------------------------------------------------------

class SequenceCapturedRestoreTests(_GateFixture):
    """Owner question 28: sequence's captured-body path snapshots the object by its read,
    writes the snapshot back after the attack and verifies it; only then may encoding
    parity retry it."""

    async def check(self, *, parity=True, ceiling=6, method="PUT", path="/api/profiles/1"):
        ex = HttpExchange(url=self.origin + path, method=method,
                          request_body=json.dumps({"name": "ann", "role": "user"}),
                          request_headers={"Authorization": "Bearer a", "Content-Type": "application/json"})
        finding = Finding(vulnerability_class="mass_assignment", confidence=0.5, summary="x",
                          evidence="capture", suggested_test="flip", basis="derived")
        leg = self.bind(SequenceValidator(allowed_hosts=["127.0.0.1"], encoding_parity=parity),
                        "sequence", ceiling)
        self.assertTrue(leg.applies(finding, ex))
        return await leg.validate(finding, ex)

    def last_write(self):
        return self.mutating_writes()[-1]

    async def test_restore_verified_and_the_retry_runs(self):
        result = await self.check()
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertTrue(result.summary.startswith("Mass-assignment / privilege escalation confirmed"))
        self.assertIn("refused as JSON (HTTP 400), stored as form", result.summary)
        self.assertIn("Snapshot restored and verified.", result.summary)
        self.assertIn("restore_succeeded=true", result.evidence)
        self.assertTrue(self.other_encoding_attacks())
        # the last write is the snapshot, in the captured encoding
        self.assertEqual(self.last_write()[2:], ("json", {"name": "ann", "role": "user"}))
        self.assert_restored()

    async def test_a_correct_server_holds_and_the_snapshot_is_restored(self):
        self.server.modes.add("strict")
        result = await self.check()
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("snapshot restored and verified", result.summary)
        self.assertIn("form: parity passed; attack HTTP 400", result.evidence)
        self.assertIn("multipart: parity passed; attack HTTP 400", result.evidence)
        self.assertEqual(self.last_write()[2:], ("json", {"name": "ann", "role": "user"}))
        self.assert_restored()

    async def test_a_confirmation_in_the_captured_encoding_is_not_retried_but_restored(self):
        self.server.modes.add("json_lax")
        result = await self.check()
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertNotIn("encoding_parity", result.evidence)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assertIn("restore_succeeded=true", result.evidence)
        self.assert_restored()

    async def test_negative_control_no_restore_available_means_no_retry(self):
        # A ceiling of 1 pays for the attack only: no restore, so today's path runs.
        result = await self.check(ceiling=1)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(result.summary, "no injected privileged field persisted across the "
                                         "write->re-read differential")
        self.assertEqual(self.other_encoding_writes(), [])
        self.assertEqual(len(self.mutating_writes()), 1)
        self.assertNotIn("restore", result.evidence or "")

    async def test_switch_off_restores_but_never_retries(self):
        # Owner answer 2026-12-24 (12): the restore does not depend on encoding parity.
        result = await self.check(parity=False)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(len(self.mutating_writes()), 2)      # the attack and its restore
        self.assertEqual(self.other_encoding_writes(), [])
        self.assertNotIn("encoding_parity", result.evidence)
        self.assertEqual(self.last_write()[2:], ("json", {"name": "ann", "role": "user"}))

    async def test_a_confirmation_with_the_switch_off_is_restored(self):
        self.server.modes.add("json_lax")
        result = await self.check(parity=False, ceiling=2)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("Snapshot restored and verified.", result.summary)
        self.assertNotIn("LEFT CHANGED", result.summary)
        self.assertEqual(len(self.mutating_writes()), 2)
        self.assert_restored()

    async def test_the_shipped_limit_pays_for_the_restore(self):
        # No operator entry: the built-in one. The write switch still decides whether anything is sent.
        self.server.modes.add("json_lax")
        result = await self.check(parity=False, ceiling=None)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertNotIn("LEFT CHANGED", result.summary)
        self.assertEqual(len(self.mutating_writes()), 2)
        self.assert_restored()

    async def test_a_confirmation_the_limit_cannot_restore_says_what_it_left(self):
        # Negative control: one write allowed, so nothing more is sent and nothing is claimed.
        self.server.modes.add("json_lax")
        result = await self.check(parity=False, ceiling=1)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(len(self.mutating_writes()), 1)
        self.assertNotIn("restored", result.summary)
        self.assertRegex(result.summary, r"LEFT CHANGED: \[.*'role'.*\] on PUT /api/profiles/1 still hold")
        self.assertIn("the limit is 1", result.summary)

    async def test_negative_control_a_post_has_no_restore(self):
        result = await self.check(method="POST")
        self.assertEqual(len(self.mutating_writes()), 1)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assertNotIn("Snapshot restored", result.summary)


_EMAILS = {"Bearer a": "alice@example.test", "Bearer b": "bob@example.test"}


def _owned_seed():
    return {"items": {1: {"id": 1, "name": "desk", "quantity": 2}},
            "profiles": {1: {"id": 1, "name": "ann", "role": "user"}},
            "lists": {1: {"id": 1, "name": "alice's list"}, 2: {"id": 2, "name": "bob's list"}},
            "notes": {}}


class _OwnedStore(_Store):
    """The parity store plus an owner rule (a listId must name the caller's own list) and an
    author rule (author must be the caller), enforced on JSON only (the flaw) unless strict."""
    _OWNERS = {1: "Bearer a", 2: "Bearer b"}

    def violates(self, enc, data):
        if super().violates(enc, data):
            return True
        if enc != "json" and "strict" not in self.server.modes:
            return False
        who = self.headers.get("Authorization") or ""
        if "listId" in data:
            refs = data["listId"] if isinstance(data["listId"], list) else [data["listId"]]
            if any(self._OWNERS.get(r) != who for r in refs):
                return True
        if "author" in data and data["author"] != _EMAILS.get(who):
            return True
        return False


class WriteIntegrityOwnershipCreateTests(_WriteIntegrityFixture):
    """Owner question 31: forged_authorship and cross_identity_write creates are retried
    in another encoding on the same rules as the existing modes."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.server.shutdown()
        self.server.server_close()
        srv = self.server = ThreadingHTTPServer(("127.0.0.1", 0), _OwnedStore)
        srv.data, srv.received, srv.modes, srv.multipart, srv.next_id = _owned_seed(), [], set(), [], 100
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.origin = f"http://127.0.0.1:{srv.server_port}"

    def assert_restored(self):
        self.assertEqual(self.server.data, _owned_seed(), "the store was not returned to its seed state")

    restore_routes = ["DELETE /api/items/{id}", "DELETE /api/notes/{id}"]

    def build(self, *, parity=True, ceiling=20):
        from harness import principals
        reg, run = super().build(parity=parity, ceiling=ceiling)
        run.sessions.register("b", "bob", {"Authorization": "Bearer b"}, allowed_origins=[self.origin])
        ledger = principals.OwnershipLedger()
        ledger.declare(self.origin + "/api/lists/1", owner="alice")
        ledger.declare(self.origin + "/api/lists/2", owner="bob")
        reg.set_ownership(ledger)
        return reg, run

    def other_encoding_attacks(self):
        return [w for w in self.other_encoding_writes() if isinstance(w[3], dict)
                and (w[3].get("listId") == 2 or str(w[3].get("author", "")).startswith("wi-"))]

    _NOTE = {"author": "alice@example.test", "text": "hello"}
    _ITEM = {"listId": 1, "name": "pen", "quantity": 2}

    async def test_forged_author_refused_as_json_stored_as_form_is_confirmed(self):
        result = await self.dispatch("forged_authorship", self._NOTE, path="/api/notes")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertTrue(result.summary.startswith("Forged authorship"), result.summary)
        self.assertIn("refused as JSON (HTTP 400), stored as form", result.summary)
        self.assertTrue(self.other_encoding_attacks())
        self.assert_restored()

    async def test_control_author_bound_in_every_encoding_holds(self):
        self.server.modes.add("strict")
        result = await self.dispatch("forged_authorship", self._NOTE, path="/api/notes")
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(result.control_outcome, "control_held")
        self.assertIn("form: parity passed; attack not_confirmed", result.evidence)
        self.assertIn("multipart: parity passed; attack not_confirmed", result.evidence)
        self.assert_restored()

    async def test_forged_author_switch_off_sends_nothing_more(self):
        result = await self.dispatch("forged_authorship", self._NOTE, path="/api/notes", parity=False)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertNotIn("encoding_parity", result.evidence)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assert_restored()

    async def test_forged_author_extra_writes_count_against_the_ceiling(self):
        self.server.modes.add("strict")
        result = await self.dispatch("forged_authorship", self._NOTE, path="/api/notes", ceiling=8)
        self.assertIn("form: parity passed", result.evidence)
        self.assertIn("multipart: not tried (mutating headroom", result.evidence)
        self.assertEqual({w[2] for w in self.other_encoding_writes()}, {"form"})
        self.assert_restored()

    async def test_cross_identity_reference_refused_as_json_lands_as_form(self):
        result = await self.dispatch("cross_identity_write", self._ITEM)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertTrue(result.summary.startswith("Cross-identity write"), result.summary)
        self.assertIn("stored as form", result.summary)
        self.assertTrue(self.other_encoding_attacks())
        self.assert_restored()

    async def test_control_cross_identity_owner_enforced_in_every_encoding(self):
        self.server.modes.add("strict")
        result = await self.dispatch("cross_identity_write", self._ITEM)
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("form: parity passed; attack not_confirmed", result.evidence)
        self.assert_restored()

    async def test_cross_identity_switch_off_and_a_short_ceiling_send_nothing_more(self):
        off = await self.dispatch("cross_identity_write", self._ITEM, parity=False)
        self.assertEqual(off.status, "not_confirmed", off.summary)
        self.assertEqual(self.other_encoding_writes(), [])
        self.server.received.clear()
        low = await self.dispatch("cross_identity_write", self._ITEM, ceiling=10)
        self.assertIn("not tried (mutating headroom", low.evidence)
        self.assertEqual(self.other_encoding_writes(), [])
        self.assert_restored()


class ClientTrustDefaultCeilingTests(_GateFixture):
    """Owner question 32: switch on and no mutating_ceiling_by_check.client_trust entry ->
    a built-in default of 2 more writes for the retries; an explicit entry wins."""

    async def check(self, *, parity=True, ceiling=None):
        ex = HttpExchange(url=self.origin + "/api/profiles/1", method="PUT",
                          request_body=json.dumps({"name": "ann", "role": "user"}),
                          request_headers={"Content-Type": "application/json"})
        finding = Finding(vulnerability_class="client-side controls", confidence=0.5, summary="x",
                          evidence="capture", suggested_test="tamper", basis="derived")
        leg = self.bind(ClientTrustValidator(allowed_hosts=["127.0.0.1"], encoding_parity=parity),
                        "client_trust", ceiling)
        return await leg.validate(finding, ex)

    def test_the_default_is_the_validators_constant(self):
        from harness.validators import client_trust_validator
        self.assertEqual(client_trust_validator.PARITY_RETRY_DEFAULT_WRITES, 2)

    async def test_switch_on_and_no_entry_the_default_applies(self):
        result = await self.check()
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("refused as JSON (HTTP 400), stored as form", result.summary)
        self.assert_restored()

    async def test_the_default_bounds_the_retry_to_one_encoding(self):
        self.server.modes.add("strict")
        result = await self.check()
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertIn("form: parity passed", result.evidence)
        self.assertIn("multipart: not tried (needs 7 mutating sends; no validators.mutating_ceiling_by_check."
                      "client_trust entry: the built-in retry default pays for 2 more, 5 in all)", result.evidence)
        self.assertEqual({w[2] for w in self.other_encoding_writes()}, {"form"})
        self.assert_restored()

    async def test_an_explicit_entry_wins(self):
        low = await self.check(ceiling=4)
        self.assertIn("form: not tried (needs 5 mutating sends; "
                      "validators.mutating_ceiling_by_check.client_trust is 4)", low.evidence)
        self.assertEqual(self.other_encoding_writes(), [])
        self.server.modes.add("strict")
        high = await self.check(ceiling=7)
        self.assertIn("multipart: parity passed", high.evidence)
        self.assert_restored()

    async def test_switch_off_unchanged(self):
        off = await self.check(parity=False)
        self.assertEqual(off.status, "not_confirmed", off.summary)
        self.assertNotIn("encoding_parity", off.evidence or "")
        self.assertEqual(self.other_encoding_writes(), [])
        self.assert_restored()


if __name__ == "__main__":
    unittest.main()
