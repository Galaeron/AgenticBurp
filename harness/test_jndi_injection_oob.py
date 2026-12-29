"""jndi-oob: JNDI lookup injection (Log4Shell class, CWE-917) confirmed out of band.

The leg places `${jndi:dns://<collaborator>:<udp>/<token>}` in logged headers and
parameters; only the collaborator's DNS recorder seeing THAT attempt's token confirms,
and the inert held control on the same point must draw no query.

Fixtures are owned 127.0.0.1 HTTP servers. The "vulnerable" one plays a JNDI-evaluating
logger: for a header value shaped `${jndi:dns://h:p/name}` it sends one real UDP DNS
query for `name` to h:p, the JNDI DNS provider's behaviour, and never loads anything.
Negative controls: a non-evaluating target, a resolver that queries the inert control
too, a foreign token, an unregistered name, and the gates (active off, passive-only,
callbacks disabled, an unreachable loopback listener) with nothing sent.
"""
from __future__ import annotations

import asyncio
import re
import socket
import struct
import unittest
from unittest.mock import patch

from harness import collaborator, safety_gate
from harness.models import HttpExchange
from harness.test_confirmation_soundness_rve import _finding, _verdicts
from harness.test_proof_artifacts import _ProofCallerBase, _Target
from harness.testing_fixtures.fake_run import enclosed_case, use_policy
from harness.validators import jndi_injection_validator as jndi
from harness.validators.jndi_injection_validator import JndiInjectionValidator

_LOOKUP = re.compile(r"\$\{jndi:dns://([0-9.]+):(\d+)/([A-Za-z0-9.-]+)\}")


def dns_query(host: str, port: int, name: str, timeout: float = 2.0) -> bytes:
    """One standard A query for `name` to host:port; returns the reply (or b'')."""
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    packet = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (host, port))
        try:
            return sock.recvfrom(512)[0]
        except socket.timeout:
            return b""


def _logger(pattern, *, rewrite=None, header_only=True):
    """A target that 'logs' each request: values matching `pattern` are looked up."""
    looked_up = []

    def respond(method, path, headers, body):
        values = list(headers.values()) + ([] if header_only else [path, body])
        for value in values:
            for host, port, name in pattern.findall(value):
                name = rewrite(name) if rewrite else name
                looked_up.append(name)
                dns_query(host, int(port), name)
        return 200, '{"ok": true}'
    return respond, looked_up


def _ex(url, method="GET", body=None):
    return HttpExchange(url=url, method=method,
                        request_headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*"},
                        request_body=body or "", response_status=200, response_body="{}")


class DnsRecorderTests(unittest.TestCase):
    def setUp(self):
        self.listener = collaborator.Collaborator()
        self.addCleanup(self.listener.stop)

    def test_query_for_a_registered_token_is_recorded_and_answered_nxdomain(self):
        token = self.listener.token()
        host, port = self.listener.dns_endpoint()
        reply = dns_query(host, port, token.upper())        # 0x20 case is folded
        self.assertTrue(self.listener.was_hit(token))
        self.assertEqual(struct.unpack("!H", reply[:2])[0], 0x1234)
        flags, _qd, an = struct.unpack("!HHH", reply[2:8])
        self.assertEqual(flags & 0x800F, 0x8003, "a response with RCODE NXDOMAIN")
        self.assertEqual(an, 0, "no address is ever returned")

    def test_unregistered_or_extended_names_are_not_recorded(self):
        token = self.listener.token()
        host, port = self.listener.dns_endpoint()
        for name in ("unregistered", "x" + token, token + "x", "a." + token):
            dns_query(host, port, name)
        self.assertFalse(self.listener.was_hit(token))
        self.assertFalse(self.listener.was_hit("unregistered"))

    def test_parser_rejects_responses_and_pointers(self):
        query = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x03abc\x00\x00\x01\x00\x01"
        self.assertEqual(collaborator.dns_query_name(query), "abc")
        self.assertIsNone(collaborator.dns_query_name(query[:2] + b"\x81\x00" + query[4:]))
        self.assertIsNone(collaborator.dns_query_name(query[:12] + b"\xc0\x0c"))
        self.assertIsNone(collaborator.dns_query_name(b"short"))

    def test_stopped_listener_offers_no_dns_endpoint(self):
        self.listener.dns_endpoint()
        self.listener.stop()
        with self.assertRaises(OSError):
            self.listener.dns_endpoint()
        self.assertFalse(self.listener.health()["available"])


# An active leg sends only through a run; each test runs in one.
_RunCase = enclosed_case(["127.0.0.1"])


class _Standalone(_RunCase, unittest.TestCase):
    """The validator through GatedAsyncClient, the real listener, an owned target."""

    def setUp(self):
        use_policy(self, {"active_enabled": True, "allow_mutating_replay": True})
        self.listener = collaborator.Collaborator()
        self.addCleanup(self.listener.stop)

    def _run(self, respond, *, url_suffix="/api/items?q=shoes", timeout=1.0, listener=None,
             **kw):
        target = _Target(respond)
        self.addCleanup(target.close)
        validator = JndiInjectionValidator(allowed_hosts=["127.0.0.1"], timeout=timeout,
                                           collaborator=listener or self.listener, **kw)
        self.leg(validator)
        result = asyncio.run(validator.validate(_finding("jndi_injection"),
                                                _ex(target.origin + url_suffix)))
        return result, target


class StandaloneVerdictTests(_Standalone):
    def test_logged_header_lookup_confirms_and_the_inert_control_draws_none(self):
        respond, looked_up = _logger(_LOOKUP)
        result, target = self._run(respond)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("'User-Agent'", result.summary)
        self.assertIn("CWE-917", result.summary)
        self.assertEqual(len(looked_up), 4 + 8, "one lookup per logged-header point and 8 closing repeats; "
                                                "the query value is not logged")
        # Every point was sent its lookup and its inert control: 4 headers + 1 param, then the
        # closing proof (8 a side), plus the confirmed proof's baseline replay.
        self.assertEqual(len(target.seen), 10 + 16 + 1)

    def test_non_evaluating_target_never_confirms(self):
        result, target = self._run(lambda *a: (200, '{"ok": true}'))
        self.assertFalse(result.confirmed)
        self.assertNotEqual(result.status, "confirmed")
        # Unpreflighted listener + no hit stays inconclusive (the cmdi rule), never a confirmation.
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertEqual(len(target.seen), 10)

    def test_held_control_negative_a_resolver_of_any_text_is_not_jndi(self):
        # Queries every dns:// address it sees, lookup expression or not.
        respond, looked_up = _logger(re.compile(r"dns://([0-9.]+):(\d+)/([A-Za-z0-9.-]+)"))
        result, _ = self._run(respond)
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertFalse(result.confirmed)
        self.assertIn("held control did not hold", result.summary)
        self.assertEqual(len(looked_up), 8, "each header's control was looked up too")

    def test_defect_injection_a_non_inert_control_breaks_the_positive(self):
        # If the control carried a lookup, the vulnerable target queries it and the
        # positive must fall: the confirmation depends on the control being inert.
        respond, _ = _logger(_LOOKUP)
        with patch.object(jndi, "inert_value", jndi.lookup_payload):
            result, _ = self._run(respond)
        self.assertNotEqual(result.status, "confirmed", result.summary)

    def test_a_foreign_token_never_confirms(self):
        foreign = self.listener.token()          # registered by "another attempt"
        respond, looked_up = _logger(_LOOKUP, rewrite=lambda _name: foreign)
        result, _ = self._run(respond)
        self.assertTrue(self.listener.was_hit(foreign), "the stray callback was recorded")
        self.assertFalse(result.confirmed, result.summary)
        self.assertTrue(looked_up)

    def test_an_unregistered_name_never_confirms(self):
        respond, _ = _logger(_LOOKUP, rewrite=lambda name: name + "zz")
        result, _ = self._run(respond)
        self.assertFalse(result.confirmed, result.summary)

    def test_body_parameter_lookup_confirms(self):
        use_policy(self, {"active_enabled": True, "allow_mutating_replay": True,
                          "mutating_ceiling_by_check": {"jndi_injection": 9}})
        respond, _ = _logger(_LOOKUP, header_only=False)
        target = _Target(lambda m, p, h, b: respond(m, p, {}, b))
        self.addCleanup(target.close)
        validator = JndiInjectionValidator(allowed_hosts=["127.0.0.1"], timeout=1.0,
                                           collaborator=self.listener, max_headers=0)
        exchange = HttpExchange(url=target.origin + "/api/login", method="POST",
                                request_headers={"Content-Type": "application/json"},
                                request_body='{"username": "alice", "note": "x"}',
                                response_status=200, response_body="{}")
        self.leg(validator)
        result = asyncio.run(validator.validate(_finding("jndi_injection"), exchange))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("body 'username'", result.summary)
        self.assertEqual(len(target.seen), 2 + 6 + 1)


class UnavailableTests(_Standalone):
    def _assert_nothing_sent(self, result, target, reason):
        self.assertEqual(target.seen, [], "nothing may be sent")
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn(reason, result.summary)
        self.assertIn("not a negative", result.summary)

    def test_callbacks_disabled_sends_nothing(self):
        result, target = self._run(lambda *a: (200, "{}"), oob_callbacks_enabled=False)
        self._assert_nothing_sent(result, target, "oob_callbacks_enabled")

    def test_stopped_listener_sends_nothing(self):
        self.listener.stop()
        result, target = self._run(lambda *a: (200, "{}"))
        self._assert_nothing_sent(result, target, "stopped")

    def test_listener_without_dns_sends_nothing(self):
        class HttpOnly:
            advertise_host = "127.0.0.1"

            def token(self):
                return "oob1"

            def url(self, token):
                return f"http://127.0.0.1:9/{token}"
        result, target = self._run(lambda *a: (200, "{}"), listener=HttpOnly())
        self._assert_nothing_sent(result, target, "records no DNS lookups")

    def test_loopback_listener_and_remote_target_send_nothing(self):
        reason = jndi.callback_unavailable_reason(
            oob_enabled=True, advertise_host="127.0.0.1", target_url="http://shop.example/")
        self.assertIn("cannot be reached", reason)
        self.assertEqual(jndi.callback_unavailable_reason(
            oob_enabled=True, advertise_host="host.docker.internal",
            target_url="http://shop.example/"), "")


class _FakeCollab:
    advertise_host = "127.0.0.1"

    def __init__(self, hits=()):
        self.events, self.tokens, self.waits, self.hits = [], [], [], set(hits)

    def token(self):
        self.tokens.append(f"oob{len(self.tokens) + 1}")
        return self.tokens[-1]

    def url(self, token):
        return f"http://127.0.0.1:9/{token}"

    def dns_endpoint(self):
        return "127.0.0.1", 5353

    async def wait_for_any(self, tokens, timeout=6.0):
        self.events.append("wait")
        self.waits.append(list(tokens))
        return next((t for t in tokens if t in self.hits), None)


class BatchingTests(_Standalone):
    def test_every_probe_is_sent_before_one_wait_over_the_attack_tokens(self):
        collab = _FakeCollab()

        def respond(method, path, headers, body):
            collab.events.append("send")
            return 200, "{}"
        result, target = self._run(respond, listener=collab)
        self.assertEqual(collab.events, ["send"] * 10 + ["wait"])
        self.assertEqual(collab.waits, [collab.tokens[0::2]], "attack tokens only, in send order")
        self.assertEqual(result.status, "not_confirmed", result.summary)

    def test_a_hit_is_checked_against_its_own_control(self):
        collab = _FakeCollab()

        def respond(method, path, headers, body):       # logs the Referer alone
            collab.hits.update(name for _h, _p, name in _LOOKUP.findall(next((v for k, v in headers.items() if k.lower() == "referer"), "")))
            return 200, "{}"
        result, _ = self._run(respond, listener=collab)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("'Referer'", result.summary)
        self.assertEqual(collab.waits[1], ["oob4"], "the control wait names that point's control")


class GateTests(unittest.TestCase):
    def _registry(self, validators):
        from harness.validators.registry import ValidatorRegistry
        reg = ValidatorRegistry({"server": {"allowed_hosts": ["127.0.0.1"]}, "validators": validators})
        self.addCleanup(reg.collaborator.stop)
        self.addCleanup(safety_gate.reset_default_gate)
        return reg

    def test_active_disabled_never_routes(self):
        reg = self._registry({"active_enabled": False})
        names = [v.name for v in reg.for_finding(_finding("log4shell"), _ex("http://127.0.0.1/x"))]
        self.assertNotIn("jndi_injection", names)
        self.assertIsNone(reg.collaborator._listener, "no listener is bound")

    def test_active_enabled_routes_the_class(self):
        reg = self._registry({"active_enabled": True, "jndi_injection": {"enabled": True}})
        names = [v.name for v in reg.for_finding(_finding("log4shell"), _ex("http://127.0.0.1/x"))]
        self.assertEqual(names, ["jndi_injection"])

    def test_passive_only_forces_it_off(self):
        from harness.config_schema import resolve_operating_profile
        cfg = resolve_operating_profile({"validators": {"active_enabled": True}}, "passive-only")
        reg = self._registry(cfg["validators"])
        self.assertFalse(reg.active_enabled)
        self.assertEqual(reg.for_finding(_finding("jndi_injection"), _ex("http://127.0.0.1/x")), [])

    def test_catalog_readiness_names_the_missing_listener(self):
        from harness.coverage_model import CHECKS_BY_ID
        check = CHECKS_BY_ID["WSTG-INJT-11"]
        self.assertEqual(check.confirmation, "jndi_injection")
        self.assertIn("CWE-917", [r.ref for r in check.external_refs])
        reg = self._registry({"active_enabled": True, "jndi_injection": {"enabled": True}})
        ready = reg.capability_for_check(check, _ex("http://127.0.0.1:3002/x"))
        self.assertEqual(ready["status"], "ready", ready)
        remote = reg.capability_for_check(check, _ex("http://shop.example/x"))
        self.assertEqual((remote["status"], remote["reason_code"]),
                         ("needs_prerequisite", "missing_callback_listener"), remote)
        off = self._registry({"active_enabled": True, "oob_callbacks_enabled": False,
                              "jndi_injection": {"enabled": True}})
        self.assertEqual(off.capability_for_check(check, _ex("http://127.0.0.1/x"))["status"],
                         "needs_prerequisite")
        idle = self._registry({"active_enabled": False, "jndi_injection": {"enabled": True}})
        self.assertEqual(idle.capability_for_check(check, _ex("http://127.0.0.1/x"))["reason_code"],
                         "active_disabled")
        self.assertIsNone(reg.collaborator._listener, "readiness performs no I/O")


class _RunProofBase(_ProofCallerBase, unittest.TestCase):
    """Local base: the orphan-test guard only resolves bases defined in the file."""


class RunCallerTests(_RunProofBase):
    """Orchestrator._validate_findings inside an entered RunContext: the real
    transport, ledger and store write every exchange of the proof."""

    def _run(self, respond):
        listener = collaborator.Collaborator()
        self.addCleanup(listener.stop)
        target = _Target(respond)
        self.addCleanup(target.close)
        url = target.origin + "/api/items?q=shoes"
        validator = JndiInjectionValidator(allowed_hosts=list(self.HOSTS), timeout=1.5,
                                           collaborator=listener)
        run_id, reports, proofs = self._confirm("jndi_injection", validator,
                                                _finding("jndi_injection"), _ex(url))
        return run_id, url, reports, proofs, target

    def test_confirmation_through_the_run_transport_is_a_counted_proof(self):
        respond, _ = _logger(_LOOKUP)
        run_id, url, reports, proofs, target = self._run(respond)
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        proof = self._stored_proof(proofs)
        self._assert_counted(run_id, proof, url, "jndi_injection")
        # 10 probes, the closing proof and the baseline replay, all through the owned target.
        self.assertEqual(len(target.seen), 10 + 16 + 1)

    def test_non_evaluating_target_through_the_run_has_no_proof(self):
        run_id, url, reports, proofs, target = self._run(lambda *a: (200, '{"ok": true}'))
        self.assertNotIn("confirmed", [r.status for r in reports], _verdicts(reports))
        self.assertEqual([p for p in proofs if p["verdict"] == "confirmed"], [])
        self.assertEqual(len(target.seen), 10)


if __name__ == "__main__":
    unittest.main()
