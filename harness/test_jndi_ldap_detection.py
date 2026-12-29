"""jndi-ldap: the JNDI lookup leg's opt-in `ldap` detection mode.

With `modes` naming `ldap`, the leg also places `${jndi:ldap://<collaborator>:<tcp>/<token>}`.
The collaborator's LDAP detection listener records the token a client's bind or search
names and answers ONLY BindResponse(success) and SearchResultDone(noSuchObject): never
an entry, a referral or an attribute.

Fixtures are owned 127.0.0.1 servers. The "vulnerable" target plays a JNDI-evaluating
logger that refuses jndi:dns: for a header value shaped `${jndi:ldap://h:p/name}` it opens
one LDAP connection to h:p with a minimal client (BindRequest, then SearchRequest with
baseObject `name`) and keeps the raw replies for byte-level assertions. Negative
controls: the inert control draws no connection, a resolver of any ldap:// text, a
foreign token, an unregistered DN, malformed/oversized/slow input, the connection cap,
ldap not enabled (no ldap payload sent), an unbindable port and an external collaborator
with no ldap_port (nothing sent).
"""
from __future__ import annotations

import asyncio
import os
import random
import re
import socket
import time
import unittest
from unittest.mock import patch

from harness import collaborator, safety_gate
from harness.models import HttpExchange
from harness.test_confirmation_soundness_rve import _finding, _verdicts
from harness.test_proof_artifacts import _ProofCallerBase, _Target
from harness.testing_fixtures.fake_run import enclosed_case, use_policy
from harness.validators import jndi_injection_validator as jndi
from harness.validators.jndi_injection_validator import JndiInjectionValidator

_LDAP_LOOKUP = re.compile(r"\$\{jndi:ldap://([0-9.]+):(\d+)/([A-Za-z0-9.,=-]+)\}")
_ANY_LDAP = re.compile(r"ldap://([0-9.]+):(\d+)/([A-Za-z0-9.,=-]+)")
_FORBIDDEN = (b"javaCodeBase", b"javaSerializedData", b"javaFactory", b"javaNamingReference",
              b"javaClassName", b"objectClass")


def _tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    if n < 0x100:
        return bytes([tag, 0x81, n]) + content
    return bytes([tag, 0x82]) + n.to_bytes(2, "big") + content


def bind_request(msg_id: int, name: str = "") -> bytes:
    """LDAPv3 simple bind, empty password (what a JNDI LDAP client sends anonymously)."""
    op = _tlv(0x60, _tlv(0x02, b"\x03") + _tlv(0x04, name.encode()) + _tlv(0x80, b""))
    return _tlv(0x30, _tlv(0x02, bytes([msg_id])) + op)


def search_request(msg_id: int, base: str) -> bytes:
    """baseObject search, (objectClass=*) present filter, all attributes."""
    op = _tlv(0x63, _tlv(0x04, base.encode()) + _tlv(0x0A, b"\x00") + _tlv(0x0A, b"\x00")
              + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00") + _tlv(0x01, b"\x00")
              + _tlv(0x87, b"objectClass") + _tlv(0x30, b""))
    return _tlv(0x30, _tlv(0x02, bytes([msg_id])) + op)


def _recv_message(sock) -> bytes:
    head = b""
    while len(head) < 2:
        chunk = sock.recv(2 - len(head))
        if not chunk:
            return head
        head += chunk
    length, extra = head[1], b""
    if length & 0x80:
        extra = sock.recv(length & 0x7F)
        length = int.from_bytes(extra, "big")
    body = b""
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            break
        body += chunk
    return head + extra + body


def ldap_lookup(host: str, port: int, dn: str, timeout: float = 2.0) -> list[bytes]:
    """A minimal JNDI-style LDAP client: bind, then search baseObject `dn`.
    Returns the raw reply messages it received."""
    replies = []
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(bind_request(1))
        replies.append(_recv_message(sock))
        sock.sendall(search_request(2, dn))
        replies.append(_recv_message(sock))
    return replies


def _ldap_logger(pattern, *, rewrite=None):
    """A target that 'logs' request headers: values matching `pattern` are looked up
    over LDAP. Never does a DNS lookup (a later-Log4j-default stand-in)."""
    looked_up, replies = [], []

    def respond(method, path, headers, body):
        for value in headers.values():
            for host, port, name in pattern.findall(value):
                name = rewrite(name) if rewrite else name
                looked_up.append(name)
                replies.extend(ldap_lookup(host, int(port), name))
        return 200, '{"ok": true}'
    return respond, looked_up, replies


def _ex(url):
    return HttpExchange(url=url, method="GET",
                        request_headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*"},
                        request_body="", response_status=200, response_body="{}")


def free_port() -> int:
    """A loopback port free for TCP AND UDP. The collaborator's DNS recorder binds UDP on
    the same port number as its HTTP listener; on Windows a port free for TCP can sit in an
    excluded UDP range, and the recorder then fails to bind (PermissionError) -- CI saw
    that as "the DNS recorder could not start" in a test that needs the dns mode to run.
    Windows hands out neighbouring ports, and an excluded range spans hundreds of them, so
    the ports tried are spread over the whole range below the automatic ones."""
    for port in random.sample(range(20000, 49000), 200):
        try:
            with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                tcp.bind(("127.0.0.1", port))
                udp.bind(("127.0.0.1", port))
        except OSError:
            continue
        return port
    raise OSError("no loopback port free for both TCP and UDP")


class LdapListenerTests(unittest.TestCase):
    def setUp(self):
        self.listener = collaborator.Collaborator()
        self.addCleanup(self.listener.stop)

    def assert_inert_replies(self, replies):
        """Byte-level: exactly BindResponse(success) then SearchResultDone(noSuchObject)."""
        self.assertEqual(replies, [collaborator.ldap_result(1, 0x61, 0),
                                   collaborator.ldap_result(2, 0x65, 32)])
        self.assertEqual(replies[0], bytes.fromhex("300c02010161070a010004000400"))
        self.assertEqual(replies[1], bytes.fromhex("300c02010265070a012004000400"))
        for reply in replies:
            self.assertNotIn(reply[5], (0x64, 0x73), "no SearchResultEntry or Reference")
            for word in _FORBIDDEN:
                self.assertNotIn(word, reply)

    def test_search_naming_a_registered_token_is_recorded_and_answered_empty(self):
        token = self.listener.token()
        host, port = self.listener.ldap_endpoint()
        replies = ldap_lookup(host, port, token.upper())       # case is folded
        self.assertTrue(self.listener.was_hit(token))
        self.assert_inert_replies(replies)
        self.assertEqual(self.listener.health()["ldap_port"], port)

    def test_unregistered_or_extended_dns_are_not_recorded(self):
        token = self.listener.token()
        host, port = self.listener.ldap_endpoint()
        for dn in ("unregistered", "x" + token, token + "x", "cn=" + token, token + ",dc=x"):
            self.assert_inert_replies(ldap_lookup(host, port, dn))
        self.assertFalse(self.listener.was_hit(token))
        self.assertFalse(self.listener.was_hit("unregistered"))

    def test_parser_reads_only_bind_and_search_dns(self):
        self.assertEqual(collaborator.ldap_request(bind_request(1, "abc")), (1, 0x60, "abc"))
        self.assertEqual(collaborator.ldap_request(search_request(7, "oobx")), (7, 0x63, "oobx"))
        unbind = _tlv(0x30, _tlv(0x02, b"\x03") + b"\x42\x00")
        self.assertEqual(collaborator.ldap_request(unbind), (3, 0x42, None))
        good = search_request(2, "oobx")
        for bad in (b"", b"\x30", good[:-1], good + b"\x00", b"\x04" + good[1:],
                    _tlv(0x30, _tlv(0x02, b"\xff") + good[5:]),            # negative id
                    _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x63, _tlv(0x04, b"\xff\xfe"))),
                    _tlv(0x30, _tlv(0x02, b"\x01") + b"\x63\x02\x04\x05abcde"),  # overruns op
                    b"\x30\x80" + good[2:], b"\x30\x84\x00\x00\x00\x0c" + good[2:]):
            with self.subTest(bad=bad):
                self.assertIsNone(collaborator.ldap_request(bad))

    def _raw(self, payload: bytes, *, wait: float = 3.0) -> bytes:
        host, port = self.listener.ldap_endpoint()
        with socket.create_connection((host, port), timeout=wait) as sock:
            # A refused input closes the socket: an empty read, a reset (Linux) or an abort
            # (Windows, WinError 10053) all mean "no reply".
            try:
                if payload:
                    sock.sendall(payload)
                return sock.recv(4096)
            except (ConnectionError, socket.timeout):
                return b""

    def test_malformed_oversized_and_slow_input_is_refused_and_the_listener_survives(self):
        token = self.listener.token()
        with patch.object(collaborator, "LDAP_READ_TIMEOUT", 0.3), \
                patch.object(collaborator, "LDAP_CONN_DEADLINE", 0.5):
            cases = [b"\x00\x01garbage", b"GET / HTTP/1.1\r\n\r\n",
                     b"\x30\x82\xff\xff" + b"A" * 64,                       # 65535 > cap
                     b"\x30\x80" + b"\x00" * 8,                             # indefinite
                     b"\x30\x84\x00\x00\x00\x10" + b"\x00" * 16,            # 4 length bytes
                     _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x77, b"\x80\x00")),  # extended op
                     search_request(2, token)[:-3],                         # truncated, slow
                     b""]                                                   # silent
            for payload in cases:
                with self.subTest(payload=payload[:12]):
                    started = time.monotonic()
                    self.assertEqual(self._raw(payload), b"", "no reply to refused input")
                    self.assertLess(time.monotonic() - started, 2.5)
            oversized = (b"\x30\x82" + (collaborator.LDAP_MAX_MESSAGE + 1).to_bytes(2, "big")
                         + b"\x02\x01\x01\x63" + b"\x00" * 64)
            self.assertEqual(self._raw(oversized), b"")
        self.assertFalse(self.listener.was_hit(token), "a truncated search records nothing")
        self.assertGreaterEqual(self.listener._ldap.refused, 6)
        host, port = self.listener.ldap_endpoint()
        self.assert_inert_replies(ldap_lookup(host, port, token))
        self.assertTrue(self.listener.was_hit(token), "the listener still serves after refusals")

    def test_connection_cap_closes_extra_connections_unread(self):
        token = self.listener.token()
        host, port = self.listener.ldap_endpoint()
        held = [socket.create_connection((host, port), timeout=2)
                for _ in range(collaborator.LDAP_MAX_CONNECTIONS)]
        try:
            time.sleep(0.3)
            with socket.create_connection((host, port), timeout=2) as extra:
                # Over the cap the listener closes the socket unread: that reads as an empty
                # recv, a reset (Linux) or an abort (Windows, WinError 10053); never a reply.
                try:
                    extra.sendall(bind_request(1))
                    self.assertEqual(extra.recv(64), b"", "over the cap: closed unread")
                except ConnectionError:
                    pass
        finally:
            for sock in held:
                sock.close()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:          # slots free once the held ones close
            try:
                replies = ldap_lookup(host, port, token)
                if replies[0]:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        self.assertTrue(self.listener.was_hit(token))

    def test_stopped_listener_offers_no_ldap_endpoint_and_releases_the_port(self):
        _host, port = self.listener.ldap_endpoint()
        self.listener.stop()
        with self.assertRaises(OSError):
            self.listener.ldap_endpoint()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))

    def test_settings_ldap_port(self):
        with patch.dict(os.environ, {"AGENTICVIBE_OOB_LDAP_PORT": "3899"}):
            self.assertEqual(collaborator.Settings.load({}).ldap_port, 3899)
        for bad in ({"ldap_port": -1}, {"ldap_port": True}, {"ldap_port": 70000},
                    {"port": 4000, "ldap_port": 4000}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                collaborator.Settings.load({"collaborator": bad}, environ={})


# An active leg sends only through a run; each test runs in one.
_RunCase = enclosed_case(["127.0.0.1"])


class _Standalone(_RunCase, unittest.TestCase):
    def setUp(self):
        use_policy(self, {"active_enabled": True, "allow_mutating_replay": True})
        self.listener = collaborator.Collaborator()
        self.addCleanup(self.listener.stop)

    def _run(self, respond, *, listener=None, timeout=1.0, modes=("dns", "ldap"), **kw):
        self.sent = []

        def recording(method, path, headers, body):
            self.sent.extend([path, body or ""] + list(headers.values()))
            return respond(method, path, headers, body)
        target = _Target(recording)
        self.addCleanup(target.close)
        validator = JndiInjectionValidator(allowed_hosts=["127.0.0.1"], timeout=timeout,
                                           collaborator=listener or self.listener,
                                           modes=modes, **kw)
        self.leg(validator)
        result = asyncio.run(validator.validate(_finding("jndi_injection"),
                                                _ex(target.origin + "/api/items?q=shoes")))
        return result, target

    def _sent_values(self, target):
        return [str(v) for v in self.sent]


class LdapModeVerdictTests(_Standalone):
    def test_ldap_only_logger_confirms_and_the_inert_control_draws_no_connection(self):
        respond, looked_up, replies = _ldap_logger(_LDAP_LOOKUP)
        result, target = self._run(respond)
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("jndi:ldap", result.summary)
        self.assertIn("'User-Agent'", result.summary)
        self.assertIn("LDAP detection listener", result.evidence)
        # 5 points x 2 modes x (lookup + control); only the 4 header ldap lookups connect, and
        # the 8 closing repeats. Plus the other side of the closing proof and the baseline
        # replay, sent only before and after a confirmation.
        self.assertEqual(len(target.seen), 20 + 16 + 1)
        self.assertEqual(len(looked_up), 4 + 8)
        self.assertEqual(self.listener._ldap.connections, len(looked_up),
                         "the inert controls drew no connection")
        controls = [m.group(3) for v in self._sent_values(target)
                    for m in _ANY_LDAP.finditer(v) if "${jndi:" not in v]
        self.assertTrue(controls)
        self.assertFalse(any(self.listener.was_hit(t) for t in controls))
        self.assertEqual(len(replies), 2 * len(looked_up))
        for reply in replies:
            self.assertIn(reply, (collaborator.ldap_result(1, 0x61, 0),
                                  collaborator.ldap_result(2, 0x65, 32)))
            for word in _FORBIDDEN:
                self.assertNotIn(word, reply)

    def test_ldap_only_logger_without_the_mode_is_never_confirmed_nor_sent_ldap(self):
        respond, looked_up, _ = _ldap_logger(_LDAP_LOOKUP)
        result, target = self._run(respond, modes=None)         # the default: [dns]
        self.assertNotEqual(result.status, "confirmed", result.summary)
        self.assertEqual(len(target.seen), 10)
        self.assertFalse([v for v in self._sent_values(target) if "ldap" in v.lower()],
                         "no ldap payload is sent unless the mode is enabled")
        self.assertEqual(looked_up, [])
        self.assertIsNone(self.listener._ldap, "the TCP listener is never bound")
        self.assertIsNone(self.listener.health()["ldap_port"])

    def test_held_control_negative_a_resolver_of_any_ldap_text_is_not_jndi(self):
        respond, looked_up, _ = _ldap_logger(_ANY_LDAP)
        result, _ = self._run(respond, modes=["ldap"])
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn("held control did not hold", result.summary)
        self.assertEqual(len(looked_up), 8)

    def test_a_foreign_token_never_confirms(self):
        foreign = self.listener.token()
        respond, looked_up, _ = _ldap_logger(_LDAP_LOOKUP, rewrite=lambda _n: foreign)
        result, _ = self._run(respond, modes=["ldap"])
        self.assertTrue(self.listener.was_hit(foreign), "the stray request was recorded")
        self.assertFalse(result.confirmed, result.summary)
        self.assertTrue(looked_up)

    def test_an_extended_dn_never_confirms(self):
        respond, _, _ = _ldap_logger(_LDAP_LOOKUP, rewrite=lambda n: "cn=" + n)
        result, _ = self._run(respond, modes=["ldap"])
        self.assertFalse(result.confirmed, result.summary)

    def test_defect_injection_a_non_inert_ldap_control_breaks_the_positive(self):
        respond, _, _ = _ldap_logger(_LDAP_LOOKUP)
        with patch.object(jndi, "inert_value", jndi.lookup_payload):
            result, _ = self._run(respond, modes=["ldap"])
        self.assertNotEqual(result.status, "confirmed", result.summary)


class LdapReadinessTests(_Standalone):
    def _assert_nothing_sent(self, result, target, reason):
        self.assertEqual(target.seen, [], "nothing may be sent")
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn(reason, result.summary)
        self.assertIn("not a negative", result.summary)

    def test_unbindable_ldap_port_is_unavailable_and_sends_nothing(self):
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            settings = collaborator.Settings(ldap_port=busy.getsockname()[1])
            listener = collaborator.Collaborator(settings=settings)
            self.addCleanup(listener.stop)
            result, target = self._run(lambda *a: (200, "{}"), listener=listener, modes=["ldap"])
        self._assert_nothing_sent(result, target, "LDAP detection listener could not start")

    def _external(self):
        port = free_port()
        settings = collaborator.Settings(bind_host="127.0.0.1", advertise_host="host.docker.internal",
                                         port=port, approved_origin=f"http://host.docker.internal:{port}")
        listener = collaborator.Collaborator(settings=settings)
        self.addCleanup(listener.stop)
        return listener

    def test_external_collaborator_without_ldap_port_is_unavailable(self):
        listener = self._external()
        result, target = self._run(lambda *a: (200, "{}"), listener=listener, modes=["ldap"])
        self._assert_nothing_sent(result, target, "collaborator.ldap_port")
        self.assertIsNone(listener._ldap, "nothing is bound")

    def test_a_mode_that_cannot_run_keeps_a_no_hit_result_inconclusive(self):
        listener = self._external()
        result, target = self._run(lambda *a: (200, "{}"), listener=listener)
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn("a configured mode did not run", result.summary)
        self.assertIn("not a negative", result.summary)
        self.assertEqual(len(target.seen), 10, "the dns mode still ran")
        self.assertFalse([v for v in self._sent_values(target) if "ldap" in v.lower()])

    def test_loopback_listener_and_remote_target(self):
        self.assertIn("cannot be reached", jndi.readiness_reason(
            oob_enabled=True, settings=collaborator.Settings(), target_url="http://shop.example/",
            modes=["ldap"]))

    def test_modes_are_validated(self):
        self.assertEqual(jndi.normalize_modes(None), ("dns",))
        self.assertEqual(jndi.normalize_modes(["LDAP", "dns", "ldap"]), ("ldap", "dns"))
        for bad in ([], ["rmi"], "ldap", 3):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                jndi.normalize_modes(bad)


class LdapApprovalTests(_Standalone):
    """O7 (owner question 50): the approval record names the LDAP endpoint too. An external
    collaborator whose LDAP port is not in the approval sends no LDAP lookup and reports a
    `scope` guardrail; an approved one runs; a run without the ldap mode is unchanged."""

    def _external(self, *, approve: str | None = "same"):
        port, lport = free_port(), free_port()
        approved = f"ldap://host.docker.internal:{lport}" if approve == "same" else (approve or "")
        settings = collaborator.Settings(bind_host="127.0.0.1", advertise_host="host.docker.internal",
                                         port=port, approved_origin=f"http://host.docker.internal:{port}",
                                         ldap_port=lport, approved_ldap_endpoint=approved)
        listener = collaborator.Collaborator(settings=settings)
        self.addCleanup(listener.stop)
        return listener, lport

    def ldap_sent(self):
        return [v for v in self._sent_values(None) if "ldap" in v.lower()]

    def test_the_approval_record_names_the_ldap_endpoint(self):
        listener, lport = self._external()
        self.assertEqual(listener.settings.approved_endpoints(),
                         [listener.settings.approved_origin, f"ldap://host.docker.internal:{lport}"])
        self.assertEqual(listener.settings.ldap_endpoint_url, f"ldap://host.docker.internal:{lport}")
        with patch.dict(os.environ, {"AGENTICVIBE_OOB_APPROVED_LDAP_ENDPOINT": "ldap://h:389"}):
            self.assertEqual(collaborator.Settings.load({}).approved_ldap_endpoint, "ldap://h:389")
        for bad in ("http://h:389", "ldap://h", "ldap://h:389/x"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                collaborator.Settings(approved_ldap_endpoint=bad).validate()

    def test_an_approved_ldap_port_sends_ldap_lookups(self):
        listener, lport = self._external()
        self.assertEqual(jndi.ldap_unavailable_reason(listener.settings), "")
        result, target = self._run(lambda *a: (200, "{}"), listener=listener)
        self.assertEqual(len(target.seen), 20, "dns and ldap both ran")
        self.assertTrue(self.ldap_sent())
        self.assertTrue(any(f"host.docker.internal:{lport}/" in v for v in self.ldap_sent()))
        self.assertIsNone(result.guardrail)

    def test_an_unapproved_ldap_port_sends_no_ldap_lookup_and_reports_scope(self):
        listener, lport = self._external(approve="ldap://host.docker.internal:1")
        result, target = self._run(lambda *a: (200, "{}"), listener=listener)
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertEqual(len(target.seen), 10, "only the dns mode ran")
        self.assertEqual(self.ldap_sent(), [])
        self.assertIsNone(listener._ldap, "the LDAP listener is never bound")
        self.assertEqual(result.guardrail["code"], "scope")
        self.assertEqual(result.guardrail["setting"], "collaborator.approved_ldap_endpoint")
        self.assertIn(f"ldap://host.docker.internal:{lport} is not in the approval", result.guardrail["reason"])
        self.assertIn("not in the approval", result.summary)

    def test_an_unset_approval_with_ldap_only_sends_nothing(self):
        listener, _ = self._external(approve=None)
        result, target = self._run(lambda *a: (200, "{}"), listener=listener, modes=["ldap"])
        self.assertEqual(target.seen, [])
        self.assertIn("approved_ldap_endpoint is unset", result.summary)
        self.assertEqual(result.guardrail["code"], "scope")
        self.assertIn("not in the approval", jndi.readiness_reason(
            oob_enabled=True, settings=listener.settings, target_url="http://127.0.0.1/", modes=["ldap"]))

    def test_no_ldap_mode_is_unchanged(self):
        listener, _ = self._external(approve=None)
        result, target = self._run(lambda *a: (200, "{}"), listener=listener, modes=["dns"])
        self.assertEqual(len(target.seen), 10)
        self.assertEqual(self.ldap_sent(), [])
        self.assertIsNone(result.guardrail)
        self.assertNotIn("approval", result.summary)

    def test_loopback_needs_no_ldap_approval(self):
        self.assertEqual(jndi.ldap_unavailable_reason(collaborator.Settings(ldap_port=3899)), "")


class LdapRegistryTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {k: v for k, v in os.environ.items()
                                     if not k.startswith("AGENTICVIBE_OOB_")}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(safety_gate.reset_default_gate)

    def _registry(self, jndi_cfg, collab=None):
        from harness.validators.registry import ValidatorRegistry
        cfg = {"server": {"allowed_hosts": ["127.0.0.1"]},
               "validators": {"active_enabled": True, "jndi_injection": {"enabled": True, **jndi_cfg}}}
        if collab:
            cfg["collaborator"] = collab
        reg = ValidatorRegistry(cfg)
        self.addCleanup(reg.collaborator.stop)
        return reg

    def test_shipped_default_is_dns_only_and_the_leg_is_off(self):
        import yaml
        from pathlib import Path
        shipped = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text())
        leg = shipped["validators"]["jndi_injection"]
        self.assertFalse(leg["enabled"])
        self.assertEqual(leg["modes"], ["dns"])
        self.assertEqual(self._registry({}).validators["jndi_injection"].modes, ("dns",))

    def test_modes_reach_the_validator_and_bad_modes_fail_at_construction(self):
        reg = self._registry({"modes": ["dns", "ldap"]})
        self.assertEqual(reg.validators["jndi_injection"].modes, ("dns", "ldap"))
        self.assertIsNone(reg.collaborator._listener, "construction binds nothing")
        with self.assertRaises(ValueError):
            self._registry({"modes": ["rmi"]})

    def test_catalog_readiness_for_ldap_only_on_an_external_collaborator(self):
        from harness.coverage_model import CHECKS_BY_ID
        check = CHECKS_BY_ID["WSTG-INJT-11"]
        port = free_port()
        external = {"bind_host": "127.0.0.1", "advertise_host": "host.docker.internal",
                    "port": port, "approved_origin": f"http://host.docker.internal:{port}"}
        lport = free_port()
        ready = self._registry({"modes": ["ldap"]}, external | {
            "ldap_port": lport, "approved_ldap_endpoint": f"ldap://host.docker.internal:{lport}"})
        self.assertEqual(ready.capability_for_check(check, _ex("http://127.0.0.1/x"))["status"],
                         "ready")
        missing = self._registry({"modes": ["ldap"]}, external)
        decision = missing.capability_for_check(check, _ex("http://127.0.0.1/x"))
        self.assertEqual((decision["status"], decision["reason_code"]),
                         ("needs_prerequisite", "missing_callback_listener"), decision)
        both = self._registry({"modes": ["dns", "ldap"]}, external)
        self.assertEqual(both.capability_for_check(check, _ex("http://127.0.0.1/x"))["status"],
                         "ready", "the dns mode can still run")
        self.assertIsNone(missing.collaborator._listener, "readiness performs no I/O")


class _RunProofBase(_ProofCallerBase, unittest.TestCase):
    """Local base: the orphan-test guard only resolves bases defined in the file."""


class LdapRunCallerTests(_RunProofBase):
    def test_ldap_confirmation_through_the_run_transport_is_a_counted_proof(self):
        listener = collaborator.Collaborator()
        self.addCleanup(listener.stop)
        respond, looked_up, _ = _ldap_logger(_LDAP_LOOKUP)
        target = _Target(respond)
        self.addCleanup(target.close)
        url = target.origin + "/api/items?q=shoes"
        validator = JndiInjectionValidator(allowed_hosts=list(self.HOSTS), timeout=1.5,
                                           collaborator=listener, modes=["ldap"])
        run_id, reports, proofs = self._confirm("jndi_injection", validator,
                                                _finding("jndi_injection"), _ex(url))
        self.assertEqual([r.status for r in reports], ["confirmed"], _verdicts(reports))
        self._assert_counted(run_id, self._stored_proof(proofs), url, "jndi_injection")
        self.assertEqual(len(target.seen), 10 + 16 + 1)
        self.assertEqual(len(looked_up), 4 + 8)


if __name__ == "__main__":
    unittest.main()
