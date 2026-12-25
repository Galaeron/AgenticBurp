"""Synchronised race bursts in TargetTransport (transport_burst, execute_burst).

Every test talks to an owned 127.0.0.1 fixture over real sockets: an asyncio
HTTP/1.1 server (optionally TLS with the throwaway leaf certificate the TLS tests
use, trusted only through the run's loopback-fixture exception) that records when
each request's final byte arrived, and, when the optional h2 package is
importable, the same server speaking HTTP/2 to a client that negotiates it.

What is pinned:
  - policy parity: a burst copy is refused exactly as execute() refuses it (same
    outcome, error and artifact), for scope, gate, budget, the session's origin, a
    special-purpose address and cancellation, and the fixture never sees it;
  - last_byte primes every copy on its own connection before any final byte goes,
    and the copies complete at the server within a small window;
  - a check-then-act window the race leg confirms with last_byte and misses with
    gather at the same N (deterministic: the fixture serialises TLS handshakes, so
    gather's arrivals are spread by connection set-up, and last_byte primes first);
  - gather (the default) is today's path: the legs never call execute_burst;
  - every copy has an artifact and a redacted request/response record;
  - single_packet falls back to last_byte (HTTP/1.1-only server, plain HTTP, no h2)
    and says why; with h2 it sends every stream on one connection.
"""
from __future__ import annotations

import ast
import asyncio
import json
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import global_throttle, transport_burst
from harness.models import Finding, HttpExchange
from harness.run_context import AddressPins, RunContext, ScopePolicy, TypedRequest
from harness.validators.race_condition_validator import RaceConditionValidator

_TOKEN = "Bearer burst-fixture-token"


def _server_context(tmp: str, alpn: list[str] | None) -> ssl.SSLContext:
    from harness.test_remediation_tls import _LEAF_CERT, _LEAF_KEY
    cert, key = Path(tmp) / "leaf.pem", Path(tmp) / "key.pem"
    cert.write_text(_LEAF_CERT, encoding="ascii")
    key.write_text(_LEAF_KEY, encoding="ascii")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    if alpn:
        context.set_alpn_protocols(alpn)
    return context


class _Server:
    """An owned asyncio HTTP fixture in its own thread. One request per connection
    (it answers `Connection: close`). `app(method, path, headers, body)` is a
    coroutine returning (status, json-able document). `handshake_delay`: TLS
    handshakes are taken one at a time, each after this pause (connection set-up
    cost a burst released at call time pays per copy)."""

    def __init__(self, app, *, tls: ssl.SSLContext | None = None, handshake_delay: float = 0.0):
        self.app, self.tls, self.handshake_delay = app, tls, handshake_delay
        self.requests: list[dict] = []
        self.connections = 0
        self.loop = asyncio.new_event_loop()
        started = threading.Event()

        def run():
            asyncio.set_event_loop(self.loop)
            self.hs_lock = asyncio.Lock()
            self.server = self.loop.run_until_complete(
                asyncio.start_server(self._conn, "127.0.0.1", 0))
            self.port = self.server.sockets[0].getsockname()[1]
            started.set()
            self.loop.run_forever()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        started.wait(10)
        self.base = f"{'https' if tls else 'http'}://127.0.0.1:{self.port}"

    def close(self):
        async def stop():
            self.server.close()
            await self.server.wait_closed()
        asyncio.run_coroutine_threadsafe(stop(), self.loop).result(10)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(10)

    async def _conn(self, reader, writer):
        self.connections += 1
        try:
            if self.tls is not None:
                async with self.hs_lock:
                    if self.handshake_delay:
                        await asyncio.sleep(self.handshake_delay)
                    await writer.start_tls(self.tls)
                ssl_object = writer.get_extra_info("ssl_object")
                if ssl_object is not None and ssl_object.selected_alpn_protocol() == "h2":
                    return await self._h2(reader, writer)
            await self._h1(reader, writer)
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    def _record(self, method, path, headers, body, first, version):
        rec = {"method": method, "path": path, "headers": headers, "body": body,
               "first": first, "complete": time.perf_counter(), "version": version}
        self.requests.append(rec)
        return rec

    async def _h1(self, reader, writer):
        buf, first = b"", None
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                return
            first = first or time.perf_counter()
            buf += chunk
            if b"\r\n\r\n" not in buf:
                continue
            head, rest = buf.split(b"\r\n\r\n", 1)
            lines = head.decode("latin-1").split("\r\n")
            headers = {k.strip().lower(): v.strip()
                       for k, v in (line.split(":", 1) for line in lines[1:] if ":" in line)}
            if len(rest) >= int(headers.get("content-length") or 0):
                break
        method, path, _v = lines[0].split(" ", 2)
        self._record(method, path, headers, rest.decode(), first, "HTTP/1.1")
        status, doc, *extra = await self.app(method, path, headers, rest.decode())
        payload = json.dumps(doc).encode()
        more = "".join(f"{k}: {v}\r\n" for k, v in (extra[0] if extra else {}).items())
        writer.write(f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                     f"Content-Length: {len(payload)}\r\nSet-Cookie: srv=1; Path=/\r\n{more}"
                     f"Connection: close\r\n\r\n".encode() + payload)
        await writer.drain()

    async def _h2(self, reader, writer):
        import h2.config
        import h2.connection
        import h2.events
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False,
                                                                    header_encoding="utf-8"))
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        streams: dict = {}
        while True:
            data = await reader.read(65536)
            if not data:
                return
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.RequestReceived):
                    streams[event.stream_id] = {"headers": dict(event.headers), "body": b"",
                                                "first": time.perf_counter()}
                elif isinstance(event, h2.events.DataReceived):
                    streams[event.stream_id]["body"] += event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    s = streams[event.stream_id]
                    hdrs = {k: v for k, v in s["headers"].items() if not k.startswith(":")}
                    self._record(s["headers"][":method"], s["headers"][":path"], hdrs,
                                 s["body"].decode(), s["first"], "HTTP/2")
                    status, doc = await self.app(s["headers"][":method"], s["headers"][":path"],
                                                 hdrs, s["body"].decode())
                    payload = json.dumps(doc).encode()
                    conn.send_headers(event.stream_id, [(":status", str(status)),
                                                        ("content-type", "application/json")])
                    conn.send_data(event.stream_id, payload, end_stream=True)
            writer.write(conn.data_to_send())
            await writer.drain()


async def _echo(method, path, headers, body):
    return 200, {"method": method, "path": path, "body": body,
                 "auth": headers.get("authorization"), "connection": headers.get("connection")}


def _ctx(base: str, *, mode="last_byte", mutating=True, max_requests=None, burst=6,
         fixture_tls=False, hosts=("127.0.0.1",), register=True, gate=None) -> RunContext:
    transport = {"burst_sync": mode}
    if fixture_tls:
        transport["tls"] = {"fixture_insecure_origins": [ScopePolicy.origin_of(base)],
                            "fixture_insecure_reason": "owned loopback race fixture"}
    ctx = RunContext.create(allowed_hosts=list(hosts), max_requests=max_requests,
                            config={"transport": transport},
                            gate_config={"active_enabled": True, "allow_mutating_replay": mutating,
                                         "max_burst_size": burst, **(gate or {})})
    if register:
        ctx.sessions.register("user", "user", {"Authorization": _TOKEN},
                              allowed_origins=[ScopePolicy.origin_of(base)])
    return ctx


def _post(base, n=0, path="/claim"):
    return TypedRequest("POST", base + path, headers={"Content-Type": "application/json"},
                        body=json.dumps({"copy": n}))


def _shape(outcome):
    return (outcome.outcome, outcome.error, outcome.status,
            getattr(outcome.artifact, "transport_outcome", None))


class _Base(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)
        self.tmp = tempfile.mkdtemp()
        self.servers: list[_Server] = []

    def tearDown(self):
        for server in self.servers:
            server.close()

    def server(self, app=_echo, **kw) -> _Server:
        server = _Server(app, **kw)
        self.servers.append(server)
        return server

    def run_ctx(self, ctx, coro_fn):
        async def scenario():
            try:
                return await coro_fn()
            finally:
                await ctx.aclose()
        return asyncio.run(scenario())


class PolicyParityTests(_Base):
    """A burst copy is refused exactly as execute() refuses the same request."""

    def both(self, make_ctx, request, *, session_ref="user"):
        """(execute() outcome, burst outcome) of `request` on two identical runs."""
        out = []
        for burst in (False, True):
            ctx = make_ctx()

            async def go(ctx=ctx, burst=burst):
                transport = ctx.executor()
                if burst:
                    return (await transport.execute_burst([request], capability="race_condition_validator",
                                                          session_ref=session_ref))[0]
                return await transport.execute(request, capability="race_condition_validator",
                                               session_ref=session_ref, max_redirects=0)
            out.append(self.run_ctx(ctx, go))
        return out

    def test_each_refusal_matches_execute_and_sends_nothing(self):
        srv = self.server()
        base = srv.base
        pins = AddressPins(resolver=lambda host: "169.254.169.254")

        def pinned():
            ctx = _ctx(base, hosts=("127.0.0.1", "meta.test"))
            ctx.address_pins = pins
            return ctx

        def cancelled():
            ctx = _ctx(base)
            ctx.cancel.cancel()
            return ctx

        def foreign_session():
            ctx = _ctx(base, register=False)
            ctx.sessions.register("user", "user", {"Authorization": _TOKEN},
                                  allowed_origins=["http://elsewhere.test"])
            return ctx

        cases = {
            "out_of_scope": (lambda: _ctx(base), _post("http://other.test"), None),
            "gate_denied": (lambda: _ctx(base, mutating=False), _post(base), "user"),
            "budget_exhausted": (lambda: _ctx(base, max_requests=0), _post(base), "user"),
            "session_not_for_origin": (foreign_session, _post(base), "user"),
            "special_purpose_address": (pinned, _post("http://meta.test"), None),
            "cancelled": (cancelled, _post(base), "user"),
        }
        expected = {"out_of_scope": "out_of_scope", "gate_denied": "blocked",
                    "budget_exhausted": "budget_exhausted", "session_not_for_origin": "blocked",
                    "special_purpose_address": "blocked", "cancelled": "cancelled"}
        for mode in ("last_byte", "single_packet"):
            for name, (make, request, ref) in cases.items():
                with self.subTest(mode=mode, refusal=name):
                    def make_mode(make=make):
                        ctx = make()
                        ctx.config["transport"]["burst_sync"] = mode
                        return ctx
                    single, burst = self.both(make_mode, request, session_ref=ref)
                    self.assertEqual(single.outcome, expected[name], single.error)
                    self.assertEqual(_shape(burst), _shape(single))
                    self.assertFalse(burst.ok)
                    if name == "special_purpose_address":   # named as the pinned backend names it
                        self.assertIn("special-purpose (metadata)", burst.error)
                        self.assertEqual(burst.artifact.transport_outcome, "destination_blocked")
        self.assertEqual(srv.requests, [], "a refused copy reached the fixture")
        self.assertEqual(srv.connections, 0)

    def test_refused_copies_do_not_hold_back_the_rest(self):
        srv = self.server()
        ctx = _ctx(srv.base, max_requests=2)
        requests = [_post(srv.base, 0), _post("http://other.test", 1), _post(srv.base, 2),
                    _post(srv.base, 3)]   # the fourth finds the budget spent
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            requests, capability="race_condition_validator",
            session_refs=["user", None, "user", "user"]))
        self.assertEqual([o.outcome for o in outs], ["ok", "out_of_scope", "ok", "budget_exhausted"])
        self.assertEqual(sorted(json.loads(r["body"])["copy"] for r in srv.requests), [0, 2])
        self.assertEqual((outs.dispatch["admitted"], outs.dispatch["sent"]), (2, 2))
        self.assertEqual(ctx.budget.used, 2)

    def test_credentials_only_to_the_sessions_origin_and_connection_close(self):
        srv = self.server()
        ctx = _ctx(srv.base)
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            [_post(srv.base, i) for i in range(3)], capability="race_condition_validator",
            session_ref="user"))
        self.assertTrue(all(o.ok for o in outs), [o.error for o in outs])
        self.assertEqual({r["headers"].get("authorization") for r in srv.requests}, {_TOKEN})
        self.assertEqual({r["headers"].get("connection") for r in srv.requests}, {"close"})
        self.assertEqual(outs.dispatch["mode"], "last_byte")
        # A credential header supplied without a session is refused, as execute() refuses it.
        ctx2 = _ctx(srv.base)
        bare = TypedRequest("POST", srv.base + "/x", headers={"Authorization": _TOKEN}, body="{}")
        out = self.run_ctx(ctx2, lambda: ctx2.executor().execute_burst(
            [bare], capability="race_condition_validator"))[0]
        self.assertEqual((out.outcome, out.artifact.transport_outcome),
                         ("blocked", "credentials_require_session"))
        self.assertEqual(len(srv.requests), 3)

    def test_no_redirect_is_followed_in_a_burst(self):
        async def redirect(method, path, headers, body):
            if path == "/claim":
                return 302, {"to": "/next"}, {"Location": "/next"}
            return 200, {"next": True}

        srv = self.server(redirect)
        ctx = _ctx(srv.base)
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            [_post(srv.base)], capability="race_condition_validator", session_ref="user"))
        self.assertEqual((outs[0].outcome, outs[0].status), ("ok", 302))
        self.assertEqual([r["path"] for r in srv.requests], ["/claim"])


class LastByteSyncTests(_Base):
    def test_every_copy_is_primed_before_any_final_byte_and_they_complete_together(self):
        srv = self.server()
        ctx = _ctx(srv.base)
        log: list[tuple] = []
        real_connect = transport_burst._connect

        async def recording_connect(c, url, alpn):
            reader, writer, selected = await real_connect(c, url, alpn)
            log.append(("open", time.perf_counter()))
            real_write = writer.write

            def write(data, real_write=real_write):
                log.append(("final" if len(data) == 1 else "prime", time.perf_counter()))
                return real_write(data)
            writer.write = write
            return reader, writer, selected

        with patch.object(transport_burst, "_connect", recording_connect):
            outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
                [_post(srv.base, i) for i in range(6)], capability="race_condition_validator",
                session_ref="user"))
        self.assertTrue(all(o.ok and o.status == 200 for o in outs), [o.error for o in outs])
        kinds = [k for k, _t in log]
        self.assertEqual(kinds.count("open"), 6)
        self.assertEqual(kinds.count("prime"), 6)
        self.assertEqual(kinds.count("final"), 6)
        first_final = min(t for k, t in log if k == "final")
        self.assertTrue(all(t < first_final for k, t in log if k in ("open", "prime")),
                        "a final byte went before every connection was opened and primed")
        completes = [r["complete"] for r in srv.requests]
        self.assertEqual(len(completes), 6)
        self.assertTrue(all(t >= first_final for t in completes),
                        "the fixture saw a complete request before the release")
        server_spread_ms = (max(completes) - min(completes)) * 1000.0
        self.assertLess(server_spread_ms, 100.0, server_spread_ms)
        d = outs.dispatch
        self.assertEqual((d["mode"], d["connections"], d["sent"], d["copies"]), ("last_byte", 6, 6, 6))
        self.assertLess(d["spread_ms"], 50.0)
        self.assertTrue(all(v is not None for v in d["complete_ms"] + d["release_ms"]))

    def test_tls_last_byte_uses_the_runs_fixture_trust(self):
        srv = self.server(tls=_server_context(self.tmp, ["http/1.1"]))
        ctx = _ctx(srv.base, fixture_tls=True)
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            [_post(srv.base, i) for i in range(3)], capability="race_condition_validator",
            session_ref="user"))
        self.assertTrue(all(o.ok for o in outs), [o.error for o in outs])
        self.assertEqual(len(srv.requests), 3)
        # Without the run's fixture exception the certificate is refused: nothing is sent.
        srv.requests.clear()
        strict = _ctx(srv.base)
        outs = self.run_ctx(strict, lambda: strict.executor().execute_burst(
            [_post(srv.base, 0)], capability="race_condition_validator", session_ref="user"))
        self.assertEqual(outs[0].outcome, "error")
        self.assertEqual(srv.requests, [])

    def test_in_flight_is_counted_and_never_held(self):
        srv = self.server()
        ctx = _ctx(srv.base)
        ctx.config["transport"]["max_in_flight_per_origin"] = 1
        seen: list[int] = []

        async def app(method, path, headers, body):
            seen.append(global_throttle.throttle.origin_in_flight(ScopePolicy.origin_of(srv.base)))
            return 200, {}
        srv.app = app
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            [_post(srv.base, i) for i in range(4)], capability="business_flow", session_ref="user"))
        self.assertTrue(all(o.ok for o in outs), [o.error for o in outs])
        self.assertEqual(max(seen), 4)   # all four in flight together, none held by the cap
        self.assertEqual(global_throttle.throttle.origin_in_flight(ScopePolicy.origin_of(srv.base)), 0)


class _ClaimShop:
    """A once-per-user claim whose check and act are WINDOW apart (no lock), plus a
    reader of the item's claim count. Runs in the fixture's own event loop."""
    WINDOW = 0.05

    def __init__(self):
        self.claims = 0
        self.posts = 0

    async def __call__(self, method, path, headers, body):
        if method == "GET" and path == "/api/items/4242":
            return 200, {"data": {"id": 4242, "claims": self.claims, "maxClaims": 1}}
        if method == "POST" and path == "/api/items/4242/claim":
            self.posts += 1
            if self.claims >= 1:                       # the check
                return 409, {"error": "already claimed"}
            await asyncio.sleep(self.WINDOW)           # the check-then-act window
            self.claims += 1                           # the act
            return 200, {"ok": True}
        return 404, {"error": "no such route"}


class RaceFoundBySyncTests(_Base):
    """Same leg, same N, same fixture: last_byte confirms, gather does not. The
    fixture takes TLS handshakes one at a time, 150 ms apart (connection set-up),
    so copies released at call time (gather) arrive >= 150 ms apart, past the
    50 ms window; last_byte opens and primes every connection before the release."""

    def run_leg(self, mode):
        shop = _ClaimShop()
        srv = self.server(shop, tls=_server_context(self.tmp, ["http/1.1"]), handshake_delay=0.15)
        ctx = _ctx(srv.base, mode=mode, fixture_tls=True, max_requests=40, burst=6)
        exchange = HttpExchange(url=srv.base + "/api/items/4242/claim", method="POST",
                                request_headers={"Authorization": _TOKEN,
                                                 "Content-Type": "application/json"},
                                request_body=json.dumps({"note": "x"}), response_status=200,
                                response_body='{"ok":true}')
        finding = Finding(vulnerability_class="race_condition", severity="medium", confidence=0.5,
                          summary="race", evidence="candidate", suggested_test="burst",
                          basis="derived")
        leg = RaceConditionValidator(burst_size=6, run_context=ctx)
        result = self.run_ctx(ctx, lambda: leg.validate(finding, exchange))
        posts = [r["complete"] for r in srv.requests if r["method"] == "POST"]
        return result, shop, posts

    def test_last_byte_confirms_the_race_gather_misses(self):
        result, shop, posts = self.run_leg("last_byte")
        self.assertEqual(result.status, "confirmed", result.summary + " | " + result.limitation)
        self.assertEqual(shop.claims, 5)                 # five raced copies all acted
        burst = sorted(posts[:5])
        sync_spread_ms = (burst[-1] - burst[0]) * 1000.0
        raw = ast.literal_eval(result.raw_output)
        self.assertEqual(raw["dispatch"]["mode"], "last_byte")
        self.assertEqual(raw["dispatch"]["sent"], 5)
        self.assertIn("burst_sync last_byte: release spread", result.evidence)

        g_result, g_shop, g_posts = self.run_leg("gather")
        self.assertEqual(g_result.status, "not_confirmed", g_result.summary)
        self.assertFalse(g_result.confirmed)
        self.assertEqual(g_shop.claims, 1)
        g_burst = sorted(g_posts[:5])
        gather_spread_ms = (g_burst[-1] - g_burst[0]) * 1000.0
        self.assertNotIn("mode", ast.literal_eval(g_result.raw_output)["dispatch"])
        self.assertLess(sync_spread_ms, _ClaimShop.WINDOW * 1000.0)
        self.assertGreater(gather_spread_ms, _ClaimShop.WINDOW * 1000.0)
        print(f"\n[burst] server-side arrival spread of the 5-copy burst: last_byte "
              f"{sync_spread_ms:.3f} ms, gather {gather_spread_ms:.3f} ms "
              f"(release spread recorded by last_byte: {raw['dispatch']['spread_ms']} ms)")


class ArrivalSpreadTests(_Base):
    """Measured on a plain-HTTP fixture with no added delay (reported, loosely bound)."""

    def test_measured_arrival_spread_gather_vs_last_byte(self):
        spreads = {}
        for mode in ("gather", "last_byte"):
            srv = self.server()
            ctx = _ctx(srv.base, mode=mode)
            outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
                [_post(srv.base, i) for i in range(12)], capability="race_condition_validator",
                session_ref="user"))
            self.assertTrue(all(o.ok for o in outs), [o.error for o in outs])
            completes = [r["complete"] for r in srv.requests]
            spreads[mode] = ((max(completes) - min(completes)) * 1000.0, outs.dispatch["spread_ms"])
        print(f"\n[burst] plain HTTP, 12 copies, server-side arrival spread (ms) / recorded spread "
              f"(ms): gather {spreads['gather'][0]:.3f} / {spreads['gather'][1]}, last_byte "
              f"{spreads['last_byte'][0]:.3f} / {spreads['last_byte'][1]}")
        self.assertLess(spreads["last_byte"][0], 100.0)


class GatherParityTests(_Base):
    def test_default_config_is_gather(self):
        import yaml
        cfg = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        self.assertEqual(cfg["transport"]["burst_sync"], "gather")
        self.assertEqual(transport_burst.burst_sync(cfg), "gather")
        self.assertEqual(transport_burst.burst_sync({}), "gather")
        self.assertEqual(transport_burst.burst_sync({"transport": {"burst_sync": "bogus"}}), "gather")
        self.assertEqual(transport_burst.mode_for(object()), "gather")

    def test_gather_legs_never_call_execute_burst(self):
        shop = _ClaimShop()
        srv = self.server(shop)
        ctx = _ctx(srv.base, mode="gather", max_requests=40)
        exchange = HttpExchange(url=srv.base + "/api/items/4242/claim", method="POST",
                                request_headers={"Authorization": _TOKEN,
                                                 "Content-Type": "application/json"},
                                request_body='{"note":"x"}', response_status=200)
        finding = Finding(vulnerability_class="race_condition", severity="medium", confidence=0.5,
                          summary="race", evidence="c", suggested_test="b", basis="derived")
        leg = RaceConditionValidator(burst_size=6, run_context=ctx)
        with patch("harness.run_context.TargetTransport.execute_burst",
                   side_effect=AssertionError("gather must use execute()")):
            result = self.run_ctx(ctx, lambda: leg.validate(finding, exchange))
        self.assertIn(result.status, ("confirmed", "not_confirmed"), result.summary)
        self.assertNotIn("burst_sync", result.evidence)
        self.assertEqual(shop.posts, 6)                  # five raced copies and the repeat

    def test_execute_burst_gather_mode_is_one_execute_per_copy(self):
        srv = self.server()
        ctx = _ctx(srv.base, mode="gather")
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            [_post(srv.base, i) for i in range(3)], capability="race_condition_validator",
            session_ref="user"))
        self.assertTrue(all(o.ok for o in outs))
        self.assertEqual(outs.dispatch["mode"], "gather")
        self.assertEqual({r["headers"].get("connection") for r in srv.requests}, {"keep-alive"})


class EvidenceTests(_Base):
    def setUp(self):
        super().setUp()
        from harness import store
        self._orig_db = store._DB_PATH
        store._DB_PATH = Path(self.tmp) / "burst_evidence.db"

    def tearDown(self):
        from harness import store
        store._DB_PATH = self._orig_db
        super().tearDown()

    def test_every_copy_has_an_artifact_and_a_redacted_record(self):
        srv = self.server()
        blobs: list[dict] = []

        def put(data, **_kw):
            blobs.append(json.loads(data))
            return f"blob{len(blobs)}"

        records = {}
        for kind in ("execute", "burst"):
            blobs.clear()
            # One case: each copy spends the case's mutating allowance, as execute() would.
            ctx = _ctx(srv.base, gate={"max_mutating_requests_per_finding": 3})

            async def go(ctx=ctx, kind=kind):
                t = ctx.executor()
                if kind == "execute":
                    return [await t.execute(_post(srv.base, 9), capability="race_condition_validator",
                                            session_ref="user", case_ref="r1-evidence")]
                return await t.execute_burst([_post(srv.base, i) for i in range(3)],
                                             capability="race_condition_validator",
                                             session_ref="user", case_ref="r1-evidence")
            with patch("harness.store.put_evidence_blob", side_effect=put):
                outs = self.run_ctx(ctx, go)
            self.assertTrue(all(o.ok and o.artifact is not None for o in outs),
                            [(o.outcome, o.error) for o in outs])
            self.assertTrue(all(o.artifact.transport_outcome == "ok" for o in outs))
            self.assertEqual(len({o.artifact_id for o in outs}), len(outs))
            requests = [b for b in blobs if "method" in b]
            responses = [b for b in blobs if "status" in b]
            self.assertEqual((len(requests), len(responses)), (len(outs), len(outs)))
            records[kind] = (requests, responses)
        (ex_req, _), (b_req, b_resp) = records["execute"], records["burst"]
        dumped = json.dumps(b_req + b_resp)
        self.assertNotIn("burst-fixture-token", dumped)
        auth = [v for k, v in b_req[0]["headers"].items() if k.lower() == "authorization"]
        ex_auth = [v for k, v in ex_req[0]["headers"].items() if k.lower() == "authorization"]
        self.assertEqual(auth, ex_auth)              # redacted exactly as a normal send
        self.assertEqual(sorted(json.loads(r["body"])["copy"] for r in b_req), [0, 1, 2])
        self.assertTrue(all(r["status"] == 200 and r["body"] for r in b_resp))
        self.assertTrue(all(any(k.lower() == "content-type" for k in r["headers"]) for r in b_resp))

    def test_sent_count_and_429_observation(self):
        async def limited(method, path, headers, body):
            return 429, {"error": "slow down"}
        srv = self.server(limited)
        ctx = _ctx(srv.base)
        ctx.config["transport"]["backoff"] = {"enabled": True, "initial_seconds": 0.01}
        transport = ctx.executor()

        async def go():
            outs = await transport.execute_burst(
                [_post(srv.base, i) for i in range(3)], capability="business_flow",
                session_ref="user")
            return outs, transport.sent_count
        outs, sent = self.run_ctx(ctx, go)
        self.assertEqual([o.status for o in outs], [429, 429, 429])
        self.assertEqual(sent, 3)
        self.assertEqual(len(srv.requests), 3)       # 429 never retried inside a burst
        self.assertGreater(global_throttle.throttle.origin_pause_remaining(
            ScopePolicy.origin_of(srv.base), time.monotonic() - 1.0), 0.0)


class SinglePacketTests(_Base):
    def test_http11_only_tls_server_falls_back_to_last_byte(self):
        srv = self.server(tls=_server_context(self.tmp, ["http/1.1"]))
        ctx = _ctx(srv.base, mode="single_packet", fixture_tls=True)
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            [_post(srv.base, i) for i in range(3)], capability="race_condition_validator",
            session_ref="user"))
        if transport_burst._h2_module() is None:
            self.assertIn("h2 package is not importable", outs.dispatch["fallback"])
        else:
            self.assertIn("did not select h2", outs.dispatch["fallback"])
        self.assertEqual((outs.dispatch["mode"], outs.dispatch["requested_mode"]),
                         ("last_byte", "single_packet"))
        self.assertTrue(all(o.ok for o in outs), [o.error for o in outs])
        self.assertEqual({r["version"] for r in srv.requests}, {"HTTP/1.1"})
        self.assertEqual(len(srv.requests), 3)

    def test_plain_http_and_missing_h2_fall_back(self):
        srv = self.server()
        for patch_h2, reason in ((False, "plain HTTP"), (True, "h2 package is not importable")):
            with self.subTest(no_h2=patch_h2):
                ctx = _ctx(srv.base, mode="single_packet")
                with patch.object(transport_burst, "_h2_module",
                                  return_value=None) if patch_h2 else _nullcontext():
                    outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
                        [_post(srv.base, i) for i in range(2)], capability="race_condition_validator",
                        session_ref="user"))
                if transport_burst._h2_module() is None:
                    reason = "h2 package is not importable"
                self.assertIn(reason, outs.dispatch["fallback"])
                self.assertEqual(outs.dispatch["mode"], "last_byte")
                self.assertTrue(all(o.ok for o in outs))

    def test_h2_server_gets_every_stream_on_one_connection(self):
        if transport_burst._h2_module() is None:
            self.skipTest("the optional h2 package is not installed")
        srv = self.server(tls=_server_context(self.tmp, ["h2", "http/1.1"]))
        ctx = _ctx(srv.base, mode="single_packet", fixture_tls=True)
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            [_post(srv.base, i) for i in range(5)], capability="race_condition_validator",
            session_ref="user"))
        self.assertEqual(outs.dispatch["mode"], "single_packet", outs.dispatch)
        self.assertEqual((outs.dispatch["connections"], outs.dispatch["sent"]), (1, 5))
        self.assertTrue(all(o.ok and o.status == 200 for o in outs), [o.error for o in outs])
        self.assertEqual(srv.connections, 1)
        self.assertEqual({r["version"] for r in srv.requests}, {"HTTP/2"})
        self.assertEqual({r["headers"].get("authorization") for r in srv.requests}, {_TOKEN})
        self.assertEqual(sorted(json.loads(o.body)["body"] for o in outs),
                         sorted(json.dumps({"copy": i}) for i in range(5)))


class _nullcontext:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return False


class CallerTests(_Base):
    """toctou and the settlement race send their bursts through execute_burst."""

    def test_toctou_last_byte_confirms_and_records_the_mode(self):
        from harness.test_toctou_validator import _StateFixture, _ex, _finding
        from harness.validators.toctou_validator import ToctouValidator
        fixture = _StateFixture()
        self.addCleanup(fixture.close)
        ctx = _ctx(fixture.url, max_requests=7, burst=4, register=False)
        ctx.sessions.register("user", "user", {"Authorization": "Bearer race"},
                              allowed_origins=[ScopePolicy.origin_of(fixture.url)])
        leg = ToctouValidator(allowed_hosts=["127.0.0.1"], burst_size=4, run_context=ctx)
        result = self.run_ctx(ctx, lambda: leg.validate(
            _finding(), _ex(url=fixture.url, headers={"Authorization": "Bearer race"})))
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(ctx.budget.used, 7)   # three reads, one single write, a burst of three
        self.assertEqual([m for m, _ in fixture.httpd.received].count("POST"), 4)
        self.assertIn("burst_sync last_byte", result.evidence)
        self.assertEqual(ast.literal_eval(result.raw_output)["dispatch"]["mode"], "last_byte")


class CancelAfterPrimingTests(_Base):
    """Owner answer 2026-12-02 (question 9): a run cancelled after a synchronised burst
    is primed and before its release abandons the burst. The primed connections are
    closed with their final bytes unwritten (the fixture sees no complete request), the
    copies are `cancelled` / `burst_abandoned`, the dispatch record says so, and the
    budget reserved at admission stays spent. Negative control: the same hook without the
    cancel releases every copy."""

    def _burst(self, srv, mode, *, cancel, n=4, ctx_kw=None):
        ctx = _ctx(srv.base, mode=mode, **(ctx_kw or {}))
        primes = {"n": 0, "cancelled_at": None}
        real_connect = transport_burst._connect

        async def connect(c, url, alpn):
            reader, writer, selected = await real_connect(c, url, alpn)
            real_write = writer.write

            def write(data, real_write=real_write):
                out = real_write(data)
                if len(data) > 1 and primes["cancelled_at"] is None:
                    primes["n"] += 1
                    # last_byte: the last copy's prime; single_packet: the one prime write.
                    if cancel and (mode == "single_packet" or primes["n"] == n):
                        primes["cancelled_at"] = primes["n"]
                        ctx.cancel.cancel()
                return out
            writer.write = write
            return reader, writer, selected

        with patch.object(transport_burst, "_connect", connect):
            outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
                [_post(srv.base, i) for i in range(n)], capability="race_condition_validator",
                session_ref="user"))
        return ctx, outs, primes

    def test_last_byte_cancel_between_priming_and_release_abandons_the_burst(self):
        srv = self.server()
        ctx, outs, primes = self._burst(srv, "last_byte", cancel=True)
        self.assertEqual(primes["cancelled_at"], 4)          # every copy was primed first
        self.assertEqual([o.outcome for o in outs], ["cancelled"] * 4)
        self.assertEqual({o.artifact.transport_outcome for o in outs}, {"burst_abandoned"})
        self.assertTrue(all(not o.executed and not o.ok for o in outs))
        self.assertIn("burst abandoned: the run was cancelled after 4 copies were primed",
                      outs[0].error)
        d = outs.dispatch
        self.assertIn("nothing was released", d["abandoned"])
        self.assertEqual((d["connections"], d["sent"], d["spread_ms"]), (4, 0, None))
        self.assertEqual(d["release_ms"], [None] * 4)
        self.assertEqual(ctx.budget.used, 4)                 # spent at admission, stays spent
        time.sleep(0.2)                                      # let the fixture see the closes
        self.assertEqual(srv.connections, 4)
        self.assertEqual(srv.requests, [], "the fixture saw a completed request")

    def test_without_the_cancel_the_same_burst_is_released(self):
        srv = self.server()
        _ctx_, outs, primes = self._burst(srv, "last_byte", cancel=False)
        self.assertEqual(primes["n"], 4)
        self.assertTrue(all(o.ok and o.status == 200 for o in outs), [o.error for o in outs])
        self.assertNotIn("abandoned", outs.dispatch)
        self.assertEqual(outs.dispatch["sent"], 4)
        self.assertEqual(len(srv.requests), 4)

    def test_cleanup_burst_is_released_despite_the_cancel(self):
        srv = self.server()
        ctx = _ctx(srv.base)

        async def go():
            real = transport_burst._abandon_if_cancelled

            def cancel_then_check(c, primed, dispatch):
                ctx.cancel.cancel()
                return real(c, primed, dispatch)
            with patch.object(transport_burst, "_abandon_if_cancelled", cancel_then_check):
                return await ctx.executor().execute_burst(
                    [_post(srv.base, i) for i in range(2)], capability="race_condition_validator",
                    session_ref="user", allow_cancelled_cleanup=True)
        outs = self.run_ctx(ctx, go)
        self.assertTrue(all(o.ok for o in outs), [o.error for o in outs])
        self.assertNotIn("abandoned", outs.dispatch)

    def test_single_packet_cancel_after_priming_abandons_the_burst(self):
        if transport_burst._h2_module() is None:
            self.skipTest("the optional h2 package is not installed")
        srv = self.server(tls=_server_context(self.tmp, ["h2", "http/1.1"]))
        ctx, outs, primes = self._burst(srv, "single_packet", cancel=True, n=3,
                                        ctx_kw={"fixture_tls": True})
        self.assertEqual(outs.dispatch["mode"], "single_packet", outs.dispatch)
        self.assertEqual(primes["cancelled_at"], 1)
        self.assertEqual([o.outcome for o in outs], ["cancelled"] * 3)
        self.assertEqual({o.artifact.transport_outcome for o in outs}, {"burst_abandoned"})
        self.assertIn("nothing was released", outs.dispatch["abandoned"])
        self.assertEqual(outs.dispatch["sent"], 0)
        self.assertEqual(ctx.budget.used, 3)
        time.sleep(0.2)
        self.assertEqual(srv.requests, [])

    def test_gather_default_is_unchanged_by_a_cancel(self):
        # gather: each copy is one execute() call, which checks the token itself; no
        # abandonment record, no priming.
        srv = self.server()
        ctx = _ctx(srv.base, mode="gather")
        ctx.cancel.cancel()
        outs = self.run_ctx(ctx, lambda: ctx.executor().execute_burst(
            [_post(srv.base, i) for i in range(2)], capability="race_condition_validator",
            session_ref="user"))
        self.assertEqual([o.outcome for o in outs], ["cancelled"] * 2)
        self.assertEqual({o.artifact.transport_outcome for o in outs}, {"cancelled"})
        self.assertNotIn("abandoned", outs.dispatch)
        self.assertEqual(outs.dispatch["mode"], "gather")
        self.assertEqual(srv.requests, [])

    def test_race_leg_reports_the_abandoned_burst(self):
        # Caller level: the race leg's burst cancelled after priming is not a negative;
        # its result names the abandoned copies.
        shop = _ClaimShop()
        srv = self.server(shop)
        ctx = _ctx(srv.base, max_requests=40, burst=6)
        exchange = HttpExchange(url=srv.base + "/api/items/4242/claim", method="POST",
                                request_headers={"Authorization": _TOKEN,
                                                 "Content-Type": "application/json"},
                                request_body=json.dumps({"note": "x"}), response_status=200,
                                response_body='{"ok":true}')
        finding = Finding(vulnerability_class="race_condition", severity="medium", confidence=0.5,
                          summary="race", evidence="candidate", suggested_test="burst",
                          basis="derived")
        real = transport_burst._abandon_if_cancelled

        def cancel_then_check(c, primed, dispatch):
            ctx.cancel.cancel()
            return real(c, primed, dispatch)
        leg = RaceConditionValidator(burst_size=6, run_context=ctx)
        with patch.object(transport_burst, "_abandon_if_cancelled", cancel_then_check):
            result = self.run_ctx(ctx, lambda: leg.validate(finding, exchange))
        self.assertFalse(result.confirmed)
        self.assertNotEqual(result.control_outcome, "control_held")
        self.assertIn("burst_abandoned", result.summary)
        self.assertIn("not a negative result", result.summary)
        self.assertEqual(shop.posts, 0)
        self.assertEqual(shop.claims, 0)


from harness.test_business_flows import SettlementRaceTests  # noqa: E402
from harness.testing_fixtures.fake_store import module_temp_store

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()


class SettlementRaceLastByteTests(SettlementRaceTests, unittest.IsolatedAsyncioTestCase):
    """The settlement race's own tests, with transport.burst_sync last_byte."""

    def build(self, **kw):
        reg, run = super().build(**kw)
        run.config.setdefault("transport", {})["burst_sync"] = "last_byte"
        return reg, run

    async def test_racy_settlement_confirmed_names_the_mode(self):
        self.server.modes.add("racy")
        result, _run = await self.race()
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertIn("burst_sync last_byte, release spread", result.evidence)

    async def test_serialized_settlement_hold_names_the_mode(self):
        result, _run = await self.race()
        self.assertIn("Settlement race: held", result.summary)
        self.assertIn("burst_sync last_byte", result.summary)


del SettlementRaceTests


if __name__ == "__main__":
    unittest.main()
