"""The egress proxy, driven in-process: a real asyncio proxy and a real loopback
upstream, a fake resolver standing in for DNS.

An in-scope host passes; an out-of-scope host, the metadata address, a name that
resolves (or later rebinds) to a refused address and a NAT64 spelling of the
metadata address are refused, and each attempt is one decision line that never
carries the path, query or headers."""
from __future__ import annotations

import asyncio
import io
import json
import unittest

from harness import egress_proxy as ep


class _Upstream:
    """A loopback HTTP server that answers every request with 200 and its request line."""

    def __init__(self):
        self.requests: list[bytes] = []

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        self.requests.append(head)
        body = head.split(b"\r\n", 1)[0]
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                     % (len(body), body))
        await writer.drain()
        writer.close()

    async def close(self):
        self.server.close()
        await self.server.wait_closed()


class _Resolver:
    def __init__(self, answers: dict[str, list[str]]):
        self.answers = answers
        self.calls: list[str] = []

    def __call__(self, host: str) -> str:
        self.calls.append(host)
        seq = self.answers[host]
        return seq[min(len(self.calls) - 1, len(seq) - 1)] if len(seq) > 1 else seq[0]


async def _send(port: int, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return data


class EgressProxyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.upstream = await _Upstream().start()
        self.port = self.upstream.port

    async def asyncTearDown(self):
        await self.upstream.close()

    async def _proxy(self, destinations, resolver, **kw):
        sink = io.StringIO()
        allowlist = ep.Allowlist.from_destinations(destinations, resolver=resolver)
        log = ep.DecisionLog(sink, run_id="run-1", tool_tag="ffuf:harness_x")
        proxy = await ep.EgressProxy(allowlist, log, bind_host="127.0.0.1", port=0, **kw).start()
        self.addAsyncCleanup(proxy.close)
        return proxy, sink

    @staticmethod
    def _lines(sink) -> list[dict]:
        return [json.loads(x) for x in sink.getvalue().splitlines()]

    async def test_in_scope_host_passes_with_origin_form_and_no_secret_logged(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        raw = (f"GET http://target.test:{self.port}/a?token=SECRET HTTP/1.1\r\n"
               f"Host: target.test:{self.port}\r\nCookie: sid=SECRET\r\n"
               "Proxy-Authorization: Basic SECRET\r\n\r\n").encode()
        answer = await _send(proxy.port, raw)
        self.assertIn(b"200 OK", answer)
        self.assertIn(b"GET /a?token=SECRET HTTP/1.1", answer)   # origin form upstream
        self.assertNotIn(b"Proxy-Authorization", self.upstream.requests[0])
        (line,) = self._lines(sink)
        self.assertEqual((line["decision"], line["host"], line["port"], line["address"],
                          line["run_id"], line["tool_tag"]),
                         ("allowed", "target.test", self.port, "127.0.0.1", "run-1",
                          "ffuf:harness_x"))
        self.assertNotIn("SECRET", sink.getvalue())
        self.assertEqual(set(line), {"time", "run_id", "tool_tag", "method", "host", "port",
                                     "address", "decision", "reason"})

    async def test_connect_tunnel_to_in_scope_host(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(f"CONNECT target.test:{self.port} HTTP/1.1\r\n\r\n".encode())
        await writer.drain()
        self.assertIn(b"200 Connection Established", await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"GET /tunnel HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        self.assertIn(b"GET /tunnel", await asyncio.wait_for(reader.read(), 5))
        writer.close()
        self.assertEqual(self._lines(sink)[0]["decision"], "allowed")

    async def _refused(self, proxy, sink, raw: bytes) -> dict:
        answer = await _send(proxy.port, raw)
        self.assertIn(b"403 Forbidden", answer)
        self.assertEqual(self.upstream.requests, [])     # nothing reached any upstream
        line = self._lines(sink)[-1]
        self.assertEqual(line["decision"], "refused")
        return line

    async def test_out_of_scope_host_refused(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        line = await self._refused(proxy, sink,
                                   f"GET http://other.test:{self.port}/ HTTP/1.1\r\n\r\n".encode())
        self.assertEqual((line["host"], line["reason"]), ("other.test", "out_of_scope"))

    async def test_other_port_on_in_scope_host_refused(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        line = await self._refused(proxy, sink, b"CONNECT target.test:11434 HTTP/1.1\r\n\r\n")
        self.assertEqual(line["reason"], "port_out_of_scope")

    async def test_metadata_address_refused(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        line = await self._refused(
            proxy, sink, b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n\r\n")
        self.assertEqual(line["host"], "169.254.169.254")
        self.assertIn("metadata", line["reason"])
        self.assertNotIn("meta-data", json.dumps(line))   # the path is not logged

    async def test_nat64_metadata_literal_refused(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        line = await self._refused(proxy, sink,
                                   b"CONNECT [64:ff9b::a9fe:a9fe]:80 HTTP/1.1\r\n\r\n")
        self.assertEqual(line["host"], "64:ff9b::a9fe:a9fe")
        self.assertIn("169.254.169.254", line["reason"])

    async def test_in_scope_name_resolving_to_refused_address_is_never_connected(self):
        for answer in ("169.254.169.254", "64:ff9b::a9fe:a9fe", "::ffff:169.254.169.254",
                       "100.100.100.200"):
            with self.subTest(answer=answer):
                self.upstream.requests.clear()
                proxy, sink = await self._proxy([("rebind.test", self.port)],
                                                _Resolver({"rebind.test": [answer]}))
                pin_line = self._lines(sink)[0]
                self.assertEqual((pin_line["method"], pin_line["decision"]), ("PIN", "refused"))
                line = await self._refused(
                    proxy, sink, f"GET http://rebind.test:{self.port}/ HTTP/1.1\r\n\r\n".encode())
                self.assertTrue(line["reason"].startswith("refused_address"), line["reason"])
                await proxy.close()

    async def test_rebinding_name_stays_on_its_first_address(self):
        resolver = _Resolver({"target.test": ["127.0.0.1", "169.254.169.254"]})
        proxy, sink = await self._proxy([("target.test", self.port)], resolver)
        for _ in range(3):
            answer = await _send(proxy.port,
                                 f"GET http://target.test:{self.port}/ HTTP/1.1\r\n\r\n".encode())
            self.assertIn(b"200 OK", answer)
        self.assertEqual(resolver.calls, ["target.test"])       # resolved once, pinned
        self.assertEqual({x["address"] for x in self._lines(sink)}, {"127.0.0.1"})

    async def test_proposed_host_is_a_coverage_note_and_egress_is_unchanged(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        before = proxy.allowlist.describe()
        note = proxy.note_proposed("api.other.test", source="agent")
        self.assertEqual(note["egress"], "unchanged")
        self.assertEqual(proxy.allowlist.describe(), before)
        line = await self._refused(
            proxy, sink, f"GET http://api.other.test:{self.port}/ HTTP/1.1\r\n\r\n".encode())
        self.assertEqual(line["reason"], "out_of_scope")
        self.assertIn("not_added", [x["decision"] for x in self._lines(sink)])

    async def test_non_proxy_request_is_refused_and_logged(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        answer = await _send(proxy.port, b"GET /relative HTTP/1.1\r\n\r\n")
        self.assertIn(b"400 Bad Request", answer)
        self.assertTrue(self._lines(sink)[-1]["reason"].startswith("bad_request"))

    async def test_credentials_in_authority_refused_and_not_logged(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}))
        answer = await _send(proxy.port,
                             f"GET http://u:SECRET@target.test:{self.port}/ HTTP/1.1\r\n\r\n"
                             .encode())
        self.assertIn(b"400", answer)
        self.assertNotIn("SECRET", sink.getvalue())

    async def test_pacing_spaces_upstream_connects(self):
        proxy, sink = await self._proxy([("target.test", self.port)],
                                        _Resolver({"target.test": ["127.0.0.1"]}),
                                        min_interval=0.2)
        loop = asyncio.get_running_loop()
        start = loop.time()
        raw = f"GET http://target.test:{self.port}/ HTTP/1.1\r\n\r\n".encode()
        await asyncio.gather(*[_send(proxy.port, raw) for _ in range(3)])
        self.assertGreaterEqual(loop.time() - start, 0.38)


class ConfigTest(unittest.TestCase):
    def test_config_needs_destinations(self):
        with self.assertRaises(ValueError):
            ep.config_from_env('{"run_id": "x"}')
        with self.assertRaises(ValueError):
            ep.config_from_env("not json")
        self.assertEqual(ep.config_from_env('{"destinations": [["h", 80]]}')["destinations"],
                         [["h", 80]])

    def test_bad_destination_rejected(self):
        with self.assertRaises(ValueError):
            ep.Allowlist.from_destinations([("h", 0)])


if __name__ == "__main__":
    unittest.main()
