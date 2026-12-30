"""The one way out of a browser whose own network has to work: a loopback port that answers it.

Playwright's route answers a request before the browser's network layer sees it, so nothing it
hands over is ever cached, and whether a service worker's requests pass it is Playwright's choice.
For validators.browser_storage both matter. Its browser is started with this port as its only
proxy and with no name it may resolve, so whatever it sends, a page's request, a worker's,
a prefetch or a preload, arrives here or nowhere. Each one is handed to the identity router
(`TunnelRouter`) as a routed request would be: the same scope, target policy, gate, admission and
budget decide, and the run's pinned client sends it. The browser itself follows redirects, chooses
the cookies and keeps its cache; every hop is a request of its own here.

- An `https` address is served with a certificate made for this browser only: its key lives in
  memory, and the browser is told that one key and no other.
- The port asks for a random name and password (407), which the browser is given once, by `prime`, and
  then sends with everything, a worker's requests included. Playwright's own way of giving them would
  switch the cache off. They stand in no command line and are taken out before anything is sent.
- A WebSocket and a tunnel to anything but TLS are refused.
- One request a connection, so a request that is dropped is not tried again by the browser.

No Playwright import; never imports the browser_driver facade.
"""
from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import hmac
import ipaddress
import os
import secrets
import ssl
import tempfile
from collections.abc import Awaitable, Callable
from typing import Any

from harness.browser_driver_policy import _quietly
from harness.browser_driver_router import _MAX_NAVIGATION_BODIES, _NAVIGATION_BODY_BYTES, _IdentityRouter

_HEAD_BYTES = 65_536
_BODY_BYTES = 2_000_000
_READ_SECONDS = 20.0
_CONNECT_TRIES = 5
_KINDS = {"document": "document", "iframe": "document", "frame": "document", "style": "stylesheet", "image": "image",
          "font": "font", "script": "script", "serviceworker": "script", "worker": "script", "sharedworker": "script",
          "manifest": "manifest", "audio": "media", "video": "media", "track": "media", "empty": "fetch"}


class TunnelKeys:
    """The key of one browser's certificates, and a TLS context for each host it asks for."""

    def __init__(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        self._key = ec.generate_private_key(ec.SECP256R1())
        spki = self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        self._contexts: dict[str, ssl.SSLContext] = {}

    def context_for(self, host: str) -> ssl.SSLContext:
        if host not in self._contexts:
            self._contexts[host] = self._make(host)
        return self._contexts[host]

    def _make(self, host: str) -> ssl.SSLContext:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import NameOID
        try:
            name: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            name = x509.DNSName(host)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "harness browser")])
        now = datetime.datetime.now(datetime.UTC)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(self._key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
                .add_extension(x509.SubjectAlternativeName([name]), critical=False)
                .sign(self._key, hashes.SHA256()))
        password = secrets.token_hex(16).encode()
        pem = cert.public_bytes(serialization.Encoding.PEM) + self._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.set_alpn_protocols(["http/1.1"])
        handle, path = tempfile.mkstemp()       # load_cert_chain reads files only; the key in it is encrypted
        try:
            with os.fdopen(handle, "wb") as out:
                out.write(pem)
            context.load_cert_chain(path, password=password)
        finally:
            os.unlink(path)
        return context


class TunnelRequest:
    """One request of the browser, with what the router asks of a Playwright request."""

    def __init__(self, method: str, url: str, headers: dict[str, str], body: bytes) -> None:
        self.method, self.url, self.headers = method, url, headers
        self.post_data_buffer = body or None
        self.dest = headers.get("sec-fetch-dest", "")
        self._navigates = headers.get("sec-fetch-mode") == "navigate" or (
            not self.dest and "upgrade-insecure-requests" in headers)
        self.resource_type = "document" if self._navigates else _KINDS.get(self.dest, "other" if self.dest else "fetch")
        self.for_worker = self.dest == "serviceworker" or headers.get("service-worker") == "script"

    def is_navigation_request(self) -> bool:
        return self._navigates

    @property
    def top(self) -> bool:
        """The navigation of a window, not of a frame."""
        return self._navigates and self.dest in ("", "document")


class TunnelRoute:
    """The answer to one TunnelRequest; the first call counts."""

    def __init__(self, writer: asyncio.StreamWriter, head_only: bool) -> None:
        self._writer, self._head_only, self.answered = writer, head_only, False

    async def fulfill(self, *, status: int, headers: dict | None = None, body: bytes | str = b"") -> None:
        if self.answered:
            return
        self.answered = True
        data = body.encode() if isinstance(body, str) else bytes(body)
        lines = [f"HTTP/1.1 {status} Answer"]
        for name, value in (headers or {}).items():
            for one in str(value).split("\n"):
                lines.append(f"{name}: {one}".replace("\r", " "))
        if status >= 200 and status not in (204, 304):
            lines.append(f"content-length: {len(data)}")
        lines += ["connection: close", "", ""]
        self._writer.write("\r\n".join(lines).encode("latin-1", "replace"))
        if data and not self._head_only and status not in (204, 304):
            self._writer.write(data)
        await self._writer.drain()

    async def abort(self, *_reason) -> None:
        """No answer: the connection closes and the page sees a network error."""
        self.answered = True


class _Refused(Exception):
    """A request this port does not serve; the text is the reason."""


class BrowserTunnel:
    """The proxy port of one browser context. `handle(route, request)` answers every request."""

    def __init__(self, handle: Callable[[Any, Any], Awaitable[None]], keys: TunnelKeys) -> None:
        self._handle, self._keys = handle, keys
        self.user, self._password = secrets.token_hex(8), secrets.token_hex(24)
        self._word = "Basic " + base64.b64encode(f"{self.user}:{self._password}".encode()).decode()
        self._first = ""                 # the address `prime` opens, answered here
        self.refused: list[str] = []
        self.working = 0                 # requests that are being answered now
        self.workers_seen = 0            # requests for a service worker's own script
        self._server: asyncio.Server | None = None
        self._port = 0
        self._tasks: set[asyncio.Task] = set()

    async def start(self) -> "BrowserTunnel":
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0, limit=_HEAD_BYTES)
        self._port = self._server.sockets[0].getsockname()[1]
        return self

    async def goto(self, page, url: str, **options) -> Any:
        """`page.goto`, again when the browser did not reach this port: nothing went out then, to the target either."""
        for left in range(_CONNECT_TRIES - 1, -1, -1):
            try:
                return await page.goto(url, **options)
            except Exception as e:  # boundary: any other error is the caller's
                if not left or "ERR_PROXY_CONNECTION_FAILED" not in str(e):
                    raise
            await self._listen_again()
            await asyncio.sleep(0.2)

    async def _listen_again(self) -> None:
        """On Windows asyncio closes a listening socket for good once a client gives up before it is accepted."""
        if self._server is not None and all(one.fileno() == -1 for one in self._server.sockets):
            self._server = await asyncio.start_server(self._serve, "127.0.0.1", self._port, limit=_HEAD_BYTES)

    @property
    def address(self) -> str:
        assert self._server is not None
        return f"http://127.0.0.1:{self._port}"

    async def prime(self, context, origin: str) -> None:
        """Open an address of `origin` that is answered here, and give the browser the name and password when
        it is asked for them. From then on it keeps them for this context by itself."""
        page = await context.new_page()
        line = await context.new_cdp_session(page)
        answers: set[asyncio.Future] = set()

        def answer(method: str, event: dict, **more) -> None:
            answers.add(asyncio.ensure_future(_quietly(line.send(method, {"requestId": event["requestId"], **more}))))
        line.on("Fetch.authRequired", lambda e: answer("Fetch.continueWithAuth", e, authChallengeResponse={
            "response": "ProvideCredentials", "username": self.user, "password": self._password}))
        line.on("Fetch.requestPaused", lambda e: answer("Fetch.continueRequest", e))
        self._first = f"{origin}/agb{secrets.token_hex(12)}"
        try:
            await line.send("Fetch.enable", {"handleAuthRequests": True})
            await self.goto(page, self._first, timeout=_READ_SECONDS * 1000)
            await line.send("Fetch.disable")
        finally:
            self._first = ""
            await asyncio.gather(*answers)
            await _quietly(line.detach())
            await page.close()

    async def aclose(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._tasks.add(task)
        try:
            await self._one(reader, writer)
        except _Refused as why:
            if len(self.refused) < 50:
                self.refused.append(str(why))
            await _quietly(TunnelRoute(writer, False).fulfill(status=403, headers={"cache-control": "no-store"}))
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, ValueError):
            pass            # the browser went away, or sent what is no request
        finally:
            self._tasks.discard(task)
            writer.close()
            await _quietly(writer.wait_closed())

    async def _one(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        method, target, headers = await self._head(reader)
        if not hmac.compare_digest(headers.pop("proxy-authorization", "").encode(), self._word.encode()):
            if not self._first:
                self.refused.append("a request that is not this browser's")
            writer.write(b'HTTP/1.1 407 Name and password\r\nProxy-Authenticate: Basic realm="harness"\r\n'
                         b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return
        base = ""
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            host = host.strip("[]").lower()
            if not host or not port.isdigit():
                raise _Refused("a tunnel without a host and a port")
            writer.write(b"HTTP/1.1 200 Connected\r\n\r\n")
            await writer.drain()
            first = await asyncio.wait_for(reader.read(1), _READ_SECONDS)
            if first != b"\x16":        # a WebSocket over plain HTTP asks for a tunnel too
                raise _Refused("a tunnel that carries no TLS (a WebSocket)")
            reader._buffer[:0] = first  # type: ignore[attr-defined]
            await writer.start_tls(self._keys.context_for(host))
            name = f"[{host}]" if ":" in host else host
            base = f"https://{name}" + ("" if port == "443" else f":{port}")
            method, target, headers = await self._head(reader)
        elif not target.lower().startswith("http://"):
            raise _Refused("an address that is no web address")
        if "upgrade" in headers:
            raise _Refused("a WebSocket")
        for name in ("proxy-connection", "proxy-authorization"):
            headers.pop(name, None)
        request = TunnelRequest(method, base + target, headers, await self._body(reader, headers))
        self.workers_seen += request.for_worker
        route = TunnelRoute(writer, method == "HEAD")
        if self._first and base + target == self._first:
            await route.fulfill(status=200, headers={"content-type": "text/html", "cache-control": "no-store"})
            return
        self.working += 1
        try:
            await self._handle(route, request)
        finally:
            self.working -= 1

    @staticmethod
    async def _head(reader: asyncio.StreamReader) -> tuple[str, str, dict[str, str]]:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _READ_SECONDS)
        first, *lines = raw.decode("latin-1").split("\r\n")
        method, target, _version = first.split(" ", 2)
        headers: dict[str, str] = {}
        for line in filter(None, lines):
            name, _, value = line.partition(":")
            name, value = name.strip().lower(), value.strip()
            headers[name] = f"{headers[name]}{'; ' if name == 'cookie' else ', '}{value}" if name in headers else value
        return method.upper(), target, headers

    @staticmethod
    async def _body(reader: asyncio.StreamReader, headers: dict[str, str]) -> bytes:
        if "transfer-encoding" in headers:
            raise _Refused("a request body without a length")
        size = int(headers.get("content-length") or 0)
        if not 0 <= size <= _BODY_BYTES:
            raise _Refused("a request body that is too large")
        return await asyncio.wait_for(reader.readexactly(size), _READ_SECONDS) if size else b""


class TunnelRouter(_IdentityRouter):
    """The identity router behind a tunnel: it decides and sends, and leaves redirects, cookies and
    the cache to the browser. `rewrite(url, headers, body)` may change a page on its way in."""

    def __init__(self, **kw) -> None:
        super().__init__(**kw)
        self.set_cookies: list[str] = []
        self.rewrite: Callable[[str, dict, bytes], bytes] | None = None

    async def install(self, context) -> None:
        self.context = context      # no route: the tunnel hands every request to `handle`

    async def _cookies(self, url: str, exact: bool, request_headers: dict, hop_cookies: dict) -> dict:
        """The cookies the browser itself chose, and the identity's on the run's origin."""
        cookies = dict(self.identity_cookies) if exact else {}
        for part in (request_headers.get("cookie") or "").split(";"):
            name, eq, value = part.strip().partition("=")
            if eq:
                cookies[name] = value
        return cookies

    async def _send_and_fulfill(self, route, request, is_navigation: bool) -> None:
        response = await self._send(request.url, request.method, dict(request.headers), request.post_data_buffer, {})
        if len(self.set_cookies) < 50:
            self.set_cookies += [v for k, v in response.headers.multi_items() if k.lower() == "set-cookie"]
        headers, body = self._response_headers(response, request.url), response.content
        if is_navigation and self.obs is not None and len(self.obs.navigation_bodies) < _MAX_NAVIGATION_BODIES:
            self.obs.navigation_bodies.append(bytes(body[:_NAVIGATION_BODY_BYTES]).decode("utf-8", "replace"))
        if is_navigation and self.rewrite is not None and "html" in headers.get("content-type", ""):
            body = self.rewrite(request.url, headers, body)
        await route.fulfill(status=response.status_code, headers=headers, body=body)


def launch_options(keys: TunnelKeys) -> dict[str, Any]:
    """How the browser is started: no name resolves, only this machine's port is reachable, no
    WebRTC past the proxy, and only the tunnel's own key is trusted."""
    return {"headless": True, "args": [
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        f"--ignore-certificate-errors-spki-list={keys.pin}"],
        "proxy": {"server": "http://127.0.0.1:9"}}      # a context without a tunnel reaches nothing


def context_options(tunnel: BrowserTunnel) -> dict[str, Any]:
    """What a context of that browser needs so that its requests go through `tunnel`."""
    return {"proxy": {"server": tunnel.address, "bypass": "<-loopback>"},
            "service_workers": "allow"}


__all__ = ["BrowserTunnel", "TunnelKeys", "TunnelRequest", "TunnelRoute", "TunnelRouter", "context_options", "launch_options"]
