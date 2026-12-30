"""
Out-of-band (OOB) collaborator -- an in-process HTTP callback listener.

Blind SSRF and blind XXE leave no evidence in the response: the only proof the
target performed the attacker-controlled fetch is that it CALLS BACK to a listener
we control. This is that listener -- the Burp-Collaborator role, but local and
dependency-free.

Why in-process (not a container): unlike sqlmap, this needs no offensive binary
and nothing lands on host disk -- it's a plain HTTP server. It binds an ephemeral
loopback port; a target running on the host reaches it at http://127.0.0.1:<port>/
<token>. (Full internet-facing OOB with DNS would want a real interactsh-style
service; for a local target a loopback HTTP listener is sufficient and simpler.)
`dns_endpoint()` adds a UDP recorder on the same host for the JNDI-lookup leg: a
`dns://host:port/<token>` lookup sends a query for `<token>` straight to it, so no
delegated DNS zone is needed. It records the token and answers NXDOMAIN.
`ldap_endpoint()` adds a detection-only TCP listener for the leg's opt-in `ldap`
mode: it reads an LDAP BindRequest/SearchRequest just far enough to take the token
from the DN, records it, and answers bind success then searchResDone(noSuchObject)
with no entry. It never returns an entry, a referral or any attribute.

Usage:
    c = collaborator.shared()
    tok = c.token(); url = c.url(tok)        # embed url in the payload
    ... send the payload ...
    if await c.wait_for_hit(tok): CONFIRMED   # the target fetched our url
    hit = await c.wait_for_any([tok1, tok2])  # one wait for a group of probes
    with c.document(body, "application/json") as doc:   # one fixed answer at a new address
        ... send doc.url ...; doc.fetched               # gone when the block ends
"""
from __future__ import annotations

import asyncio
import atexit
import contextlib
import http.server
import ipaddress
import os
import re
import secrets
import socket
import struct
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from harness import reach_addresses


def _loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _target_origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("callback preflight needs an HTTP(S) target origin")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return f"{parsed.scheme}://{parsed.hostname.lower()}:{port}"


@dataclass(frozen=True)
class Settings:
    bind_host: str = "127.0.0.1"
    advertise_host: str = "127.0.0.1"
    port: int = 0
    approved_origin: str = ""
    # The LDAP detection listener's TCP port (the HTTP listener holds `port`). 0 is
    # ephemeral: fine on loopback; an external collaborator names it explicitly.
    ldap_port: int = 0
    # O7 (owner question 50): the approval names the LDAP endpoint too,
    # "ldap://<advertise_host>:<ldap_port>". An external collaborator sends LDAP lookups
    # only when it equals the endpoint it would advertise (jndi_injection_validator).
    approved_ldap_endpoint: str = ""
    # A domain of the operator's own whose name server is this listener: a target that looks
    # `<token>.<dns_zone>` up through its own resolver reaches the DNS recorder. "" = none, and
    # then no check sends such a name. `dns_port` is the recorder's UDP port (0: `port`); a
    # resolver asks port 53.
    dns_zone: str = ""
    dns_port: int = 0

    @property
    def ldap_endpoint_url(self) -> str:
        """The LDAP endpoint this collaborator advertises (port 0 until bound)."""
        return f"ldap://{self.advertise_host}:{self.ldap_port}"

    def approved_endpoints(self) -> list[str]:
        """The approval record: the HTTP origin and, when named, the LDAP endpoint."""
        return [e for e in (self.approved_origin, self.approved_ldap_endpoint) if e]

    @classmethod
    def load(cls, config: Any = None, environ: Any = None) -> "Settings":
        """One construction contract; explicit environment overrides local config.
        `config` is typed settings, a LoadedConfig or a config dict; its
        `collaborator` section is parsed strictly (an unknown key or a wrong
        type raises ConfigError)."""
        from harness import config_model
        env = os.environ if environ is None else environ
        # Only the collaborator section is parsed from a dict: the listener
        # does not depend on (and must not refuse over) the rest of the config.
        if config is None or isinstance(config, dict):
            raw = (config or {}).get("collaborator")
        else:
            raw = config_model.settings_from(config).collaborator
        section = config_model.section_from("collaborator", raw)
        values: dict[str, Any] = {}
        for name in ("bind_host", "advertise_host", "port", "approved_origin", "ldap_port",
                     "approved_ldap_endpoint", "dns_zone", "dns_port"):
            key = "AGENTICVIBE_OOB_" + name.upper()
            configured = getattr(section, name)
            if key in env:
                values[name] = env[key]
            elif configured is not None:
                values[name] = configured
        if "advertise_host" not in values:
            values["advertise_host"] = values.get("bind_host", "127.0.0.1")
        for key in ("port", "ldap_port", "dns_port"):
            port = values.get(key, 0)
            if isinstance(port, bool) or not re.fullmatch(r"[0-9]+", str(port)):
                raise ValueError(f"collaborator {key} must be an integer in 0..65535")
            values[key] = int(port)
        result = cls(**values)
        result.validate()
        return result

    def validate(self):
        if not 0 <= self.port <= 65535:
            raise ValueError("collaborator port must be in 0..65535")
        if not 0 <= self.ldap_port <= 65535:
            raise ValueError("collaborator ldap_port must be in 0..65535")
        if not 0 <= self.dns_port <= 65535:
            raise ValueError("collaborator dns_port must be in 0..65535")
        if self.dns_zone and not (isinstance(self.dns_zone, str) and len(self.dns_zone) <= 200 and re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", self.dns_zone)):
            raise ValueError("collaborator dns_zone must be a lower-case domain of your own, e.g. oob.example.org")
        if self.ldap_port and self.ldap_port == self.port:
            raise ValueError("collaborator ldap_port must differ from the HTTP port")
        if self.approved_ldap_endpoint and not (
                isinstance(self.approved_ldap_endpoint, str)
                and re.fullmatch(r"ldap://[a-zA-Z0-9.-]+:[0-9]{1,5}", self.approved_ldap_endpoint)):
            raise ValueError("collaborator approved_ldap_endpoint must be ldap://host:port")
        for host in (self.bind_host, self.advertise_host):
            if not isinstance(host, str) or not re.fullmatch(r"[a-zA-Z0-9.-]+", host):
                raise ValueError("collaborator host must be an IPv4 address or DNS name")
        if self.advertise_host == "0.0.0.0":
            raise ValueError("collaborator cannot advertise a wildcard address")
        origin = f"http://{self.advertise_host}:{self.port}"
        external = not (_loopback(self.bind_host) and _loopback(self.advertise_host))
        if external and (not self.port or self.approved_origin != origin):
            raise ValueError("non-loopback collaborator requires an exact approved_origin and explicit port")
        if self.approved_origin and self.approved_origin != origin:
            raise ValueError("collaborator approved_origin does not match advertised origin")


@dataclass
class ServedDocument:
    """A fixed document at a random address of its own, for one case (Collaborator.document).
    `fetched`: a GET for exactly this address came while it was served."""
    url: str
    body: bytes
    content_type: str
    fetched: bool = False
    location: str = ""      # answered as a redirect to this address (Collaborator.redirect)


class _Recorder(http.server.BaseHTTPRequestHandler):
    def _hit(self):
        document = None
        try:
            path = urlsplit(self.path).path
            with self.server.hit_lock:
                if path in self.server.tokens:
                    self.server.hits.add(path)
                if self.command == "GET":
                    document = self.server.documents.get(path)
                if document is not None:
                    document.fetched = True
        except Exception:  # boundary: HTTP handler boundary of the callback listener
            pass
        body = document.body if document is not None else b"ok"
        try:
            self.send_response(302 if document is not None and document.location else 200)
            if document is not None and document.location:
                self.send_header("Location", document.location)
            if document is not None:
                self.send_header("Content-Type", document.content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except Exception:  # boundary: HTTP handler boundary of the callback listener
            pass

    do_GET = do_POST = do_PUT = do_HEAD = do_OPTIONS = _hit

    def log_message(self, *args):  # silence the default stderr logging
        pass


def dns_query_name(packet: bytes) -> str | None:
    """The first question's name of a DNS query, lower-cased, or None when the
    packet is not a standard query with one uncompressed question."""
    if len(packet) < 12:
        return None
    flags, qdcount = struct.unpack("!H", packet[2:4])[0], struct.unpack("!H", packet[4:6])[0]
    if flags & 0x8000 or (flags >> 11) & 0xF or qdcount < 1:
        return None                     # a response, a non-QUERY opcode or no question
    labels: list = []
    pos = 12
    while pos < len(packet):
        size = packet[pos]
        if size == 0:
            return ".".join(labels).lower() if labels else None
        if size > 63 or pos + 1 + size > len(packet):
            return None                 # a compression pointer or a truncated label
        try:
            labels.append(packet[pos + 1:pos + 1 + size].decode("ascii"))
        except UnicodeDecodeError:
            return None
        pos += 1 + size
    return None


def _nxdomain(packet: bytes) -> bytes:
    """The answer to a recorded query: the query's id and question, QR set, RCODE 3
    (name does not exist), no records. It names no host and serves nothing."""
    end = 12
    while end < len(packet) and packet[end] != 0:
        end += 1 + packet[end]
    question = packet[12:end + 5]
    rd = struct.unpack("!H", packet[2:4])[0] & 0x0100
    return packet[:2] + struct.pack("!HHHHH", 0x8003 | rd, 1, 0, 0, 0) + question


def _loopback_answer(packet: bytes) -> bytes:
    """127.0.0.1 for a name of Collaborator.loopback_name, for one second; no address for any other kind of query."""
    question = _nxdomain(packet)[12:]
    rd = struct.unpack("!H", packet[2:4])[0] & 0x0100
    wanted = question[-4:] == struct.pack("!HH", 1, 1)
    answer = struct.pack("!HHHIH4B", 0xC00C, 1, 1, 1, 4, 127, 0, 0, 1) if wanted else b""
    return packet[:2] + struct.pack("!HHHHH", 0x8000 | rd, 1, int(wanted), 0, 0) + question + answer


class _DnsRecorder:
    """A UDP listener that records DNS query names, the DNS half of the collaborator.

    The JNDI-lookup leg names `dns://<advertise_host>:<port>/<token>`: a target that
    evaluates the lookup sends one DNS query for `<token>` to this socket. A query
    whose first label is a registered token is recorded as that token's hit (the
    same record an HTTP callback writes); every query is answered NXDOMAIN, but for
    a name of `loopback_name`, which is 127.0.0.1. It never asks another server or serves an object."""

    def __init__(self, host: str, port: int, server):
        self._server = server
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.bind((host, port))
        except OSError:
            self.sock.close()
            raise
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stopped.is_set():
            try:
                packet, peer = self.sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                return
            name = dns_query_name(packet)
            if name is None:
                continue
            path = "/" + name.split(".", 1)[0]
            with self._server.hit_lock:
                if path in self._server.tokens:
                    self._server.hits.add(path)
            try:
                with self._server.hit_lock:
                    ours = name in self._server.loopback_names
                self.sock.sendto(_loopback_answer(packet) if ours else _nxdomain(packet), peer)
            except OSError:
                pass

    def stop(self):
        self._stopped.set()
        self._thread.join(timeout=2.0)
        self.sock.close()


# --- LDAP detection listener (the JNDI leg's opt-in `ldap` mode) -------------
# Bounds: one message is at most LDAP_MAX_MESSAGE bytes, a connection lives at most
# LDAP_CONN_DEADLINE seconds and carries at most LDAP_MAX_MESSAGES requests, and at
# most LDAP_MAX_CONNECTIONS are served at once (the rest are closed unread).
LDAP_MAX_MESSAGE = 4096
LDAP_READ_TIMEOUT = 2.0
LDAP_CONN_DEADLINE = 5.0
LDAP_MAX_MESSAGES = 4
LDAP_MAX_CONNECTIONS = 8
LDAP_BIND_REQUEST, LDAP_BIND_RESPONSE = 0x60, 0x61
LDAP_SEARCH_REQUEST, LDAP_SEARCH_DONE = 0x63, 0x65
LDAP_UNBIND_REQUEST = 0x42
LDAP_SUCCESS, LDAP_NO_SUCH_OBJECT = 0, 32


def _ber_header(data: bytes, pos: int) -> tuple[int, int, int] | None:
    """(tag, content length, content start) of the BER element at `pos`, or None
    when it is truncated, uses an indefinite or over-long length, or overruns."""
    if pos + 2 > len(data):
        return None
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if not 1 <= count <= 2 or pos + count > len(data):
            return None                 # indefinite (0x80) or longer than 65535
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + length > len(data):
        return None
    return tag, length, pos


def ldap_request(message: bytes) -> tuple[int, int, str | None] | None:
    """(messageID, protocolOp tag, DN) of one complete LDAPMessage, or None when it
    is malformed. The DN is a BindRequest's name or a SearchRequest's baseObject
    (None for any other operation); nothing past it is read."""
    outer = _ber_header(message, 0)
    if outer is None or outer[0] != 0x30 or outer[2] + outer[1] != len(message):
        return None
    head = _ber_header(message, outer[2])
    if head is None or head[0] != 0x02 or not 1 <= head[1] <= 4:
        return None
    raw_id = message[head[2]:head[2] + head[1]]
    if raw_id[0] & 0x80:
        return None                     # a negative messageID
    msg_id = int.from_bytes(raw_id, "big")
    op = _ber_header(message, head[2] + head[1])
    if op is None:
        return None
    tag, length, start = op
    pos = start
    if tag == LDAP_BIND_REQUEST:
        version = _ber_header(message, pos)
        if version is None or version[0] != 0x02 or version[1] != 1:
            return None
        pos = version[2] + 1
    elif tag != LDAP_SEARCH_REQUEST:
        return msg_id, tag, None
    name = _ber_header(message, pos)
    if name is None or name[0] != 0x04 or name[2] + name[1] > start + length:
        return None
    try:
        return msg_id, tag, message[name[2]:name[2] + name[1]].decode("utf-8")
    except UnicodeDecodeError:
        return None


def ldap_result(msg_id: int, op_tag: int, code: int) -> bytes:
    """An LDAPResult-shaped response: resultCode `code`, empty matchedDN and
    diagnosticMessage, no referral, no controls. The listener's ONLY reply shape:
    it carries no entry, reference or attribute."""
    raw_id = msg_id.to_bytes(max(1, (msg_id.bit_length() + 8) // 8), "big")
    result = bytes([0x0A, 0x01, code, 0x04, 0x00, 0x04, 0x00])
    body = bytes([0x02, len(raw_id)]) + raw_id + bytes([op_tag, len(result)]) + result
    return bytes([0x30, len(body)]) + body


class _LdapRecorder:
    """A TCP listener that records the DN an LDAP client names: detection only.

    The JNDI-lookup leg's `ldap` mode names `ldap://<advertise_host>:<port>/<token>`;
    a JNDI client that evaluates it connects, binds and searches baseObject `<token>`.
    A bind or search whose DN is exactly a registered token is recorded as that
    token's hit. Replies are only BindResponse(success) and
    SearchResultDone(noSuchObject): never an entry, a referral or an attribute, so a
    client has nothing to load or deserialize. Any other operation, or malformed,
    oversized or slow input, closes the connection."""

    def __init__(self, host: str, port: int, server):
        self._server = server
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.sock.bind((host, port))
            self.sock.listen(16)
        except OSError:
            self.sock.close()
            raise
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.connections = 0            # accepted connections (tests and health)
        self.refused = 0                # malformed, oversized, slow or over the cap
        self._slots = threading.BoundedSemaphore(LDAP_MAX_CONNECTIONS)
        self._count_lock = threading.Lock()
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _count(self, field: str):
        with self._count_lock:
            setattr(self, field, getattr(self, field) + 1)

    def _serve(self):
        while not self._stopped.is_set():
            try:
                conn, _peer = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self._count("connections")
            if not self._slots.acquire(blocking=False):
                self._count("refused")
                conn.close()
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _read(self, conn, size: int, deadline: float) -> bytes | None:
        data = b""
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            conn.settimeout(min(LDAP_READ_TIMEOUT, remaining))
            chunk = conn.recv(size - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    def _message(self, conn, deadline: float) -> bytes | None:
        head = self._read(conn, 2, deadline)
        if head is None or head[0] != 0x30:
            return None
        extra = b""
        if head[1] & 0x80:
            count = head[1] & 0x7F
            if not 1 <= count <= 2:
                return None
            longer = self._read(conn, count, deadline)
            if longer is None:
                return None
            extra = longer
            length = int.from_bytes(extra, "big")
        else:
            length = head[1]
        if length > LDAP_MAX_MESSAGE:
            return None                 # refused before the body is read
        body = self._read(conn, length, deadline)
        return None if body is None else head + extra + body

    def _handle(self, conn):
        deadline = time.monotonic() + LDAP_CONN_DEADLINE
        try:
            for _ in range(LDAP_MAX_MESSAGES):
                message = self._message(conn, deadline)
                parsed = ldap_request(message) if message is not None else None
                if parsed is None:
                    self._count("refused")
                    return
                msg_id, tag, dn = parsed
                if tag not in (LDAP_BIND_REQUEST, LDAP_SEARCH_REQUEST):
                    return              # unbind, abandon, extended (StartTLS), ...
                path = "/" + dn.strip().lower()
                with self._server.hit_lock:
                    if path in self._server.tokens:
                        self._server.hits.add(path)
                if tag == LDAP_BIND_REQUEST:
                    conn.sendall(ldap_result(msg_id, LDAP_BIND_RESPONSE, LDAP_SUCCESS))
                else:
                    conn.sendall(ldap_result(msg_id, LDAP_SEARCH_DONE, LDAP_NO_SUCH_OBJECT))
        except (OSError, ValueError):
            self._count("refused")
        finally:
            self._slots.release()
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self._stopped.set()
        self._thread.join(timeout=2.0)
        self.sock.close()


class _OwnedServer(http.server.ThreadingHTTPServer):
    # HTTPServer enables SO_REUSEADDR, which permits competing binds on Windows.
    allow_reuse_address = False
    allow_reuse_port = False
    # Set by Collaborator.start; read by _Recorder under hit_lock.
    hits: set[str]
    tokens: set[str]
    documents: dict[str, ServedDocument]
    loopback_names: set[str]
    hit_lock: threading.Lock


class Collaborator:
    """A running loopback HTTP listener that records the paths it is hit on."""

    def __init__(self, host: str = "127.0.0.1", *, settings: Settings | None = None):
        settings = settings or Settings(bind_host=host, advertise_host=host)
        settings.validate()
        self.settings = settings
        self._srv = _OwnedServer((settings.bind_host, settings.port), _Recorder)
        self._srv.hits = set()
        self._srv.tokens = set()
        self._srv.documents = {}
        self._srv.loopback_names = set()
        self._srv.hit_lock = threading.Lock()
        self.host, self.port = self._srv.server_address
        self.advertise_host = settings.advertise_host
        self._stopped = False
        self._dns: _DnsRecorder | None = None
        self._ldap: _LdapRecorder | None = None
        self._dns_lock = threading.Lock()
        self._reachable_targets: set[str] = set()
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def token(self) -> str:
        token = "oob" + secrets.token_hex(16)
        with self._srv.hit_lock:
            self._srv.tokens.add("/" + token)
        return token

    def url(self, token: str) -> str:
        return f"http://{self.advertise_host}:{self.port}/{token}"

    def lookup_name(self, token: str) -> str:
        """The host name whose lookup is `token`'s call (needs settings.dns_zone)."""
        if not self.settings.dns_zone:
            raise ValueError("no collaborator.dns_zone is configured")
        return f"{token}.{self.settings.dns_zone}"

    @contextlib.contextmanager
    def document(self, body: bytes, content_type: str) -> Iterator[ServedDocument]:
        """Serve `body` at a new random address until the block ends. The address is no
        callback token: only a GET of it sets `fetched`, and afterwards it is any unknown path."""
        with self._serving(ServedDocument("", body, content_type)) as served:
            yield served

    @contextlib.contextmanager
    def redirect(self, location: str, *, run: Any, own_port: int) -> Iterator[ServedDocument]:
        """Send who asks for a new random address on to `location`, a page of the target's own loopback that
        reach_addresses lets pass; ValueError for any other, so a redirect cannot go past the sender's rule."""
        if why := reach_addresses.redirect_refusal(run, own_port, location):
            raise ValueError(why)
        with self._serving(ServedDocument("", b"", "text/plain", location=location)) as served:
            yield served

    @contextlib.contextmanager
    def loopback_name(self) -> Iterator[str]:
        """A name of the operator's own zone that our name server answers with 127.0.0.1 until the block ends."""
        name = self.lookup_name("loop" + secrets.token_hex(8)).lower()
        self.dns_endpoint()
        with self._srv.hit_lock:
            self._srv.loopback_names.add(name)
        try:
            yield name
        finally:
            with self._srv.hit_lock:
                self._srv.loopback_names.discard(name)

    @contextlib.contextmanager
    def _serving(self, served: ServedDocument) -> Iterator[ServedDocument]:
        path = "/doc" + secrets.token_hex(16)
        served.url = self.url(path[1:])
        with self._srv.hit_lock:
            self._srv.documents[path] = served
        try:
            yield served
        finally:
            with self._srv.hit_lock:
                self._srv.documents.pop(path, None)

    def dns_endpoint(self) -> tuple[str, int]:
        """(advertised host, UDP port) of the DNS recorder, bound on first use. A
        configured fixed port is reused for UDP (the approved origin's host and
        port); the default ephemeral listener gets its own ephemeral UDP port."""
        with self._dns_lock:
            if self._stopped:
                raise OSError("callback listener is stopped")
            if self._dns is None:
                self._dns = _DnsRecorder(self.settings.bind_host,
                                         self.settings.dns_port or self.settings.port, self._srv)
            return self.advertise_host, self._dns.port

    def ldap_endpoint(self) -> tuple[str, int]:
        """(advertised host, TCP port) of the LDAP detection listener, bound on first
        use on the collaborator's host and `settings.ldap_port` (0: ephemeral).
        Raises OSError when it cannot be bound or the collaborator is stopped."""
        with self._dns_lock:
            if self._stopped:
                raise OSError("callback listener is stopped")
            if self._ldap is None:
                self._ldap = _LdapRecorder(self.settings.bind_host, self.settings.ldap_port,
                                           self._srv)
            return self.advertise_host, self._ldap.port

    def was_hit(self, token: str) -> bool:
        with self._srv.hit_lock:
            return "/" + token in self._srv.hits

    def record_preflight(self, token: str, target_url: str) -> bool:
        """Call only after a probe from the owned target network, never the host."""
        origin = _target_origin(target_url)
        reached = self.was_hit(token)
        if reached:
            self._reachable_targets.add(origin)
        else:
            self._reachable_targets.discard(origin)
        return reached

    def health(self) -> dict:
        return {"available": not self._stopped, "origin": self.url("").rstrip("/"),
                "dns_port": self._dns.port if self._dns is not None else None,
                "ldap_port": self._ldap.port if self._ldap is not None else None,
                "verified_target_origins": sorted(self._reachable_targets)}

    def unavailable_reason(self, target_url: str) -> str:
        if self._stopped:
            return "callback listener is stopped"
        if _target_origin(target_url) in self._reachable_targets:
            return ""
        # A loopback target URL can be a published container port. Its address
        # alone never proves that the target can reach this listener.
        return "callback reachability from the target network is unverified; assessment incomplete"

    async def wait_for_hit(self, token: str, timeout: float = 6.0) -> bool:
        """Poll for a callback carrying `token`, up to `timeout` seconds."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.was_hit(token):
                return True
            await asyncio.sleep(0.25)
        return False

    def _first_hit(self, tokens) -> str | None:
        with self._srv.hit_lock:
            for token in tokens:
                if "/" + token in self._srv.hits:
                    return token
        return None

    async def wait_for_any(self, tokens, timeout: float = 6.0) -> str | None:
        """One wait for a group of probes: poll for a callback carrying ANY of
        `tokens`, up to `timeout` seconds. Returns the first token (in the order
        given) that was hit, or None."""
        tokens = list(tokens)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            hit = self._first_hit(tokens)
            if hit is not None:
                return hit
            await asyncio.sleep(0.25)
        return None

    def stop(self) -> None:
        """Stop serving AND release the listening socket (idempotent). `shutdown()`
        alone only ends the serve loop; the bound socket stays open until
        `server_close()`, which leaked one loopback socket per stopped collaborator."""
        if self._stopped:
            return
        self._stopped = True
        with self._dns_lock:
            if self._dns is not None:
                self._dns.stop()
            if self._ldap is not None:
                self._ldap.stop()
        try:
            self._srv.shutdown()
        except Exception:  # boundary: cleanup
            pass
        try:
            self._srv.server_close()
        except Exception:  # boundary: cleanup
            pass
        self._thread.join(timeout=2.0)


_SHARED: Collaborator | None = None
_ATEXIT_REGISTERED = False
_SHARED_LOCK = threading.RLock()


class ConfiguredCollaborator:
    """Registry-owned lazy listener: validation now, bind before the first probe.

    Separate registries never silently adopt each other's fixed-port listener.
    """
    def __init__(self, config):
        self.settings = Settings.load(config)
        self._listener = None
        self._lock = threading.RLock()
        atexit.register(self.stop)

    def start(self):
        with self._lock:
            if self._listener is None:
                self._listener = Collaborator(settings=self.settings)
            return self._listener

    def stop(self):
        with self._lock:
            if self._listener is not None:
                self._listener.stop()

    async def wait_for_any(self, tokens, timeout: float = 6.0) -> str | None:
        return await self.start().wait_for_any(tokens, timeout=timeout)

    def __getattr__(self, name):
        return getattr(self.start(), name)


def resolve(listener):
    if isinstance(listener, ConfiguredCollaborator):
        return listener.start()
    return listener if listener is not None else shared()


def listener_stopped(listener) -> bool:
    """True when the listener can no longer record any callback, so a payload sent
    for it cannot produce out-of-band evidence. An unverified target network is NOT
    this: an exact registered callback proves its probe without a preflight, so a
    validator still sends and only an absent callback stays inconclusive."""
    health = getattr(listener, "health", None)
    if health is None:
        return False
    try:
        return not health().get("available", True)
    except Exception:  # boundary: unknown health = not stopped: the probe is sent and an absent callback stays inconclusive
        return False


def unavailable_result(listener, target_url, validator, vulnerability_class):
    """Injected legacy fixtures have no health API; real listeners report uncertainty."""
    check = getattr(listener, "unavailable_reason", None)
    reason = check(target_url) if check is not None else ""
    if reason:
        from harness.validators.base import ValidationResult
        return ValidationResult(validator, "inconclusive", vulnerability_class,
                                confidence=0.0, summary=reason)
    return None


def shared() -> Collaborator:
    """The process-wide collaborator, started on first use. Its serve loop is a daemon
    thread, but its listening socket is not released by the daemon dying: it is closed
    by `stop_shared()`, which is registered to run at interpreter exit."""
    global _SHARED, _ATEXIT_REGISTERED
    with _SHARED_LOCK:
        if _SHARED is None:
            _SHARED = Collaborator(settings=Settings.load())
            if not _ATEXIT_REGISTERED:
                atexit.register(stop_shared)
                _ATEXIT_REGISTERED = True
        return _SHARED


def stop_shared() -> None:
    """Stop and forget the process-wide collaborator (idempotent); the next `shared()`
    starts a fresh one."""
    global _SHARED
    with _SHARED_LOCK:
        collaborator, _SHARED = _SHARED, None
        if collaborator is not None:
            collaborator.stop()
