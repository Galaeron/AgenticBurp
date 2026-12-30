"""egress_proxy.py -- the only way out for a containerised tool's traffic.

A tool container sits on an internal docker network (no gateway); the one other
member of that network is this proxy, which is also attached to a normal network.
A tool request leaves only through here, as an HTTP absolute-URI request or a
CONNECT tunnel, and only to a destination on the run's allowlist:

- The allowlist is fixed when the proxy starts: (host, port) pairs taken from the
  run's in-scope destinations. Nothing a tool or an agent proposes later widens it;
  `note_proposed` records such a host as a coverage note and leaves egress as it is.
- Each allowed host is resolved ONCE at start and the answer pinned: every later
  connection goes to that address, so a name that rebinds later cannot move a
  connection. A name whose answer is a special-purpose address (address_ranges:
  link-local and cloud metadata, carrier-grade NAT, NAT64, v4-mapped and the other
  spellings that carry a refused IPv4 address, multicast, reserved) is refused, as
  is an IP literal in one of those ranges.
- Connections are paced: at most one upstream connect per `min_interval` seconds.
- Every connection attempt writes one JSON line (time, run id, tool tag, method,
  host, port, resolved address, decision, reason). Paths, query strings, headers
  and bodies are never logged: they can carry credentials.
- Agent-shell mode (config "agent", the unsafe agent's bash and browser tools):
  every request must be readable, so a CONNECT tunnel is refused; each connection
  carries exactly one request (its Content-Length body; a chunked body is refused)
  and nothing the client sends after it is forwarded; a method other than
  GET/HEAD/OPTIONS is refused unless the operator approved writes for this
  command; at most `max_requests` requests are let through (the run's send budget
  for the command); the run's traffic marker replaces any copy the request carries.
  The operator's path rules hold for each request too, and a method override counts as
  the method it asks for (request_meaning).
  Before all of those stands the engagement's target policy (target_request_policy, the
  same code the Python transport asks): excluded paths, the engagement window and daily
  hours at the moment of the request, excluded hosts and max_phase. No rule and no
  approval lifts it, and a proxy that cannot read it does not start.

What the proxy can see. A plain http request: its method, target, headers and body. Of an
https connection it sees a CONNECT line, the host and port, never a path. Agent-shell mode
therefore refuses every CONNECT, with or without an excluded path. Outside that mode (ffuf
and sqlmap) tunnels pass and no target policy is applied here: inside a run those tools
reach only the run's own loopback proxy (tool_proxy), whose sends the transport judges.

Outside-tool mode (config "tool", harness/outside_tools): the first address that is not
the tool's own destination stops the tool: that request and every later one is refused.
With a "chain" address, a tunnel goes to the harness's own tunnel on the host
(tool_tunnel), which opens the connection to the target under the run's scope and budget;
this proxy then never connects to the target itself, and plain requests are refused.

Stdlib plus the harness modules that docker/egress-proxy.Dockerfile copies, which import
the standard library only, so the same file runs in the proxy container (`python -m harness.egress_proxy`, configured by the
HARNESS_EGRESS_CONFIG environment variable, decisions on stdout).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable

from harness import request_meaning
from harness.address_ranges import special_purpose_reason
from harness.target_request_policy import TargetRequestPolicy

CONFIG_ENV = "HARNESS_EGRESS_CONFIG"
DEFAULT_PORT = 3128
_MAX_HEAD_BYTES = 64 * 1024
_HEAD_TIMEOUT_SECONDS = 30.0
_CONNECT_TIMEOUT_SECONDS = 10.0
_MAX_AGENT_BODY_BYTES = 1024 * 1024
# What this proxy's agent mode enforces; its ready line says it, and the launcher refuses
# an older image, which would let through what a rule denies.
AGENT_POLICY = 4
# What outside-tool mode enforces; the launcher refuses an image whose ready line lacks it.
TOOL_POLICY = 1
# The reason code of a request the engagement's target policy refuses ("<code>: <why>").
POLICY_REFUSED = "target_policy"
_HOST_NAME = re.compile(r"[a-z0-9._-]+\Z")
_HOP_BY_HOP = {"proxy-connection", "proxy-authorization", "proxy-authenticate",
               "connection", "keep-alive"}

Resolver = Callable[[str], str]


def _default_resolver(host: str) -> str:
    """One address for `host`, IPv4 first; raises OSError when it does not resolve."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    for family in (socket.AF_INET, socket.AF_INET6):
        for info in infos:
            if info[0] == family:
                return str(info[4][0])
    return str(infos[0][4][0])


def normalise_host(host: str) -> str:
    """Lowercase, no trailing dot, no IPv6 brackets; an IP literal in canonical form."""
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


def is_host(name: str) -> bool:
    """Whether a normalised host is a name or an IP literal, and no scanner's garbage."""
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return bool(_HOST_NAME.match(name))


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    host: str
    port: int
    address: str = ""


@dataclass
class Allowlist:
    """The run's in-scope (host, port) destinations, each pinned to one address.

    `entries` maps a normalised host to the ports allowed on it. `pin()` resolves
    every host once; afterwards `decide` never resolves again."""
    entries: dict[str, frozenset[int]]
    resolver: Resolver = _default_resolver
    pins: dict[str, str] = field(default_factory=dict)
    pin_refusals: dict[str, str] = field(default_factory=dict)
    _pinned: bool = False

    @classmethod
    def from_destinations(cls, destinations: Iterable[tuple[str, int]], *,
                          resolver: Resolver | None = None) -> "Allowlist":
        entries: dict[str, set[int]] = {}
        for host, port in destinations:
            host = normalise_host(host)
            port = int(port)
            # A name is listed in the ASCII form it is contacted by: the resolver would
            # encode any other spelling itself, and could resolve another host.
            if not host or not host.isascii() or not 0 < port < 65536:
                raise ValueError(f"not a destination: {host!r}:{port!r}")
            entries.setdefault(host, set()).add(port)
        return cls({h: frozenset(p) for h, p in entries.items()},
                   resolver=resolver or _default_resolver)

    def pin(self) -> None:
        """Resolve each host once. A host that does not resolve, or resolves to a
        special-purpose address, is never connected to (its reason is kept)."""
        if self._pinned:
            return
        for host in sorted(self.entries):
            try:
                address = normalise_host(self.resolver(host))
                ipaddress.ip_address(address)
            except (OSError, ValueError) as exc:
                self.pin_refusals[host] = f"unresolved ({type(exc).__name__})"
                continue
            reason = special_purpose_reason(address)
            if reason:
                self.pin_refusals[host] = reason
                continue
            self.pins[host] = address
        self._pinned = True

    def decide(self, host: str, port: int) -> Decision:
        host = normalise_host(host)
        if not self._pinned:
            self.pin()
        if host not in self.entries:
            # An out-of-scope literal is still named for what it is, so the log
            # shows a metadata probe as one.
            try:
                special = special_purpose_reason(host)
            except ValueError:
                special = ""
            reason = f"out_of_scope: {special}" if special else "out_of_scope"
            return Decision(False, reason, host, port)
        if port not in self.entries[host]:
            return Decision(False, "port_out_of_scope", host, port, self.pins.get(host, ""))
        if host in self.pin_refusals:
            return Decision(False, f"refused_address: {self.pin_refusals[host]}", host, port)
        return Decision(True, "in_scope", host, port, self.pins[host])

    def describe(self) -> dict:
        return {"destinations": {h: sorted(p) for h, p in sorted(self.entries.items())},
                "pins": dict(self.pins), "pin_refusals": dict(self.pin_refusals)}


@dataclass
class AgentPolicy:
    """Agent-shell mode: readable requests only, writes only when approved, and at
    most `max_requests` requests through. `used` counts the requests let through."""
    max_requests: int
    allow_writes: bool = False
    used: int = 0
    # The operator's path rules (request_meaning.strictest), and whether the operator was
    # shown this command and approved it, which answers the rules that ask.
    rules: tuple[dict, ...] = ()
    approved: bool = False
    # The engagement's limits, and the target's origin they are judged on: a loopback
    # target has another name inside the container than the one the operator excluded.
    policy: TargetRequestPolicy = field(default_factory=TargetRequestPolicy)
    origin: str = ""

    def policy_refusal(self, method: str, url: str, headers: Iterable[tuple[str, str]] = (),
                       body: bytes = b"") -> str:
        """Why the engagement's limits refuse this request now, or "". Every place the
        request names is judged: its target, a path a rewrite header names and, while
        hosts are excluded, the host its Host header names. The addresses of the logins that
        belong to the password check are judged first; they alone make no policy restrict."""
        headers = list(headers)
        path = split_target(url)[1]
        if listed := self.policy.listed_wire_denial(self.origin, path, headers):
            return f"{POLICY_REFUSED}: {listed}"
        if not self.policy.restricts:
            return ""
        reason = self.policy.wire_denial(self.origin, path)
        reason = reason or self.policy.rewrite_denial(self.origin, headers)
        if self.policy.terms is not None and self.policy.terms.excluded_hosts:
            for name, value in headers:
                if name.strip().lower() == "host":
                    reason = reason or self.policy.wire_denial(f"http://{value}", path)
        if not reason and request_meaning.writes(
                request_meaning.asked_methods(method, url, headers, body)):
            reason = self.policy.write_denial(self.origin)
        return f"{POLICY_REFUSED}: {reason}" if reason else ""

    def refusal(self, method: str, url: str = "", headers: Iterable[tuple[str, str]] = (),
                body: bytes = b"") -> str:
        """Why this request may not go out, or "" (nothing is counted here)."""
        if method == "CONNECT":
            return "tunnel_refused: agent shell requests must be plain http"
        headers = list(headers)
        limited = self.policy_refusal(method, url, headers, body)
        if limited:
            return limited
        methods = request_meaning.asked_methods(method, url, headers, body)
        ruled = request_meaning.strictest(self.rules, methods,
                                          request_meaning.asked_paths(url, headers))
        if ruled == request_meaning.DENY:
            return "rule_denied"
        if request_meaning.writes(methods) and not self.allow_writes:
            return "write_needs_approval"
        if ruled == request_meaning.CONFIRM and not self.approved:
            return "rule_needs_approval"
        if self.used >= self.max_requests:
            return "send_budget_spent"
        return ""

    @classmethod
    def from_config(cls, raw: object) -> "AgentPolicy | None":
        """None without agent mode. A target policy that is missing or cannot be read
        raises ValueError: the proxy then does not start."""
        if not isinstance(raw, dict):
            return None
        origin = raw.get("origin")
        if not isinstance(origin, str) or not origin.startswith("http://"):
            raise ValueError("the agent policy names no http origin")
        return cls(policy=TargetRequestPolicy.from_plain(raw.get("policy")), origin=origin,
                   max_requests=max(0, int(raw.get("max_requests", 0))),
                   allow_writes=raw.get("allow_writes") is True,
                   rules=tuple({k: str(r[k]) for k in ("method", "path_prefix", "decision")}
                               for r in raw.get("rules") or ()),
                   approved=raw.get("approved") is True)


@dataclass
class ToolPolicy:
    """Outside-tool mode: `stopped` names the first address outside the allowlist the tool
    asked for; from then on nothing passes. `chain` is the harness's tunnel, or None."""
    chain: tuple[str, int] | None = None
    stopped: str = ""

    def refusal(self, method: str, decision: Decision) -> str:
        """Why this request may not go out, or ""."""
        if self.stopped:
            return f"tool_stopped: it asked for {self.stopped}"
        if not decision.allowed:
            # A scanner's malformed target ("host:80http:") is refused, and is no address.
            if decision.reason.startswith(("out_of_scope", "port_out_of_scope")) \
                    and is_host(decision.host):
                self.stopped = f"{decision.host}:{decision.port}"
            return decision.reason
        if self.chain is not None and method != "CONNECT":
            return "tunnel_only"
        return ""

    def resolver(self) -> Resolver | None:
        """With a chain every destination is pinned to the tunnel's address: the target's
        own name is resolved by the run, on the host."""
        if self.chain is None:
            return None
        host = self.chain[0]
        return lambda _destination: _default_resolver(host)

    @classmethod
    def from_config(cls, raw: object) -> "ToolPolicy | None":
        if not isinstance(raw, dict):
            return None
        chain = raw.get("chain")
        return cls(chain=(str(chain[0]), int(chain[1])) if chain else None)


async def open_chained(connect: Callable, address: str, chain_port: int, host: str, port: int):
    """A tunnel to host:port through the harness's own tunnel at `address`; OSError when
    that refuses it."""
    reader, writer = await connect(address, chain_port)
    try:
        shown = f"[{host}]" if ":" in host else host
        writer.write(f"CONNECT {shown}:{port} HTTP/1.1\r\n\r\n".encode("latin-1"))
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        if head.split(b" ")[1:2] != [b"200"]:
            raise ConnectionRefusedError("the run refused the connection")
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
        writer.close()
        raise exc if isinstance(exc, OSError) else ConnectionRefusedError("no tunnel answer") from exc
    return reader, writer


def read_agent_head(head: bytes) -> tuple[str, list[tuple[str, str]]]:
    """(the request's URL, its header pairs), as the agent policy judges them. A line that
    a server could split where this proxy does not raises ValueError."""
    text = head.decode("latin-1")
    if "\n" in text.replace("\r\n", "") or "\r" in text.replace("\r\n", ""):
        raise ValueError("a line break inside a header")
    first, *lines = text.split("\r\n")
    pairs = [(name, value.strip()) for name, _, value in
             (line.partition(":") for line in lines if line)]
    return first.split(" ")[1], pairs


def body_length(head: bytes) -> int:
    """The Content-Length of a request head (0 when absent). A chunked body, an
    unreadable or repeated length, or a body over the agent limit raise ValueError."""
    lengths = []
    for line in head.decode("latin-1").split("\r\n")[1:]:
        name, _, value = line.partition(":")
        name = name.strip().lower()
        if name == "transfer-encoding":
            raise ValueError("chunked bodies are refused in agent mode")
        if name == "content-length":
            lengths.append(value.strip())
    if len(set(lengths)) > 1:
        raise ValueError("conflicting Content-Length headers")
    if not lengths:
        return 0
    if not lengths[0].isdigit():
        raise ValueError("unreadable Content-Length")
    size = int(lengths[0])
    if size > _MAX_AGENT_BODY_BYTES:
        raise ValueError("request body over the agent limit")
    return size


class DecisionLog:
    """One JSON object per line; `sink` is a file-like object (stdout in the container)."""

    def __init__(self, sink, *, run_id: str = "", tool_tag: str = "",
                 clock: Callable[[], float] = time.time):
        self.sink = sink
        self.run_id = run_id
        self.tool_tag = tool_tag
        self.clock = clock
        self.lines: list[dict] = []

    def write(self, *, method: str, host: str, port: int | None, address: str,
              decision: str, reason: str) -> dict:
        line = {"time": datetime.fromtimestamp(self.clock(), timezone.utc).isoformat(),
                "run_id": self.run_id, "tool_tag": self.tool_tag, "method": method,
                "host": host, "port": port, "address": address,
                "decision": decision, "reason": reason}
        self.lines.append(line)
        if self.sink is not None:
            self.sink.write(json.dumps(line, sort_keys=True) + "\n")
            self.sink.flush()
        return line


def _split_authority(authority: str, default_port: int) -> tuple[str, int]:
    authority = authority.strip()
    if "@" in authority:
        raise ValueError("credentials in the authority")
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            raise ValueError("unterminated IPv6 literal")
        host, rest = authority[1:end], authority[end + 1:]
        port = int(rest[1:]) if rest.startswith(":") else default_port
    elif authority.count(":") == 1:
        host, port_text = authority.split(":")
        port = int(port_text)
    else:
        host, port = authority, default_port
    if not host or not 0 < port < 65536:
        raise ValueError("bad authority")
    return host, port


def split_target(target: str) -> tuple[str, str]:
    """(authority, path and query) of an absolute-URI request target, as it is forwarded."""
    rest = target.partition("://")[2]
    slash = rest.find("/")
    return (rest, "/") if slash < 0 else (rest[:slash], rest[slash:])


def parse_request_head(head: bytes, *, marker: tuple[str, str] | None = None,
                       replace_marker: bool = False) -> tuple[str, str, int, bytes]:
    """(method, host, port, request bytes to send upstream) for one proxy request.

    CONNECT returns empty upstream bytes. An absolute-URI request is rewritten to
    origin form with Connection: close, hop-by-hop and proxy headers dropped; the
    run's traffic `marker` (name, value) is added when the request lacks it (a
    tunnelled HTTPS request is unreadable here: the tool's own argv carries it);
    with `replace_marker` any copy the request carries is dropped first.
    Raises ValueError for anything that is not a proxy request."""
    text = head.decode("latin-1")
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise ValueError("malformed request line")
    method, target, version = parts
    if method.upper() == "CONNECT":
        host, port = _split_authority(target, 443)
        return "CONNECT", host, port, b""
    if not target.lower().startswith("http://"):
        raise ValueError("not an absolute http:// URI")
    authority, path = split_target(target)
    host, port = _split_authority(authority, 80)
    headers = [line for line in lines[1:] if line
               and line.split(":", 1)[0].strip().lower() not in _HOP_BY_HOP]
    if marker and replace_marker:
        headers = [line for line in headers
                   if line.split(":", 1)[0].strip().lower() != marker[0].lower()]
    if marker and not any(line.split(":", 1)[0].strip().lower() == marker[0].lower()
                          for line in headers):
        headers.append(f"{marker[0]}: {marker[1]}")
    out = "\r\n".join([f"{method} {path} {version}", *headers, "Connection: close", "", ""])
    return method.upper(), host, port, out.encode("latin-1")


class EgressProxy:
    """The asyncio forward proxy. `start()` binds; `close()` stops serving."""

    def __init__(self, allowlist: Allowlist, log: DecisionLog, *,
                 bind_host: str = "0.0.0.0", port: int = DEFAULT_PORT,
                 min_interval: float = 0.0,
                 connect: Callable | None = None,
                 marker: tuple[str, str] | None = None,
                 agent: AgentPolicy | None = None, tool: ToolPolicy | None = None):
        self.allowlist = allowlist
        self.tool = tool
        self.marker = marker
        self.agent = agent
        self.log = log
        self.bind_host = bind_host
        self.port = port
        self.min_interval = max(0.0, float(min_interval))
        self._connect = connect or asyncio.open_connection
        self._server: asyncio.base_events.Server | None = None
        self._pace_lock = asyncio.Lock()
        self._last_connect = float("-inf")
        self.proposed: list[dict] = []

    async def start(self) -> "EgressProxy":
        self.allowlist.pin()
        for host, reason in sorted(self.allowlist.pin_refusals.items()):
            for port in sorted(self.allowlist.entries[host]):
                self.log.write(method="PIN", host=host, port=port, address="",
                               decision="refused", reason=f"refused_address: {reason}")
        self._server = await asyncio.start_server(self._handle, self.bind_host, self.port)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def note_proposed(self, host: str, *, source: str) -> dict:
        """A host an agent or tool proposes is a coverage note; egress is unchanged."""
        name = normalise_host(host)
        note = {"host": name, "source": source, "egress": "unchanged",
                "in_allowlist": name in self.allowlist.entries}
        self.proposed.append(note)
        self.log.write(method="PROPOSE", host=name, port=None, address="",
                       decision="not_added", reason=f"proposed by {source}: coverage note only")
        return note

    async def _pace(self) -> None:
        if not self.min_interval:
            return
        async with self._pace_lock:
            wait = self._last_connect + self.min_interval - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_connect = time.monotonic()

    async def _read_head(self, reader: asyncio.StreamReader) -> bytes:
        if self.tool is None:
            return await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _HEAD_TIMEOUT_SECONDS)
        # testssl.sh ends its CONNECT with bare line feeds. Only a CONNECT without a header
        # may do so.
        async with asyncio.timeout(_HEAD_TIMEOUT_SECONDS):
            head = await reader.readline()
            bare = head.startswith(b"CONNECT ") and not head.endswith(b"\r\n")
            while head and not head.endswith(b"\n\n" if bare else b"\r\n\r\n"):
                line = await reader.readline()
                if not line or len(head) > _MAX_HEAD_BYTES or (bare and line != b"\n"):
                    raise ValueError("unreadable request head")
                head += line
        return head[:-2] + b"\r\n\r\n" if bare else head

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._serve_one(reader, writer)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()

    async def _refuse(self, writer, method: str, decision: Decision, port: int,
                      reason: str) -> None:
        self.log.write(method=method, host=decision.host, port=port,
                       address=decision.address, decision="refused", reason=reason)
        writer.write(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n"
                     b"X-Harness-Egress: refused\r\n\r\n")
        await writer.drain()

    async def _serve_one(self, reader, writer) -> None:
        try:
            head = await self._read_head(reader)
            if len(head) > _MAX_HEAD_BYTES:
                raise ValueError("request head too large")
            method, host, port, upstream_head = parse_request_head(
                head, marker=self.marker, replace_marker=self.agent is not None)
            asked_headers: list[tuple[str, str]] = []
            body, asked_url = b"", ""
            if self.agent is not None and method != "CONNECT":
                asked_url, asked_headers = read_agent_head(head)
                body_size = body_length(head)
                # Read before the decision: a method override can stand in the body.
                body = await asyncio.wait_for(reader.readexactly(body_size),
                                              _HEAD_TIMEOUT_SECONDS) if body_size else b""
        except (ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            self.log.write(method="?", host="", port=None, address="",
                           decision="refused", reason=f"bad_request: {exc}")
            writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return
        decision = self.allowlist.decide(host, port)
        reason = decision.reason if not decision.allowed else (
            self.agent.refusal(method, asked_url, asked_headers, body)
            if self.agent is not None else "")
        if self.tool is not None:
            reason = self.tool.refusal(method, decision)
        if reason:
            await self._refuse(writer, method, decision, port, reason)
            return
        if self.agent is not None:
            self.agent.used += 1      # reserved before any await; given back on failure
        await self._pace()
        # The wait for its turn can pass the end of the window.
        late = (self.agent.policy_refusal(method, asked_url, asked_headers, body)
                if self.agent is not None else "")
        if self.agent is not None and late:
            self.agent.used -= 1
            await self._refuse(writer, method, decision, port, late)
            return
        try:
            chain = self.tool.chain if self.tool is not None else None
            up_reader, up_writer = await asyncio.wait_for(
                open_chained(self._connect, decision.address, chain[1], decision.host, port)
                if chain else self._connect(decision.address, port), _CONNECT_TIMEOUT_SECONDS)
        except (OSError, asyncio.TimeoutError) as exc:
            if self.agent is not None:
                self.agent.used -= 1
            self.log.write(method=method, host=decision.host, port=port, address=decision.address,
                           decision="error", reason=f"upstream_unreachable ({type(exc).__name__})")
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return
        self.log.write(method=method, host=decision.host, port=port, address=decision.address,
                       decision="allowed", reason=decision.reason)
        if method == "CONNECT":
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
        elif self.agent is not None:
            # One request per connection: its body, then only the answer flows back.
            up_writer.write(upstream_head + body)
            await up_writer.drain()
            try:
                await _pipe(up_reader, writer)
            finally:
                up_writer.close()
            return
        else:
            up_writer.write(upstream_head)
            await up_writer.drain()
        await _pipe_both(reader, writer, up_reader, up_writer)


async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await src.read(65536)
            if not chunk:
                break
            dst.write(chunk)
            await dst.drain()
    except OSError:
        pass
    finally:
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except OSError:
            pass


async def _pipe_both(c_reader, c_writer, u_reader, u_writer) -> None:
    try:
        await asyncio.gather(_pipe(c_reader, u_writer), _pipe(u_reader, c_writer))
    finally:
        u_writer.close()


def config_from_env(raw: str) -> dict:
    """The container's settings: {"destinations": [[host, port], ...], "run_id",
    "tool_tag", "port", "min_interval", "marker": [header, value] or absent,
    "agent": {"max_requests", "allow_writes", "rules", "approved", "policy"
    (TargetRequestPolicy.to_plain), "origin"} or absent (agent-shell mode),
    "tool": {"chain": [host, port] or absent} or absent (outside-tool mode)}."""
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("destinations"), list):
        raise ValueError(f"{CONFIG_ENV} needs a destinations list")
    return data


async def _serve_forever(config: dict) -> None:
    tool = ToolPolicy.from_config(config.get("tool"))
    allowlist = Allowlist.from_destinations(
        [(str(h), int(p)) for h, p in config["destinations"]],
        resolver=tool.resolver() if tool is not None else None)
    log = DecisionLog(sys.stdout, run_id=str(config.get("run_id", "")),
                      tool_tag=str(config.get("tool_tag", "")))
    marker = config.get("marker")
    proxy = await EgressProxy(allowlist, log, port=int(config.get("port", DEFAULT_PORT)),
                              min_interval=float(config.get("min_interval", 0.0)),
                              marker=(str(marker[0]), str(marker[1])) if marker else None,
                              agent=AgentPolicy.from_config(config.get("agent")), tool=tool).start()
    log.write(method="START", host="", port=proxy.port, address="", decision="ready",
              reason=json.dumps({**allowlist.describe(), "agent_policy": AGENT_POLICY,
                                 "tool_policy": TOOL_POLICY},
                                sort_keys=True))
    await asyncio.Event().wait()


def main() -> int:
    raw = os.environ.get(CONFIG_ENV, "")
    # The decision line is the record; a refusal's own log line would name the path.
    logging.getLogger("harness.engagement_terms").disabled = True
    try:
        config = config_from_env(raw)
        AgentPolicy.from_config(config.get("agent"))
        ToolPolicy.from_config(config.get("tool"))
    except (ValueError, KeyError, TypeError) as exc:
        print(f"egress_proxy: {exc}", file=sys.stderr)
        return 2
    asyncio.run(_serve_forever(config))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
