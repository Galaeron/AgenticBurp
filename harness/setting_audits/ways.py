"""What stands between an outside tool and a provider.

`Relay` is a loopback HTTP server the tool is given as the provider's address: it reads each
request, lets the reads on its list through, counts and paces them in the run, and signs them
itself. The tool holds no login at all. `AwsRelay` is the one for AWS.

`ProviderTunnel` is for the providers whose tool speaks TLS to them: their traffic cannot be
read here, so it opens tunnels to a fixed list of hosts, counts and paces connections, and
leaves what is asked to the account's rights and the pinned list of the tool's checks.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import socket
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl

from harness import admitted_socket
from harness.setting_audits import aws, kubernetes
from harness.setting_audits.calls import Caller, turn
from harness.setting_audits.contract import LEG, NotRead, Stopped
from harness.tool_tunnel import ToolTunnel

log = logging.getLogger("harness.setting_audits")
_HEAD_BYTES, _BODY_BYTES = 64 * 1024, 1024 * 1024
_KEPT_HEADERS = ("content-type", "x-amz-target", "x-amzn-query-mode", "accept")
_SCOPE = re.compile(r"AWS4-HMAC-SHA256 Credential=([A-Z0-9]+)/\d{8}/([a-z0-9-]+)/([a-z0-9-]+)/aws4_request,")
RELAYED = ("iam", "sts", "ec2", "rds", "cloudtrail", "kms", "sqs", "sns", "guardduty")
# Reads by name that give out a login, a machine's start script or screen.
_WITHHELD = frozenset({"GetSessionToken", "GetFederationToken", "GetParametersForImport", "GetPasswordData", "GetConsoleOutput",
                       "GetConsoleScreenshot", "GetLaunchTemplateData", "DescribeInstanceAttribute", "DescribeLaunchTemplateVersions",
                       "GetVpnConnectionDeviceSampleConfiguration", "DescribeVpnConnections"})
_GIVES_A_LOGIN = re.compile(r"Get\w*(?:Token|Password|Secret|Credential)")
_READ = re.compile(r"(?:Describe|Get|List)[A-Za-z0-9]+\Z")


class Relay:
    """Loopback server; `answer` decides on one request. Each connection carries one."""

    def __init__(self, calls: Caller):
        self.calls = calls
        self.port = 0
        self.forwarded = 0
        self.refused: dict[str, int] = {}
        self.stop_reason = ""
        self.foreign: list[str] = []
        self._server: asyncio.base_events.Server | None = None

    async def __aenter__(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0, limit=_HEAD_BYTES)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc) -> None:
        if self._server is not None:
            self._server.close()

    @property
    def stop_requested(self) -> bool:
        return bool(self.stop_reason)

    def refuse(self, reason: str) -> tuple[int, str, bytes]:
        self.refused[reason] = self.refused.get(reason, 0) + 1
        return 403, "application/json", json.dumps({"__type": "AccessDeniedException", "message": reason}).encode()

    async def answer(self, method: str, target: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        raise NotImplementedError

    async def pass_on(self, method: str, url: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        try:
            said = await self.calls.ask(method, url, headers=headers, body=body)
        except Stopped as exc:
            self.stop_reason = self.stop_reason or str(exc)
            return self.refuse("stopped")
        except NotRead:
            return self.refuse("unreachable")
        self.forwarded += 1
        return said.status, said.headers.get("content-type", "application/json"), said.text.encode()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(30):
                head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
                method, target, _ = head[0].split(" ")
                headers = {n.strip().lower(): v.strip() for n, _, v in (line.partition(":") for line in head[1:] if line)}
                size = int(headers.get("content-length") or 0)
                if "transfer-encoding" in headers or not 0 <= size <= _BODY_BYTES:
                    raise ValueError("a body that is not read here")
                body = await reader.readexactly(size)
            status, kind, data = await self.answer(method, target, headers, body)
            writer.write(f"HTTP/1.1 {status} -\r\nContent-Type: {kind}\r\nContent-Length: {len(data)}\r\n"
                         "Connection: close\r\n\r\n".encode("latin-1") + data)
            await writer.drain()
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
            log.debug("relay: a request ended (%s)", type(exc).__name__)
        finally:
            writer.close()


def made_up_keys() -> aws.Keys:
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    return aws.Keys("AKIA" + "".join(secrets.choice(letters) for _ in range(16)), secrets.token_hex(20))


def aws_read(service: str, method: str, target: str, headers: Mapping[str, str], body: bytes) -> bool:
    """Whether a tool's request to an AWS service is a read of a setting. A service may go by its
    header, the query or the body: all that name an action must name the same one, and but for
    the one service that has addresses of its own the path names nothing."""
    path, _, query = target.partition("?")
    named = [headers["x-amz-target"].rpartition(".")[2]] if "x-amz-target" in headers else []
    for text in (query, body.decode("latin-1")):
        named += [v for n, v in parse_qsl(text, keep_blank_values=True) if n.strip().lower() == "action"]
    if service == "guardduty":
        return method == "GET" and not named and not body
    if method not in ("GET", "POST") or path != "/" or len(set(named)) != 1:
        return False
    action = named[0]
    if action in _WITHHELD or _GIVES_A_LOGIN.match(action) and action != "GetCredentialReport":
        return False
    # GenerateCredentialReport makes IAM write its own list of users; AWS counts it as a read.
    return _READ.match(action) is not None or (service, action) == ("iam", "GenerateCredentialReport")


class AwsRelay(Relay):
    """The address a tool is given for every AWS service. It signs with made-up keys, whose
    signature names the service and region; the request is signed anew with the client's."""

    def __init__(self, calls: Caller, keys: aws.Keys, regions: Iterable[str]):
        super().__init__(calls)
        self.keys, self.regions, self.given = keys, frozenset(regions) | {"us-east-1"}, made_up_keys()

    @staticmethod
    def host(service: str, region: str) -> str:
        return "iam.amazonaws.com" if service == "iam" else f"{service}.{region}.amazonaws.com"

    @classmethod
    def serves(cls, regions: Iterable[str]):
        hosts = {cls.host(s, r) for s in RELAYED for r in {*regions, "us-east-1"}}
        return lambda host: host in hosts

    async def answer(self, method: str, target: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        scope = _SCOPE.match(headers.get("authorization", ""))
        if scope is None or scope.group(1) != self.given.access or not target.startswith("/"):
            return self.refuse("not_signed_by_the_tool")
        region, service = scope.group(2), scope.group(3)
        if service not in RELAYED or region not in self.regions:
            return self.refuse("service_not_asked")
        if not aws_read(service, method, target, headers, body):
            return self.refuse("not_a_read")
        url = f"https://{self.host(service, region)}{target}"
        kept = {n: headers[n] for n in _KEPT_HEADERS if n in headers}
        return await self.pass_on(method, url, aws.signed(method, url, body, kept, self.keys, service=service, region=region), body)


class KubernetesRelay(Relay):
    """The address a tool is given for a cluster. It holds no login; the client's token is added
    here, and what is no read, or a Secret, is refused."""

    def __init__(self, calls: Caller, cluster: kubernetes.Cluster):
        super().__init__(calls)
        self.cluster = cluster

    async def answer(self, method: str, target: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        if not target.startswith("/") or not kubernetes.reads(method, self.cluster.server + target):
            return self.refuse("not_a_read")
        # JSON alone: the binary form some clients ask for would not pass as text.
        return await self.pass_on(method, self.cluster.server + target, {
            "Authorization": f"Bearer {self.cluster.token}", "Accept": "application/json",
            **({"Content-Type": "application/json"} if body else {})}, body)


class ProviderTunnel(ToolTunnel):
    """CONNECT for the hosts of one provider."""

    def __init__(self, run: Any, hosts: Iterable[str], *, max_connections: int):
        self.hosts = tuple(hosts)
        super().__init__(run, f"https://{self.hosts[0]}/", capability=LEG, max_connections=max_connections)
        # A tool keeps a connection for many reads, and a list of a large account is long.
        self.tunnel_seconds, self.tunnel_bytes = 600.0, 64 * 1024 * 1024

    def serves(self, host: str, port: int) -> bool:
        return host in self.hosts and port == 443

    async def connect(self, host: str, port: int):
        if reason := await turn(self.run, f"https://{host}/"):
            raise admitted_socket.SocketRefused(reason)
        return await asyncio.to_thread(socket.create_connection, (host, port), 10.0)


