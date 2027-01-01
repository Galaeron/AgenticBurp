"""service_exposure (P37, off by default): open ports of the tested hosts, and services on
them that answer without a login.

Every connection is opened by admitted_socket (scope, terms, gate, address pins, budget), one
at a time with a pause. The ports are tried in random order together with one port nothing is
expected on; a host that accepts that one accepts everything, and nothing is concluded. An
open port has to accept twice. What it says by itself in the first seconds is its greeting,
and a greeting names a service only by its first bytes: a text that mentions another service
names nothing. A port that says nothing is asked only when it is the usual port of a service
whose question is known here.

With `ai_services` the ports and questions of services around language models are added (ai_services.py).

Open ports are one observation a host. A finding is only a service that carried out a read
without a login, twice, while it refused a command that does not exist. No key, document or
name of the service's data is asked for or kept.

With `infrastructure` on (P44, off), infrastructure_questions are asked on the same ports and a few more.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from harness.admitted_socket import SocketRefused, open_socket
from harness.models import Finding, HttpExchange
from harness.run_context_requests import TypedRequest
from harness.tool_artifacts import record_tool_exchange
from . import effects as fx
from . import infrastructure_questions as questions
from . import infrastructure_scan
from .ai_services import AI_PORTS, AI_SERVICES, AiService
from .base import ValidationResult, Validator

LEG = "service_exposure"
FINDING_CLASS = "service_exposure"
_GREETING_BYTES = 512
_REPLY_BYTES = 4096


@dataclass(frozen=True)
class Limits:
    ports: tuple[int, ...] = ()
    pause_seconds: float = 0.5
    wait_seconds: float = 3.0
    max_hosts: int = 3
    max_requests: int = 150
    ai_services: bool = False
    infrastructure: questions.Options = questions.Options()

    @property
    def asked_ports(self) -> tuple[int, ...]:
        return tuple(dict.fromkeys((*self.ports, *(AI_PORTS if self.ai_services else ()), *(questions.PORTS if self.infrastructure.enabled else ()))))


# What a service says by itself, by its first bytes.
_GREETINGS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("SSH", re.compile(rb"SSH-\d\.\d+-")), ("VNC", re.compile(rb"RFB \d{3}\.\d{3}\n")),
    ("IMAP", re.compile(rb"\* (?:OK|PREAUTH)\b")), ("POP3", re.compile(rb"\+OK\b")),
    ("MySQL", re.compile(rb"[\s\S]{3}\x00\x0a[\d.]+[\w.+~-]*\x00")),
    ("Redis", re.compile(rb"-DENIED Redis ")))
_FTP, _MAIL = re.compile(rb"\bFTP\b|FTPd|FileZilla", re.I), re.compile(rb"\bE?SMTP\b", re.I)


def service_named(greeting: bytes) -> str:
    """The service a greeting names, or ""."""
    if greeting.startswith(b"220"):
        first = greeting.split(b"\n", 1)[0]
        ftp, mail = _FTP.search(first), _MAIL.search(first)
        return "" if bool(ftp) == bool(mail) else "FTP" if ftp else "SMTP"
    return next((name for name, pattern in _GREETINGS if pattern.match(greeting)), "")


def _mongo(command: str) -> bytes:
    """One OP_MSG that asks the admin database for `command`, with nameOnly set."""
    def element(kind: bytes, name: str, value: bytes) -> bytes:
        return kind + name.encode() + b"\x00" + value
    fields = (element(b"\x10", command, struct.pack("<i", 1)) + element(b"\x08", "nameOnly", b"\x01")
              + element(b"\x02", "$db", struct.pack("<i", 6) + b"admin\x00"))
    document = struct.pack("<i", len(fields) + 5) + fields + b"\x00"
    message = struct.pack("<iiii", 21 + len(document), 1, 0, 2013) + struct.pack("<I", 0) + b"\x00" + document
    return message


def _mongo_said(reply: bytes) -> str:
    if len(reply) < 21 or struct.unpack("<i", reply[12:16])[0] != 2013:
        return "no answer of MongoDB"
    if b"\x01ok\x00" + struct.pack("<d", 1.0) in reply:
        return "listed its databases (names not kept)" if b"\x04databases\x00" in reply else "ok"
    return "refused"


@dataclass(frozen=True)
class Question:
    """A read that needs a login where one is set, and a command that does not exist."""
    service: str
    read: bytes
    wrong: bytes
    allowed: Callable[[bytes], bool]
    refused: Callable[[bytes], bool]
    shown: Callable[[bytes], str]
    asked: str


def _line(reply: bytes) -> str:
    return reply.split(b"\r\n", 1)[0][:80].decode("ascii", "replace")


QUESTIONS: dict[int, Question] = {
    6379: Question("Redis", b"PING\r\n", b"HARNESSNOSUCH\r\n", lambda r: r == b"+PONG\r\n",
                   lambda r: r.startswith(b"-ERR unknown command"), _line, "PING"),
    11211: Question("Memcached", b"version\r\n", b"harnessnosuch\r\n",
                    lambda r: re.fullmatch(rb"VERSION \d[\w.-]*\r\n", r) is not None,
                    lambda r: r == b"ERROR\r\n", _line, "version"),
    27017: Question("MongoDB", _mongo("listDatabases"), _mongo("harnessNoSuch"),
                    lambda r: _mongo_said(r).startswith("listed"), lambda r: _mongo_said(r) == "refused",
                    _mongo_said, "listDatabases, names only")}


def _elastic(document: dict) -> bool:
    return isinstance(document.get("cluster_name"), str) and document.get("status") in ("green", "yellow", "red") \
        and isinstance(document.get("number_of_nodes"), int)


def _docker(document: dict) -> bool:
    return isinstance(document.get("ApiVersion"), str) and isinstance(document.get("GitCommit"), str)


# Services asked over HTTP: (name, path that needs a login where one is set, how its answer looks).
PAGES: dict[int, tuple[str, str, Callable[[dict], bool]]] = {
    9200: ("Elasticsearch", "/_cluster/health", _elastic), 2375: ("Docker API", "/version", _docker)}


@dataclass
class HostReport:
    host: str
    status: str = "scanned"
    open_ports: dict[int, str] = field(default_factory=dict)
    not_seen_twice: list[int] = field(default_factory=list)
    unprotected: list[dict] = field(default_factory=list)
    connections: int = 0
    by_design: list[dict] = field(default_factory=list)     # open, as such a service often is on purpose
    observed: list[dict] = field(default_factory=list)       # by the infrastructure questions

    def to_dict(self) -> dict:
        return {"host": self.host, "status": self.status, "connections": self.connections,
                "open_ports": {str(p): n for p, n in sorted(self.open_ports.items())},
                "not_seen_twice": self.not_seen_twice, "unprotected": [u["service"] for u in self.unprotected],
                **({"open_by_design": [u["service"] for u in self.by_design]} if self.by_design else {}),
                **({"observed": [o["summary"] for o in self.observed]} if self.observed else {})}


class _Scan:
    def __init__(self, ctx: Any, limits: Limits, case_for: Callable[[HttpExchange], str],
                 domains: tuple[str, ...] = ()):
        self.ctx, self.limits, self.case_for, self.used = ctx, limits, case_for, 0
        self.domains, self.questions = domains, 0
        self.named, self.address = service_named, address

    async def _next_question(self) -> None:
        """Wait before one connection of the infrastructure questions and count it."""
        if self.questions >= self.limits.infrastructure.max_requests:
            raise SocketRefused("the limit of the infrastructure questions is reached")
        self.questions += 1
        self.used += 1
        await asyncio.sleep(self.limits.pause_seconds)

    async def converse(self, host: str, port: int, talk: Callable[[questions.Line], Any], *, udp: bool = False) -> Any:
        await self._next_question()
        return await infrastructure_scan.wait_and_talk(self, host, port, talk, udp)

    async def page(self, url: str, case: str) -> Any:
        """The answer to one GET, or None when there was none."""
        await self._next_question()
        out = await self.ctx.target_transport().send("GET", url, capability=LEG, case_ref=case)
        return out if out.outcome == "ok" else None

    async def talk(self, host: str, port: int, send: bytes = b"") -> bytes | None:
        """What the port says after `send`; None when it does not accept."""
        if self.used - self.questions >= self.limits.max_requests:
            raise SocketRefused("the check's own limit of connections is reached")
        if self.used:
            await asyncio.sleep(self.limits.pause_seconds)
        self.used += 1

        def go() -> bytes | None:
            try:
                sock = open_socket(self.ctx, address(host, port), capability=LEG, timeout=self.limits.wait_seconds)
            except SocketRefused:
                raise
            except OSError:
                return None
            with sock:
                try:
                    if send:
                        sock.sendall(send)
                    return bytes(sock.recv(_REPLY_BYTES if send else _GREETING_BYTES))
                except OSError:      # it accepted and said nothing in time
                    return b""
        return await asyncio.to_thread(go)

    async def host(self, host: str) -> HostReport:
        report = HostReport(host)
        try:
            await self._ports(host, report)
        except SocketRefused as exc:
            report.status = f"stopped: {exc}"
        report.connections = self.used
        return report

    async def _ports(self, host: str, report: HostReport) -> None:
        dice = secrets.SystemRandom()
        unexpected = dice.choice([p for p in range(49152, 65536) if p not in self.limits.asked_ports])
        order = [*self.limits.asked_ports, unexpected]
        dice.shuffle(order)
        first = {port: said for port in order if (said := await self.talk(host, port)) is not None}
        again = [port for port in first]
        dice.shuffle(again)
        twice = [port for port in again if await self.talk(host, port) is not None]
        if unexpected in first:
            report.status = "it accepts a port nothing is expected on; nothing is concluded"
            return
        report.not_seen_twice = sorted(set(first) - set(twice))
        for port in sorted(twice):
            report.open_ports[port] = service_named(first[port])
        for port in sorted(twice):
            found = await self._ask(host, port) if port in QUESTIONS and not first[port] else \
                await self._page(host, port) if port in PAGES and not first[port] else None
            if found is not None:
                report.open_ports[port] = found["service"]
                if found["proved"]:
                    report.unprotected.append({**found, "port": port})
            elif self.limits.ai_services and not first[port]:
                for service in (s for s in AI_SERVICES if port in s.ports):
                    if (known := await self._ai_service(host, port, service)) is not None:
                        report.open_ports[port] = service.name
                        if known["proved"]:
                            (report.by_design if service.by_design else report.unprotected).append({**known, "port": port})
                        break
        if self.limits.infrastructure.enabled:
            await infrastructure_scan.Infrastructure(self, host, report, {p: first[p] for p in twice}, list(self.domains)).run()

    def _keep(self, case: str, at: str, asked: str, shown: str) -> str:
        return record_tool_exchange(self.ctx, case, tool=LEG, url=at, request={"sent": asked},
                                    response={"received": shown}, complete=True)

    async def _ask(self, host: str, port: int) -> dict | None:
        q, at = QUESTIONS[port], address(host, port)
        case = self.case_for(HttpExchange(url=at, method="GET"))
        reads, ids = [], []
        for _ in range(2):
            reply = await self.talk(host, port, q.read) or b""
            reads.append(q.allowed(reply))
            ids.append(self._keep(case, at, q.asked, q.shown(reply)))
        wrong = await self.talk(host, port, q.wrong) or b""
        control = self._keep(case, at, "a command that does not exist", q.shown(wrong))
        if not any(reads):
            return None
        return {"service": q.service, "proved": all(reads) and q.refused(wrong), "asked": q.asked,
                "answer": q.shown(reply), "baseline": ids[0], "attack": ids[1], "controls": [control]}

    async def _page(self, host: str, port: int) -> dict | None:
        name, path, fits = PAGES[port]
        base = address(host, port).rstrip("/")
        case = self.case_for(HttpExchange(url=base + "/", method="GET"))
        outs = []
        for asked in (path, path, f"/harness-{secrets.token_hex(6)}"):
            await asyncio.sleep(self.limits.pause_seconds)
            self.used += 1
            outs.append(await self.ctx.target_transport().send("GET", base + asked, capability=LEG, case_ref=case))
        good = [out.status == 200 and fits(_object(out.body)) for out in outs]
        if not any(good[:2]):
            return None
        # A control nobody answered is no refusal.
        refused = outs[2].outcome == "ok" and not good[2]
        return {"service": name, "proved": good[0] and good[1] and refused, "asked": f"GET {path}", "answer": "HTTP 200",
                "baseline": outs[0], "attack": outs[1], "controls": [outs[2]]}


    async def _ai_service(self, host: str, port: int, service: AiService) -> dict | None:
        """Its one question twice, then an address beside it that nothing answers. None when this is not the service."""
        base = address(host, port).rstrip("/")
        case, outs = self.case_for(HttpExchange(url=base + "/", method="GET")), []
        beside = f"{service.path.partition('?')[0].rpartition('/')[0]}/harness-{secrets.token_hex(6)}"

        def is_it(status: int | None, body: str) -> bool:
            return status == service.status and service.fits(_object(body))
        for path in (service.path, service.path, beside):
            if self.used - self.questions >= self.limits.max_requests:
                raise SocketRefused("the check's own limit of connections is reached")
            await asyncio.sleep(self.limits.pause_seconds)
            self.used += 1
            outs.append(await self.ctx.target_transport().execute(
                TypedRequest("GET", base + path, answer_note=lambda status, body: "the form of its answer" if is_it(status, body) else
                             "not the form of its answer"), capability=LEG, session_ref=None, case_ref=case, max_redirects=0))
            if len(outs) == 1 and not is_it(outs[0].status, outs[0].body):
                return None
        return {"service": service.name, "proved": is_it(outs[1].status, outs[1].body) and outs[2].outcome == "ok"
                and not is_it(outs[2].status, outs[2].body), "asked": f"GET {service.path}", "answer": service.shows or f"HTTP {service.status}",
                "baseline": outs[0], "attack": outs[1], "controls": [outs[2]]}


def _object(body: str | None) -> dict:
    try:
        value = json.loads(body or "")
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def address(host: str, port: int) -> str:
    return f"http://[{host}]:{port}/" if ":" in host else f"http://{host}:{port}/"


async def scan(ctx: Any, hosts: list[str], limits: Limits, case_for: Callable[[HttpExchange], str],
               domains: tuple[str, ...] = ()) -> list[HostReport]:
    """`domains`: the names whose zone a name server may be asked for."""
    work = _Scan(ctx, limits, case_for, domains)
    reports = []
    for host in hosts[:limits.max_hosts]:
        reports.append(await work.host(host))
        if ctx.cancel.cancelled:
            break
    return reports


def finding_records(reports: list[HostReport]):
    """(finding, ValidationResult or None, exchange) for everything to report."""
    for report in reports:
        base = {"vulnerability_class": FINDING_CLASS, "confirmed": False, "basis": "derived", "validator": LEG,
                "method": "GET"}
        for hit in report.unprotected:
            at = address(report.host, hit["port"])
            if "title" in hit:
                yield _infrastructure_finding(report.host, hit, base)
                continue
            summary = f"{hit['service']} on port {hit['port']} of {report.host} answers without a login (CWE-306)"
            evidence = (f"{hit['asked']} was carried out twice without a login ({hit['answer']}), and something that does "
                        "not exist was refused. Nothing it stores was read or kept.")
            result = ValidationResult(LEG, "confirmed", FINDING_CLASS, confidence=0.95, severity="high", summary=summary,
                                      evidence=evidence, mechanism_classes=(FINDING_CLASS,)).with_artifacts(
                                          baseline=hit["baseline"], attack=hit["attack"], controls=hit["controls"])
            yield ({**base, "url": at, "severity": "high", "confidence": 0.95, "summary": summary, "evidence": evidence,
                    "suggested_test": "Set a login on the service and let only the hosts that need it reach the port."},
                   result, HttpExchange(url=at, method="GET"))
        for hit in report.by_design:
            at = address(report.host, hit["port"])
            yield ({**base, "url": at, "severity": "info", "confidence": 0.3,
                    "summary": f"Observation: {hit['service']} on port {hit['port']} of {report.host} needs no login",
                    "evidence": f"{hit['asked']} was answered twice without a login. It may be open on purpose, or a login may not cover this read.",
                    "suggested_test": "Ask the owner whether it is meant for everybody."}, None, HttpExchange(url=at, method="GET"))
        for note in report.observed:
            at = address(report.host, note["port"])
            lead = note["summary"].startswith("Lead: ")
            yield ({**base, "url": at, "severity": "info", "confidence": 0.3, "vulnerability_class": note["class"] or FINDING_CLASS,
                    "summary": f"{note['summary']} (port {note['port']} of {report.host})" if lead else
                    f"Observation: {note['summary']} (port {note['port']} of {report.host})", "evidence": note["evidence"],
                    "suggested_test": note["fix"]}, None, HttpExchange(url=at, method="GET"))
        if report.open_ports:
            listed = ", ".join(f"{port} ({name or 'not named'})" for port, name in sorted(report.open_ports.items()))
            at = address(report.host, min(report.open_ports))
            yield ({**base, "url": at, "severity": "info", "confidence": 0.3,
                    "summary": f"Observation: open ports of {report.host}: {listed}",
                    "evidence": "Each accepted a connection twice, and a port nothing is expected on did not.",
                    "suggested_test": "Close what the outside does not need."}, None, HttpExchange(url=at, method="GET"))


def _infrastructure_finding(host: str, hit: dict, base: dict) -> tuple[dict, ValidationResult, HttpExchange]:
    at = address(host, hit["port"])
    if hit.get("scheme") == "https":
        at = "https" + at.removeprefix("http")
    at = at.rstrip("/") + hit.get("path", "/")
    summary = f"{hit['service']} on port {hit['port']} of {host} {hit['title']}"
    evidence = (f"Asked twice: {hit['asked']}. Both times: {hit['answer']}. Refused in between: {hit['wrong_asked']}. "
                f"{hit['remark'] + ' ' if hit.get('remark') else ''}Nothing of the client's was listed or kept.")
    result = ValidationResult(LEG, "confirmed", FINDING_CLASS, confidence=0.95, severity=hit["severity"], summary=summary, evidence=evidence,
                              mechanism_classes=(FINDING_CLASS,)).with_artifacts(
                                  baseline=hit["baseline"], attack=hit["attack"], controls=hit["controls"])
    return ({**base, "url": at, "severity": hit["severity"], "confidence": 0.95, "summary": summary, "evidence": evidence,
             "suggested_test": hit["fix"]}, result, HttpExchange(url=at, method="GET"))


class ServiceExposureValidator(Validator):
    """Registry entry. The check runs once per engagement (engagement_extras), never on a captured exchange."""
    name = LEG
    finding_classes = {FINDING_CLASS}
    active = True
    effects = frozenset({fx.READS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, limits: Limits | None = None, run_context=None):
        self.allowed_hosts, self.limits, self.run_context = list(allowed_hosts or []), limits or Limits(), run_context

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return False

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        why = f"{LEG}: runs once per engagement, not on a captured request; nothing was sent"
        return ValidationResult(LEG, "skipped", finding.vulnerability_class, summary=why, limitation=why)
