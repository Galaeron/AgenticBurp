"""The run of infrastructure_questions on one host, inside service_exposure's scan."""
from __future__ import annotations

import asyncio
import ipaddress
import secrets
import socket
from typing import Any

from harness.models import HttpExchange
from harness.tool_artifacts import record_tool_exchange
from harness.validators import infrastructure_questions as q

LEG = "service_exposure"
_PLAIN = (80, 8080)
_SECURE = (443, 4443, 8006, 8443, 9443, 10443)
_AREAS = 3
_ANSWER_SECONDS = 10.0


def udp_socket(address: tuple[str, int], timeout: float) -> socket.socket:
    """A datagram socket that only hears the asked address."""
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    sock.connect(address)
    return sock


def is_inside(ctx: Any, host: str) -> bool:
    """Whether the host's address is one the outside does not reach."""
    try:
        return not ipaddress.ip_address(ctx.address_pins.address_now(host) if ctx.address_pins is not None else host).is_global
    except ValueError:
        return True


class Infrastructure:
    def __init__(self, scan: Any, host: str, report: Any, greetings: dict[int, bytes], domains: list[str]):
        self.scan, self.host, self.report, self.greetings, self.domains = scan, host, report, greetings, domains
        self.inside = is_inside(scan.ctx, host)

    async def run(self) -> None:
        for one in q.QUESTIONS:
            if one.udp or self._is(one.port, one.greeting):
                await self.ask(one)
        if self._is(q.ZONE.port, ""):
            for domain in self.domains:
                await self.ask(q.ZONE, q.zone_question(domain), q.zone_question(f"harness-{secrets.token_hex(5)}.invalid"), domain)
        if self._is(q.EXPORTS.port, ""):
            port = await self.scan.converse(self.host, q.EXPORTS.port, q.mount_port) or 0
            if 0 < port < 65536:
                await self.ask(q.EXPORTS, at=port)
        if self.greetings.get(q.RSYNC.port, b"").startswith(b"@RSYNCD: "):
            for name in (await self.scan.converse(self.host, q.RSYNC.port, q.area_names) or [])[:_AREAS]:
                if await self.ask(q.RSYNC, q.area_opens(name)):
                    break
        for port in sorted(self.greetings):
            if port in (*_PLAIN, *_SECURE) and not self.greetings[port]:
                await self.surfaces(port)
        self.versions()

    def _is(self, port: int, greeting: str) -> bool:
        """The port is open, and what it says by itself names the service (or it says nothing)."""
        return port in self.greetings and (self.scan.named(self.greetings[port]) == greeting if greeting else not self.greetings[port])

    async def ask(self, one: q.Question, read: Any = None, wrong: Any = None, subject: str = "", at: int = 0) -> bool:
        """The question, the wrong one, the question again. True when all three prove it."""
        port = at or one.port
        url = f"http://{f'[{self.host}]' if ':' in self.host else self.host}:{port}/"
        case = self.scan.case_for(HttpExchange(url=url, method="GET"))
        said: list[q.Said] = []
        for ask in (read or one.read, wrong or one.wrong, read or one.read):
            said.append(await self.scan.converse(self.host, port, ask, udp=one.udp) or q.Said())
            if not said[0].yes:
                return False
        ids = [record_tool_exchange(self.scan.ctx, case, tool=LEG, url=url, request={"sent": sent}, response={"received": item.shown},
                                    complete=True)
               for sent, item in zip((one.asked, one.wrong_asked, one.asked), said)]
        if one.udp:
            self.report.open_ports.setdefault(port, one.service)
        if not (said[2].yes and said[1].no):
            self.note(port, f"{one.service} answered, but nothing is concluded", f"Asked: {one.wrong_asked}. It did not plainly refuse that.",
                      "Look at the service by hand.")
            return False
        title = one.title + (f" ({subject})" if subject else "")
        if one.inside and self.inside:
            self.note(port, f"{one.service} {title}", f"{one.asked[0].upper()}{one.asked[1:]}: {said[2].shown}. No finding: {one.inside}.", one.fix)
            return True
        self.report.unprotected.append({
            "service": one.service, "port": port, "proved": True, "asked": one.asked, "answer": said[2].shown, "baseline": ids[0],
            "attack": ids[2], "controls": [ids[1]], "title": title, "severity": one.severity, "fix": one.fix, "wrong_asked": one.wrong_asked,
            "remark": one.remark})
        return True

    def note(self, port: int, summary: str, evidence: str, fix: str, cls: str = "") -> None:
        self.report.observed.append({"port": port, "summary": summary, "evidence": evidence, "fix": fix, "class": cls})

    async def surfaces(self, port: int) -> None:
        scheme = "https" if port in _SECURE else "http"
        base = f"{scheme}://{f'[{self.host}]' if ':' in self.host else self.host}:{port}"
        case = self.scan.case_for(HttpExchange(url=base + "/", method="GET"))
        pages: dict[str, Any] = {}
        for surface in q.SURFACES:
            if surface.path not in pages:
                pages[surface.path] = await self.scan.page(base + surface.path, case)
                if pages[surface.path] is None and len(pages) == 1:
                    return              # it speaks no HTTP, or its certificate is refused
            first = pages[surface.path]
            if first is None or not q.shows(surface, first.status, first.body):
                continue
            wrong = await self.scan.page(f"{base}/harness-{secrets.token_hex(6)}", case)
            again = await self.scan.page(base + surface.path, case)
            if wrong is None or again is None or q.shows(surface, wrong.status, wrong.body) or not q.shows(surface, again.status, again.body):
                continue
            self.report.open_ports[port] = surface.product
            fix = "Let only the addresses of those who administer reach it."
            if hit := surface.version and surface.version.search(first.body or ""):
                self.version(port, surface.product, hit.group(1))
            if surface.for_users or self.inside:
                self.note(port, f"the login page of {surface.product} is shown at {surface.path}",
                          "No finding: " + ("it is made for users who come from outside." if surface.for_users else
                                            "the address is not reached from outside."), fix)
                return
            self.report.unprotected.append({
                "service": surface.product, "port": port, "proved": True, "asked": f"GET {surface.path}", "answer": "its login page",
                "baseline": first, "attack": again, "controls": [wrong], "title": "shows its administrators' login to the outside",
                "severity": "medium", "fix": fix, "wrong_asked": "a page that does not exist", "scheme": scheme, "path": surface.path})
            return

    def version(self, port: int, product: str, version: str) -> None:
        for name in self.scan.limits.infrastructure.advisories.of(product, version):
            self.note(port, f"Lead: {product} {version} has {name} by its own version", "The advisory file names a later version as fixed. A "
                      "version is what the service says of itself: a repair may be in it without a new number.",
                      "Check the installed package, then update it.", "supply_chain")

    def versions(self) -> None:
        for port, greeting in self.greetings.items():
            product, version = q.version_in(greeting)
            if product:
                self.version(port, product, version)


async def wait_and_talk(scan: Any, host: str, port: int, talk: Any, udp: bool) -> Any:
    """`talk(line)` on one admitted connection; None when the port does not accept."""
    from harness.admitted_socket import SocketRefused, open_socket

    def go() -> Any:
        try:
            sock = open_socket(scan.ctx, scan.address(host, port), capability=LEG, timeout=scan.limits.wait_seconds,
                               connect=udp_socket if udp else None)
        except SocketRefused:
            raise
        except OSError:
            return None
        with sock:
            try:
                if not udp:             # a refused login is often answered late on purpose
                    sock.settimeout(max(scan.limits.wait_seconds, _ANSWER_SECONDS))
                return talk(q.Line(sock, host, port))
            except OSError:
                return None
    return await asyncio.to_thread(go)
