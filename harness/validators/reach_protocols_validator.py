"""Which other protocols does a server-side fetch speak (validators.ssrf.other_protocols; CWE-918)?

  file:                    /etc/hostname or win.ini, and no other file (the sender refuses it)
  gopher:, dict:, ftp:     a random word sent to a port of our own on this machine. Nothing is sent to another service, and
                           nothing that one would run.

A file is proven by its content: it comes back every time, and a file that does not exist, a page of ours and a closed port do
not give it. The name of a machine has no form of its own, so it counts only when it stands exactly where the text of our own
page stands in the same answer. The other three are proven by the call itself (call_proof.py), with an unknown protocol as control.
"""
from __future__ import annotations

import contextlib
import re
import secrets
import socket
import threading
import time
from collections.abc import Iterator
from typing import Any

from harness import reach_addresses as addresses
from .call_proof import PROVEN
from .reach_leg import ReachLeg, Shown, without
from .value_probe import CONFIRMED, NEGATIVE, Case, Probe

_WIN = re.compile(r"; for 16-bit app support")
_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\Z")
_WAIT = 5.0         # seconds one connection may take


class Greeter:
    """Ports of our own, one for each address, that greet and note whether the protocol's first words came."""

    def __init__(self, run: Any, scheme: str) -> None:
        self.run, self.scheme = run, scheme
        self._ports: dict[str, socket.socket] = {}
        self._hits = set[str]()
        self._stop = threading.Event()

    def token(self) -> str:
        token = "oob" + secrets.token_hex(12)
        server = socket.create_server(("127.0.0.1", 0))
        server.settimeout(0.2)
        self._ports[token] = server
        addresses.open_address(self.run, "127.0.0.1", server.getsockname()[1])
        threading.Thread(target=self._serve, args=(token, server), daemon=True).start()
        return token

    def url(self, token: str) -> str:
        path = {"gopher": f"_{token}", "dict": token, "ftp": ""}[self.scheme]
        return f"{self.scheme}://127.0.0.1:{self._ports[token].getsockname()[1]}/{path}"

    def _serve(self, token: str, server: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                peer, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with peer, contextlib.suppress(OSError):
                self._greet(token, peer)

    def _greet(self, token: str, peer: socket.socket) -> None:
        peer.settimeout(0.5)
        peer.sendall(b"220 ready\r\n")
        said, end = b"", time.monotonic() + _WAIT
        while time.monotonic() < end and len(said) < 2048 and not self._stop.is_set():
            with contextlib.suppress(TimeoutError):
                part = peer.recv(512)
                said += part
                if not part:
                    return
            if said.startswith((b"GET ", b"POST ", b"HEAD ")):
                return      # something that speaks HTTP to any port
            if said.startswith(b"USER ") if self.scheme == "ftp" else token.encode() in said:
                self._hits.add(token)
                return

    async def wait_for_any(self, tokens: list[str], timeout: float) -> str | None:
        import asyncio
        end = time.monotonic() + timeout
        while True:
            if hit := next((t for t in tokens if t in self._hits), None):
                return hit
            if time.monotonic() >= end:
                return None
            await asyncio.sleep(0.02)

    def close(self) -> None:
        self._stop.set()
        for server in self._ports.values():
            server.close()


@contextlib.contextmanager
def greeter(run: Any, scheme: str) -> Iterator[Greeter]:
    made = Greeter(run, scheme)
    try:
        yield made
    finally:
        made.close()


def standing_in(page: Shown, body: str | None) -> str:
    """The text that stands in `body` where our page's words stand in its own answer, "" when the rest differs."""
    before, found, after = (page.first.body or "").partition(page.words)
    body = body or ""
    if not found or not (body.startswith(before) and body.endswith(after)) or len(body) < len(before) + len(after):
        return ""
    return body[len(before):len(body) - len(after)].replace("\\n", "").strip()


class ReachProtocolsValidator(ReachLeg):
    name = addresses.PROTOCOLS
    finding_class = mechanism_class = "fetch_protocol_reach"
    finding_classes = {"fetch_protocol_reach", "fetch protocol reach"}
    TITLE = "A server-side fetch takes other protocols"

    async def reach(self, probe: Probe, listener: Any) -> Case:
        with self._page(listener) as page:
            blind = await self.shows(probe, page)
            if blind is None and (case := await self._file(probe, page)):
                return case
            if blind is not None:
                probe.untested.append("file: " + blind.detail)
        return await self._greetings(probe, listener) or Case(NEGATIVE, "no other protocol was taken")

    async def _file(self, probe: Probe, page: Shown) -> Case | None:
        for address, what in addresses.FILES.items():
            if not self.room(probe, address):
                continue
            out = await probe.ask(address)
            windows = address.endswith(".ini")
            value = "" if windows else standing_in(page, out.body)
            if not (_WIN.search(without(address, out.body)) if windows else _NAME.match(value)):
                continue

            def fits(answer: Any, value: str = value, address: str = address) -> bool:
                return standing_in(page, answer.body) == value if value else _WIN.search(without(address, answer.body)) is not None
            self._field = re.escape(value) if value else _WIN.pattern
            if not await self.stands(probe, address, fits, page, addresses.no_file(), addresses.CLOSED):
                return Case(NEGATIVE, f"a text came for {address}, but not only for it")
            return Case(CONFIRMED, f"the server reads files of its own: {address} gave {what}" + (f", {value}" if value else ""),
                        f"{address} gave the same text every time; a file that does not exist and a closed port did not, and a page of our "
                        f"own listener came back as it is. {probe.repeats} requests a side in a random order all agreed. No other file "
                        "was asked for.", out, (page.first,))
        return None

    async def _greetings(self, probe: Probe, listener: Any) -> Case | None:
        if not addresses.is_loopback(getattr(listener, "advertise_host", "")):
            probe.untested.append("gopher, dict and ftp: they need ports of our own, which only a listener on this machine has")
            return None
        for scheme in ("gopher", "dict", "ftp"):
            if not self.room(probe, scheme):
                continue
            with greeter(self.run_context, scheme) as ports:
                hit, out = await probe.called(ports, lambda url: url)
                if not hit:
                    continue
                proof = await probe.calls(ports, lambda url: url, lambda url: "x" + url)
            if proof.verdict != PROVEN:
                return Case(NEGATIVE, f"a port of ours was called over {scheme}, but not only for that protocol, or not every time")
            return Case(CONFIRMED, f"the server speaks {scheme}: to an address of the caller's choice",
                        f"A port of our own heard {scheme}'s first words every time, and nothing when the same address had an unknown "
                        f"protocol. {probe.repeats} requests a side in a random order all agreed. No other service was called.",
                        out, tuple(proof.controls[:1]))
        return None


__all__ = ["ReachProtocolsValidator"]
