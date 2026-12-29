"""A mailbox of the run's own, for checks whose proof is a mail that arrived (`mail_sink`, off by default).

Three readers answer one question, "the mails for address A since moment M":

  listen   a small SMTP receiver of the harness itself, on 127.0.0.1 unless the operator names another address
  folder   a folder of `.eml` files that something else fills
  catcher  the HTTP interface of a local mail catcher (Mailpit), at an address the operator names

Only the addresses the engagement declares (`mail_sink.addresses`) exist here: the receiver refuses every
other recipient, the readers pass other mail over. Nothing is relayed and nothing is ever sent as mail.

A mail is untrusted data. It is parsed, never rendered, and no link in it is followed here. It stays in memory
until the run ends; what a result may say about it is `Mail.facts`: the address, the time and how large it was.
Checks add the host of a link and `digest` of its token, which is keyed with a value this process forgets.

`Mailroom.slot` holds the run to `max_mails` requests that make a target send mail, one every
`seconds_between_mails`, whichever check asks.
"""
from __future__ import annotations

import asyncio
import contextlib
import email
import email.policy
import hashlib
import hmac
import json
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

_KEY = secrets.token_bytes(32)
_ADDRESS = re.compile(r"[^\s<>\"',;:@]+@[^\s<>\"',;:@]+")
_URL = re.compile(r"https?://[^\s<>\"'\\]+", re.I)
_LINE = 64 * 1024               # the longest line the receiver reads
_POLL = 0.1


def digest(value: str) -> str:
    """A name for a secret value: the same within this process, and no way back to the value."""
    return hmac.new(_KEY, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:12]


def plain_address(value: str) -> str:
    found = _ADDRESS.search(value or "")
    return found.group().lower() if found else ""


@dataclass
class Settings:
    enabled: bool = False
    listen: str = ""                # "host:port" or "port"; "" = no receiver
    folder: str = ""
    catcher: str = ""
    addresses: dict[str, str] = field(default_factory=dict)     # run identity -> address
    max_message_bytes: int = 1_000_000
    max_messages: int = 200
    max_connections: int = 8
    connection_seconds: float = 30.0
    max_mails: int = 12
    seconds_between_mails: float = 3.0
    wait_seconds: float = 15.0

    @classmethod
    def of(cls, section: Any) -> "Settings":
        out = cls(enabled=getattr(section, "enabled", False) is True)
        for name in ("listen", "folder", "catcher"):
            setattr(out, name, str(getattr(section, name, None) or "").strip())
        declared = getattr(section, "addresses", None) or {}
        declared = declared if isinstance(declared, dict) else dict(vars(declared))
        out.addresses = {str(k): plain_address(str(v)) for k, v in declared.items() if plain_address(str(v or ""))}
        for name, least, most in (("max_message_bytes", 1_000, 10_000_000), ("max_messages", 1, 2_000),
                                  ("max_connections", 1, 50), ("connection_seconds", 1.0, 300.0),
                                  ("max_mails", 0, 100), ("seconds_between_mails", 0.0, 600.0),
                                  ("wait_seconds", 0.1, 300.0)):
            value = getattr(section, name, None)
            if value is not None:
                setattr(out, name, type(getattr(out, name))(max(least, min(value, most))))
        return out


# -- a mail ----------------------------------------------------------------------------------------

@dataclass
class Mail:
    """One mail, in memory. Its content is in no repr."""
    to: tuple[str, ...]
    received: float                                                 # time.time() when this process saw it
    headers: list[tuple[str, str]] = field(repr=False)              # unfolded and decoded, in order
    text: str = field(repr=False)                                   # the text parts, and HTML without its tags
    links: list[str] = field(repr=False)                            # what a reader can click
    other_urls: list[str] = field(repr=False)                       # images, styles, forms
    size: int = 0
    number: int = 0
    # Lower-case names of the headers that begin a line after a line feed. The parser also ends a line at a lone
    # carriage return, which a mail server does not have to.
    own_lines: frozenset[str] = frozenset()

    def header(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]

    def facts(self) -> dict[str, Any]:
        when = datetime.fromtimestamp(self.received, timezone.utc).isoformat(timespec="seconds")
        return {"to": list(self.to), "received": when, "bytes": self.size}


def _own_lines(raw: bytes) -> frozenset[str]:
    names = set()
    for line in raw.split(b"\n"):
        if not line.strip():
            break
        if line[:1] not in b" \t" and b":" in line:
            names.add(line.split(b":", 1)[0].decode("ascii", "replace").strip().lower())
    return frozenset(names)


class _Html(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.others: list[str] = []
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if value and name in ("href", "src", "action", "background", "srcset"):
                (self.links if tag in ("a", "area") and name == "href" else self.others).append(value.strip())

    def handle_data(self, data: str) -> None:
        self.text.append(data)


def parse(raw: bytes, to: tuple[str, ...], received: float) -> Mail:
    """A mail that cannot be taken apart is kept as its plain text: it is never a reason to stop."""
    headers: list[tuple[str, str]] = []
    texts: list[str] = []
    links: list[str] = []
    others: list[str] = []
    try:
        message = email.message_from_bytes(raw, policy=email.policy.default)
        for name, _ in message.raw_items():
            headers.append((name, ""))
        for i, (name, _) in enumerate(headers):
            with contextlib.suppress(Exception):    # one header nobody can decode hides no other
                same = [j for j, (n, _v) in enumerate(headers) if n.lower() == name.lower()].index(i)
                headers[i] = (name, str((message.get_all(name) or [])[same]))
        parts = [p for p in message.walk() if p.get_content_maintype() == "text"]
    except Exception:   # boundary: an outside party wrote this mail
        parts, texts = [], [raw.decode("utf-8", "replace")]
    for part in parts[:50]:
        try:
            content = str(part.get_content())
        except Exception:   # boundary: a broken part, an unknown charset
            payload = part.get_payload(decode=True)
            content = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(payload or "")
        if part.get_content_subtype() == "html":
            page = _Html()
            with contextlib.suppress(Exception):
                page.feed(content)
            links, others, content = links + page.links, others + page.others, "".join(page.text)
        texts.append(content)
    text = "\n".join(texts)
    links += [u.rstrip(".,;:!?)]}") for u in _URL.findall(text)]
    return Mail(to, received, headers, text, list(dict.fromkeys(links)), others, len(raw),
                own_lines=_own_lines(raw))


# -- the readers --------------------------------------------------------------------------------------

class _Reader:
    """`take(raw, to)` files a mail; `refresh` looks for new ones; `open` says why it cannot work, or ""."""

    def __init__(self, settings: Settings, allowed_hosts: list[str]):
        self.settings, self.allowed_hosts = settings, allowed_hosts
        self.known = set(settings.addresses.values())
        self.mails: list[Mail] = []
        self.dropped = 0
        self._number = 0

    def take(self, raw: bytes, to: tuple[str, ...]) -> bool:
        if len(self.mails) >= self.settings.max_messages:
            self.dropped += 1
            return False
        self._number += 1
        mail = parse(raw, to, time.time())
        mail.number = self._number
        self.mails.append(mail)
        return True

    async def open(self) -> str:
        return ""

    async def refresh(self) -> None:
        return None

    async def close(self) -> None:
        self.mails.clear()


class SmtpReceiver(_Reader):
    """Just enough SMTP (RFC 5321) to be handed a mail. It has no way to pass one on."""

    def __init__(self, settings: Settings, allowed_hosts: list[str]):
        super().__init__(settings, allowed_hosts)
        self._server: asyncio.Server | None = None
        self._open = 0
        self._tasks: set[asyncio.Task[Any]] = set()
        self.port = 0
        self.refused = 0            # recipients nobody declared

    async def open(self) -> str:
        host, _, port = self.settings.listen.rpartition(":")
        try:
            self._server = await asyncio.start_server(self._client, host.strip("[]") or "127.0.0.1", int(port), limit=_LINE)
        except (OSError, ValueError, OverflowError) as exc:
            return f"the mail receiver cannot listen on {self.settings.listen!r} ({type(exc).__name__})"
        self.port = self._server.sockets[0].getsockname()[1]
        return ""

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)
            await self._server.wait_closed()
            self._server = None
        await super().close()

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._tasks.add(task)
        self._open += 1
        try:
            if self._open > self.settings.max_connections:
                await self._say(writer, "421 too many connections")
            else:
                async with asyncio.timeout(self.settings.connection_seconds):
                    await self._talk(reader, writer)
        except (TimeoutError, ConnectionError, ValueError, asyncio.IncompleteReadError):
            pass        # slow, gone, or a line longer than _LINE: the connection ends, nothing is kept
        finally:
            self._open -= 1
            self._tasks.discard(task)
            writer.close()

    @staticmethod
    async def _say(writer: asyncio.StreamWriter, text: str) -> None:
        writer.write(text.encode("ascii", "replace") + b"\r\n")
        await writer.drain()

    async def _talk(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        most, sender = self.settings.max_message_bytes, False
        to: list[str] = []
        await self._say(writer, "220 mail sink")
        while line := await reader.readline():
            words = line.decode("utf-8", "replace").strip()
            verb = words[:4].upper()
            if verb == "EHLO":
                await self._say(writer, f"250-mail sink\r\n250-8BITMIME\r\n250 SIZE {most}")
            elif verb in ("HELO", "NOOP"):
                await self._say(writer, "250 ok")
            elif verb == "RSET":
                to, sender = [], False
                await self._say(writer, "250 ok")
            elif verb == "MAIL":
                size = re.search(r"\bSIZE=(\d{1,12})\b", words, re.I)
                to, sender = [], not (size and int(size[1]) > most)
                await self._say(writer, "250 ok" if sender else "552 message too large")
            elif verb == "RCPT":
                address = plain_address(words)
                if sender and address in self.known and len(to) < 50:
                    to.append(address)
                    await self._say(writer, "250 ok")
                else:
                    self.refused += 1
                    await self._say(writer, "550 no such mailbox here" if sender else "503 MAIL first")
            elif verb == "DATA":
                if not to:
                    await self._say(writer, "503 no recipient")
                    continue
                await self._say(writer, "354 go ahead")
                raw = await self._data(reader, most)
                if raw is None:
                    await self._say(writer, "552 message too large")
                elif self.take(raw, tuple(dict.fromkeys(to))):
                    await self._say(writer, "250 kept")
                else:
                    await self._say(writer, "452 mailbox full")
                to, sender = [], False
            elif verb == "QUIT":
                await self._say(writer, "221 bye")
                return
            else:
                await self._say(writer, "502 not implemented")

    @staticmethod
    async def _data(reader: asyncio.StreamReader, most: int) -> bytes | None:
        """The message, its dots unstuffed; None when it is too large. What is too much is read and dropped,
        up to four times the limit; then the connection ends."""
        lines: list[bytes] = []
        size = 0
        while (line := await reader.readline()) != b".\r\n":
            if not line.endswith(b"\n"):
                raise ConnectionError("the sender went away")
            size += len(line)
            if size > 4 * most:
                raise ConnectionError("far too large")
            if size <= most:
                lines.append(line[1:] if line.startswith(b".") else line)
        return b"".join(lines) if size <= most else None


def _named_in(raw: bytes) -> set[str]:
    """The addresses a stored mail's own headers name as its recipients."""
    try:
        message = email.message_from_bytes(raw.partition(b"\r\n\r\n")[0].partition(b"\n\n")[0])
        text = " ".join(str(v) for name in ("To", "Cc", "Bcc", "Delivered-To", "X-Original-To", "Envelope-To", "X-Rcpt-To")
                        for v in message.get_all(name) or [])
    except Exception:   # boundary: an outside party wrote this mail
        return set()
    return {a.lower() for a in _ADDRESS.findall(text)}


class EmlFolder(_Reader):
    """The `.eml` files of one folder. Links out of the folder are not followed, nothing in it is changed."""

    def __init__(self, settings: Settings, allowed_hosts: list[str]):
        super().__init__(settings, allowed_hosts)
        self._read: set[str] = set()

    async def open(self) -> str:
        if not Path(self.settings.folder).is_dir():
            return "mail_sink.folder is no folder"
        await self.refresh()
        return ""

    async def refresh(self) -> None:
        await asyncio.to_thread(self._look)

    def _look(self) -> None:
        for path in sorted(Path(self.settings.folder).glob("*.eml"))[:20 * self.settings.max_messages]:
            if path.name in self._read or path.is_symlink():
                continue
            try:
                if not path.is_file() or path.stat().st_size > self.settings.max_message_bytes:
                    self._read.add(path.name)
                    continue
                raw = path.read_bytes()
            except OSError:
                continue        # still being written, or gone
            to = tuple(sorted(_named_in(raw) & self.known))
            if raw.strip() and (b"\n\n" in raw or b"\r\n\r\n" in raw):
                self._read.add(path.name)
                if to:
                    self.take(raw, to)


class Catcher(_Reader):
    """Mailpit's HTTP interface: its list of messages, then the source of those for a declared address."""

    def __init__(self, settings: Settings, allowed_hosts: list[str]):
        super().__init__(settings, allowed_hosts)
        self._read: set[str] = set()
        self._client: Any = None

    async def open(self) -> str:
        import httpx

        from harness import scope_lock
        parts = urlsplit(self.settings.catcher)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
            return "mail_sink.catcher is no plain http address"
        if parts.hostname not in ("127.0.0.1", "::1", "localhost") and not (
                self.allowed_hosts and scope_lock.host_in_scope(self.settings.catcher, self.allowed_hosts)):
            return "mail_sink.catcher is neither on this machine nor in the allowed hosts"
        self._client = httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=10.0)
        try:
            await self.refresh()
        except (httpx.HTTPError, ValueError) as exc:
            await self.close()
            return f"the mail catcher does not answer as Mailpit does ({type(exc).__name__})"
        return ""

    async def _get(self, path: str) -> bytes | None:
        """The answer, or None when it is too large or gone."""
        most, got = max(self.settings.max_message_bytes, 1_000_000), b""
        async with self._client.stream("GET", self.settings.catcher.rstrip("/") + path) as answer:
            if answer.status_code != 200:
                return None
            async for chunk in answer.aiter_bytes():
                got += chunk
                if len(got) > most:
                    return None
        return got

    async def refresh(self) -> None:
        listed = await self._get(f"/api/v1/messages?limit={self.settings.max_messages}")
        doc = json.loads(listed or b"")
        if not isinstance(doc, dict) or not isinstance(doc.get("messages"), list):
            raise ValueError("no list of messages")
        for entry in reversed(doc["messages"]):
            ref = str(entry.get("ID") or "") if isinstance(entry, dict) else ""
            if not ref or ref in self._read:
                continue
            named = [a.get("Address") for key in ("To", "Cc", "Bcc") for a in entry.get(key) or [] if isinstance(a, dict)]
            to = tuple(sorted({plain_address(str(a)) for a in named} & self.known))
            self._read.add(ref)
            if to and (raw := await self._get(f"/api/v1/message/{quote(ref, safe='')}/raw")) is not None:
                self.take(raw, to)

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        await super().close()


# -- what a check uses ----------------------------------------------------------------------------------

class MailsSpent(Exception):
    """The run may not make a target send another mail."""


class Mailroom:
    """The run's mailbox and its budget of mails. One a run: `mailroom(run)`."""

    def __init__(self, settings: Settings, allowed_hosts: list[str]):
        self.settings = settings
        kinds = [(settings.listen, SmtpReceiver), (settings.folder, EmlFolder), (settings.catcher, Catcher)]
        chosen = [kind for value, kind in kinds if value]
        self.reader = chosen[0](settings, allowed_hosts) if len(chosen) == 1 else None
        self.asked = 0
        self._state: str | None = None
        self._lock = asyncio.Lock()
        self._last = 0.0
        self._sleep: Callable[[float], Awaitable[None]] = asyncio.sleep

    async def ready(self) -> str:
        """Why there is no mailbox, or "". The first call opens it."""
        async with self._lock:
            if self._state is None:
                if not self.settings.enabled:
                    self._state = "the run has no mailbox (mail_sink.enabled)"
                elif not self.settings.addresses:
                    self._state = "no address is declared (mail_sink.addresses)"
                elif self.reader is None:
                    self._state = "mail_sink needs one of listen, folder and catcher"
                else:
                    self._state = await self.reader.open()
            return self._state

    def address_of(self, *names: object) -> str:
        """The declared address of a run identity, by any of its names."""
        wanted = {str(n).lower() for n in names if n}
        return next((a for k, a in self.settings.addresses.items() if k.lower() in wanted), "")

    @property
    def left(self) -> int:
        return max(0, self.settings.max_mails - self.asked)

    async def slot(self) -> float:
        """Call right before a request that makes the target send a mail: waits its turn, counts it, and
        returns the moment from which its mail can arrive."""
        async with self._lock:
            if self.left < 1:
                raise MailsSpent(f"the run's {self.settings.max_mails} mails are used up (mail_sink.max_mails)")
            self.asked += 1
            wait = self._last + self.settings.seconds_between_mails - time.monotonic()
            if self._last and wait > 0:
                await self._sleep(wait)
            self._last = time.monotonic()
        await self.mails_for("", 0)         # what is there already did not come from this request
        return time.time()

    async def mails_for(self, address: str, since: float) -> list[Mail]:
        """The mails for `address` ("" = any declared one) that arrived at `since` or later, oldest first."""
        if self.reader is None or self._state:
            return []
        try:
            await self.reader.refresh()
        except Exception:   # boundary: a catcher that is away for a moment; what was read stays
            pass
        return [m for m in self.reader.mails if (not address or address in m.to) and m.received >= since]

    async def wait_for(self, address: str, since: float, fits: Callable[[Mail], bool] = lambda _m: True) -> Mail | None:
        """The first mail for `address` ("" = any declared one) since that moment that `fits`; None after `wait_seconds`."""
        until = time.monotonic() + self.settings.wait_seconds
        while True:
            for mail in await self.mails_for(address, since):
                if fits(mail):
                    return mail
            if time.monotonic() >= until:
                return None
            await self._sleep(_POLL)

    async def close(self) -> None:
        if self.reader is not None and self._state is not None:
            await self.reader.close()
        self._state = "the run has ended"


def mailroom(run: Any) -> Mailroom:
    """The run's own mailroom, made on first use and closed with the run. Nothing listens before `ready`."""
    room = run.probed_inputs.get("mail_sink")
    if room is None:
        from harness.config_model import section_of
        room = Mailroom(Settings.of(section_of(run.config or {}, "mail_sink")),
                        list(getattr(run.scope, "allowed_hosts", None) or []))
        run.probed_inputs["mail_sink"] = room
        run.closers.append(room.close)
    return room


__all__ = ["Catcher", "EmlFolder", "Mail", "MailsSpent", "Mailroom", "Settings", "SmtpReceiver", "digest", "mailroom",
           "parse", "plain_address"]
