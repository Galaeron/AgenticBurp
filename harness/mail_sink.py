"""Mails the target sent to an address of the engagement (`mail_sink`, off by default).

Checks that need a mailbox (validators/reset_flow_validator.py and others) ask one question: which
mails reached address A since moment M? Three sources answer it, `mail_sink.source` picks one:

  smtp    a small receiver of the harness itself. It takes mail only for the addresses in
          `mail_sink.addresses`, refuses every other recipient, never relays and never sends;
  folder  a directory with .eml files the operator's own mail setup writes;
  http    the interface of a local mail catcher (Mailpit) at an address the operator names,
          which must be loopback or in the run's allowed hosts.

A mail is untrusted data. It is parsed, never shown or run, never given to a model, and nothing in
it is fetched here. It stays in memory; what a check may report of it is `Mail.facts`: the address,
the time, the host of a link and a digest of the token. Nothing is opened before the first question.
"""
from __future__ import annotations

import asyncio
import atexit
import hashlib
import ipaddress
import json
import logging
import re
import socket
import socketserver
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.message import EmailMessage
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger("harness.mail_sink")

SOURCES = ("smtp", "folder", "http")
_URL = re.compile(r"https?://[^\s<>\"'`\\]+", re.I)
_LINE = 64 * 1024           # the longest line the receiver reads; SMTP's own limit is 1,000 octets
_MAX_RECIPIENTS = 20
_CLOCK_SLACK = 2.0          # a file's or another program's clock beside ours


class MailSinkError(RuntimeError):
    """The mailbox cannot be read as configured; the text says why."""


def _number(section: Any, name: str) -> float:
    value = _get(section, name)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"mail_sink.{name} must be a number, 0 or more")
    return value


def _get(section: Any, name: str) -> Any:
    return section.get(name) if isinstance(section, dict) else getattr(section, name, None)


@dataclass(frozen=True)
class Settings:
    enabled: bool = False
    source: str = "smtp"
    addresses: tuple[tuple[str, str], ...] = ()      # (identity or label, address)
    listen_host: str = "127.0.0.1"
    listen_port: int = 2525
    folder: str = ""
    http_url: str = ""
    max_message_bytes: int = 1_000_000
    max_messages: int = 200
    max_connections: int = 10
    connection_seconds: float = 30.0
    max_mails: int = 12
    mail_interval_seconds: float = 3.0
    wait_seconds: float = 20.0
    allowed_hosts: tuple[str, ...] = ()

    @classmethod
    def load(cls, config: Any) -> "Settings":
        from harness import config_model
        section = config_model.section_of(config, "mail_sink")
        addresses = _get(section, "addresses") or {}
        if not isinstance(addresses, dict):
            raise ValueError("mail_sink.addresses must map a run identity (or a label) to its mail address")
        named = []
        for name, address in addresses.items():
            text = str(address or "").strip().lower()
            if not re.fullmatch(r"[^\s@<>,;:\"\\]+@[^\s@<>,;:\"\\]+", text):
                raise ValueError(f"mail_sink.addresses: {name!r} has no plain mail address")
            named.append((str(name), text))
        source = str(_get(section, "source") or "smtp").strip().lower()
        if source not in SOURCES:
            raise ValueError(f"mail_sink.source must be one of {', '.join(SOURCES)}")
        return cls(
            enabled=_get(section, "enabled") is True, source=source, addresses=tuple(named),
            listen_host=str(_get(section, "listen_host") or "127.0.0.1"), listen_port=int(_number(section, "listen_port")),
            folder=str(_get(section, "folder") or ""), http_url=str(_get(section, "http_url") or "").rstrip("/"),
            max_message_bytes=int(_number(section, "max_message_bytes")), max_messages=int(_number(section, "max_messages")),
            max_connections=int(_number(section, "max_connections")),
            connection_seconds=float(_number(section, "connection_seconds")),
            max_mails=int(_number(section, "max_mails")), wait_seconds=float(_number(section, "wait_seconds")),
            mail_interval_seconds=float(_number(section, "mail_interval_seconds")),
            allowed_hosts=tuple(config_model.section_of(config, "server").allowed_hosts or ()))

    def address_of(self, *names: str) -> str:
        """The declared address of an identity, by any of its names."""
        wanted = {n.strip().lower() for n in names if n}
        return next((address for name, address in self.addresses if name.strip().lower() in wanted), "")

    def declared(self, address: str) -> bool:
        return address.strip().lower() in {a for _, a in self.addresses}


# -- one mail ------------------------------------------------------------------------------

@dataclass(frozen=True)
class Link:
    """An address in a mail: what a reader would click ("link"), or what the mail loads ("resource")."""
    url: str
    kind: str = "link"

    @property
    def host(self) -> str:
        try:
            return (urlsplit(self.url).hostname or "").lower()
        except ValueError:
            return ""


class _Addresses(HTMLParser):
    _CLICKED = {("a", "href"), ("area", "href"), ("form", "action")}
    _LOADED = {"src", "background", "href", "poster", "data", "srcset"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if value and ((tag, name) in self._CLICKED or name in self._LOADED):
                # A long address may be broken over lines: a browser drops the breaks.
                url = re.sub(r"[\t\r\n]", "", value).strip()
                if re.match(r"https?://", url, re.I):
                    self.links.append(Link(url, "link" if (tag, name) in self._CLICKED else "resource"))

    def handle_data(self, data: str) -> None:
        self.text.append(data)


def digest(token: str) -> str:
    """What a result may say of a token."""
    return "sha256:" + hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()[:16]


@dataclass(frozen=True)
class Mail:
    address: str                    # the declared address it was asked for
    received_at: float
    message: EmailMessage = field(repr=False, compare=False)
    key: str = ""                   # tells it from every other mail of the source

    def headers(self, name: str) -> list[str]:
        """The values of a header, decoded and unfolded; a broken one is left out."""
        return _header_values(self.message, name)

    def _parts(self) -> list[tuple[str, str]]:
        found = []
        for part in self.message.walk():
            try:
                kind = part.get_content_type()
                if part.is_multipart() or kind not in ("text/plain", "text/html"):
                    continue
                found.append((kind, str(part.get_content())))
            except Exception:       # boundary: untrusted input; an unknown charset or a broken part is read as bytes
                raw = part.get_payload(decode=True)
                found.append(("text/plain", raw.decode("utf-8", "replace") if isinstance(raw, bytes) else ""))
        return found

    @property
    def text(self) -> str:
        """What a reader sees: the plain part, and the text of the HTML part."""
        return "\n".join(content if kind == "text/plain" else " ".join(self._html(content).text)
                         for kind, content in self._parts())

    @staticmethod
    def _html(content: str) -> _Addresses:
        found = _Addresses()
        try:
            found.feed(content)
            found.close()
        except (AssertionError, ValueError):        # markup the parser gives up on: what it had so far
            pass
        return found

    @property
    def links(self) -> list[Link]:
        """Every address in the mail, the clickable ones first, without repeats."""
        found: list[Link] = []
        for kind, content in self._parts():
            text = content
            if kind == "text/html":
                page = self._html(content)
                found += page.links
                text = " ".join(page.text)
            found += [Link(u.rstrip(".,;:!?)]}")) for u in _URL.findall(text)]
        return list(dict.fromkeys(sorted(found, key=lambda link: link.kind != "link")))

    def facts(self, url: str = "", token: str = "") -> dict[str, str]:
        """All that a result may hold of this mail."""
        when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.received_at))
        return {"address": self.address, "received_at": when, **({"link_host": Link(url).host} if url else {}),
                **({"token": digest(token)} if token else {})}


def parse(raw: bytes, address: str, received_at: float, key: str = "") -> Mail | None:
    """The mail in `raw`, however broken; None for what is no message at all."""
    try:
        message = message_from_bytes(raw, policy=policy.default)
    except Exception:       # boundary: untrusted input; what the parser cannot take is no mail
        return None
    return Mail(address, received_at, message, key) if isinstance(message, EmailMessage) and len(message.keys()) else None


def _header_values(message: EmailMessage, name: str) -> list[str]:
    values = []
    for key, raw in message.raw_items():
        if key.lower() != name.lower():
            continue
        try:
            values.append(str(message.policy.header_fetch_parse(key, raw)))
        except Exception:       # boundary: untrusted input; a header the parser cannot take is left out
            continue
    return values


def recipients(message: EmailMessage) -> set[str]:
    """Whom a stored mail was for, by its headers (a folder or a catcher keeps no envelope)."""
    values = [v for name in ("Delivered-To", "X-Original-To", "Envelope-To", "To", "Cc", "Bcc")
              for v in _header_values(message, name)]
    return {address.strip().lower() for _, address in getaddresses(values) if address}


# -- the receiver ----------------------------------------------------------------------------

class _Session(socketserver.StreamRequestHandler):
    """One SMTP connection: HELO/EHLO, MAIL, RCPT, DATA, RSET, NOOP, QUIT and nothing else."""
    server: "_Server"

    def setup(self) -> None:
        self.end = time.monotonic() + self.server.sink.settings.connection_seconds
        super().setup()

    def _reply(self, line: str) -> None:
        self.wfile.write(line.encode("ascii") + b"\r\n")

    def _line(self) -> bytes | None:
        """The next line, None at the end of the connection, of its time, or of our patience."""
        left = self.end - time.monotonic()
        if left <= 0:
            return None
        self.connection.settimeout(left)
        line = self.rfile.readline(_LINE + 1)
        return line if line.endswith(b"\n") else None

    def handle(self) -> None:
        sink = self.server.sink
        if not self.server.slots.acquire(blocking=False):
            self._reply("421 too many connections")
            return
        try:
            self._reply("220 harness mail sink")
            to: list[str] = []
            sender = False
            while (line := self._line()) is not None:
                verb = line.strip()[:4].upper()
                if verb in (b"HELO", b"EHLO"):
                    to, sender = [], False
                    self._reply("250-harness" if verb == b"EHLO" else "250 harness")
                    if verb == b"EHLO":
                        self._reply(f"250-SIZE {sink.settings.max_message_bytes}")
                        self._reply("250 8BITMIME")
                elif verb == b"MAIL":
                    size = re.search(rb"\bSIZE=(\d+)", line, re.I)
                    if size and int(size.group(1)[:12]) > sink.settings.max_message_bytes:
                        self._reply("552 message too large")
                        continue
                    to, sender = [], True
                    self._reply("250 ok")
                elif verb == b"RCPT":
                    address = re.search(rb"<\s*([^<>\s]+)\s*>", line)
                    name = address.group(1).decode("utf-8", "replace").lower() if address else ""
                    if not sender:
                        self._reply("503 MAIL first")
                    elif not sink.settings.declared(name):
                        sink.refused += 1
                        self._reply("550 not an address of this engagement; nothing is relayed")
                    elif len(to) >= _MAX_RECIPIENTS:
                        self._reply("452 too many recipients")
                    else:
                        to.append(name)
                        self._reply("250 ok")
                elif verb == b"DATA":
                    if not to:
                        self._reply("503 RCPT first")
                        continue
                    self._reply("354 end with a line that holds one dot")
                    if not self._data(to):
                        return
                    to, sender = [], False
                elif verb == b"RSET":
                    to, sender = [], False
                    self._reply("250 ok")
                elif verb == b"NOOP":
                    self._reply("250 ok")
                elif verb == b"QUIT":
                    self._reply("221 bye")
                    return
                else:
                    self._reply("502 not offered")
        except (OSError, ValueError):       # the peer went away, or took longer than a connection may
            pass
        finally:
            self.server.slots.release()

    def _data(self, to: list[str]) -> bool:
        """Read one message to its end; False when the connection is over."""
        sink, parts, size = self.server.sink, [], 0
        while True:
            line = self._line()
            if line is None:
                return False
            if line in (b".\r\n", b".\n"):
                break
            if line.startswith(b"."):
                line = line[1:]
            size += len(line)
            if size > sink.settings.max_message_bytes:
                self._reply("552 message too large")
                return False
            parts.append(line)
        self._reply("250 ok" if sink.store(b"".join(parts), to) else "452 mailbox full")
        return True


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, sink: "SmtpSink"):
        self.sink = sink
        self.slots = threading.BoundedSemaphore(max(1, sink.settings.max_connections))
        host = sink.settings.listen_host
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        super().__init__((host, sink.settings.listen_port), _Session)

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.debug("mail sink: a connection ended with an error", exc_info=True)


class SmtpSink:
    """The harness's own receiver. Listens from `start` to `stop`."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self.refused = 0
        self._mails: list[Mail] = []
        self._lock = threading.Lock()
        self._server: _Server | None = None

    @property
    def port(self) -> int:
        return self._server.server_address[1] if self._server is not None else 0

    def start(self) -> None:
        with self._lock:
            if self._server is not None:
                return
            try:
                self._server = _Server(self)
            except OSError as e:
                raise MailSinkError(f"the mail sink could not listen on {self.settings.listen_host}:"
                                    f"{self.settings.listen_port} ({e.__class__.__name__})") from None
            threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1},
                             name="mail-sink", daemon=True).start()
        atexit.register(self.stop)

    def stop(self) -> None:
        with self._lock:
            server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()
        atexit.unregister(self.stop)

    def store(self, raw: bytes, to: list[str]) -> bool:
        now = time.time()
        with self._lock:
            if len(self._mails) + len(to) > self.settings.max_messages:
                return False
            for address in dict.fromkeys(to):
                mail = parse(raw, address, now, f"smtp:{len(self._mails)}")
                if mail is not None:
                    self._mails.append(mail)
        return True

    async def mails(self, address: str, since: float) -> list[Mail]:
        self.start()
        with self._lock:
            return [m for m in self._mails if m.address == address.lower() and m.received_at >= since]


class FolderSink:
    """The .eml files of one directory; nothing below it, no links to elsewhere."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def start(self) -> None:
        if not self.settings.folder or not Path(self.settings.folder).is_dir():
            raise MailSinkError("mail_sink.folder names no directory")

    def stop(self) -> None:
        """Nothing is held open."""

    def _read(self, address: str, since: float) -> list[Mail]:
        found = []
        for path in Path(self.settings.folder).glob("*.eml"):
            try:
                info = path.lstat()
                if path.is_symlink() or not path.is_file() or info.st_size > self.settings.max_message_bytes \
                        or info.st_mtime < since - _CLOCK_SLACK:
                    continue
                mail = parse(path.read_bytes(), address, info.st_mtime, f"file:{path.name}:{info.st_mtime_ns}")
            except OSError:         # taken away between the listing and the read
                continue
            if mail is not None and address in recipients(mail.message):
                found.append(mail)
        return sorted(found, key=lambda m: m.received_at)[-self.settings.max_messages:]

    async def mails(self, address: str, since: float) -> list[Mail]:
        self.start()
        return await asyncio.to_thread(self._read, address.lower(), since)


class HttpSink:
    """Mailpit's interface, read only: the list of messages and each one's source text."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._read: dict[str, Mail | None] = {}

    def start(self) -> None:
        from harness import scope_lock
        parts = urlsplit(self.settings.http_url)
        host = parts.hostname or ""
        if parts.scheme not in ("http", "https") or not host:
            raise MailSinkError("mail_sink.http_url names no http address")
        if not (_loopback(host) or (self.settings.allowed_hosts and scope_lock.host_in_scope(
                self.settings.http_url, list(self.settings.allowed_hosts), active_mode=True))):
            raise MailSinkError("mail_sink.http_url must be loopback or in server.allowed_hosts")

    def stop(self) -> None:
        """Nothing is held open."""

    async def _get(self, client: Any, path: str) -> bytes:
        import httpx
        try:
            async with client.stream("GET", self.settings.http_url + path) as answer:
                if answer.status_code != 200:
                    raise MailSinkError(f"the mail catcher answered HTTP {answer.status_code}")
                body = b""
                async for chunk in answer.aiter_bytes():
                    body += chunk
                    if len(body) > max(self.settings.max_message_bytes, 1_000_000):
                        raise MailSinkError("the mail catcher's answer is too large")
                return body
        except httpx.HTTPError as e:
            raise MailSinkError(f"the mail catcher did not answer ({e.__class__.__name__})") from None

    async def mails(self, address: str, since: float) -> list[Mail]:
        import httpx
        self.start()
        wanted, found = address.lower(), []
        async with httpx.AsyncClient(timeout=self.settings.connection_seconds, follow_redirects=False,
                                     trust_env=False) as client:
            listing = _json(await self._get(client, f"/api/v1/messages?limit={max(1, self.settings.max_messages)}"))
            entries = listing.get("messages") if isinstance(listing, dict) else None
            for entry in (entries if isinstance(entries, list) else [])[:self.settings.max_messages]:
                ident, created = (entry.get("ID"), _moment(entry.get("Created"))) if isinstance(entry, dict) else (None, None)
                if not isinstance(ident, str) or not re.fullmatch(r"[\w-]{1,100}", ident) or created is None \
                        or created < since - _CLOCK_SLACK:
                    continue
                if ident not in self._read:
                    self._read[ident] = parse(await self._get(client, f"/api/v1/message/{ident}/raw"), "", created,
                                              f"http:{ident}")
                mail = self._read[ident]
                if mail is not None and wanted in recipients(mail.message) | _entry_recipients(entry):
                    found.append(Mail(wanted, mail.received_at, mail.message, mail.key))
        return sorted(found, key=lambda m: m.received_at)


def _json(body: bytes) -> Any:
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise MailSinkError("the mail catcher's answer is no JSON") from None


def _moment(text: Any) -> float | None:
    from datetime import datetime, timezone
    try:
        # Mailpit writes nanoseconds; datetime reads six digits.
        when = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", str(text)))
    except ValueError:
        return None
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()


def _entry_recipients(entry: dict) -> set[str]:
    lists = [value for name in ("To", "Cc", "Bcc") if isinstance(value := entry.get(name), list)]
    return {str(who.get("Address") or "").lower() for some in lists for who in some if isinstance(who, dict)} - {""}


def _loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# -- the mailbox a check reads -----------------------------------------------------------------

_BUILD: dict[str, Callable[[Settings], Any]] = {"smtp": SmtpSink, "folder": FolderSink, "http": HttpSink}
_shared: dict[Settings, Any] = {}
_shared_lock = threading.Lock()


def shared(settings: Settings) -> Any:
    """The one source of these settings in this process: two checks never bind the same port twice."""
    with _shared_lock:
        if settings not in _shared:
            _shared[settings] = _BUILD[settings.source](settings)
        return _shared[settings]


def stop_all() -> None:
    with _shared_lock:
        sinks = list(_shared.values())
        _shared.clear()
    for sink in sinks:
        sink.stop()


class MailLedger:
    """The mails a run asked the target for, all checks together: at most `max_mails`, and never
    two within `mail_interval_seconds`. Also what ended the mail checks of the run, if anything."""

    def __init__(self) -> None:
        self.asked = 0
        self.last = 0.0
        self.ended: dict[str, str] = {}     # address (or "" for every one) -> why no mail is asked for any more
        self._turn = asyncio.Lock()

    def left(self, settings: Settings) -> int:
        return max(settings.max_mails - self.asked, 0)

    def why_ended(self, address: str) -> str:
        return self.ended.get("", "") or self.ended.get(address.lower(), "")

    async def take(self, settings: Settings) -> bool:
        """Wait for the next turn and count one mail; False when the run has had its share."""
        async with self._turn:
            if not self.left(settings):
                return False
            pause = self.last + settings.mail_interval_seconds - time.monotonic()
            if self.asked and pause > 0:
                await asyncio.sleep(pause)
            self.asked += 1
            self.last = time.monotonic()
            return True


def ledger_of(run: Any) -> MailLedger:
    if run.mail_ledger is None:
        run.mail_ledger = MailLedger()
    return run.mail_ledger


class MailBox:
    """The configured mailbox. Nothing is opened or read before `start` or `wait`."""

    def __init__(self, settings: Settings, source: Any = None):
        self.settings = settings
        self._source = source

    @classmethod
    def from_config(cls, config: Any) -> "MailBox":
        return cls(Settings.load(config))

    def unavailable(self) -> str:
        """Why no check can read a mail, from the settings alone; "" when one can."""
        if not self.settings.enabled:
            return "no mailbox is configured (mail_sink.enabled)"
        return "" if self.settings.addresses else "no address of the engagement is declared (mail_sink.addresses)"

    @property
    def source(self) -> Any:
        if self._source is None:
            self._source = shared(self.settings)
        return self._source

    def start(self) -> None:
        """Ready to receive; MailSinkError says why not."""
        if why := self.unavailable():
            raise MailSinkError(why)
        self.source.start()

    async def mails(self, address: str, since: float) -> list[Mail]:
        """The mails for a declared address since `since` (epoch seconds), oldest first."""
        if why := self.unavailable():
            raise MailSinkError(why)
        if not self.settings.declared(address):
            raise MailSinkError("the address is not one the engagement declares")
        return await self.source.mails(address, since)

    async def wait(self, address: str, since: float, wanted: Callable[[Mail], Any], timeout: float) -> Any:
        """What `wanted` makes of the first mail it accepts, or None after `timeout` seconds."""
        end = time.monotonic() + timeout
        pause = 0.05 if self.settings.source == "smtp" else 0.5
        while True:
            for mail in await self.mails(address, since):
                if (found := wanted(mail)) is not None:
                    return found
            left = end - time.monotonic()
            if left <= 0:
                return None
            await asyncio.sleep(min(pause, left))


__all__ = ["FolderSink", "HttpSink", "Link", "Mail", "MailBox", "MailLedger", "MailSinkError", "Settings", "SmtpSink", "digest",
           "ledger_of", "parse", "recipients", "shared", "stop_all"]
