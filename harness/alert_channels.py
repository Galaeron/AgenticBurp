"""How an alert leaves this machine (harness.alerts): one POST to an incoming webhook of
Slack or Discord, or one mail over SMTP with TLS.

A channel of its own, apart from the target's: it uses no run, no transport of a run, no
proxy setting of the environment and no HTTP client that logs addresses. A webhook goes over
https to the exact hosts below and nowhere else, on port 443; an answer that redirects is a
failure and is not followed. A mail goes to the one server the operator names, and only
after TLS is up.

The address of a webhook is a secret, as a mail password is. Both are read from an
environment variable or a file the operator names. No error, log line or `repr` here holds
either: a failure says what happened in our own words.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import smtplib
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from urllib.parse import urlsplit

TIMEOUT = 10.0
SLACK, DISCORD, EMAIL = "slack", "discord", "email"
# channel -> (the hosts an address may name, how its path starts)
WEBHOOKS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    SLACK: (("hooks.slack.com",), ("/services/", "/workflows/", "/triggers/")),
    DISCORD: (("discord.com", "discordapp.com"), ("/api/webhooks/",)),
}
_MAX_SECRET = 4096
_ADDRESS = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}")


class SetupError(ValueError):
    """A channel that cannot be used as it is set up. The text holds no secret."""


class NotSent(RuntimeError):
    """An alert that was not taken. The text holds no secret and nothing the other side said."""

    def __init__(self, why: str, *, again: bool = False, after: float = 0.0) -> None:
        super().__init__(why)
        self.again, self.after = again, after      # whether, and how long before, to try again


def read_secret(what: str, env: str, file: str) -> str:
    """The secret in the environment variable or the file the operator names."""
    if bool(env) == bool(file):
        raise SetupError(f"{what}: name either an environment variable or a file")
    if env:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", env):
            raise SetupError(f"{what}: the setting takes the NAME of an environment variable, never the secret itself")
        value = os.environ.get(env, "")
        from harness.model_key_env import add_key_variable
        add_key_variable(env)       # no process the harness starts inherits it
        missing = "the named environment variable is not set"
    else:
        try:
            with Path(file).open(encoding="utf-8") as lines:
                value = lines.read(_MAX_SECRET + 1)
        except (OSError, ValueError) as exc:
            raise SetupError(f"{what}: the named file cannot be read ({type(exc).__name__})") from None
        missing = "the named file is empty"
    value = value.strip()
    if not value:
        raise SetupError(f"{what}: {missing}")
    if len(value) > _MAX_SECRET or not re.fullmatch(r"[!-~]+", value):
        raise SetupError(f"{what}: the secret is too long or holds a blank or an unusual character")
    return value


def _resolve(host: str, port: int) -> tuple[str, int]:
    """Where to connect for `host`. The tests point it at their own server; the name is still
    the one the certificate must have."""
    return host, port


def _tls() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class _Connection(http.client.HTTPSConnection):
    """https to `host` itself: no proxy, no redirect."""

    def connect(self) -> None:
        raw = socket.create_connection(_resolve(self.host, self.port), TIMEOUT)
        try:
            self.sock = _tls().wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


@dataclass(frozen=True)
class Webhook:
    name: str
    host: str
    path: str = field(repr=False)

    @classmethod
    def parse(cls, name: str, address: str) -> "Webhook":
        """The webhook at `address`, or SetupError saying what is wrong without showing it."""
        hosts, starts = WEBHOOKS[name]
        try:
            parts = urlsplit(address)
            port = parts.port
        except ValueError:
            raise SetupError(f"alerts.{name}: the webhook is no address") from None
        if parts.scheme != "https":
            raise SetupError(f"alerts.{name}: a webhook needs https")
        if parts.netloc.lower() not in {h + end for h in hosts for end in ("", ":443")} or port not in (None, 443):
            raise SetupError(f"alerts.{name}: the webhook's host is not {' or '.join(hosts)}")
        if parts.query or parts.fragment or not parts.path.startswith(starts) or ".." in parts.path:
            raise SetupError(f"alerts.{name}: the address is not that of an incoming webhook")
        return cls(name, parts.netloc.lower().removesuffix(":443"), parts.path)

    def body(self, text: str) -> bytes:
        """The message with every reading of markup, names and links switched off."""
        if self.name == SLACK:
            for sign, shown in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;")):
                text = text.replace(sign, shown)
            doc = {"text": text, "mrkdwn": False, "link_names": False, "unfurl_links": False, "unfurl_media": False}
        else:
            doc = {"content": text[:1900], "allowed_mentions": {"parse": []}, "flags": 4}   # 4: no preview of links
        return json.dumps(doc).encode("utf-8")

    def send(self, subject: str, text: str) -> None:
        connection = _Connection(self.host, 443, timeout=TIMEOUT)
        try:
            connection.request("POST", self.path, self.body(f"{subject}\n{text}"),
                               {"Content-Type": "application/json", "User-Agent": "harness-alerts"})
            answer = connection.getresponse()
            status, after = answer.status, answer.getheader("Retry-After") or ""
        except ssl.SSLCertVerificationError:
            raise NotSent("the server's certificate is not valid for its name") from None
        except (OSError, http.client.HTTPException) as exc:
            raise NotSent(f"no answer ({type(exc).__name__})", again=True) from None
        finally:
            connection.close()
        if 200 <= status < 300:
            return
        if 300 <= status < 400:
            raise NotSent(f"the server redirects ({status}); a redirect is not followed")
        raise NotSent(f"the server answered {status}", again=status == 429 or status >= 500,
                      after=float(after) if re.fullmatch(r"\d{1,4}(\.\d+)?", after) else 0.0)


@dataclass(frozen=True)
class Mail:
    server: str
    port: int
    starttls: bool          # else TLS from the first byte
    sender: str
    to: tuple[str, ...]
    user: str = ""
    password: str = field(default="", repr=False)
    name: str = EMAIL

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", self.server) or not 0 < self.port < 65536:
            raise SetupError("alerts.email: name the mail server and its port")
        if not self.to or len(self.to) > 20 or not all(_ADDRESS.fullmatch(a) for a in (self.sender, *self.to)):
            raise SetupError("alerts.email: name one sender and 1 to 20 recipients, as plain addresses")

    def message(self, subject: str, text: str) -> EmailMessage:
        mail = EmailMessage()       # refuses a line break in a header
        mail["Subject"], mail["From"], mail["To"] = subject, self.sender, ", ".join(self.to)
        mail["Date"] = formatdate()
        mail["Message-ID"] = make_msgid(domain=self.sender.rpartition("@")[2])   # not this machine's name
        mail["Auto-Submitted"] = "auto-generated"
        mail.set_content(text + "\n")
        return mail

    def send(self, subject: str, text: str) -> None:
        open_: Callable[[], smtplib.SMTP] = (
            (lambda: smtplib.SMTP(self.server, self.port, "localhost", TIMEOUT)) if self.starttls else
            (lambda: smtplib.SMTP_SSL(self.server, self.port, "localhost", timeout=TIMEOUT, context=_tls())))
        try:
            with open_() as server:
                if self.starttls:
                    server.starttls(context=_tls())
                if self.user:
                    server.login(self.user, self.password)
                server.send_message(self.message(subject, text))
        except smtplib.SMTPNotSupportedError:
            raise NotSent("the mail server offers no TLS or no login; nothing was sent") from None
        except smtplib.SMTPAuthenticationError:
            raise NotSent("the mail server refused the login") from None
        except ssl.SSLCertVerificationError:
            raise NotSent("the mail server's certificate is not valid for its name") from None
        except (OSError, smtplib.SMTPException) as exc:     # OSError holds the certificate errors too
            raise NotSent(f"the mail was not taken ({type(exc).__name__})", again=True) from None
