"""How a request, a command or a lead is shown to the operator who must approve it.

What is shown is what would be sent, whole, with three exceptions that are always
announced: a credential's value is masked (and named in `masked`), a long body or
header is cut in the middle (and the omitted length given), and characters that
could disguise the text (line breaks, control characters, direction marks, invisible
characters, long runs of blanks) are written out as ‹U+202E›. One line of the output
is therefore always one line of the harness's own.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from harness import request_meaning, security

BODY_CHARS = 4_000
HEADER_CHARS = 500
SUMMARY_CHARS = 300
_HIDDEN = frozenset("\u115f\u1160\u3164\uffa0\u2800\u034f")
# In a command, a credential is one word after its name (`Authorization: Bearer x`,
# `"password": "x"`, `-u name:x`). The word ends where the shell could start something
# else, so a mask never hides a part of the command.
_WORD = r"[^\s'\"&|;$`()<>\\,}]+"
_NAMED = re.compile(r"([A-Za-z_][\w-]{0,80})([\"']?\s*[:=]\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?)"
                    rf"(?!//)({_WORD})", re.I)
_USER = re.compile(rf"(\s(?:-u|--user|--proxy-user)[ =]?[\"']?)({_WORD})")
_BLANKS = re.compile(r" {8,}")


def visible(text: Any) -> str:
    """`text` on one line, with nothing in it that can hide or reorder the rest."""
    out = []
    for c in str(text if text is not None else ""):
        kind = unicodedata.category(c)
        plain = c == " " or not (kind[0] == "C" or kind in ("Zl", "Zp", "Zs") or c in _HIDDEN)
        out.append(c if plain else f"‹U+{ord(c):04X}›")
    return _BLANKS.sub(lambda m: f" ‹{len(m.group(0))} spaces› ", "".join(out))


def shorten(text: str, limit: int) -> tuple[str, int]:
    """(`text` cut in the middle to about `limit` characters, how many were left out)."""
    if len(text) <= limit:
        return text, 0
    head = limit * 3 // 5
    tail = limit - head
    left_out = len(text) - head - tail
    return f"{text[:head]} ‹… {left_out} characters left out …› {text[-tail:]}", left_out


@dataclass(frozen=True)
class SentRequest:
    """One request as it would leave: the request line's method, the URL, the headers
    the harness was asked to send, the body, and who it is sent as."""
    method: str
    url: str
    headers: tuple[tuple[str, str], ...] = ()
    body: str = ""
    identity: str = ""

    @classmethod
    def of(cls, method: str, url: str, headers: Any = None, body: Any = None,
           identity: str = "") -> "SentRequest":
        text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) \
            else str(body or "")
        return cls((method or "GET").upper(), url, tuple(request_meaning.header_pairs(headers)),
                   text, identity or "")

    @property
    def key(self) -> tuple:
        """What makes two requests the same one: all of it, but the order and the case
        of header names."""
        return (self.method, self.url, tuple(sorted((k.lower(), v) for k, v in self.headers)),
                self.body, self.identity)

    @property
    def methods(self) -> tuple[str, ...]:
        return request_meaning.asked_methods(self.method, self.url, self.headers, self.body)

    @property
    def meant(self) -> str:
        return request_meaning.meant_method(self.methods)

    @property
    def paths(self) -> tuple[str, ...]:
        return request_meaning.asked_paths(self.url, self.headers)

    @property
    def writes(self) -> bool:
        return request_meaning.writes(self.methods)

    def view(self, *, full: bool = False) -> dict:
        """The request as an approval shows it."""
        masked: list[str] = []
        url = security.redact_secrets_in_url(self.url)
        if url != self.url:
            masked.append("the address")
        headers = {}
        for name, value in self.headers:
            if security.is_credential_header(name):
                headers[visible(name)] = "‹masked›"
                masked.append(f"header {visible(name)}")
            else:
                shown = visible(value)
                headers[visible(name)] = shown if full else shorten(shown, HEADER_CHARS)[0]
        body = security.sanitize_text(self.body)
        if body != self.body:
            masked.append("the body")
        shown, omitted = (visible(body), 0) if full else shorten(visible(body), BODY_CHARS)
        out: dict = {"method": self.meant, "url": visible(url), "headers": headers,
                     "body": shown, "body_length": len(self.body), "body_omitted": omitted,
                     "masked": masked}
        if self.identity:
            out["identity"] = visible(self.identity)
            masked.append(f"the credentials of {visible(self.identity)}")
        if self.meant != self.method:
            out["sent_as"] = self.method
        return out


def request_lines(view: dict) -> list[str]:
    """`SentRequest.view` as the lines the terminal, the web page and Burp show."""
    lines = [f"{view['method']} {view['url']}"]
    if view.get("sent_as"):
        lines.append(f"  sent as {view['sent_as']}, with a method override that asks for "
                     f"{view['method']}")
    if view.get("identity"):
        lines.append(f"  as identity {view['identity']}")
    lines += [f"  {name}: {value}" for name, value in view["headers"].items()]
    if view["body_length"]:
        cut = f", {view['body_omitted']} left out here" if view["body_omitted"] else ""
        lines.append(f"  body ({view['body_length']} characters{cut}): {view['body']}")
    if view["masked"]:
        lines.append("  masked here, sent as they are: " + ", ".join(view["masked"]))
    return lines


@dataclass(frozen=True)
class CommandView:
    """A shell command as an approval shows it: whole, credentials masked."""
    text: str
    shown: str = field(default="")
    masked: tuple[str, ...] = ()

    @classmethod
    def of(cls, text: str) -> "CommandView":
        clean = _USER.sub(r"\1‹masked›", _NAMED.sub(_mask_named, text))
        return cls(text, visible(clean), () if clean == text else ("the command",))


def _mask_named(found: re.Match) -> str:
    name = found.group(1)
    secret = security.is_credential_header(name) or name.lower() in security.SECRET_FIELD_NAMES
    return f"{name}{found.group(2)}‹masked›" if secret else found.group(0)
