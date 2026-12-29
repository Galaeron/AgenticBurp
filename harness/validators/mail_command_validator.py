"""A value of a webmail that ends in a command to its mail server (CWE-77). validators.mail_command, off by default.

A webmail puts a folder name, a message number or a search word into an IMAP command. A line break in the value ends
that command and starts another. CWE-77 and not 78 or 88, because the program that reads the command is the mail
server, no shell and no command line; the line break is CWE-93, what it leads to is a command.

Only a captured webmail read is asked: a GET, or a POST its capture shows to be a search, whose address or inputs name
a mailbox. The commands read and change nothing: NOOP, CAPABILITY, and STATUS of a mailbox with a random name. Each
has a random tag, and an IMAP server repeats the tag with its verdict: `<tag> OK` for the NOOP, `<tag> NO` for the
mailbox that is not there. The request never holds a tag with a verdict behind it.

Confirmed when those verdicts come back, and two twins with the same words do not give them: one with blanks for the
line breaks, one with the two commands swapped, whose verdicts are swapped too; READ_REPEATS a side in a secret random
order. A list of capabilities alone is the same text everywhere: a lead.

Not covered: SMTP and POP3. Their answer to a harmless command repeats nothing of ours, so it proves nothing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import destructive_urls
from harness.models import Finding, HttpExchange
from .injection_targets import _name_words, current_value
from .probe_inputs import _WRITING_WORD, not_a_search
from .value_probe import CONFIRMED, LEAD, NEGATIVE, Case, Probe, ValueProbeValidator, texts, word

_WEBMAIL = re.compile(r"web-?mail|mailbox|imap|inbox|roundcube|squirrelmail|horde|(?:^|/)e?mails?(?:[/.]|$)", re.I)
_FOLDER_NAMES = frozenset({"mailbox", "mbox"})
_FOLDERS = re.compile(r"(?:INBOX|sent|drafts?|trash|junk|spam|archive)(?:[./][\w ./-]*)?", re.I)
_ENDS_IN_COMMAND = frozenset("mailbox mbox folder uid uids msg msgno message mail id passed sort order search q query "
                             "criteria part header".split())
_CHANGES = re.compile(r"delete|remove|move|copy|expunge|send|compose|flag|mark|empty|rename|subscribe|append|upload", re.I)
_CAPABILITY = re.compile(r"\* CAPABILITY IMAP4")
_PLACES = (("a quoted string", '"'), ("a bare word", ""))


def webmail_inputs(exchange: HttpExchange, targets: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The inputs of a captured webmail read that may end in a command to the mail server; [] for anything else."""
    parts = urlsplit(exchange.url)
    if destructive_urls.state_change(exchange.url) or _CHANGES.search(parts.path) or _WRITING_WORD.search(parts.path) \
            or not_a_search(exchange):
        return []
    named = {t: set(_name_words(t[1])) for t in targets}
    if any(_CHANGES.search(current_value(exchange, *t)) for t, words in named.items()
           if words & {"action", "act", "task", "cmd", "command", "do", "op", "method"}):
        return []
    webmail = _WEBMAIL.search(parts.path) or any(
        words & _FOLDER_NAMES or "folder" in words and _FOLDERS.fullmatch(current_value(exchange, *t))
        for t, words in named.items())
    return [t for t, words in named.items() if webmail and words & _ENDS_IN_COMMAND]


@dataclass(frozen=True)
class Commands:
    """A NOOP and a STATUS with tags of their own, behind the captured value."""
    captured: str
    quote: str
    swapped: bool = False
    broken: bool = True         # False: blanks where the line breaks were
    first: str = field(default_factory=word)
    second: str = field(default_factory=word)
    mailbox: str = field(default_factory=word)
    third: str = field(default_factory=word)
    last: str = field(default_factory=word)

    @property
    def value(self) -> str:
        noop, status = "NOOP", f'STATUS "{self.mailbox}" (MESSAGES)'
        if self.swapped:
            noop, status = status, noop
        lines = [f"{self.captured}{self.quote}", f"{self.first} {noop}", f"{self.second} {status}",
                 f"{self.third} CAPABILITY", f"{self.last} NOOP" + (f" {self.quote}" if self.quote else "")]
        return ("\r\n" if self.broken else " ").join(lines)

    def answered(self, out: Any) -> bool:
        """Whether a mail server's verdict on either command, as the attack words them, is in the answer."""
        return any(re.search(rf"\b(?:{self.first} OK|{self.second} NO)\b", text) for text in texts(out.body))


class MailCommandValidator(ValueProbeValidator):
    name = "mail_command"
    mechanism_class = "mail_command_injection"
    finding_classes = {"mail_command_injection", "mail command injection", "imap injection", "imap smtp injection"}
    TITLE = "Command injection into the mail server"
    SEVERITY = "medium"

    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        return webmail_inputs(exchange, super().candidates(exchange, finding))

    async def examine(self, probe: Probe) -> Case:
        captured = current_value(probe.exchange, probe.loc, probe.param)
        listed = False
        for place, quote in _PLACES:
            sent = Commands(captured, quote)
            out = await probe.ask(sent.value)
            if sent.answered(out):
                return await self._judge(probe, captured, place, quote, out)
            listed = listed or bool(_CAPABILITY.search(out.body or "")) and not _CAPABILITY.search(
                probe.exchange.response_body or "")
        if listed:
            flat = await probe.ask(Commands(captured, "", broken=False).value)
            if not _CAPABILITY.search(flat.body or ""):
                return Case(LEAD, "a mail server's list of capabilities came back for a value with line breaks and not for the "
                                  "same words without them; that text is the same everywhere, so check by hand")
        return Case(NEGATIVE, "no verdict of a mail server on a command of ours came back (an application may keep it to itself)")

    async def _judge(self, probe: Probe, captured: str, place: str, quote: str, out: Any) -> Case:
        flat, swapped = Commands(captured, quote, broken=False), Commands(captured, quote, swapped=True)
        twins = []
        for twin in (flat, swapped):
            answer = await probe.ask(twin.value)
            twins.append(answer)
            if twin.answered(answer):
                return Case(NEGATIVE, "the same verdict came back for words that are no such command, so no mail server gave it")

        def attack() -> tuple[str, Any]:
            new = Commands(captured, quote)
            return new.value, new.answered

        def control(swapped: bool, broken: bool) -> Any:
            def side() -> tuple[str, Any]:
                new = Commands(captured, quote, swapped, broken)
                return new.value, lambda answer: not new.answered(answer)
            return side
        if not await probe.proves(attack, control(False, False), control(True, True)):
            return Case(NEGATIVE, "a mail server's verdict came back, but not every time: the page answers by turns or by chance")
        return Case(CONFIRMED, f"a line break in the value, inside {place}, starts a new IMAP command",
                    f"The mail server's verdict on a NOOP or on the STATUS of a mailbox that is not there came back with the "
                    f"random tag of that request, which held no verdict. Blanks for the line breaks gave none, and the two "
                    f"commands swapped did not give the same. {probe.repeats} requests a side in a random order, each with tags "
                    "of its own, all agreed. Only commands that read were sent; others would run with the rights of the "
                    "webmail's session at the mail server.", out, tuple(twins))


__all__ = ["Commands", "MailCommandValidator", "webmail_inputs"]
