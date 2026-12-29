"""Is a value used as the format of an output function (CWE-134)? validators.format_string, off by default.

The value holds one directive between two random words. The directive only reads, and asks for a width we choose, 21 to
60 characters: C, PHP, Ruby and Python's `%` print a number with leading zeros or a text with leading blanks, Python's
`str.format` fills with a letter we choose. No directive writes (`%n`), follows a pointer (`%s` of C) or names an
attribute, and none asks for more than 60 characters. Where a text would be shown, at most three characters of it are.

Confirmed when exactly the chosen number of characters stands between the two words, filled as asked, while the escaped
twin (`%%`, `{{ }}`) gives no such run, and all of that repeats in a secret random order, each request with a width and
words of its own. The width is what is computed: the request says the number, the answer has that many characters.

An error page for the directive and none for its twin is a lead. A page that repeats the directive proves nothing.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Any

from .injection_targets import current_value
from .value_probe import CONFIRMED, LEAD, NEGATIVE, Case, Probe, ValueProbeValidator, texts, word

WIDEST = 60
_NARROWEST = 21
_SHOWN = 3              # of a text argument
_DIGITS = 16            # of a number argument, in hexadecimal
_FILLS = "bcdfghjkmpqrtvwxz"


@dataclass(frozen=True)
class Form:
    """`directive` with {w} for the width, {f} for the letter that fills and {n} for a name."""
    language: str
    directive: str
    twin: str
    run: str            # what fills: "0", " " or "{f}"
    shown: int          # how many characters at most do not
    rest: str           # what those may be
    name: str = ""


_NUMBER = Form("C, PHP, Ruby or Python (%)", "%0{w}x", "%%0{w}x", "0", _DIGITS, "[0-9a-f]")
_TEXT = Form("Python (%)", "%{w}.3r", "%%{w}.3r", " ", _SHOWN, r"[^\n]")
_BRACES = Form("Python (str.format)", "{{0!s:{f}>{w}.3}}", "{{{{0!s:{f}>{w}.3}}}}", "{f}", _SHOWN, r"[^\n]")
_CAPTURED = ((re.compile(r"\{([A-Za-z_]\w{0,40})\}"),
              Form("Python (str.format)", "{{{n}!s:{f}>{w}.3}}", "{{{{{n}!s:{f}>{w}.3}}}}", "{f}", _SHOWN, r"[^\n]")),
             (re.compile(r"%\(([A-Za-z_]\w{0,40})\)s"),
              Form("Python (%)", "%({n}){w}.3s", "%%({n}){w}.3s", " ", _SHOWN, r"[^\n]")))


def forms_for(captured: str) -> list[Form]:
    """The forms to ask, those with a name the captured value itself uses first."""
    named = [Form(f.language, f.directive, f.twin, f.run, f.shown, f.rest, found[1])
             for pattern, f in _CAPTURED if (found := pattern.search(captured))]
    return [*named, _NUMBER, _BRACES, _TEXT]


@dataclass(frozen=True)
class Directive:
    """One value with its own words and width."""
    value: str
    width: int
    printed: re.Pattern[str]

    @classmethod
    def of(cls, form: Form, twin: bool = False) -> "Directive":
        a, b, fill = word(), word(), secrets.choice(_FILLS)
        width = _NARROWEST + secrets.randbelow(WIDEST - _NARROWEST + 1)
        middle = (form.twin if twin else form.directive).format(w=width, f=fill, n=form.name)
        run = form.run.format(f=fill)
        least = width - form.shown
        return cls(f"{a}{middle}{b}", width,
                   re.compile(f"{a}(?={re.escape(run)}{{{least}}})((?:{re.escape(run)}|{form.rest}){{{width}}}){b}"))

    def used(self, out: Any) -> bool:
        return any(self.printed.search(text) for text in texts(out.body))


class FormatStringValidator(ValueProbeValidator):
    name = "format_string"
    mechanism_class = "format_string"
    finding_classes = {"format_string", "format string", "format string injection", "externally controlled format string"}
    TITLE = "Input used as a format string"
    SEVERITY = "medium"

    async def examine(self, probe: Probe) -> Case:
        failing: Form | None = None
        for form in forms_for(current_value(probe.exchange, probe.loc, probe.param)):
            sent = Directive.of(form)
            out = await probe.ask(sent.value)
            if sent.used(out):
                return await self._judge(probe, form, sent, out)
            if out.status >= 500 and failing is None:
                failing = form
        if failing is not None:
            return await self._error_only(probe, failing)
        return Case(NEGATIVE, "no directive was carried out")

    async def _error_only(self, probe: Probe, form: Form) -> Case:
        """The directive gave a server error: whether its escaped twin does not, asked twice each."""
        for twin, fails in ((True, False), (False, True), (True, False)):
            if ((await probe.ask(Directive.of(form, twin).value)).status >= 500) is not fails:
                return Case(NEGATIVE, "no directive was carried out; a server error did not follow the directive")
        return Case(LEAD, f"a directive of {form.language} gives a server error and its escaped twin does not. No output "
                          "function was seen at work; check by hand")

    async def _judge(self, probe: Probe, form: Form, sent: Directive, out: Any) -> Case:
        twin = Directive.of(form, twin=True)
        answer = await probe.ask(twin.value)
        if twin.used(answer):
            return Case(NEGATIVE, "the escaped twin was padded as well, so no format function did it")

        def attack() -> tuple[str, Any]:
            new = Directive.of(form)
            return new.value, new.used

        def control() -> tuple[str, Any]:
            new = Directive.of(form, twin=True)
            return new.value, lambda got: not new.used(got)
        if not await probe.proves(attack, control):
            return Case(NEGATIVE, "a directive was carried out, but not every time: the page answers by turns or by chance")
        return Case(CONFIRMED, f"a directive of {form.language} is carried out",
                    f"{sent.value!r} came back with exactly {sent.width} characters between its two words, padded as it asked; "
                    f"the escaped twin {twin.value!r} did not. {probe.repeats} requests a side in a random order, each with a "
                    "width and words of its own, all agreed. What stood there besides the padding is not recorded. In a "
                    "language like C this can read memory and more; in Python it can read what the arguments hold.",
                    out, (answer,))


__all__ = ["Directive", "FormatStringValidator", "WIDEST", "forms_for"]
