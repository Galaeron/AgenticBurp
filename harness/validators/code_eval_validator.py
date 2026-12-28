"""Is a value evaluated by the language's own evaluator (CWE-95)? validators.code_eval, off.

The value sent is an expression that multiplies two random numbers and joins the product to
two random words, in the forms the evaluators of JavaScript, Python and Ruby, and PHP take:
as a whole expression, and with the quote that ends a string the value is placed in. It
calls no function, imports nothing, touches no file or process and does not wait. The request
carries the two numbers, never the product.

Confirmed when the answer holds word-product-word, the multiplication itself does not come
back, a twin of the same length whose operator no evaluator knows (`:`) does not give it, and
all of that repeats in a random order, every request with new words and numbers.

Kept apart from its neighbours: none of these forms has template delimiters, so in a page
rendered as a template they are plain text; where the value sits inside a template's own
expression, the same value that also closes and opens the delimiters computes too, and the
input is then a lead for `ssti`, not this class. No shell computes a parenthesis after a
quoted word. An input that takes a bare sum and nothing more is a calculator: a lead.

A field may be meant for a whole expression in a closed formula language, and some of those join
text too. So where the value is the whole expression, the product is not enough: the proof
also reads something only the general language has (_OWN), by name and without a call. Inside a
quoted string the product is enough: ending the string is never meant.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Any

from harness.models import Finding, HttpExchange
from .value_probe import CONFIRMED, LEAD, NEGATIVE, Case, Probe, ValueProbeValidator, returned, word

# language -> (joins the first word, the product and the second word; q is the quote).
_JOINS = {"JavaScript": "{q}+({x}{op}{y})+{q}",
          "Python or Ruby": "{q}+{q}%d{q}%({x}{op}{y})+{q}",
          "PHP": "{q}.({x}{op}{y}).{q}"}
# language -> what only it has: (its name, the form that reads it, what it writes).
_OWN = {"JavaScript": (("JavaScript", "{q}+({x}{op}{y})+(typeof globalThis)+{q}", "object"),),
        "Python or Ruby": (("Python", "{q}+{q}%d{q}%({x}{op}{y})+().__class__.__name__+{q}", "tuple"),
                           ("Ruby", "{q}+{q}%d{q}%({x}{op}{y})+RUBY_ENGINE+{q}", "(?:j|truffle)?ruby")),
        "PHP": (("PHP", "{q}.({x}{op}{y}).PHP_INT_SIZE.{q}", "[48]"),)}
_PLACES = (("as a whole expression", "'", "'"), ("inside a single-quoted string", "", "'"),
           ("inside a double-quoted string", "", '"'))
# Template delimiters tried on a hit, for the engines whose expressions join text that way.
_TEMPLATES = {"JavaScript": (("{{", "}}"), ("${", "}"), ("<%=", "%>")),
              "Python or Ruby": (("{{", "}}"), ("<%=", "%>")), "PHP": (("{{", "}}"),)}


@dataclass(frozen=True)
class Form:
    language: str
    place: str
    outer: str      # the quote around the whole value; "" where the page's own string is ended
    quote: str


FORMS = tuple(Form(language, *place) for language in _JOINS for place in _PLACES)


@dataclass(frozen=True)
class Expression:
    """One value with its own words and numbers."""
    value: str
    product: str        # what only an evaluator can write
    literal: str        # what must not come back
    written: re.Pattern[str]    # `product`, with what the language's own name writes behind it

    def computed(self, out: Any) -> bool:
        return self.written.search(out.body or "") is not None

    def shown(self, out: Any) -> bool:
        return self.computed(out) and not returned(self.literal, out.body)


def expression(form: Form, op: str = "*", template: tuple[str, str] | None = None,
               own: tuple[str, str, str] | None = None) -> Expression:
    """`form` with new operands; `op` other than * makes the twin, `template` puts the
    multiplication between those delimiters instead, `own` reads a name of the language as well."""
    a, b, x, y = word(), word(), 100 + secrets.randbelow(900), 100 + secrets.randbelow(900)
    literal = f"{x}{op}{y}"
    if template is None:
        middle = (own[1] if own else _JOINS[form.language]).format(q=form.quote, x=x, y=y, op=op)
    else:
        middle = f"{form.quote}{template[1]}{template[0]}{literal}{template[1]}{template[0]}{form.quote}"
    return Expression(f"{form.outer}{a}{middle}{b}{form.outer}", f"{a}{x * y}{b}", literal,
                      re.compile(f"{a}{x * y}(?:{own[2]}){b}" if own else f"{a}{x * y}{b}"))


class CodeEvalValidator(ValueProbeValidator):
    name = "code_eval"
    mechanism_class = "code_eval"
    finding_classes = {"code_eval", "code evaluation", "eval injection", "eval_injection",
                       "dynamic code evaluation", "server-side code evaluation"}
    # Labels of the command check that mean this one as often; it is asked for them too.
    _ALSO = frozenset({"code injection", "code_injection", "remote code execution", "remote_code_execution", "rce"})
    TITLE = "Server-side code evaluation"
    IMPACT = {"code_execution": True}

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return (finding.vulnerability_class or "").strip().lower() in self._ALSO or super().applies(finding, exchange)

    async def examine(self, probe: Probe) -> Case:
        sums = expression(FORMS[0])
        plain = await probe.ask(sums.literal)
        x, y = map(int, sums.literal.split("*"))
        adds_up = re.search(rf"(?<![0-9A-Za-z.,]){x * y}(?![0-9A-Za-z])", plain.body or "") is not None
        for form in FORMS:
            sent = expression(form)
            out = await probe.ask(sent.value)
            if sent.computed(out):
                return await self._judge(probe, form, sent, out)
        if adds_up:
            return Case(LEAD, "a bare multiplication is worked out and no quoted expression is: a calculator does "
                              "that by design. Check by hand what else it takes")
        return Case(NEGATIVE, f"no expression in {len(FORMS)} forms was evaluated")

    async def _judge(self, probe: Probe, form: Form, sent: Expression, out: Any) -> Case:
        """The input gave the product once: its twin, its neighbours, its repeats."""
        what = f"{sent.value!r} gave {sent.product!r}"
        other = expression(form, ":")
        twin = await probe.ask(other.value)
        if other.computed(twin):
            return Case(NEGATIVE, f"the product also came for {other.value!r}, which no evaluator computes")
        if returned(sent.literal, out.body):
            return Case(LEAD, f"{what}, but the multiplication came back as text too")
        for delimiters in _TEMPLATES[form.language]:
            inside = expression(form, template=delimiters)
            if inside.computed(await probe.ask(inside.value)):
                return Case(LEAD, f"{inside.value!r} is computed as well, so a template engine does it: this is "
                                  "template injection (ssti), not an evaluator")

        own = None
        if form.outer:
            for own in _OWN[form.language]:
                sent = expression(form, own=own)
                out = await probe.ask(sent.value)
                if sent.shown(out):
                    what = f"{sent.value!r} gave {found[0]!r}" if (found := sent.written.search(out.body or "")) else what
                    break
            else:
                return Case(LEAD, f"{what}, but nothing that only a programming language has was read: a field for formulas "
                                  "in a closed language does that by design. Check by hand what else it takes")

        def attack() -> tuple[str, Any]:
            new = expression(form, own=own)
            return new.value, new.shown

        def control() -> tuple[str, Any]:
            new = expression(form, ":", own=own)
            return new.value, lambda answer: not new.computed(answer)
        if not await probe.proves(attack, control):
            return Case(NEGATIVE, f"{what}, but not every time: the page answers by turns or by chance")
        read = f" It also read a name that only {own[0]} has, so this is no closed formula language." if own else ""
        return Case(CONFIRMED, f"a {own[0] if own else form.language} expression {form.place} is evaluated ({what})",
                    f"The request held the two numbers and not their product; the multiplication did not come back. The "
                    f"twin {other.value!r} did not give a product. {probe.repeats} requests a side in a random order, each "
                    f"with new words and numbers, all agreed.{read}", out, (twin,))
