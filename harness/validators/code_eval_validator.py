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

    def computed(self, out: Any) -> bool:
        return self.product in (out.body or "")

    def shown(self, out: Any) -> bool:
        return self.computed(out) and not returned(self.literal, out.body)


def expression(form: Form, op: str = "*", template: tuple[str, str] | None = None) -> Expression:
    """`form` with new operands; `op` other than * makes the twin, `template` puts the
    multiplication between those delimiters instead."""
    a, b, x, y = word(), word(), 100 + secrets.randbelow(900), 100 + secrets.randbelow(900)
    literal = f"{x}{op}{y}"
    if template is None:
        middle = _JOINS[form.language].format(q=form.quote, x=x, y=y, op=op)
    else:
        middle = f"{form.quote}{template[1]}{template[0]}{literal}{template[1]}{template[0]}{form.quote}"
    return Expression(f"{form.outer}{a}{middle}{b}{form.outer}", f"{a}{x * y}{b}", literal)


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

        def attack() -> tuple[str, Any]:
            new = expression(form)
            return new.value, new.shown

        def control() -> tuple[str, Any]:
            new = expression(form, ":")
            return new.value, lambda answer: not new.computed(answer)
        if not await probe.proves(attack, control):
            return Case(NEGATIVE, f"{what}, but not every time: the page answers by turns or by chance")
        by_design = (" The whole value is an expression here: where the field is meant to take a formula, check "
                     "whether its language is a closed one." if form.outer else "")
        return Case(CONFIRMED, f"a {form.language} expression {form.place} is evaluated ({what})",
                    f"The request held the two numbers and not their product; the multiplication did not come back. The "
                    f"twin {other.value!r} did not give a product. {probe.repeats} requests a side in a random order, each "
                    f"with new words and numbers, all agreed.{by_design}", out, (twin,))
