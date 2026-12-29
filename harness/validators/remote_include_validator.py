"""A page the server includes from another machine (validators.upload_depth.remote_include; CWE-98). Practice targets only.

A captured GET of a PHP application whose parameter names a file or a page is asked again with an address of our own listener in it,
once as it is and once with a "?" behind it, for a page that adds an ending. The listener answers with plain text: two random words
and between them the PHP form of a product of two random numbers. That text computes the product and nothing else.

Confirmed when the answer holds the words with the product between them and not our text, and the same words around two bare numbers come back
as they are, READ_REPEATS requests a side in a secret random order. An address that is fetched and shown as text is no finding here:
that is server-side request forgery, which the ssrf check reports.
"""
from __future__ import annotations

import re
from typing import Any

from harness import guardrails, practice_targets
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult
from .callback_listener import callback_listener
from .page_language import page_language
from .injection_targets import QUERY, param_targets
from .readiness import Refusal
from .upload_probe_files import Computed
from .value_probe import CONFIRMED, NEGATIVE, UNDECIDED, Case, Probe, ValueProbeValidator, is_get, returned

_NAME = re.compile(r"(?:\A|[_-])(?:page|file|filename|include|inc|template|tpl|view|module|mod|path|doc|document|content|layout|theme|lang|section|load)\Z", re.I)
_VALUE = re.compile(r"\A[\w./:-]*\.(?:php\d?|phtml|inc|html?|tpl|txt)\Z", re.I)
_KIND = "text/plain; charset=utf-8"


class RemoteIncludeValidator(ValueProbeValidator):
    name = "remote_include"
    finding_class = mechanism_class = "remote_file_inclusion"
    finding_classes = {"remote_file_inclusion", "remote file inclusion"}
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS, fx.OUT_OF_BAND})
    mechanism_version = "1"
    TITLE = "Remote file inclusion"
    SEVERITY = "critical"
    IMPACT = {"code_execution": True}

    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        """The query parameters that name a file or a page."""
        if not is_get(exchange):
            return []
        values = dict(re.findall(r"[?&]([^=&#]+)=([^&#]*)", exchange.url))
        return [t for t in param_targets(exchange) if t[0] == QUERY and (_NAME.search(t[1]) or _VALUE.match(values.get(t[1], "")))]

    @classmethod
    def readiness(cls, q: Any) -> Refusal | None:
        if q.method != "GET":
            return Refusal("unsupported", "unsupported_boundary", "this check asks a captured GET only")
        return super().readiness(q)

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        why = practice_targets.refusal(self.run_context, exchange.url)
        if why:
            return self._result("skipped", f"{why}; nothing was sent", guardrail=guardrails.make("policy_other", reason=why).to_dict())
        if is_get(exchange) and page_language(self.run_context, exchange) != "php":
            return self._result("skipped", "no captured answer shows that the application is written in PHP; nothing was sent")
        return await super().validate(finding, exchange)

    async def examine(self, probe: Probe) -> Case:
        listener, why = callback_listener(self._collaborator, self.oob_callbacks_enabled, probe.exchange.url)
        if listener is None:
            return Case(UNDECIDED, why)
        value, bare = Computed(), Computed()
        code = value.code("php")

        def ran(out: Any) -> bool:
            return value.result in (out.body or "") and not returned(code, out.body)

        def plain(out: Any) -> bool:
            return bare.plain() in (out.body or "") and bare.result not in (out.body or "")
        with listener.document(value.text("php").encode(), _KIND) as served, listener.document(bare.plain().encode(), _KIND) as twin:
            for ending in ("", "?"):
                out = await probe.ask(served.url + ending)
                if not ran(out):
                    continue
                if not await probe.proves(lambda: (served.url + ending, ran), lambda: (twin.url + ending, plain)):
                    return Case(NEGATIVE, "the product came once, but not every time, or bare numbers were worked out as well")
                return Case(CONFIRMED, f"the server includes a page from another address and runs it: {value.a} times {value.b} came "
                                       f"back as {value.a * value.b}",
                            f"Our listener served {code!r} between two random words as plain text; the answer held the product and not "
                            f"that text. The same words around two bare numbers came back unchanged. {probe.repeats} requests a side in a "
                            "random order all agreed.", out)
            if served.fetched:
                return Case(NEGATIVE, "the address was fetched and nothing in it was run: that is for the ssrf check")
        return Case(NEGATIVE, "our listener was not asked for the page")


__all__ = ["RemoteIncludeValidator"]
