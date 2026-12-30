"""A refused page that opens when HTTP/2 pseudo-headers disagree (validators.pseudo_headers, off by default, reads only; CWE-444).

In HTTP/2 the address of a request is in `:path`, `:authority` and `:scheme`. A front server that decides about access by one of
them, while the server behind builds the address from another (or from `Host`), lets a refused page through. One captured GET that
an identity of the run is refused over ordinary HTTP/2 is asked for again as that identity with each form of `forms`; wire_raw asks scope, policy and gate about every
address the headers name before anything goes out.

Confirmed only against a reference: another identity of the run reads the page in the ordinary way, the answer shows that content
(access_shown) and nothing of it is in the refusal, the start page or the answer for an address that does not exist. Then 8 of 8
against 8 controls in a secret random order: the ordinary request, and the same form that names an address that does not exist or,
for another host name, that name in every header. Without a reference an answer is a lead.
"""
from __future__ import annotations

import asyncio
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from harness import global_throttle, guardrails, wire_raw
from harness.access_shown import access_shown, refusal
from harness.identity_compare import similarity
from harness.models import Finding, HttpExchange
from harness.wire_raw import KeptConnection, Pseudo, WireRequest
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .injection_targets import replay_headers
from .probe_inputs import captured
from .probe_leg import ProbeLeg, Stopped
from .random_order import READ_REPEATS, follows, out_of_step, shuffled
from .readiness import Refusal

DENIED = (401, 403)
MOST_REQUESTS = 60
_REFERENCES = 3
_OTHER_NAMES = 2
_SAME = 0.9


@dataclass(frozen=True)
class Form:
    label: str
    about: str
    pseudo: Callable[[str], Pseudo]     # from an address's path with its query
    other: str = ""                     # the other host name in it


def forms(url: str, others: list[str]) -> list[Form]:
    parts = urlsplit(url)
    site, name = f"{parts.scheme}://{parts.netloc}", parts.netloc

    def tail(path: str) -> str:
        return path + ("&" if "?" in path else "?")     # what a server appends becomes part of the query
    found = [
        Form(":path twice, the page last", "`:path` was sent twice, first / and then the page.", lambda p: Pseudo(path=("/", p))),
        Form(":path twice, the page first", "`:path` was sent twice, first the page and then /.", lambda p: Pseudo(path=(p, "/"))),
        Form(":path with a whole address", "`:path` held the whole address of the page, with scheme and host.",
             lambda p: Pseudo(path=(site + p,))),
        Form(":scheme with an address", "`:scheme` held the whole address of the page and `:path` was /.",
             lambda p: Pseudo(path=("/",), scheme=(site + tail(p),))),
        Form(":authority with a path", "`:authority` held the page's path after the host and `:path` was /.",
             lambda p: Pseudo(path=("/",), authority=(name + tail(p),))),
    ]

    def named(authority: str, host: str) -> Callable[[str], Pseudo]:
        return lambda p: Pseudo(authority=(authority,), host=host, path=(p,))
    for other in others:
        found += [Form(f":authority {other}, Host {name}", f"`:authority` named {other} and `Host` {name}.",
                       named(other, name), other),
                  Form(f":authority {name}, Host {other}", f"`:authority` named {name} and `Host` {other}.",
                       named(name, other), other)]
    return found


class _Sends:
    """The requests of one check, each on a connection of its own."""

    def __init__(self, leg: "PseudoHeadersValidator", finding: Finding, exchange: HttpExchange) -> None:
        from .transport import bind_session
        self.leg, self.run = leg, leg.run_context
        self.url = exchange.url.split("#")[0]
        parts = urlsplit(self.url)
        self.site, self.path = f"{parts.scheme}://{parts.netloc}", parts.path + (f"?{parts.query}" if parts.query else "")
        self.missing = parts.path.rstrip("/").rpartition("/")[0] + f"/zz{secrets.token_hex(6)}"
        self.own, headers = bind_session(self.run, replay_headers(exchange))
        self.headers = tuple((k, v) for k, v in headers.items() if k.lower() not in ("host", "connection", "content-length"))
        self.case_ref = finding.finding_id or f"{leg.name}-{secrets.token_hex(6)}"
        self.sent = 0

    async def get(self, path: str, pseudo: Pseudo | None = None, session: str | None = None) -> tuple[int, str, Any]:
        """(status, body, outcome); status 0 when the server gave no answer to this form."""
        if self.sent >= self.leg.max_requests:
            raise Stopped(f"the limit of {self.leg.max_requests} requests was reached (max_requests)")
        await asyncio.sleep(self.leg.pause)
        await global_throttle.acquire(self.run)
        async with KeptConnection(self.run, capability=self.leg.name, case_ref=self.case_ref, http2=True, timeout=self.leg.timeout,
                                  session_ref=session or self.own) as at:
            got = await at.send(WireRequest("GET", self.site + path, () if session else self.headers), pseudo=pseudo)
        if not got.executed:
            if got.mode == wire_raw.MODE_NOT_H2:
                raise Stopped("the target does not speak HTTP/2")
            raise Stopped(f"a request was not sent ({got.error})", guardrails.from_outcome(got.outcomes[0]))
        self.sent += 1
        if got.response is None:
            return 0, "", got.outcomes[0]
        if got.response.status in (429, 503):
            raise Stopped(f"the target answered {got.response.status}")
        return got.response.status, got.response.text, got.outcomes[0]


class PseudoHeadersValidator(ProbeLeg):
    name = "pseudo_headers"
    mechanism_class = finding_class = "pseudo_header_bypass"
    cwe = "CWE-444"
    finding_classes = {"pseudo_header_bypass", "pseudo header bypass", "http/2 pseudo-header"}
    effects = frozenset({fx.READS, fx.USES_CREDENTIALS})
    takes_ownership = False
    mechanism_version = "1"

    def __init__(self, *, timeout: float = 5.0, max_requests: int = MOST_REQUESTS, seconds_between_requests: float = 0.2, **kw: Any) -> None:
        super().__init__(**kw)
        self.timeout, self.pause = float(timeout), max(0.0, float(seconds_between_requests))
        self.max_requests = max(1, min(int(max_requests), MOST_REQUESTS))

    @classmethod
    def readiness(cls, q: Any) -> Any:
        if q.method != "GET" or q.path in ("", "/"):
            return Refusal("unsupported", "unsupported_method", "only a refused GET of a path other than / is asked for")
        q.mechanism = "pseudo_headers.disagreement"
        return None

    def _other_names(self, sends: _Sends) -> list[str]:
        """Host names of the run's own captures with the same scheme, in scope."""
        here = urlsplit(sends.url)
        seen = [urlsplit(e.url) for e in captured(self.run_context)]
        names = dict.fromkeys(p.netloc for p in seen if p.scheme == here.scheme and p.netloc.lower() != here.netloc.lower()
                              and "@" not in p.netloc and self.run_context.scope.in_scope(f"{p.scheme}://{p.netloc}/"))
        return list(names)[:_OTHER_NAMES]

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        from harness.crawler import _DESTRUCTIVE_NAVIGATION
        path = urlsplit(exchange.url).path
        if (exchange.method or "GET").upper() != "GET" or path in ("", "/"):
            return self._skip("only a refused GET of a path other than / is asked for")
        if _DESTRUCTIVE_NAVIGATION.search(path):
            return self._skip("the path reads like a state change; opening it would carry it out")
        if path.startswith("//") or "\\" in path:
            return self._skip("the path has a form that servers read as different addresses")
        if held := self._held_back(finding, exchange):
            return held
        if not wire_raw.h2_candidate(self.run_context, exchange.url):
            return self._skip("the address is not HTTPS and transport.http2 is off, or the run does not reach the network itself")
        try:
            return await self._examine(_Sends(self, finding, exchange))
        except Stopped as stop:
            return self._result("inconclusive", f"Not tested: {stop.reason}", limitation=stop.reason, control_outcome="not_run",
                                guardrail=stop.guardrail.to_dict() if stop.guardrail else None)

    async def _examine(self, sends: _Sends) -> ValidationResult:
        read = [(sends.own, "the captured identity", await sends.get(sends.path))]
        for ident in list(self.run_context.sessions.identities()):
            if ident.session_id != sends.own and ident.headers and ident.health not in ("expired", "stale") and len(read) <= _REFERENCES:
                read.append((ident.session_id, ident.name or ident.principal_id, await sends.get(sends.path, session=ident.session_id)))
        refused = next((r for r in read if r[2][0] in DENIED), None)
        if refused is None:
            return self._skip_after(f"no identity of the run is refused over ordinary HTTP/2 (HTTP {read[0][2][0]})")
        denied = refused[2]
        if refused is not read[0]:
            sends.own, sends.headers = refused[0], ()           # the caller from here on
        refusals = [denied[:2], (await sends.get(sends.missing))[:2], (await sends.get("/"))[:2]]
        reference, who = next(((seen, name) for _, name, seen in read if access_shown(seen[:2], seen[:2], refusals)), (None, ""))

        def opened(got: tuple[int, str, Any], *more: tuple[int, str]) -> bool:
            if reference is not None:
                return bool(access_shown(got[:2], reference[:2], [*refusals, *more]))
            return bool(got[1].strip()) and not refusal(got[0], got[1]) and all(similarity(got[1], r[1]) < _SAME for r in [*refusals, *more])
        lead, unanswered = "", []
        every = forms(sends.url, self._other_names(sends))
        for form in every:
            try:
                hit = await sends.get(sends.path, form.pseudo(sends.path))
            except Stopped as stop:
                if form.other and stop.guardrail:       # this name is not allowed; the other forms are
                    unanswered.append(form.label)
                    continue
                raise
            if not hit[0]:
                unanswered.append(form.label)
                continue
            if not opened(hit):
                continue
            controls = [("the ordinary request", None), ("an address that does not exist", form.pseudo(sends.missing))]
            if form.other:
                controls[1] = (f"{form.other} in every header", Pseudo(authority=(form.other,), path=(sends.path,)))
            other = await sends.get(sends.path, controls[1][1])
            if not other[0] or opened(other):
                continue                                # whatever is named is answered so
            if reference is None:
                lead = lead or f"{form.label} gave HTTP {hit[0]}, and no other identity of the run reads the page to compare with"
                continue
            if not await self._holds(sends, form, controls, opened):
                lead = lead or f"{form.label} opened the page once, but not every time, or a control did too"
                break                                   # it answers by turns or by chance: another form would only be another try
            return self._confirmed(sends, form, controls, denied, hit, other, who)
        if lead:
            return self._result("not_confirmed", f"Lead, not confirmed: {lead}", raw={"lead": True, "requests": sends.sent}, limitation=lead,
                                manual_verification="Repeat the named form by hand and check whether the answer is the refused page.")
        return self._result("not_confirmed", f"Nothing observed: {len(every)} forms, none opened the page"
                            + (f"; no answer to {', '.join(unanswered)}" if unanswered else ""), raw={"requests": sends.sent})

    def _skip_after(self, why: str) -> ValidationResult:
        return self._result("skipped", why, limitation=why)

    async def _holds(self, sends: _Sends, form: Form, controls: list[tuple[str, Pseudo | None]], opened: Callable[..., bool]) -> bool:
        turns = [i % 2 for i in shuffled(READ_REPEATS)]

        async def attack() -> bool | None:
            got = await sends.get(sends.path, form.pseudo(sends.path))
            return opened(got) if got[0] else None

        async def control() -> bool | None:
            got = await sends.get(sends.path, controls[turns.pop()][1])
            return not opened(got) if got[0] else None
        return await follows(attack, control, READ_REPEATS, out_of_step(READ_REPEATS)) is True

    def _confirmed(self, sends: _Sends, form: Form, controls: list[tuple[str, Pseudo | None]], denied: Any, hit: Any, other: Any,
                   who: str) -> ValidationResult:
        path = urlsplit(sends.url).path
        return self._result(
            "confirmed", f"HTTP/2 pseudo-headers that disagree open a refused page: GET {path} with {form.label} ({self.cwe})",
            confidence=0.95, raw={"form": form.label, "path": path, "requests": sends.sent},
            evidence=f"GET {path} is refused over HTTP/2 (HTTP {denied[0]}). {form.about} The same caller then got HTTP {hit[0]} with the "
                     f"content that identity {who!r} may read there, {READ_REPEATS} of {READ_REPEATS} times, and never with "
                     f"{controls[0][0]} or {controls[1][0]}, in a random order. Repair: the front server refuses requests whose "
                     "pseudo-headers are repeated, malformed or differ from Host, and the application checks access itself."
        ).with_artifacts(baseline=artifact_id_of(denied[2]), attack=artifact_id_of(hit[2]), controls=(artifact_id_of(other[2]),))


__all__ = ["DENIED", "Form", "MOST_REQUESTS", "PseudoHeadersValidator", "forms"]
