"""
Server-side template injection (SSTI) confirmation leg (deterministic, in-band
arithmetic differential).

The ssti agent can only GUESS that a parameter is rendered inside a template. This
proves it without executing any OS command: inject a template expression that
multiplies two constants, wrapped in a per-attempt nonce, and check the RESPONSE
for the *product* between the nonce boundaries. If the engine evaluated the
expression, the response contains `<nonce>8633<nonce>`; if the parameter is merely
reflected (ordinary output, or reflected XSS), the response contains the literal
`89*97` instead. The nonce makes an accidental "8633" collision with real page
content essentially impossible, and the boundary proves the engine concatenated
our own delimiter -- so this is a specific proof of template *evaluation*, not
reflection.

Arithmetic evaluation is the confirmation (it proves the injection is real);
deliberately NOT a full RCE payload -- weaponisation (reading env, popping a shell
via the engine's sandbox escape) is a separate, higher-risk step this leg does not
take.

With validators.ssti.execution_proof (off) a confirmation is followed by one more question: does
the engine run its own function for loading an address? execution_proof.py asks it, and only
for the engines that compute the form that was confirmed; nothing leaves a sandbox.

Fires on ssti findings; injects into every query/body parameter. Scope-gated;
active (validators.active_enabled), and a non-GET replay additionally needs
validators.allow_mutating_replay (safety gate).
"""
from __future__ import annotations
from harness import scope_lock

import re
import secrets
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

import httpx

from harness import global_throttle, guardrails
from harness.models import Finding, HttpExchange
from harness.safety_gate import GatedAsyncClient, SafetyGateBlocked
from .routing import LabelRule
from .base import Validator, ValidationResult, artifact_id_of
from .execution_proof import PROVEN, ExecutionProof
from .execution_proof_table import for_syntax
from . import effects as fx
from .injection_targets import (param_targets, mutate, replay_headers, select_targets,
                                coverage_note, tested_inputs)

# Two 2-digit primes -> a distinctive 4-digit product unlikely to appear by
# chance, and one no reasonable page computes for an unrelated reason.
_A, _B = 89, 97
_PRODUCT = str(_A * _B)  # "8633"
_EXPR = f"{_A}*{_B}"
# Template syntaxes across the common engines: Jinja2/Twig, JSP-EL/Freemarker/
# Velocity, Thymeleaf/Ruby, a nested variant, ERB/JSP scriptlet, single-brace.
_SYNTAXES = ("{{%s}}", "${%s}", "#{%s}", "${{%s}}", "<%%= %s %%>", "{%s}")
# The product as a value of its own, not digits inside an id, a hash or a longer number.
_STANDALONE = re.compile(rf"(?<![0-9A-Za-z])(?<!\d[.,]){_PRODUCT}(?![0-9A-Za-z])")
_MAX_PARAMS = 6
_MAX_READBACKS = 12


def _payloads(nonce: str) -> list[str]:
    return [f"{nonce}{syn % _EXPR}{nonce}" for syn in _SYNTAXES]


def _shows_product(body: str | None) -> bool:
    return bool(_STANDALONE.search(body or ""))


def evaluated_marker(payload: str) -> str | None:
    """What an engine that evaluated `payload` writes: the product between the
    payload's own nonce boundaries. None when `payload` is not one of this leg's
    probes (a 6-character nonce, one of _SYNTAXES around _EXPR, the same nonce),
    so a probe of any other shape proves nothing."""
    nonce = payload[:6]
    if len(nonce) < 6 or not nonce.isalnum() or payload[-6:] != nonce:
        return None
    if payload[6:-6] not in {syn % _EXPR for syn in _SYNTAXES}:
        return None
    return f"{nonce}{_PRODUCT}{nonce}"


def judge_ssti_probe(evaluated_seen: bool, payload_seen: bool) -> str:
    """One probe's outcome, pure (the Burp plane's judge): "confirmed" when the
    response carries the evaluated marker and not the raw payload; "candidate"
    when both survived (partial evaluation, or the marker reached the page some
    other way: worth a manual check, never a confirmation); else "rejected"."""
    if evaluated_seen and not payload_seen:
        return "confirmed"
    return "candidate" if evaluated_seen else "rejected"


def _restore_succeeded(outcome) -> tuple[bool, str]:
    """Whether the restore send reached the target and was accepted. A send the
    gate or budget refused, one that errored, and one the target rejected (HTTP 4xx/5xx)
    all leave the planted value in place, so none of them is a restoration."""
    if not getattr(outcome, "executed", False):
        why = getattr(outcome, "outcome", "") or "not sent"
        err = getattr(outcome, "error", "") or ""
        return False, f"not sent: {why}" + (f" ({err})" if err else "")
    if not getattr(outcome, "ok", False):
        return False, f"send failed: {getattr(outcome, 'outcome', '') or 'error'}"
    status = getattr(outcome, "status", None)
    if status is not None and status >= 400:
        return False, f"the target answered HTTP {status}"
    return True, f"HTTP {status}" if status is not None else "sent"


@dataclass
class _SstiRun:
    """One validation's shared request parts, and what its sends and restores have seen so far."""
    finding: Finding
    exchange: HttpExchange
    targets: list[tuple[str, str]]
    coverage: str
    method: str
    session_ref: Any
    request_headers: dict
    readbacks: list[str]
    baseline_product: dict[str, bool] = field(default_factory=dict)
    baseline_reads: dict[str, Any] = field(default_factory=dict)
    # Every attempt to put the captured request back is checked, and any that
    # failed is disclosed on whatever result this call returns.
    residual: list[str] = field(default_factory=list)
    last_plant: str = ""
    answered: int = 0
    # Sends that got no response. A check that never reached the
    # target is not a negative.
    failed: list[str] = field(default_factory=list)
    sends: int = 0
    restores: list = field(default_factory=list)  # accepted restore sends: the original request replayed


class SstiValidator(Validator):
    name = "ssti"
    polling_excluded = True
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("ssti", "template injection"))
    finding_classes = {"ssti", "template injection", "server-side template injection",
                       "server side template injection"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 run_context=None, readback_urls: list[str] | None = None,
                 execution_proof: ExecutionProof | None = None):
        self.execution_proof = execution_proof
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.run_context = run_context
        # Already-discovered, same-origin GET pages that may render a value saved
        # by a separate settings/editor request.  The orchestrator supplies these;
        # the validator never invents routes or crosses origin boundaries.
        self.readback_urls = list(dict.fromkeys(readback_urls or []))[:_MAX_READBACKS]

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and bool(param_targets(exchange))

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "ssti", summary=why,
                                guardrail=guardrail.to_dict() if guardrail else None)

    def _ceiling_held(self, finding: Finding, need: int = 2):
        """G2b: the per-finding write ceiling as the guardrail that refused a stored
        plant (_cleanup_unaffordable), or None when it has room (the budget held it)."""
        try:
            gate = self.run_context.gate
            left, used, _ = gate.mutating_headroom(getattr(finding, "finding_id", "") or "", self.name)
        except Exception:  # boundary: an unreadable gate names no guardrail; the send is still gated
            return None
        if left >= need:
            return None
        if limit := guardrails.finding_limit(gate, getattr(finding, "finding_id", "") or "", self.name, need):
            return limit
        entry = self.name in (gate.config.mutating_ceiling_by_check or {})
        return guardrails.make("ceiling_reached" if used else "ceiling_too_low" if entry
                               else "ceiling_missing", check=self.name, required=need,
                               reason=f"{left} write(s) left; the plant and its restore need {need}")

    def _cleanup_unaffordable(self, finding: Finding, reads: int) -> str | None:
        """Why the run cannot pay for a stored plant AND its restore, or None when it
        can. The restore is a second mutating send plus its own request, and the
        readbacks sit between them: if the per-finding write ceiling or the request
        budget cannot cover all of it, the plant must not be written, because the
        restore would be refused and the planted value would stay behind."""
        run = self.run_context
        if run is None:
            return None
        need = 2 + reads
        remaining = run.budget.remaining
        if remaining is not None and remaining < need:
            return (f"the run's request budget has {remaining} request(s) left; the plant, "
                    f"{reads} readback(s) and the restore need {need}")
        finding_id = getattr(finding, "finding_id", "") or ""
        if finding_id:
            # The gate's public read-only view; anything it cannot
            # answer refuses the plant (fail closed).
            try:
                left, used, ceiling = run.gate.mutating_headroom(finding_id, self.name)
            except Exception:  # boundary: fails closed: refuses with the reason
                return ("the safety gate's mutating-send accounting cannot be read, so the "
                        "restore cannot be guaranteed")
            if limit := guardrails.finding_limit(run.gate, finding_id, self.name, 2):
                return f"the plant and the restore need 2 writes, and {limit.reason}"
            if left < 2:
                return (f"the per-finding write ceiling allows {left} more "
                        f"mutating send(s) ({used}/{ceiling} used); the plant and the restore "
                        f"need 2 (raise validators.mutating_ceiling_by_check.{self.name})")
        return None

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope",
                              guardrails.make("scope", reason=f"host {host!r} out of scope"))
        targets, coverage = select_targets(finding, param_targets(exchange), _MAX_PARAMS, exchange=exchange)
        if not targets:
            return self._skip("no parameter to inject a template expression into")
        run = self._ssti_setup(finding, exchange, targets, coverage)
        await self._ssti_baseline_reads(run)
        for loc, param in targets:
            result = await self._ssti_param(run, loc, param)
            if result is not None:
                return result
        return self._ssti_unconfirmed(run)

    def _ssti_setup(self, finding: Finding, exchange: HttpExchange, targets: list,
                    coverage: str) -> _SstiRun:
        """The session the sends share and, for a write, the same-origin pages a stored plant may render on."""
        method = (exchange.method or "GET").upper()
        headers = replay_headers(exchange)
        from .transport import bind_session
        session_ref, request_headers = bind_session(self.run_context, headers)
        # A stored template setting can be written at one endpoint and evaluated
        # only when a different page renders.  Establish a negative control before
        # changing state, then require the product to appear on the same page after
        # the write.  Credential binding and scope checks remain in RunContext.
        readbacks = []
        if method in ("POST", "PUT", "PATCH"):
            origin = f"{urlsplit(exchange.url).scheme}://{urlsplit(exchange.url).netloc}"
            readbacks = [u for u in self.readback_urls
                         if u.startswith(origin + "/") and u != exchange.url][:_MAX_READBACKS]
        return _SstiRun(finding, exchange, targets, coverage, method, session_ref,
                        request_headers, readbacks)

    async def _ssti_send(self, run: _SstiRun, send_method: str, send_url: str, *, send_body=None,
                         send_headers=None, redirects=0):
        """One send through the run, in this check's session and case."""
        # Only through the run (Validator's no-run guard).
        from harness.run_context import TypedRequest
        return await self.run_context.executor().execute(
            TypedRequest(send_method, send_url, headers=send_headers or {}, body=send_body),
            capability=self.name, session_ref=run.session_ref,
            case_ref=run.finding.finding_id or "", max_redirects=redirects)

    async def _ssti_baseline_reads(self, run: _SstiRun) -> None:
        """Read each rendering page before any plant: whether the product is already there."""
        for read_url in run.readbacks:
            out = await self._ssti_send(run, "GET", read_url, send_headers=run.request_headers,
                                        redirects=2)
            if out.ok:
                run.baseline_product[read_url] = _PRODUCT in (out.body or "")
                run.baseline_reads[read_url] = out

    async def _ssti_restore(self, run: _SstiRun):
        """Replay the captured request. None when no stored plant is in play, else
        (restored, detail) from the send's outcome, never assumed."""
        if not run.readbacks:
            return None
        exchange = run.exchange
        try:
            restore_outcome = await self._ssti_send(run, run.method, exchange.url,
                                                    send_body=exchange.request_body or None,
                                                    send_headers=run.request_headers, redirects=2)
        except (SafetyGateBlocked, httpx.HTTPError) as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        else:
            ok, detail = _restore_succeeded(restore_outcome)
            if ok:
                run.restores.append(restore_outcome)
        if not ok:
            run.residual.append(detail)
        return ok, detail

    def _ssti_finish(self, run: _SstiRun, result: ValidationResult) -> ValidationResult:
        """The result with its tested inputs and any restore that failed disclosed."""
        # Every send from here on targets `targets` only.
        result.tested_parameters = tested_inputs(run.finding, run.targets)
        if not run.residual:
            return result
        note = (f"RESIDUAL STATE: the original captured request was NOT restored "
                f"({'; '.join(dict.fromkeys(run.residual))}). The target may still hold the "
                f"injected value `{run.last_plant}` at {run.exchange.url} and the pages that render "
                f"it; restore it manually.")
        return replace(result, summary=f"{result.summary} [{note.split(':')[0]}: original "
                                       f"setting NOT restored]",
                       evidence=f"{result.evidence} {note}".strip())

    async def _ssti_param(self, run: _SstiRun, loc: str, param: str) -> ValidationResult | None:
        """Every payload in one parameter; the first decisive result, or None."""
        payloads = _payloads(secrets.token_hex(3))
        # Some preference fields hold an expression fragment (for example
        # `user.name`) that the server later places inside its own template
        # delimiters.  A plain arithmetic expression is the correct benign
        # probe for that shape; the baseline read above supplies its nonce-like
        # collision control.
        contextual = any(token in param.lower() for token in
                         ("template", "display", "format", "expression", "view"))
        if contextual and run.readbacks:
            payloads.insert(0, _EXPR)
        for payload in payloads:
            result = await self._ssti_payload(run, loc, param, payload)
            if result is not None:
                return result
        return None

    async def _ssti_payload(self, run: _SstiRun, loc: str, param: str,
                            payload: str) -> ValidationResult | None:
        """Plant one payload, look for its product, then put the captured request back."""
        nonce = payload[:6]
        evaluated = f"{nonce}{_PRODUCT}{nonce}"
        if run.readbacks:
            # Do not write a plant the run cannot afford to take back.
            unaffordable = self._cleanup_unaffordable(
                run.finding, len(run.readbacks) + 2 if payload == _EXPR else 0)
            if unaffordable:
                held = self._ceiling_held(run.finding)
                return self._ssti_finish(run, ValidationResult(
                    self.name, "inconclusive" if run.answered else "blocked", "ssti",
                    confidence=0.0,
                    summary=f"Stored SSTI check NOT completed: {unaffordable}, so the plant "
                            f"would be written without a guaranteed restore and was refused. "
                            f"This is not a negative result.",
                    evidence=f"{run.answered} plant(s) were sent and restored before the run "
                             f"ran out of room to restore another.",
                    guardrail=held.to_dict() if held else None))
        outcome, stop = await self._ssti_plant(run, loc, param, payload)
        if stop is not None:
            return stop
        if outcome is None:
            return None
        run.answered += 1
        if evaluated in (outcome.body or ""):
            return await self._ssti_reflected(run, loc, param, payload, outcome)
        if payload == _EXPR and run.readbacks and (outcome.status or 0) < 400:
            stored = await self._ssti_stored(run, loc, param)
            if stored is not None:
                return stored
        await self._ssti_restore(run)
        return None

    async def _ssti_plant(self, run: _SstiRun, loc: str, param: str, payload: str):
        """Send the plant: (answered outcome, None), (None, a result that ends the check) or
        (None, None) when it got no response (recorded, and the restore attempted)."""
        url, body = mutate(run.exchange, loc, param, payload)
        run.last_plant = payload if run.readbacks else run.last_plant
        run.sends += 1
        try:
            outcome = await self._ssti_send(run, run.method, url, send_body=body or None,
                                            send_headers=run.request_headers, redirects=2)
            if not outcome.executed:
                declined = f"SSTI replay declined: {outcome.outcome}" + (
                    f" ({outcome.error})" if getattr(outcome, "error", "") else "")
                held = guardrails.from_outcome(outcome)
                if not run.answered:
                    return None, self._ssti_finish(run, self._skip(
                        declined, guardrails.Guardrail.from_dict(held)))
                # Refused after answered sends (e.g. the mutating ceiling):
                # the payloads not yet sent are untested, so no negative.
                return None, self._ssti_finish(run, ValidationResult(
                    self.name, "inconclusive", "ssti", confidence=0.0,
                    summary=f"SSTI check incomplete: {declined}; not a negative result",
                    evidence=f"{run.answered} answered send(s) showed no evaluated product "
                             f"before the rest were refused.", guardrail=held))
            if not outcome.ok:
                error = getattr(outcome, "error", "") or ""
                run.failed.append(f"{loc} {param!r}: {outcome.outcome}"
                                  + (f" ({error})" if error else ""))
                # the plant may have landed even though no response came back
                await self._ssti_restore(run)
                return None, None
        except SafetyGateBlocked as e:
            return None, self._ssti_finish(run, self._skip("mutating SSTI replay not authorized "
                                                           "(set validators.allow_mutating_replay)",
                                                           guardrails.from_authorization(e.decision)))
        except httpx.HTTPError as exc:
            run.failed.append(f"{loc} {param!r}: {type(exc).__name__}")
            await self._ssti_restore(run)
            return None, None
        return outcome, None

    async def _ssti_reflected(self, run: _SstiRun, loc: str, param: str, payload: str,
                              outcome) -> ValidationResult:
        """The product came back in the answer: confirmed, with its proof exchanges."""
        nonce = payload[:6]
        evaluated = f"{nonce}{_PRODUCT}{nonce}"
        exchange = run.exchange
        restore = await self._ssti_restore(run)
        # Ticket 6 proof exchanges, never verdict inputs. A stored plant
        # names its restore as the baseline and sends no control: another
        # write could leave no room for the restore.
        proof_control = proof_baseline = None
        if restore:
            proof_baseline = run.restores[-1] if restore[0] else None
        else:
            # Control: the nonce-wrapped expression without template
            # syntax, named only when it was not evaluated. Baseline: the
            # original request replayed, sent last. Outside a run they
            # would name nothing, so they are not sent.
            control_url, control_body = mutate(exchange, loc, param, f"{nonce}{_EXPR}{nonce}")
            try:
                proof_control = await self._ssti_send(run, run.method, control_url,
                                                       send_body=control_body or None,
                                                       send_headers=run.request_headers, redirects=2)
                proof_baseline = await self._ssti_send(run, run.method, exchange.url,
                                                       send_body=exchange.request_body or None,
                                                       send_headers=run.request_headers, redirects=2)
            except (SafetyGateBlocked, httpx.HTTPError):
                pass
            if proof_control is not None and (
                    not proof_control.ok or evaluated in (proof_control.body or "")):
                proof_control = None
        result = ValidationResult(
            self.name, "confirmed", "ssti", confidence=0.95,
            summary=f"SSTI confirmed: a template expression in the {loc} parameter {param!r} "
                    f"was evaluated server-side.",
            evidence=f"Injected `{payload}`; the response contained the evaluated product "
                     f"`{evaluated}` (not the literal `{_EXPR}`), proving template evaluation.",
            impact_facts={"code_execution": True},
        ).with_artifacts(baseline=proof_baseline, attack=outcome, controls=[proof_control])
        if self.execution_proof is not None:
            result = await self._ssti_runs_functions(run, loc, param, payload, result)
        return self._ssti_finish(run, result)

    async def _ssti_runs_functions(self, run: _SstiRun, loc: str, param: str, payload: str,
                                   result: ValidationResult) -> ValidationResult:
        """`result`, already confirmed, with what the execution proof adds to it. It never takes
        anything away: an engine without a loading function stays at the computed product."""
        assert self.execution_proof is not None
        syntax = next((s for s in _SYNTAXES if s % _EXPR == payload[6:-6]), "")
        nonce = secrets.token_hex(3)

        def build(text: str):
            run.last_plant = f"{nonce}{text}{nonce}"
            url, body = mutate(run.exchange, loc, param, run.last_plant)
            return run.method, url, replay_headers(run.exchange), body

        def came_back(answer: str, address: str) -> bool:
            places = re.findall(f"{nonce}(.{{0,2000}}?){nonce}", answer, re.DOTALL)
            return bool(places) and all(address in place for place in places)
        shown = await self.execution_proof.examine(
            self.run_context, run.exchange, f"the {loc} parameter {param!r}", for_syntax(syntax), build,
            case_ref=run.finding.finding_id or "", max_redirects=2, came_back=came_back)
        if shown.unrestored:
            run.residual.append(shown.unrestored)
        sent = (f" Payload: `{shown.payload}`. {shown.requests} requests." if shown.verdict == PROVEN else
                f" {shown.requests} requests." if shown.requests else "")
        added = replace(result, evidence=f"{result.evidence} {shown.sentence}{sent}")
        if shown.verdict != PROVEN or shown.entry is None:
            return replace(added, limitation=f"{added.limitation} {shown.sentence}".strip())
        return replace(added, summary=f"{added.summary} It also runs functions: {shown.entry.does} (one call to our "
                                      f"own listener, {shown.entry.name}).",
                       control_artifact_ids=added.control_artifact_ids
                       + tuple(i for i in map(artifact_id_of, shown.controls) if i))

    async def _ssti_stored(self, run: _SstiRun, loc: str, param: str) -> ValidationResult | None:
        """Read each rendering page after the plant, put the original setting back and
        read again: confirmed when the product was there because of the plant. A number that
        merely is new on the page (an order total, a counter, an id) stays, or does not
        hold for two reads."""
        async def read(url):
            out = await self._ssti_send(run, "GET", url, send_headers=run.request_headers, redirects=2)
            return out if out.ok and out.status is not None and 200 <= out.status < 300 else None

        shown = []
        for url in run.readbacks:
            if url not in run.baseline_reads or run.baseline_product.get(url, False):
                continue
            first = await read(url)
            if first is None or not _shows_product(first.body):
                continue
            again = await read(url)
            if again is not None and _shows_product(again.body):
                shown.append((url, first))
        if not shown:
            return None
        restore = await self._ssti_restore(run)
        restored = bool(restore and restore[0])
        # Say only what the restore send actually achieved.
        replayed = (f"The original captured setting was replayed afterward ({restore[1]})."
                    if restore and restored else
                    f"The original captured setting was NOT restored{f' ({restore[1]})' if restore else ''}.")
        for url, rendered in shown:
            after = await read(url) if restored else None
            if restored and (after is None or _PRODUCT in (after.body or "")):
                continue
            gone = "and lacked it again once the original was back" if restored else "on two reads"
            return self._ssti_finish(run, ValidationResult(
                self.name, "confirmed", "ssti", confidence=0.95,
                summary=(f"Stored SSTI confirmed: the {loc} parameter {param!r} "
                         "was evaluated on a separate rendered page."),
                evidence=(f"Baseline `{url}` lacked `{_PRODUCT}`; after saving "
                          f"`{_EXPR}`, the rendered page contained `{_PRODUCT}` {gone}. "
                          f"{replayed}"
                          + (" Execution proof not tested: it covers only an input whose own answer "
                             "shows the computed product." if self.execution_proof is not None else "")),
                impact_facts={"code_execution": True},
            # Ticket 6: the original setting replayed (baseline), the page after the
            # plant (attack), the page before it and after the restore (controls).
            ).with_artifacts(baseline=run.restores[-1] if restored else None,
                             attack=rendered, controls=[run.baseline_reads.get(url), after]))
        return self._ssti_finish(run, ValidationResult(
            self.name, "inconclusive", "ssti", confidence=0.0,
            summary=f"Stored SSTI not shown: `{_PRODUCT}` appeared on {len(shown)} page(s) after the {loc} "
                    f"parameter {param!r} was saved, but did not go away with it.",
            evidence=f"The number was still there, or the page was not answered, after the original setting "
                     f"was sent back. {replayed}"))

    def _ssti_unconfirmed(self, run: _SstiRun) -> ValidationResult:
        """No product seen: inconclusive when a send got no response, else not_confirmed."""
        if run.failed:
            return self._ssti_finish(run, ValidationResult(
                self.name, "inconclusive", "ssti", confidence=0.0,
                summary=f"SSTI check incomplete: {len(run.failed)} of {run.sends} send(s) got no response "
                        f"({'; '.join(dict.fromkeys(run.failed[:3]))}); not a negative result",
                evidence=f"{run.answered} answered send(s) showed no evaluated product, but a send that "
                         f"never reached the target cannot show one."))
        return self._ssti_finish(run, ValidationResult(
            self.name, "not_confirmed", "ssti", confidence=0.0,
            summary="No template expression was evaluated -- parameters are reflected literally, if at all",
            evidence=f"Tried {len(run.targets)} parameter(s) across {len(_SYNTAXES)} engine syntaxes; "
                     f"the arithmetic product never appeared between the nonce boundaries."
                     + coverage_note(run.coverage, run.finding, run.exchange),
            control_outcome=run.coverage))
