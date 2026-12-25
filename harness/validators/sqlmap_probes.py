"""sqlmap's harness-side probes: the boolean differential and the error/UNION technique
reproduction, as a mixin of SqlmapValidator (self.name, self.run_context).

Each driver calls named steps; the per-call request parts and tallies are the
dataclasses below, passed explicitly.
"""
from __future__ import annotations
import hashlib
import json as _json
import secrets
from dataclasses import dataclass, field, replace
from itertools import combinations, pairwise
from typing import Any
from urllib.parse import urlsplit, parse_qsl

import httpx

from harness.control_outcome import CONTROL_NOT_RUN, INCONCLUSIVE, PARTIAL_COVERAGE
from harness.models import Finding, HttpExchange
from .base import ValidationResult
from .impact_count import ImpactCount, counting_enabled
from .probe_refusal import turned_away
from .request_inputs import body_inputs, is_pointer, untested_inputs
from .sqlmap_policy import (
    _ERROR_PROBE_SENDS, _TECHNIQUE_PROBE_CAPABILITY, _TOOL_CAPABILITY, _UNION_PROBE_MIN_SENDS, WRITE_METHODS,
)
from .sqlmap_params import (
    boolean_probe_payloads, _content_type_of, _csrf_field_name, _error_probe_values, _extract_token,
    _form_top_level_params, _inferred_content_type_for_body, _json_top_level_params, _looks_like_auth_request, _looks_like_json,
    _mutate_form_param, _mutate_json_param, _mutate_query_param, _query_top_level_params,
    _responses_differ,
)
from .sqlmap_signals import _looks_like_db_error, _looks_like_db_syntax_error, _text_has_db_error_markers
from .sqlmap_report import _payload_boundary, _point_label, _union_column_count

# The boolean probe's measured impact: of the parameters compared, those whose
# truth-value flip changed the answer the same stable way the confirming one did.
IMPACT_PARAMS = "parameters answered a stable truth-value differential"


def _repeat_orders(copies: int = 3) -> tuple[str, ...]:
    """The orders the repeats of a differing pair (A, B) may take: `copies` more of each.

    Left out are those a regular change of the page would match: with the first pair in
    front, an order that repeats itself every four sends or fewer, or has under five runs
    (a change that lasts for a while covers one run, or one end)."""
    found = []
    for places in combinations(range(2 * copies), copies):
        order = "".join("A" if i in places else "B" for i in range(2 * copies))
        full = "AB" + order
        regular = any(all(full[i] == full[i + p] for i in range(len(full) - p)) for p in (1, 2, 3, 4))
        if not regular and 1 + sum(x != y for x, y in pairwise(full)) >= 5:
            found.append(order)
    return tuple(found)


_REPEAT_ORDERS = _repeat_orders()


@dataclass(frozen=True)
class _BooleanProbeSetup:
    """What every boolean-probe send of one exchange shares: the capture, its body, headers and payloads."""
    exchange: HttpExchange
    body: str
    body_kind: str | None
    content_type: str
    inferred_ct: str | None
    headers: dict[str, str]
    true_payload: str
    false_payload: str
    writes: list[str] = field(default_factory=list)     # the methods of the non-GET probes sent
    case: str = ""      # the finding's id: seeds the repeat order, pays for a write's repeats
    again: bool = False     # the second comparison (_boolean_probe_again): its own marker and order


def _with_writes(result: ValidationResult | None, setup: _BooleanProbeSetup) -> ValidationResult | None:
    """`result` saying how often a write was sent, and what that may have left behind."""
    if result is None or not setup.writes:
        return result
    exchange, times = setup.exchange, len(setup.writes)
    note = f"; {setup.writes[0]} {urlsplit(exchange.url).path or '/'} was sent {times} time(s)"
    location = next((v for k, v in (exchange.response_headers or {}).items() if k.lower() == "location"), "")
    here = urlsplit(exchange.url).path.rstrip("/") + "/"
    if exchange.response_status == 201 or urlsplit(location or "").path.startswith(here):
        note += f", and the captured one created an object: up to {times} new entries may have been left behind"
    result.evidence += note
    return result


@dataclass
class _BooleanProbeTally:
    """What the boolean probe has seen so far across the parameters it tried."""
    error_anomalies: list[str] = field(default_factory=list)
    attempts: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    doubts: list[str] = field(default_factory=list)         # a difference that did not hold
    turned_away: list[str] = field(default_factory=list)    # never reached the parameter
    not_tried: int = 0                                      # parameters past the cap
    had_clean_comparison: bool = False
    cmd_desc: list[str] = field(default_factory=list)
    count: ImpactCount = field(default_factory=lambda: ImpactCount(IMPACT_PARAMS))


@dataclass(frozen=True)
class _Compared:
    """One parameter's true and false answers. `order` is the whole send order once every
    repeat agreed: only that is the boolean probe's oracle. `doubt` says why a difference
    that was seen does not count."""
    a: Any
    b: Any
    order: str = ""
    doubt: str = ""
    failed: str = ""    # the error of the repeat that ended the comparison

    @property
    def holds(self) -> bool:
        return bool(self.order)


def _repeat_order(setup: _BooleanProbeSetup, location: str, param: str) -> str:
    """This case's repeat order: no writer knows it, and the same case draws it again."""
    seed = f"{setup.case or setup.exchange.url}|{location}|{param}"
    drawn = int(hashlib.sha256(seed.encode()).hexdigest(), 16)
    # The second comparison takes any order but the first one's.
    step = 1 + drawn // len(_REPEAT_ORDERS) % (len(_REPEAT_ORDERS) - 1) if setup.again else 0
    return _REPEAT_ORDERS[(drawn + step) % len(_REPEAT_ORDERS)]


def _boolean_probe_setup(exchange: HttpExchange, body: str, body_kind: str | None,
                         content_type: str, case: str = "") -> _BooleanProbeSetup:
    """The headers the probes send and a fresh marker's tautology/contradiction pair."""
    headers = {
        k: v for k, v in exchange.request_headers.items()
        if k.lower() not in ("host", "content-length")
    }
    # Ensure a JSON/form body carries the Content-Type the server needs to
    # parse it -- without this, a capture that lacked the header (e.g.
    # request_headers={}) makes every payload return an identical
    # unparsed-body response, silently defeating the differential. See
    # _inferred_content_type_for_body for the full root-cause note.
    inferred_ct = _inferred_content_type_for_body(body, content_type)
    if inferred_ct is not None:
        headers["Content-Type"] = inferred_ct
    marker = "zq" + secrets.token_hex(4)
    true_payload, false_payload = boolean_probe_payloads(marker)
    return _BooleanProbeSetup(exchange, body, body_kind, content_type, inferred_ct, headers,
                              true_payload, false_payload, case=case)


def _boolean_probe_targets(setup: _BooleanProbeSetup, location: str,
                           param: str) -> tuple[str, str, str, str] | None:
    """(url A, url B, body A, body B) with `param` set to each payload; None when it cannot be mutated."""
    exchange, body = setup.exchange, setup.body
    if location == "query":
        url_a = _mutate_query_param(exchange.url, param, setup.true_payload)
        url_b = _mutate_query_param(exchange.url, param, setup.false_payload)
        if url_a is None or url_b is None:
            return None
        return url_a, url_b, body, body
    mutate = _mutate_json_param if setup.body_kind == "json" else _mutate_form_param
    body_a = mutate(body, param, setup.true_payload)
    body_b = mutate(body, param, setup.false_payload)
    if body_a is None or body_b is None:
        return None
    return exchange.url, exchange.url, body_a, body_b


@dataclass(frozen=True)
class _TechniqueProbeSetup:
    """What every technique-probe send shares: the capture, the probed parameter, headers and case."""
    exchange: HttpExchange
    method: str
    location: str
    param: str
    body: str
    headers: dict[str, str]
    case_key: str | None


def _technique_probe_original(exchange: HttpExchange, point: dict) -> str | None:
    """The probed parameter's captured value as text; None when it is absent or not a scalar."""
    location, param = point["place"], point["parameter"]
    body = exchange.request_body or ""
    if location == "query":
        values = dict(parse_qsl(urlsplit(exchange.url).query, keep_blank_values=True))
    elif location == "body_json":
        try:
            values = _json.loads(body)
        except ValueError:
            return None
    else:
        values = dict(parse_qsl(body, keep_blank_values=True))
    if (not isinstance(values, dict) or param not in values
            or isinstance(values[param], (dict, list, bool))):
        return None
    return "" if values[param] is None else str(values[param])


def _returns_marker(response, marker: str) -> bool:
    """Whether a non-error JSON answer carries `marker` as a whole string value."""
    def walk(value):
        if isinstance(value, dict):
            return any(walk(v) for v in value.values())
        if isinstance(value, list):
            return any(walk(v) for v in value)
        return isinstance(value, str) and value == marker
    try:
        return response.status_code < 400 and walk(response.json())
    except ValueError:
        return False


class SqlmapProbes:
    """The probe methods SqlmapValidator inherits; they read only self.name and self.run_context."""
    name: str
    run_context: Any

    async def _technique_probe(self, finding: Finding, exchange: HttpExchange,
                               point: dict, technique: str,
                               count: ImpactCount | None = None) -> ValidationResult | None:
        """Harness-side reproduction of an error-based or UNION point on one parameter.

        The harness's own payloads only. sqlmap's reported payload is read for the
        injection context (the characters that close the value, e.g. ' or ') and,
        for UNION, the column count; it is never sent.

        error: a breaking value (an unbalanced quote) and a well-formed control that
          is not the original value (the quote doubled; in a numeric context the
          number minus zero), each sent twice. Confirmed only when a DB *syntax* error
          signature answers both breaking sends and no DB error answers either control
          or the baseline. A generic 500, or a driver/ORM type-conversion message that
          a parameterized query also gives, is no signature.
        union: one UNION SELECT per column carrying a fresh marker in that column.
          Confirmed when the marker comes back as a JSON value on two sends and an
          echo control (the marker sent as the plain value) does not return it.

        None when the point cannot be reproduced this way, the evidence is not there,
        or a send failed at the transport (the tool-reported lead stays).

        `count` (the reported points' measured impact) gains one trial per point
        whose attack was sent, a hit when it reproduced; a ceiling refusal or a
        failed send stops it."""
        original = _technique_probe_original(exchange, point)
        if original is None:
            return None
        boundary = _payload_boundary(point.get("payload", ""))
        if boundary is None:
            return None
        quote = "'" if "'" in boundary else '"' if '"' in boundary else ""
        values_for_error = _error_probe_values(original, quote) if technique == "error" else None
        if technique == "error" and values_for_error is None:
            return None
        setup = self._technique_probe_setup(finding, exchange, point, technique)
        if setup is None:
            if count is not None:
                count.stop("the case's mutating ceiling")
            return None
        label = _point_label(point)
        try:
            baseline = await self._technique_probe_send(setup)
            if (baseline.status_code >= 500 or _looks_like_db_error(baseline)
                    or _looks_like_db_syntax_error(baseline)):
                return None
            if values_for_error is not None:  # the error technique
                found = await self._technique_error_probe(setup, label, values_for_error)
            else:
                found = await self._technique_union_probe(setup, label, point, original, boundary,
                                                          baseline)
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            if count is not None:
                count.stop(f"a send was refused or failed ({exc})")
            return None
        if count is not None:
            count.add(found is not None)
        if found is None:
            return None
        evidence, attack, control = found
        return ValidationResult(
            self.name, "confirmed", finding.vulnerability_class, confidence=0.9,
            summary=evidence, evidence=evidence,
            command=[f"{technique}-probe {setup.method} {exchange.url} param={label}"],
            impact_facts={"data_read": True} if technique == "union" else None,
        ).with_artifacts(baseline=baseline, attack=attack, controls=[control])

    def _technique_probe_setup(self, finding: Finding, exchange: HttpExchange, point: dict,
                               technique: str) -> _TechniqueProbeSetup | None:
        """The sends' shared request parts; None when a mutating probe lacks the case's headroom."""
        method = exchange.method.upper()
        # A mutating reproduction (a POST; writes never get here) counts against the
        # case's mutating ceiling (SafetyGate._reserve_mutating, keyed by the case).
        # Without the whole minimum sequence's headroom nothing is sent; a refusal
        # part-way is a transport refusal below (the tool-reported lead stays).
        from harness.run_context import case_ref_of
        from harness.safety_gate import ActionRiskTier
        case_key = finding.finding_id or case_ref_of(self.run_context)
        gate = self.run_context.gate
        if gate.classify(method) == ActionRiskTier.MUTATING:
            if not case_key:
                return None
            needed = _ERROR_PROBE_SENDS if technique == "error" else _UNION_PROBE_MIN_SENDS
            if gate.mutating_headroom(case_key, _TECHNIQUE_PROBE_CAPABILITY)[0] < needed:
                return None
        body = exchange.request_body or ""
        headers = {k: v for k, v in exchange.request_headers.items()
                   if k.lower() not in {"host", "content-length"}}
        inferred_ct = _inferred_content_type_for_body(body, _content_type_of(exchange))
        if inferred_ct is not None:
            headers["Content-Type"] = inferred_ct
        return _TechniqueProbeSetup(exchange, method, point["place"], point["parameter"], body,
                                    headers, case_key)

    async def _technique_probe_send(self, setup: _TechniqueProbeSetup, value=None):
        """One send through the run: the captured request, or `value` in the probed parameter."""
        url, probe_body = setup.exchange.url, setup.body
        if value is not None:
            mutated_url: str | None = url
            mutated_body: str | None = probe_body
            if setup.location == "query":
                mutated_url = _mutate_query_param(url, setup.param, value)
            else:
                mutate = _mutate_json_param if setup.location == "body_json" else _mutate_form_param
                mutated_body = mutate(setup.body, setup.param, value)
            if mutated_url is None or mutated_body is None:
                raise ValueError("the parameter could not be mutated")
            url, probe_body = mutated_url, mutated_body
        # Only through the run (Validator's no-run guard).
        from harness.run_context import TypedRequest
        from .transport import bind_session
        session, request_headers = bind_session(self.run_context, setup.headers)
        answer = await self.run_context.executor().execute(
            TypedRequest(setup.method, url, headers=request_headers, body=probe_body or None),
            capability=_TECHNIQUE_PROBE_CAPABILITY, session_ref=session,
            case_ref=setup.case_key)
        if not answer.ok:
            raise httpx.TransportError(answer.error or answer.outcome)
        return answer.to_httpx_response(setup.method, url)

    async def _technique_error_probe(self, setup: _TechniqueProbeSetup, label: str,
                                     values_for_error: tuple[str, str]):
        """Breaking and control values, each sent twice; (evidence, attack, control) or None."""
        breaking, balanced = values_for_error
        attack = await self._technique_probe_send(setup, breaking)
        control = await self._technique_probe_send(setup, balanced)
        repeat_control = await self._technique_probe_send(setup, balanced)
        repeat_attack = await self._technique_probe_send(setup, breaking)
        if not (_looks_like_db_syntax_error(attack)
                and _looks_like_db_syntax_error(repeat_attack)
                and not any(_looks_like_db_error(r) or _looks_like_db_syntax_error(r)
                            for r in (control, repeat_control))
                and control.status_code < 500 and repeat_control.status_code < 500):
            return None
        evidence = (f"{label}: breaking value {breaking!r} answered a DB syntax error "
                    f"signature (HTTP {attack.status_code}) on both sends; the control "
                    f"{balanced!r} (HTTP {control.status_code}) and the baseline did not")
        return evidence, attack, control

    async def _technique_union_probe(self, setup: _TechniqueProbeSetup, label: str, point: dict,
                                     original: str, boundary: str, baseline):
        """An echo control, then one UNION SELECT per column; (evidence, attack, control) or None."""
        columns = _union_column_count(point.get("payload", ""))
        if not columns:
            return None
        marker = "hx" + secrets.token_hex(10)
        control = await self._technique_probe_send(setup, marker)  # an endpoint that echoes its input
        if _returns_marker(baseline, marker) or _returns_marker(control, marker):
            return None
        attack, hit = None, 0
        for column in range(columns):
            exprs = ["NULL"] * columns
            exprs[column] = f"'{marker}'"
            value = f"{original}{boundary} UNION ALL SELECT {','.join(exprs)}-- "
            trial = await self._technique_probe_send(setup, value)
            if _returns_marker(trial, marker):
                if _returns_marker(await self._technique_probe_send(setup, value), marker):
                    attack, hit = trial, column + 1
                break
        if attack is None:
            return None
        evidence = (f"{label}: a fresh marker in UNION column {hit} of {columns} came back "
                    "as a column value on two sends; the echo control and the baseline "
                    "did not return it")
        return evidence, attack, control

    # Cap on how many parameters this fallback probes per exchange -- this
    # is a bounded, opt-in active check (same philosophy as
    # recon_validator.py's own request caps and scope_discovery.py's
    # max_new_requests_per_trigger), not an unattended full-surface scan.
    # Query-string params are tried before body params: a GET-style
    # id/filter/search param is at least as common an injection point as
    # anything in a POST body, and this ordering means a cheap, common
    # case doesn't get starved out by a body with many unrelated fields.
    _MAX_PROBE_PARAMS = 5

    async def _boolean_probe_fallback(
        self, finding: Finding, exchange: HttpExchange,
        only_params: list[tuple[str, str]] | None = None, count: ImpactCount | None = None,
    ) -> ValidationResult | None:
        """Dependency-free confirmation for SQL injection when sqlmap isn't
        installed. NOT limited to credential/auth fields -- SQLi is not an
        auth-only bug class (see agents/sqli_agent.py's own prompt: id,
        sort/filter, search-box parameters are at least as common a real
        injection point). Enumerates query-string parameters and top-level
        JSON/form body parameters (capped at _MAX_PROBE_PARAMS total), and
        for each sends two requests (eight when they differ: each is repeated
        three times, in an order the case draws; and eight more with a new
        marker before it confirms), identical to the original
        exchange except for that one parameter's value:

          A (tautology):  <marker>' OR '1'='1' --   -- true whatever the field holds
          B (contradiction): <marker>' OR '1'='2' -- -- same syntax, false predicate

        <marker> is a fresh random token shared by A and B. Without it B reduces
        to `field = ''`, which a stored empty value matches: live-v8's target
        held an account registered with an empty email, so both probes logged in.

        Confirmation is a response differential between A and B: a status-
        code difference is always meaningful; otherwise (most non-auth
        endpoints return 200 regardless of the injected predicate) a
        relative response-length delta is used instead, the standard
        boolean-blind signal when there's no simple success/failure status
        code to key off (see _responses_differ). This is the textbook
        definition of confirmed boolean-blind injection: the same syntax
        with the truth value flipped changes the outcome, so it isn't the
        syntax alone (a broken query would fail both identically) that
        changed it.

        `only_params` ((location, name) pairs with location query, body_form or
        body_json) restricts the candidates to those parameters, so a tool's
        reported injection point is replayed without probing the others.

        Measured impact: in active mode, once a parameter confirms (the verdict),
        the remaining candidates are compared too and the result carries how many
        of the parameters compared answered the same differential. A refused or
        failed send ends that count, never the verdict. A caller's `count` (the
        reported points) receives each comparison instead and stamps it itself.

        Returns None (not a ValidationResult) when there are no query or
        body parameters to mutate at all -- the caller falls back to a
        plain "sqlmap not found" error in that case, since this probe's
        scope is deliberately bounded, not a full sqlmap replacement.
        """
        content_type = _content_type_of(exchange)
        body = exchange.request_body or ""
        body_kind, candidates = self._boolean_probe_candidates(exchange, content_type, body, only_params)
        if not candidates:
            return None
        setup = _boolean_probe_setup(exchange, body, body_kind, content_type, finding.finding_id or "")
        # Baseline check so an endpoint that already returns DB-error-
        # shaped text for perfectly ordinary input doesn't get flagged
        # just for continuing to do so under a mutated value.
        baseline_already_errors = _text_has_db_error_markers(exchange.response_body or "")
        tally = _BooleanProbeTally() if count is None else _BooleanProbeTally(count=count)
        tally.not_tried = max(len(candidates) - self._MAX_PROBE_PARAMS, 0)
        candidates = candidates[: self._MAX_PROBE_PARAMS]
        if only_params is None:     # nested and unreadable inputs, which this probe does not reach
            tally.not_tried += sum(map(is_pointer, body_inputs(exchange))) + len(untested_inputs(exchange))
        for i, (location, param) in enumerate(candidates):
            confirmed = await self._boolean_probe_param(
                finding, setup, location, param, baseline_already_errors, tally, again=count is None)
            if confirmed is None:
                continue
            if count is None and await self._boolean_probe_count_rest(setup, candidates[i + 1:],
                                                                      tally.count):
                tally.count.stamp(confirmed)
            return _with_writes(confirmed, setup)
        return _with_writes(self._boolean_probe_verdict(finding, tally), setup)

    async def _boolean_probe_count_rest(self, setup: _BooleanProbeSetup,
                                        rest: list[tuple[str, str]], count: ImpactCount) -> bool:
        """Compare the candidates after the confirming one, for the measured impact only.

        Active mode only, and never on a write method; False (nothing sent, no count) otherwise.
        The confirming parameter's own baseline replay is not repeated here."""
        if (not counting_enabled(self.run_context)
                or setup.exchange.method.upper() in WRITE_METHODS):
            return False
        for location, param in rest:
            if count.stopped:
                break
            targets = _boolean_probe_targets(setup, location, param)
            if targets is None:
                continue
            try:
                pair = await self._boolean_probe_pairs(setup, location, param, targets)
            except httpx.HTTPError as exc:
                count.stop(f"a send was refused or failed ({exc})")
                break
            except Exception as exc:  # boundary: a counting send never changes the verdict
                count.stop(f"a send failed ({type(exc).__name__})")
                break
            if pair.failed:
                count.stop(f"a send was refused or failed ({pair.failed})")
                break
            count.add(pair.holds)
        return True

    def _boolean_probe_candidates(
        self, exchange: HttpExchange, content_type: str, body: str,
        only_params: list[tuple[str, str]] | None,
    ) -> tuple[str | None, list[tuple[str, str]]]:
        """The body kind (json, form or None) and the (location, name) parameters that can be probed."""
        candidates: list[tuple[str, str]] = [("query", p) for p in _query_top_level_params(exchange.url)]
        body_kind = None
        if body:
            if _looks_like_json(body, content_type):
                body_kind = "json"
                candidates += [("body", p) for p in _json_top_level_params(body)]
            elif "form" in content_type.lower() or (
                not content_type and "=" in body and not body.strip().startswith(("{", "["))
            ):
                body_kind = "form"
                candidates += [("body", p) for p in _form_top_level_params(body)]
        if only_params is not None:
            wanted = set(only_params)
            candidates = [(loc, p) for loc, p in candidates
                          if (("query" if loc == "query" else f"body_{body_kind}"), p) in wanted]
        return body_kind, candidates

    async def _boolean_probe_param(
        self, finding: Finding, setup: _BooleanProbeSetup, location: str, param: str,
        baseline_already_errors: bool, tally: _BooleanProbeTally, again: bool = True,
    ) -> ValidationResult | None:
        """Probe one parameter; the confirmed result, or None after recording the attempt in `tally`.
        `again`: a difference must hold twice. False for a point sqlmap itself reported, where
        this is already the second look."""
        targets = _boolean_probe_targets(setup, location, param)
        if targets is None:
            return None
        exchange = setup.exchange
        label = f"{location}:{param}"
        tally.cmd_desc = [f"boolean-probe {exchange.method.upper()} {exchange.url} param={label}"]
        try:
            pair = await self._boolean_probe_pairs(setup, location, param, targets)
            if pair.holds and again:
                pair = await self._boolean_probe_again(setup, location, param, pair)
        except httpx.HTTPError as e:
            tally.errors.append(f"{label}: probe failed ({e})")
            tally.count.stop(f"a send was refused or failed ({e})")
            return None
        resp_a, resp_b = pair.a, pair.b
        if not pair.holds and (away := self._both_turned_away(setup, resp_a, resp_b)):
            tally.turned_away.append(f"{label}: {away}")
            return None
        tally.had_clean_comparison = True
        if pair.failed:
            tally.count.stop(f"a send was refused or failed ({pair.failed})")
        else:
            tally.count.add(pair.holds)

        evidence = (
            f"{label}: tautology ({setup.true_payload}) -> HTTP {resp_a.status_code} "
            f"({len(resp_a.content)}b); contradiction ({setup.false_payload}) -> "
            f"HTTP {resp_b.status_code} ({len(resp_b.content)}b)"
        )
        if pair.doubt:
            tally.doubts.append(f"{evidence}; {pair.doubt}")
        elif pair.holds:
            evidence += f"; every one of {pair.order.count('A') * 2} sends agreed (order {pair.order}, A the tautology)"
            try:
                # The original value, replayed: the reference answer the
                # differential is audited against (Ticket 6 proof baseline).
                # Best effort: a proof send never changes the verdict.
                baseline = await self._boolean_probe_send(setup, location, exchange.url, setup.body)
            except Exception:  # boundary: no baseline: the differential cannot confirm
                baseline = None
            return ValidationResult(
                self.name, "confirmed", finding.vulnerability_class,
                confidence=0.85,
                summary=f"Boolean-differential probe confirmed SQL injection via the "
                        f"{label} parameter: flipping the injected predicate's truth "
                        f"value (same syntax, true vs. false) changed the response.",
                evidence=evidence, command=tally.cmd_desc,
                # q38: the differential, held by its false-predicate control.
                impact_facts={"boolean_differential": True},
            ).with_artifacts(baseline=baseline, attack=resp_a, controls=[resp_b])
        # A changed database-error signature is worth retaining for review,
        # but without a differential it cannot establish exploitable injection.
        if not baseline_already_errors and (_looks_like_db_error(resp_a) or _looks_like_db_error(resp_b)):
            # A raw error alone is an anomaly, not proof of exploitable SQLi.
            # Keep testing other parameters for an independent differential.
            tally.error_anomalies.append(evidence)
        tally.attempts.append(evidence)
        return None

    @staticmethod
    def _both_turned_away(setup: _BooleanProbeSetup, resp_a, resp_b) -> str:
        """Why neither answer comes from the probed code, or "". A login's own 401/403 is its
        answer to a wrong value."""
        exchange = setup.exchange
        login = _looks_like_auth_request(exchange)
        reasons = [turned_away(r.status_code, r.headers, exchange.response_status, exchange.url)
                   for r in (resp_a, resp_b) if not (login and r.status_code in (401, 403))]
        return reasons[0] if len(reasons) == 2 and all(reasons) else ""

    async def _boolean_probe_pairs(self, setup: _BooleanProbeSetup, location: str, param: str,
                                   targets: tuple[str, str, str, str]) -> _Compared:
        """Send the tautology (A) and the contradiction (B); repeat both when they differ."""
        target_a, target_b, body_a, body_b = targets
        sends = {"A": (target_a, body_a), "B": (target_b, body_b)}
        resp_a = await self._boolean_probe_send(setup, location, *sends["A"])
        resp_b = await self._boolean_probe_send(setup, location, *sends["B"])
        if not _responses_differ(resp_a, resp_b) or (
                _looks_like_db_error(resp_a) and _looks_like_db_error(resp_b)):
            return _Compared(resp_a, resp_b)
        # Two answers also differ when something other than the payload changes the
        # endpoint: a lockout after the first request, rotating content, another writer to
        # the same record. Repeat both in an order that depends on the case: the difference
        # counts only when every send answers as the first one of its payload did.
        order = _repeat_order(setup, location, param)
        case_ref = self._write_case(setup)
        if case_ref is not None and (not case_ref or self.run_context.gate.mutating_headroom(
                case_ref, _TOOL_CAPABILITY)[0] < len(order)):
            return _Compared(resp_a, resp_b, doubt=(
                f"not repeated: {len(order)} more writes do not fit the case's ceiling"))
        first = {"A": resp_a, "B": resp_b}
        for number, which in enumerate(order, 3):
            try:
                again = await self._boolean_probe_send(setup, location, *sends[which], case_ref=case_ref or "")
            except httpx.HTTPError as exc:
                return _Compared(resp_a, resp_b, failed=str(exc), doubt=(
                    f"send {number} (order AB{order}) was refused or failed ({exc})"))
            if (_responses_differ(again, first[which])
                    or not _responses_differ(again, first["B" if which == "A" else "A"])):
                return _Compared(resp_a, resp_b, doubt=(
                    f"send {number} (order AB{order}) did not answer as its payload had before"))
        return _Compared(resp_a, resp_b, order=f"AB{order}")

    async def _boolean_probe_again(self, setup: _BooleanProbeSetup, location: str, param: str,
                                   held: _Compared) -> _Compared:
        """The whole comparison once more, with a new marker and another order.

        Other checks of the run send to the same page. Where it shows a stored value, their
        writes change its answers, and about one drawn order in a hundred fits such a change.
        Both comparisons must hold. A PUT, PATCH or DELETE whose ceiling cannot pay for the
        second one keeps the first: the coverage drive runs those alone."""
        case_ref = self._write_case(setup)
        if case_ref is not None and (not case_ref or self.run_context.gate.mutating_headroom(
                case_ref, _TOOL_CAPABILITY)[0] < 2 + len(_REPEAT_ORDERS[0])):
            return held
        true_payload, false_payload = boolean_probe_payloads("zq" + secrets.token_hex(4))
        setup = replace(setup, true_payload=true_payload, false_payload=false_payload, again=True)
        targets = _boolean_probe_targets(setup, location, param)
        assert targets is not None      # the parameter took the first pair
        pair = await self._boolean_probe_pairs(setup, location, param, targets)
        if not pair.holds:
            return replace(pair, doubt=f"8 sends agreed, but not the repeat with a new marker: "
                                       f"{pair.doubt or 'both payloads were answered alike'}")
        if _responses_differ(pair.a, held.a) or _responses_differ(pair.b, held.b):
            return replace(pair, order="", doubt="two comparisons with different markers held, but "
                                                 "each payload was answered in two ways")
        return replace(held, order=f"{held.order} {pair.order}")

    def _write_case(self, setup: _BooleanProbeSetup) -> str | None:
        """The case a PUT/PATCH/DELETE probe's repeats are counted against; None for another method."""
        if setup.exchange.method.upper() not in WRITE_METHODS:
            return None
        from harness.run_context import case_ref_of
        return setup.case or case_ref_of(self.run_context) or ""

    async def _boolean_probe_send(self, setup: _BooleanProbeSetup, location: str,
                                  url: str, probe_body: str, case_ref: str = ""):
        """One probe send through the run, with a fresh CSRF token in a form body."""
        # Only through the run (Validator's no-run guard).
        from harness.run_context import TypedRequest
        from .transport import bind_session
        exchange = setup.exchange
        session_ref, request_headers = bind_session(self.run_context, setup.headers)
        # CSRF/anti-forgery tokens are session-bound and often
        # single-use: the captured value is stale, so both probes
        # would fail identically and hide a real login injection.
        # Fetch a FRESH token in the SAME session (session_ref
        # keeps the cookie) and substitute it before sending.
        csrf = _csrf_field_name(probe_body or "", setup.inferred_ct or setup.content_type)
        if csrf and location == "body" and setup.body_kind == "form":
            try:
                page = await self.run_context.executor().execute(
                    TypedRequest("GET", exchange.url, headers=request_headers),
                    capability="sqlmap_boolean_probe", session_ref=session_ref)
                tok = _extract_token(page.body or "", csrf) if page.ok else None
            except Exception:  # boundary: no CSRF token: sqlmap runs without it
                tok = None
            if tok:
                fresh = _mutate_form_param(probe_body, csrf, tok)
                if fresh is not None:
                    probe_body = fresh
        if exchange.method.upper() not in ("GET", "HEAD"):
            setup.writes.append(exchange.method.upper())
        outcome = await self.run_context.executor().execute(
            TypedRequest(exchange.method.upper(), url,
                         headers=request_headers, body=probe_body or None),
            capability=_TOOL_CAPABILITY if case_ref else "sqlmap_boolean_probe",
            session_ref=session_ref, case_ref=case_ref or None)
        if not outcome.ok:
            raise httpx.TransportError(outcome.error or outcome.outcome)
        # RunContext exposes decoded text; the consumer view
        # drops wire framing so httpx does not decode it twice.
        return outcome.to_httpx_response(exchange.method.upper(), url)

    def _boolean_probe_verdict(self, finding: Finding, tally: _BooleanProbeTally) -> ValidationResult | None:
        """The verdict once no parameter confirmed: error, inconclusive, not_confirmed or None."""
        if tally.doubts:
            return ValidationResult(
                self.name, "inconclusive", finding.vulnerability_class, confidence=0.3,
                summary="SQL injection candidate: a true and a false predicate were answered differently, "
                        "but not every time, so nothing is proven either way",
                evidence="; ".join(tally.doubts), command=tally.cmd_desc, control_outcome=INCONCLUSIVE)
        if not tally.had_clean_comparison and tally.turned_away:
            return ValidationResult(
                self.name, "inconclusive", finding.vulnerability_class, control_outcome=CONTROL_NOT_RUN,
                summary="SQL injection not tested: every probe was turned away before it reached a "
                        "parameter -- not a negative result",
                evidence="; ".join(tally.turned_away + tally.errors), command=tally.cmd_desc)
        if not tally.had_clean_comparison:
            if not tally.errors:
                return None  # every candidate param turned out not to be mutable after all
            # Every candidate's probe failed to even execute (network
            # error) -- this is "we don't know," not "tested, not
            # vulnerable." Reporting it as not_confirmed would silently
            # misrepresent a probe failure as a negative result.
            return ValidationResult(
                self.name, "error", finding.vulnerability_class,
                summary=f"boolean-probe fallback could not complete for any parameter: "
                        f"{'; '.join(tally.errors)}",
            )

        if tally.error_anomalies:
            return ValidationResult(
                self.name, "inconclusive", finding.vulnerability_class,
                confidence=0.3,
                summary="SQL injection candidate: payloads produced database errors without a "
                        "independent truth-value differential; independent controlled evidence is required",
                evidence="; ".join(tally.error_anomalies), command=tally.cmd_desc)
        return ValidationResult(
            self.name, "not_confirmed", finding.vulnerability_class,
            confidence=0.1,
            summary="Boolean-differential probe did not establish SQL injection "
                    f"(no truth-value-dependent response difference observed across "
                    f"{len(tally.attempts)} parameter(s) tested)",
            evidence="; ".join(tally.attempts + tally.turned_away + tally.errors),
            # Some parameters were not tested: no negative for the endpoint.
            control_outcome=PARTIAL_COVERAGE if tally.turned_away or tally.errors or tally.not_tried else "",
        )
