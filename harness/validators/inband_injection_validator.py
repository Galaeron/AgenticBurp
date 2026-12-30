"""In-band query-language injection: SQL, LDAP filters and XPath.

sqlmap was the only SQL-injection leg, so a run without the binary or its container
could not confirm any, and nothing tested LDAP or XPath. This leg needs only the run
transport. It replays the captured request with one input changed at a time and
confirms on one of two observations.

Boolean differential. Each family is two independent true/false pairs whose members
have the same length:

    v' AND '1'='1      v' AND '1'='2          (pair 1)
    v' AND 'k' LIKE 'k v' AND 'k' LIKE 'z     (pair 2, SQL only)

The captured request is replayed twice first; an answer that does not repeat is not
compared at all. A narrowing family confirms when both true members answer like the
captured value, both false members answer alike and differently, and the first pair
repeats. A widening family (OR, GET/HEAD only) is the mirror image: the false members
answer like the captured value and the true ones differ. Two pairs that agree can still be
chance, so the true and false members then go out again in a secret random order, and every
answer must fit (random_order.py): eight more of each for a read, five for a write, whose
verdict has to stay within eighteen sends. The second pair uses syntax
that only the claimed language evaluates, so a search engine that ranks by the words
of the payload, or an app that strips quotes, fails it. Text the application echoes is
replaced by the captured value before comparing.

Syntax error. A single quote (or, for LDAP, a bracket) makes the response carry the
parser's own syntax error; the captured value and a control that is valid in an
injectable query (a doubled quote, `-0`, LDAP escapes) do not. Both go out again in a
secret random order, eight more of each for a read and five for a write. A type error about a
bound value ("invalid input syntax for type integer") is not a syntax error and never
counts: it is what a parameterised query answers.

OR families never run on a write. A write is replayed only when the per-finding write
ceiling can pay for a whole verdict; otherwise the leg skips, unsent.
"""
from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass
from functools import partial
from urllib.parse import quote, quote_plus, unquote, urlsplit

from harness import global_throttle, guardrails
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult, Validator
from .injection_targets import (
    PARTIAL_COVERAGE, QUERY, coverage_note, current_value, guessed_body, mutate, param_targets, replay_headers,
    select_targets, tested_inputs)
from .nosql_validator import _shape, _with_segment, path_id_segments, path_point
from .random_order import READ_REPEATS, follows, out_of_step, random_order
from .readiness import Refusal
from .routing import LabelRule
from .transport import bind_session
from .timing_case import OFF, SQL as TIMED_SQL, Point, TimingProof, TimingSettings

SQL, LDAP, XPATH = "sql", "ldap", "xpath"
_CLASS = {SQL: "sqli", LDAP: "ldap_injection", XPATH: "xpath_injection"}
_NAME = {SQL: "SQL", LDAP: "LDAP filter", XPATH: "XPath"}
_PATH = "path"
_MAX_PARAMS = 4
_MAX_SENDS = 140
# With fewer than five of each, chance would pass more than once in 1,000 tries. The longest verdict on one input: two
# baselines, two quotes without effect, the two pairs, and five more of each.
_WRITE_REPEATS = 5
_SENDS_PER_VERDICT = 18

# A parser's complaint about broken syntax. Deliberately without value/type errors.
_SYNTAX_ERRORS = {
    SQL: re.compile(
        r"you have an error in your sql syntax|unterminated quoted (?:string|identifier)"
        r"|unclosed quotation mark|quoted string not properly terminated|ORA-0(?:0933|1756|0921|0911)"
        r"|near \\?[\"'][^\n]{0,60}\\?[\"']: syntax error|unrecognized token: "
        r"|syntax error at or near|incorrect syntax near|SQLSTATE\[42(?:000|601)\]"
        r"|SQLITE_ERROR: (?:near|unrecognized|incomplete)|SQL command not properly ended"
        r"|incomplete input\b[^\n]{0,80}sqlite|sqlite3?\.OperationalError: (?:near|unrecog|incomplete)",
        re.I),
    LDAP: re.compile(
        r"bad search filter|InvalidSearchFilterException|LDAPInvalidFilterError"
        r"|unbalanced parenthes[ie]s?[^\n]{0,80}(?:ldap|filter)|(?:ldap|filter)[^\n]{0,80}unbalanced parenthes"
        r"|(?:invalid|malformed) (?:ldap |search )filter|filter syntax error|FILTER_ERROR", re.I),
    XPATH: re.compile(
        r"XPathEvalError|XPathException|XPathExpressionException|XPathSyntaxError|xmlXPathEval"
        r"|XPath error|invalid XPath|SimpleXMLElement::xpath\(\)|DOMXPath::(?:query|evaluate)\(\)"
        r"|expression must evaluate to a node-set|unterminated string literal[^\n]{0,60}xpath", re.I),
}
_VOLATILE = re.compile(
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?"
    r"|\b\d\d:\d\d:\d\d(?:\.\d+)?\b|\b\d{10}(?:\d{3})?(?:\.\d+)?\b"
    r"|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
    r"|\b[0-9a-fA-F]{24,}\b|[A-Za-z0-9+/_-]{40,}={0,2}")


@dataclass(frozen=True)
class Family:
    language: str
    label: str
    true1: str
    false1: str
    true2: str
    false2: str
    widens: bool = False


def families(language: str, v: str, *, read_only: bool) -> list[Family]:
    """Payload families for a captured value `v`; widening ones only for a read."""
    out: list[Family] = []

    def add(label, prefix, t1, f1, t2, f2, widens=False):
        out.append(Family(language, label, prefix + t1, prefix + f1, prefix + t2, prefix + f2, widens))
    if language == SQL:
        if v.isdigit():
            add("numeric", v, " AND 1=1", " AND 1=2",
                " AND 5 BETWEEN 4 AND 6", " AND 9 BETWEEN 4 AND 6")
        if v:
            add("single-quoted", v, "' AND '1'='1", "' AND '1'='2",
                "' AND 'k' LIKE 'k", "' AND 'k' LIKE 'z")
            add("LIKE pattern", v, "%' AND '1' LIKE '1", "%' AND '1' LIKE '2",
                "%' AND 'k' LIKE 'k", "%' AND 'k' LIKE 'z")
            add("single-quoted in brackets", v, "') AND ('1'='1", "') AND ('1'='2",
                "') AND ('k' LIKE 'k", "') AND ('k' LIKE 'z")
            add("double-quoted", v, '" AND "1"="1', '" AND "1"="2',
                '" AND "k" LIKE "k', '" AND "k" LIKE "z')
        if read_only:
            if v.isdigit():
                add("numeric", v, " OR 1=1", " OR 1=2",
                    " OR 5 BETWEEN 4 AND 6", " OR 9 BETWEEN 4 AND 6", True)
            add("single-quoted", v, "' OR '1'='1", "' OR '1'='2",
                "' OR 'k' LIKE 'k", "' OR 'k' LIKE 'z", True)
            add("LIKE pattern", v, "%' OR '1' LIKE '1", "%' OR '1' LIKE '2",
                "%' OR 'k' LIKE 'k", "%' OR 'k' LIKE 'z", True)
    elif language == XPATH:
        # count(/*) opens a comment in SQL, so SQL cannot pass the second pair.
        for q, label in (("'", "single-quoted"), ('"', "double-quoted")):
            one = f"{q}1{q}={q}1"
            if v:
                add(label, v, f"{q} and {one}", f"{q} and {q}1{q}={q}2",
                    f"{q} and count(/*)=1 and {one}", f"{q} and count(/*)=9 and {one}")
            if read_only:
                add(label, v, f"{q} or {one}", f"{q} or {q}1{q}={q}2",
                    f"{q} or count(/*)=1 or {q}1{q}={q}2", f"{q} or count(/*)=9 or {q}1{q}={q}2", True)
    elif language == LDAP:
        if v:
            add("AND filter", v, ")(objectClass=*", ")(objectClass=0",
                ")(!(objectClass=0)", ")(!(objectClass=*)")
        if read_only:
            add("wildcard in an AND filter", "*", ")(objectClass=*", ")(objectClass=0",
                ")(!(objectClass=0)", ")(!(objectClass=*)", True)
    return out


def error_probes(language: str, v: str) -> list[tuple[str, tuple[str, ...]]]:
    """(breaking value, control values that are valid in an injectable query)."""
    if language == LDAP:
        return [(v + ")(", (v + r"\29\28",))]
    numeric = (v + "-0",) if v.isdigit() else ()
    if language == XPATH:
        return [(v + q, (v + "x",)) for q in ("'", '"')]
    return [(v + q, (v + q + q, *numeric)) for q in ("'", '"')]


def _without_echo(body: str, payload: str, value: str) -> str:
    """`body` with every spelling of an echoed payload replaced by the captured value."""
    spellings = {payload, quote(payload), quote(payload, safe=""), quote_plus(payload),
                 html.escape(payload), html.escape(payload, quote=False),
                 html.escape(payload).replace("&#x27;", "&#39;").replace("&quot;", "&#34;"),
                 json.dumps(payload)[1:-1], payload.replace("'", "\\u0027").replace('"', "\\u0022")}
    for text in sorted(spellings, key=len, reverse=True):
        if text:
            body = body.replace(text, value)
    return body


def fine_signature(outcome, payload: str, value: str) -> tuple:
    """Status, redirect target and body, without echoes and per-response values."""
    location = next((str(v) for k, v in (outcome.headers or {}).items() if k.lower() == "location"), "")
    clean = [_VOLATILE.sub("~", _without_echo(t, payload, value)) for t in (location, outcome.body or "")]
    return (outcome.status, *(" ".join(t.split()) for t in clean))


class InbandInjectionValidator(Validator):
    name = "inband_injection"
    finding_classes = {"sqli", "sql injection", "sql_injection", "ldap_injection", "ldap injection",
                       "xpath_injection", "xpath injection"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})

    polling_excluded = True
    # LDAP and XPath labels; a SQL label reaches this leg after the sqlmap leg.
    engagement_labels = LabelRule(phrases=("ldap", "xpath"))

    @classmethod
    def readiness(cls, q):
        from .injection_targets import param_targets
        from .nosql_validator import path_id_segments
        q.mechanism = "inband_injection." + cls.language_of(q.check)
        if not param_targets(q.exchange) and not path_id_segments(q.exchange):
            return Refusal("needs_prerequisite", "missing_parameter",
                           "a captured query or body parameter is required")
        if q.method not in {"GET", "HEAD"} and q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied",
                           "this procedure needs explicit mutating replay permission")
        return None

    def __init__(self, allowed_hosts=None, timeout: float = 10.0, run_context=None,
                 max_sends: int = _MAX_SENDS, timing: TimingSettings = OFF):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.run_context = run_context
        self.max_sends = max(_SENDS_PER_VERDICT, int(max_sends))
        self.timing = timing

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        # A label that qualifies the class ("GraphQL SQL Injection") still names it.
        low = (finding.vulnerability_class or "").lower().replace("_", " ")
        return (super().applies(finding, exchange)
                or any(term in low for term in ("ldap injection", "xpath injection"))
                or ("sql injection" in low and "nosql" not in low and "no sql" not in low))

    @staticmethod
    def language_of(finding: Finding) -> str:
        low = (finding.vulnerability_class or "").lower()
        return LDAP if "ldap" in low else XPATH if "xpath" in low else SQL

    def _result(self, status, language, summary, *, tested=(), **extra) -> ValidationResult:
        return ValidationResult(self.name, status, _CLASS[language], summary=summary,
                                mechanism_classes=(_CLASS[language],), tested_parameters=tested, **extra)

    @staticmethod
    def _impact_facts(evidence: str) -> dict | None:
        """Owner answers 2026-12-02 (q38, SQL) and 2026-12-24 (14, LDAP and XPath): a
        true/false differential, held by its false members, is a proven boolean differential
        (blind extraction is possible); a parser syntax error records no structured impact."""
        if evidence.startswith("Boolean differential:"):
            return {"boolean_differential": True}
        return None

    def _writes_unpaid(self, finding_id: str, method: str) -> str:
        """Why the finding's writes left do not pay for one verdict; "" when they do."""
        gate = self.run_context.gate
        try:
            left, used, ceiling = gate.mutating_headroom(finding_id, self.name)
        except Exception:  # boundary: an unreadable gate counts as no headroom, so nothing is sent
            left, used, ceiling = 0, 0, 0
        if left >= _SENDS_PER_VERDICT:
            return ""
        needs = f"one verdict replays this {method} {_SENDS_PER_VERDICT} times"
        if limit := guardrails.finding_limit(gate, finding_id, self.name, _SENDS_PER_VERDICT):
            return f"{needs}, and {limit.reason}"
        return (f"{needs}; the per-finding write ceiling allows {left} more ({used}/{ceiling} used; raise "
                f"validators.mutating_ceiling_by_check.{self.name})")

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        language = self.language_of(finding)
        if not self.applies(finding, exchange):
            return self._result("skipped", language, "finding class is not a query-language injection")
        ctx = self.run_context
        if ctx is None:
            return self._result("skipped", language, "query-injection probes need a run context")
        method = (exchange.method or "GET").upper()
        read_only = method in ("GET", "HEAD")
        candidates = [t for t in param_targets(exchange) if t[0] == QUERY or not read_only]
        alone = bool(getattr(finding, "parameter_only", False))
        path_only = alone and (finding.parameter_location or "").strip().lower() == _PATH
        targets, coverage = (([], "") if path_only else
                             select_targets(finding, candidates, _MAX_PARAMS, exchange=exchange))
        if not read_only and guessed_body(exchange):
            coverage = coverage or PARTIAL_COVERAGE
        points = [(loc, param, current_value(exchange, loc, param)) for loc, param in targets]
        if read_only and (path_only or not alone):
            segments = urlsplit(exchange.url).path.split("/")
            points += [(_PATH, str(i), unquote(segments[i])) for i in path_id_segments(exchange)]
        # What the verdict is bound to: the one input of a per-parameter dispatch. A path
        # case names one segment; with two candidates a verdict cannot say which.
        tested = (((_PATH, (finding.parameter_name or "").strip()),)
                  if path_only and len(points) == 1 else tested_inputs(finding, targets))
        note = coverage_note(coverage, finding, exchange)
        if not points:
            return self._result("skipped", language, "the captured request has no query or body parameter, "
                                "nor an id-like path segment, to inject into" + note)
        finding_id = getattr(finding, "finding_id", "") or ""
        if not read_only:
            unpaid = self._writes_unpaid(finding_id, method)
            if unpaid:
                return self._result("skipped", language, unpaid + note)
        from harness.run_context import TypedRequest
        session_ref, headers = bind_session(ctx, replay_headers(exchange))
        counts = {"sent": 0}

        async def send(url: str, body: str):
            if counts["sent"] >= self.max_sends:
                return None
            await global_throttle.acquire(self.run_context)
            out = await ctx.target_transport().execute(
                TypedRequest(method, url, headers=headers, body=body or None),
                capability=self.name, session_ref=session_ref, case_ref=finding_id, max_redirects=0)
            counts["sent"] += 1 if out.executed else 0
            if not out.ok or out.status is None or out.status in (429, 503):
                return None
            return out

        first = await send(exchange.url, exchange.request_body or "")
        second = await send(exchange.url, exchange.request_body or "") if first is not None else None
        if first is None or second is None:
            return self._result("skipped", language,
                                "the captured request was not answered on replay" + note)
        # The finest comparison under which the captured request answers alike twice.
        if fine_signature(first, "", "") == fine_signature(second, "", ""):
            sign = fine_signature
        elif _shape(first) == _shape(second):
            def sign(outcome, payload, value):
                return _shape(outcome)
        else:
            return self._result("skipped", language, "the captured request answers differently each "
                                "time, so no differential can be read" + note)
        base = sign(first, "", "")
        # The error of a parser first, on every input: it takes two requests an input, and a write has few.
        complete: dict[tuple, bool] = {}
        for by_error, (loc, param, value) in [(first_way, point) for first_way in (True, False) for point in points]:
            where = (f"path segment {value!r}" if loc == _PATH else
                     f"{'query' if loc == QUERY else 'body'} parameter {param!r}")

            async def probe(payload, loc=loc, param=param):
                if loc == _PATH:
                    return await send(_with_segment(exchange.url, int(param), payload),
                                      exchange.request_body or "")
                return await send(*mutate(exchange, loc, param, payload))
            proof, answered = await (self._syntax_error(probe, language, value, first, read_only) if by_error
                                     else self._boolean(probe, sign, base, language, value, read_only))
            complete[loc, param] = complete.get((loc, param), True) and answered
            if proof is not None:
                detail, evidence, attack, controls = proof
                result = self._result(
                    "confirmed", language,
                    f"{_NAME[language]} injection in the {where} of {method} {exchange.url}: {detail}",
                    confidence=0.95, severity="high", evidence=evidence,
                    tested=tested, impact_facts=self._impact_facts(evidence))
                result.baseline_artifact_id = first.artifact_id or ""
                result.attack_artifact_id = attack.artifact_id or ""
                result.control_artifact_ids = tuple(c.artifact_id for c in controls if c.artifact_id)
                return result
        decided = sum(complete.values())
        if not decided:
            unanswered = self._result("skipped", language, "no input answered every probe of this check" + note)
            return await self._by_delay(finding, exchange, language, points, tested, unanswered)
        return await self._by_delay(finding, exchange, language, points, tested, self._result(
            "not_confirmed", language,
            f"no {_NAME[language]} syntax error and no boolean differential on {decided} of "
            f"{len(points)} input(s) of {method} {exchange.url} ({counts['sent']} requests)." + note,
            confidence=0.6, tested=tested,
            control_outcome=coverage or ("" if decided == len(points) else PARTIAL_COVERAGE)))

    async def _by_delay(self, finding, exchange, language, points, tested, result) -> ValidationResult:
        """No error and no differential, or no answer to some probe: ask a SQL database to wait (validators.timing_proof)."""
        if not self.timing.enabled or language != SQL:
            return result
        inputs = [path_point(exchange, int(param), tested) if loc == _PATH else
                  Point(f"{loc} parameter {param!r}", value, partial(mutate, exchange, loc, param), tested)
                  for loc, param, value in points]
        return await TimingProof(TIMED_SQL, self.name, _CLASS[SQL], self.timing, self.run_context,
                                 finding, exchange).extend(result, inputs)

    async def _syntax_error(self, probe, language, value, baseline, read_only):
        """((detail, evidence, attack, controls) | None, every probe answered)."""
        rx = _SYNTAX_ERRORS[language]
        if rx.search(baseline.body or ""):
            return None, True
        for broken, controls in error_probes(language, value):
            hit = await probe(broken)
            if hit is None:
                return None, False
            error = rx.search(hit.body or "")
            if not error:
                continue
            clean = None
            for control in controls:
                answer = await probe(control)
                if answer is None:
                    return None, False
                if not rx.search(answer.body or ""):
                    clean = (control, answer)
                    break
            if clean is None:
                continue
            again: list = []
            repeats = await self._error_follows(probe, rx, broken, clean[0], again, READ_REPEATS if read_only else _WRITE_REPEATS)
            if repeats is None:
                return None, False
            if not repeats:
                continue
            shown = " ".join(error.group(0).split())[:120]
            return (f"{broken!r} breaks the query's syntax ({shown!r}, HTTP {hit.status}, each time) "
                    f"while {clean[0]!r} does not (HTTP {clean[1].status}).",
                    f"Parser syntax error on an unbalanced value: {shown!r}; absent from the captured "
                    f"request's answer and from the balanced control.",
                    hit, (clean[1], *again)), True
        return None, True

    @staticmethod
    async def _error_follows(probe, rx, broken: str, control: str, again: list, repeats: int) -> bool | None:
        """Whether the error comes with the broken value only, in a random order."""
        async def shows(payload, wanted):
            out = await probe(payload)
            again.append(out)
            return None if out is None else (rx.search(out.body or "") is not None) == wanted
        return await follows(lambda: shows(broken, True), lambda: shows(control, False), order=out_of_step(repeats))

    async def _boolean(self, probe, sign, base, language, value, read_only):
        for fam in families(language, value, read_only=read_only):
            async def ask(payload):
                out = await probe(payload)
                return (None, None) if out is None else (out, sign(out, payload, value))
            t1, st1 = await ask(fam.true1)
            f1, sf1 = await ask(fam.false1)
            if t1 is None or f1 is None:
                return None, False
            like_base, unlike, attack = ((sf1, st1, t1) if fam.widens else (st1, sf1, f1))
            if like_base != base or unlike == base or (fam.widens and t1.status >= 400):
                continue
            t2, st2 = await ask(fam.true2)
            f2, sf2 = await ask(fam.false2)
            if None in (t2, f2):
                return None, False
            if st1 != st2 or sf1 != sf2:
                continue
            again: list = []

            def member(payloads, wanted):
                turns = iter(random_order(READ_REPEATS))       # the two pairs by turns nobody knows

                async def one():
                    out, seen = await ask(payloads[next(turns)])
                    again.append(out)
                    return None if out is None else seen == wanted
                return one
            repeats = await follows(member((fam.true1, fam.true2), st1), member((fam.false1, fam.false2), sf1),
                                    READ_REPEATS if read_only else _WRITE_REPEATS)
            if repeats is None:
                return None, False
            if not repeats:
                continue
            kind = "OR" if fam.widens else "AND"
            return (f"the {fam.label} {kind} conditions {fam.true1!r} / {fam.true2!r} (true) and "
                    f"{fam.false1!r} / {fam.false2!r} (false) are evaluated: true answered HTTP "
                    f"{t1.status} ({len(t1.body or '')} bytes), false HTTP {f1.status} "
                    f"({len(f1.body or '')} bytes).",
                    f"Boolean differential: two independent true/false pairs agree and repeat "
                    f"in a random order, and the {'false' if fam.widens else 'true'} members answer like the "
                    f"captured value.", attack,
                    tuple(o for o in (t1, f1, t2, f2, *again) if o is not attack)), True
        return None, True
