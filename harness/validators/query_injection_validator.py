"""Query-language injection: a balanced true/false matrix judged on record identities
(WSTG-INJT-06 LDAP, WSTG-INJT-09 XPath, AV-QLI-01 JSONPath/OData/Lucene/Cypher).

A search, filter or selector value that a server splices into a JSONPath filter,
an XPath predicate, an OData `$filter`, an LDAP filter, a Lucene query or a Cypher
WHERE clause can change the structure of that expression. Per scalar input (query
parameters first, then JSON and form fields), with method, credentials, sibling
fields, pagination and ordering held fixed:

  1. baselines   the captured value V twice: both must answer the same non-empty
                 collection of records, in the same order (`S_V`); every record gets
                 a stable identity (an id-like key, else a canonical digest). V is
                 mapped to the record property `p` it equals or is contained in
                 (the leaf name, not the transport path). A random no-match value
                 of the same shape gives `S_0`. Any of these missing makes the input
                 unavailable, with the reason; never a negative.
  2. the matrix  per grammar family (query_injection_grammar.py), per quote style:
                 an always-true value and an always-false value, both balanced
                 field comparisons. Families are ordered by evidence (a `$filter`
                 parameter means OData; a parser name in a response), else
                 JSONPath first. A family ends at its first confirmed or refuted
                 result.
  3. oracle      confirmed only when the true cell returns records absent from S_V,
                 its paired false cell returns an empty set or a subset of S_V
                 different from the true set, the true cell repeats exactly, and
                 the held control -- the true value with each delimiter replaced by
                 a letter (syntax-inert) -- does not broaden. A twin that also
                 broadens is a fuzzy or intended advanced search: refuted.
  4. closing     the true cell, and the false cell or the twin, again and again in a
                 secret random order (random_order.follows): every answer must hold the
                 record set its own cell had. A page that answers by chance or by turns
                 stops here, undecided. READ_REPEATS a side on a read, on top of the cap;
                 on a POST what the write ceiling still pays for, four a side at least.

`more_languages` (off by default) adds JMESPath, DynamoDB's PartiQL and, where a JSON field
holds the value, the objects Elasticsearch and a DynamoDB scan filter take in place of a
string. Their false cell goes out only after a true cell that broadened. The request's own
page size is lowered to two records more than the baseline has. A POST carries them only
when its capture shows a search (probe_inputs.not_a_search), and one run asks 20 inputs.

A parser error or an error-shape change with no differential is a labelled LEAD
with a proof gap; it never confirms. An empty false cell with no broadening true
cell is not a finding. Every transmitted value, status, count and identity set is
in the proof (raw_output). When the broadened records include objects that
`authz.owners` declares to an owner other than the sender, that is recorded as the
impact fact `other_owner_records` (count and ids).

Classes: `ldap_injection` (CWE-90), `xpath_injection` (CWE-643), otherwise
`query_language_injection` (CWE-943) with the family in the proof. A finding of
the LDAP or XPath class runs only that family; any other runs the generic
families, plus LDAP or XPath when evidence names them (a confirmation of those is
then filed under its own class: the result names it in mechanism_classes).

Gated: every send goes through the run's transport behind
`validators.active_enabled` (passive-only forces it off). GET and HEAD query
parameters only; a POST search body is a state-changing method by the gate's
method rule (safety_gate: POST is MUTATING), so it needs
`validators.allow_mutating_replay` and each send is charged to the per-finding
mutating ceiling. PUT, PATCH and DELETE are never probed. Sends per input are
capped by `validators.query_injection.max_sends_per_input`; an input the cap cuts
short is inconclusive, never a negative.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from harness import global_throttle, guardrails
from harness.intermediary_block import throttled
from harness.control_outcome import CONTROL_HELD, CONTROL_NOT_RUN, PARTIAL_COVERAGE
from harness.models import Finding, HttpExchange
from . import effects as fx
from . import query_injection_grammar as g
from .base import ValidationResult, Validator
from .injection_targets import (QUERY, coverage_note, guessed_body, mutate, param_targets,
                                replay_headers, select_targets, tested_inputs)
from .probe_inputs import (JsonField, captured_types, closing_repeats, input_key, json_fields, may_ask, not_a_search, small_page,
                           writes_left)
from .random_order import READ_REPEATS, follows, random_order
from .readiness import Refusal
from .request_inputs import body_value, leaf_name

NAME = "query_injection"
DEFAULT_MAX_SENDS = 24
DEFAULT_MAX_INPUTS = 3
# Baselines (V twice, the no-match value) plus one pair: the least one verdict costs.
MIN_SENDS = 5
# On a POST the closing proof counts against the write ceiling: baselines, one pair, its
# repeat, its twin, and four of each side.
MIN_WRITES = 15
_NO_ROOM = "no room for the closing proof"
_READ_METHODS = ("GET", "HEAD")
# Inputs that are an expression by design, or that page and order the collection:
# never targets (the brief keeps pagination and ordering fixed).
_NOT_SCALAR_SINKS = frozenset({
    "$filter", "$search", "$select", "$orderby", "$expand", "$top", "$skip", "$count",
    "page", "per_page", "perpage", "page_size", "pagesize", "size", "limit", "offset",
    "skip", "top", "start", "cursor", "count", "sort", "sortby", "sort_by", "order",
    "orderby", "order_by", "dir", "direction",
})


def method_reason(exchange: HttpExchange) -> str:
    """"" when the method may carry a probe, else why not."""
    method = (exchange.method or "GET").upper()
    if method in _READ_METHODS or method == "POST":
        return ""
    return (f"query-language injection is probed on GET/HEAD reads and POST search bodies "
            f"only, not {method}")


def _value_of(exchange: HttpExchange, loc: str, param: str):
    if loc == QUERY:
        return next((v for k, v in parse_qsl(urlsplit(exchange.url).query,
                                             keep_blank_values=True) if k == param), None)
    return body_value(exchange, param)


def _field_targets(exchange: HttpExchange) -> dict[tuple[str, str], JsonField]:
    """The JSON strings `more_languages` can also replace by an object, by (location, name)."""
    fields = [f for f in json_fields(exchange) if isinstance(f.value, str)]
    return {(f.location, f.label): f for f in fields if f.name.lower() not in _NOT_SCALAR_SINKS}


def query_targets(exchange: HttpExchange) -> list[tuple[str, str]]:
    """The scalar inputs the matrix can carry: query parameters of a GET/HEAD; on a
    POST, the query and the captured (not guessed) body's top-level fields. Inputs
    that are expressions by design ($filter) or page/order the result are not."""
    method = (exchange.method or "GET").upper()
    if method_reason(exchange):
        return []
    targets = param_targets(exchange)
    if method in _READ_METHODS:
        targets = [t for t in targets if t[0] == QUERY]
    elif guessed_body(exchange):
        targets = [t for t in targets if t[0] == QUERY]
    out = []
    for loc, param in targets:
        if leaf_name(param).lower() in _NOT_SCALAR_SINKS:
            continue
        value = _value_of(exchange, loc, param)
        if value is None or str(value).strip() == "":
            continue
        out.append((loc, param))
    return out


def _families_for(finding: Finding) -> tuple[str, ...]:
    from harness.categories import finding_class
    cls = finding_class(getattr(finding, "vulnerability_class", "") or "")
    if cls == g.LDAP_CLASS:
        return (g.LDAP,)
    if cls == g.XPATH_CLASS:
        return (g.XPATH,)
    return g.GENERIC_FAMILIES


class _CapReached(Exception):
    pass


class _Asker:
    """Sends one input's values and counts them. `cap` holds until the closing proof."""

    def __init__(self, finding, exchange, loc, param, cap, sender, field=None):
        self.finding_id = getattr(finding, "finding_id", "") or ""
        # A finding that names its language is evidence for it (more_languages only).
        self.named = f"{finding.vulnerability_class} {finding.summary}"
        self.exchange, self.loc, self.param, self.cap = exchange, loc, param, cap
        self.sender, self.field, self.sent = sender, field, 0

    async def __call__(self, value):
        if self.sent >= self.cap:
            raise _CapReached()
        if self.field is not None:
            url, body = self.field.put(self.exchange, value)
        else:
            url, body = mutate(self.exchange, self.loc, self.param, str(value))
        out = await self.sender(url, body)
        self.sent += 1
        return out


class _NotSent(Exception):
    def __init__(self, reason, guardrail=None):
        super().__init__(reason)
        self.reason, self.guardrail = reason, guardrail


class QueryInjectionValidator(Validator):
    name = NAME
    mechanism_class = g.QLI_CLASS
    finding_classes = {
        g.QLI_CLASS, "query language injection", "query-language injection",
        g.LDAP_CLASS, "ldap injection", "ldap filter injection",
        g.XPATH_CLASS, "xpath injection",
        "jsonpath injection", "jmespath injection", "odata injection",
        "odata filter injection", "lucene injection", "lucene query injection",
        "cypher injection", "search query injection", "filter expression injection",
    }
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "2"

    polling_excluded = True
    takes_ownership = True

    @classmethod
    def readiness(cls, q):
        why = method_reason(q.exchange)
        if why:
            return Refusal("unsupported", "unsupported_boundary", why)
        if not query_targets(q.exchange):
            return Refusal("needs_prerequisite", "missing_parameter",
                           "a captured scalar query parameter (or POST search field) is required")
        if q.method not in {"GET", "HEAD"} and q.writes_refused_by_run:
            return Refusal("policy_denied", "mutating_policy_denied",
                           "a POST search body needs explicit mutating replay permission")
        q.mechanism = "query_injection.balanced_matrix"
        return None

    def __init__(self, *, allowed_hosts=None, timeout: float = 10.0,
                 max_sends_per_input: int = DEFAULT_MAX_SENDS,
                 max_inputs: int = DEFAULT_MAX_INPUTS, more_languages: bool = False, run_context=None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.timeout = timeout
        self.max_sends_per_input = max(int(max_sends_per_input), 1)
        self.max_inputs = max(int(max_inputs), 1)
        self.more_languages = more_languages is True
        self.run_context = run_context
        self.ownership = None

    def claims_class(self, finding: Finding, exchange: HttpExchange | None = None) -> bool:
        # A confirmation's class is the family's (LDAP, XPath or the generic class)
        # and the result names it in mechanism_classes, so the class gate binds it
        # only to a finding of that class; a generic finding confirmed by the LDAP
        # family is filed as its own ldap_injection finding.
        return False

    # -- results ---------------------------------------------------------------
    def _result(self, status, summary, *, cls=g.QLI_CLASS, raw=None, evidence="",
                confidence=0.0, control="", limitation="", manual="", tested=(), guardrail=None):
        raw = {"cwe": g.CWE_BY_CLASS[cls], "class": cls, **(raw or {})}
        return ValidationResult(
            self.name, status, cls, confidence=confidence, 
            summary=summary, evidence=evidence or summary,
            raw_output=json.dumps(raw, sort_keys=True, default=str),
            control_outcome=control, limitation=limitation, manual_verification=manual,
            tested_parameters=tuple(tested),
            mechanism_classes=(cls,) if status == "confirmed" else (),
            guardrail=guardrail.to_dict() if guardrail else None)

    def _skip(self, why, **kw):
        return self._result("skipped", why + "; nothing was sent", limitation=why, **kw)

    # -- dispatch --------------------------------------------------------------
    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        from harness import scope_lock
        run = self.run_context
        if run is None:
            return self._skip("query-language injection needs a run context (the run's "
                              "transport)")
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            why = f"host {urlsplit(exchange.url).hostname!r} out of scope"
            return self._skip(why, guardrail=guardrails.make("scope", reason=why))
        gate = run.gate
        if not gate.config.active_enabled:
            return self._skip("query-language injection needs validators.active_enabled",
                              guardrail=guardrails.make("active_disabled",
                                                        reason="active validation is off"))
        why = method_reason(exchange)
        if why:
            return self._skip(why)
        method = (exchange.method or "GET").upper()
        cap = self.max_sends_per_input
        finding_id = getattr(finding, "finding_id", "") or ""
        if method not in _READ_METHODS:
            if not gate.config.allow_mutating_replay:
                return self._skip("a POST search body is a state-changing method to the "
                                  "gate; it needs validators.allow_mutating_replay",
                                  guardrail=guardrails.make("mutating_replay_off",
                                                            reason="a POST search body is a write"))
            try:
                left, used, _ = gate.mutating_headroom(finding_id or None, self.name)
            except Exception:  # boundary: an unreadable gate counts as no headroom, so nothing is sent
                left = used = 0
            if limit := guardrails.finding_limit(gate, finding_id, self.name, MIN_WRITES):
                return self._skip(f"one verdict needs at least {MIN_WRITES} POST sends, and {limit.reason}", guardrail=limit)
            if left < MIN_WRITES:
                entry = self.name in (gate.config.mutating_ceiling_by_check or {})
                return self._skip(f"the per-finding mutating ceiling leaves {left} POST "
                                  f"sends; one verdict needs at least {MIN_WRITES} (raise "
                                  f"validators.mutating_ceiling_by_check.{self.name})",
                                  guardrail=guardrails.make(
                                      "ceiling_reached" if used else "ceiling_too_low" if entry
                                      else "ceiling_missing", check=self.name, required=MIN_WRITES,
                                      reason=f"the ceiling leaves {left} POST send(s)"))
            cap = min(cap, left)
        available = query_targets(exchange)
        if self.more_languages:
            held = {f.holder for f in json_fields(exchange)}    # its JSON is asked field by field
            available = [t for t in available if t[0] != QUERY or t[1] not in held]
            if not (method not in _READ_METHODS and guessed_body(exchange)):
                available += [t for t in _field_targets(exchange) if t not in available]
        targets, coverage = select_targets(finding, available, self.max_inputs, exchange=exchange)
        if not targets:
            return self._result(
                "inconclusive", "Unavailable: the captured request has no scalar search or "
                "filter input this leg can carry (GET/HEAD query parameters, or a POST "
                "search body's fields)" + coverage_note(coverage, finding) + ".",
                control=coverage or CONTROL_NOT_RUN, raw={"availability": "unavailable"},
                limitation="no scalar input")
        families = _families_for(finding)
        return await self._run(finding, exchange, targets, coverage, families, cap)

    # -- sends -----------------------------------------------------------------
    async def _run(self, finding, exchange, targets, coverage, families, cap):
        from harness.run_context import TypedRequest
        from .transport import bind_session
        run = self.run_context
        session_ref, headers = bind_session(run, replay_headers(exchange))
        method = (exchange.method or "GET").upper()
        case_ref = getattr(finding, "finding_id", "") or ""

        async def sender(url, body):
            await global_throttle.acquire(self.run_context)
            out = await run.target_transport().execute(
                TypedRequest(method, url, headers=dict(headers), body=body or None),
                capability=self.name, session_ref=session_ref, case_ref=case_ref,
                max_redirects=0)
            if not out.executed:
                raise _NotSent(out.error or out.outcome, guardrails.from_outcome(out))
            return out

        fields = _field_targets(exchange) if self.more_languages else {}
        verdicts = []
        for loc, param in targets:
            send = _Asker(finding, exchange, loc, param, cap, sender, fields.get((loc, param)))
            rec = await self._probe_input(exchange, loc, param, send, families, cap)
            rec["sends"] = send.sent
            rec["cap"] = cap
            verdicts.append(rec)
            if rec["verdict"] == "confirmed":
                break
        result = self._decide(finding, exchange, verdicts, coverage)
        held = next((v["_guardrail"] for v in verdicts if v.get("_guardrail")), None)
        if held and result.status != "confirmed":
            result.guardrail = held   # an input a guardrail held is named in the summary's lines
        return result

    @staticmethod
    def _cell(kind, value, out, *, family="", style="", baseline_body="", more=False):
        status = out.status if out is not None else None
        ok = out is not None and out.ok and status is not None and 200 <= status < 300
        body = (out.body or "") if out is not None else ""
        recs = g.records(body) if ok else None
        error = (not ok) or (bool(g.PARSER_ERROR.search(body))
                             and not g.PARSER_ERROR.search(baseline_body or ""))
        return {"kind": kind, "family": family, "style": style, "value": value,
                "status": status, "count": None if recs is None else len(recs),
                "ids": g.identities(recs), "parser_error": bool(error),
                "parser_family": g.parser_family(body, more) if error else "",
                "_records": recs, "_out": out}

    async def _probe_input(self, exchange, loc, param, send, families, cap):
        value = str(send.field.value if send.field is not None else _value_of(exchange, loc, param))
        rec = {"location": loc, "parameter": param, "value": value, "property": "",
               "cells": [], "verdict": "unavailable", "reason": ""}
        try:
            return await self._matrix(exchange, rec, send, families)
        except _CapReached:
            rec["verdict"] = "incomplete"
            rec["reason"] = (f"the send cap ({cap} per input, validators.query_injection."
                             f"max_sends_per_input) was reached before every cell ran")
        except _NotSent as exc:
            rec["verdict"] = "incomplete" if rec["cells"] else "unavailable"
            rec["reason"] = f"the run's transport did not send a probe ({exc.reason})"
            rec["_guardrail"] = exc.guardrail   # G2b: the guardrail that refused it, if any
        return rec

    async def _matrix(self, exchange, rec, send, families):
        value = rec["value"]
        b1 = self._cell("baseline", value, await send(value))
        rec["cells"].append(b1)
        if b1["ids"] is None:
            rec["reason"] = (f"the captured value did not answer a JSON collection of records "
                             f"(HTTP {b1['status']})")
            return rec
        b2 = self._cell("baseline", value, await send(value))
        rec["cells"].append(b2)
        if b2["ids"] != b1["ids"]:
            rec["reason"] = ("the two sends of the captured value answered different records "
                             "or a different order (unstable data or ordering)")
            return rec
        sv = set(b1["ids"])
        if not sv:
            rec["reason"] = "the captured value matched no records (empty baseline)"
            return rec
        name = send.field.name if send.field is not None else rec["parameter"]
        prop, how = g.map_property(name, value, b1["_records"])
        if not prop and self.more_languages:
            prop, how = g.map_property(name, value, [g.unwrapped(r) for r in b1["_records"]])
        if not prop and send.field is None:
            rec["reason"] = f"no record property to map the value to ({how})"
            return rec
        rec["property"], rec["mapped_by"] = prop, how
        base_body = b1["_out"].body or ""
        miss = g.no_match_value(value, base_body)
        s0 = self._cell("no_match", miss, await send(miss), baseline_body=base_body)
        rec["cells"].append(s0)
        if s0["ids"] is not None and set(s0["ids"]) - sv:
            rec["reason"] = ("a no-match value answered records outside the baseline, so the "
                             "input does not filter the collection")
            return rec
        families, note = self._with_more(exchange, rec, send, families)
        if not prop:            # an object in place of the value needs no property
            families = tuple(f for f in families if f in g.STRUCTURED_FAMILIES)
        query_names = [k for k, _ in parse_qsl(urlsplit(exchange.url).query,
                                               keep_blank_values=True)]
        more = bool(set(families) & set(g.MORE_FAMILIES))
        named = (send.named,) if more else ()
        order, why = g.family_order(families, query_names=query_names, more=more,
                                    texts=(*named, exchange.response_body or "", base_body))
        rec["family_order"], rec["order_evidence"] = order, why
        if not order:
            rec["reason"] = f"no record property to map the value to ({how}){note}"
            return rec
        rec["verdict"] = "negative"
        rec["reason"] = "every cell ran and no true cell broadened with a narrowing pair" + note
        if more:
            send.exchange = small_page(send.exchange, len(b1["_records"]))
        for family in order:
            structured = family in g.STRUCTURED_FAMILIES
            for pair in g.structured_pairs(family, miss) if structured else g.pairs(family, value, prop):
                if await self._pair(rec, send, pair, b1, sv):
                    return rec
        if any(c["parser_error"] for c in rec["cells"] if c["kind"] in ("true", "false")):
            rec["verdict"] = "lead"
            rec["reason"] = ("a cell answered a parser error or a changed error shape, but no "
                             "balanced pair gave a differential" + note)
        return rec

    def _with_more(self, exchange, rec, send, families):
        """(the families to ask, what was left out) for this input."""
        if not self.more_languages or not set(g.GENERIC_FAMILIES) <= set(families):
            return families, ""
        why = not_a_search(exchange)
        if not why and not may_ask(self.run_context, self.name, input_key(exchange, rec["location"], rec["parameter"])):
            why = "this run's 20 inputs for them are used up"
        if why:
            rec["more_languages"] = f"not tested: {why}"
            return families, f"; more_languages not tested: {why}"
        objects = send.field is not None and dict not in captured_types(self.run_context, exchange, send.field)
        return tuple(f for f in g.MORE_FAMILIES
                     if objects or f not in g.STRUCTURED_FAMILIES) + tuple(families), ""

    async def _pair(self, rec, send, pair, base, sv):
        """Asks one true/false pair; whether it decided the input."""
        base_body = base["_out"].body or ""
        new = pair.family in g.MORE_FAMILIES

        async def cell(kind, value):
            c = self._cell(kind, value, await send(value), family=pair.family, style=pair.style,
                           baseline_body=base_body, more=new)
            rec["cells"].append(c)
            return c, None if c["ids"] is None else set(c["ids"])

        t, st = await cell("true", pair.true_value)
        if new and (st is None or not st - sv):
            return False
        f, sf = await cell("false", pair.false_value)
        broad = st is not None and bool(st - sv)
        narrow = sf is not None and sf <= sv and sf != st
        if not (broad and narrow):
            return False
        reads = (send.exchange.method or "GET").upper() in _READ_METHODS
        # The closing proof repeats it anyway: a new family's POST, and the last request, are saved.
        if not self.more_languages or (reads and send.sent + 2 <= send.cap):
            _t2, again = await cell("true_repeat", pair.true_value)
            if again != st:
                rec.setdefault("unstable", []).append(f"{pair.family} {pair.style}")
                return False
        w, sw = await cell("twin", pair.twin)
        rec["family"], rec["style"] = pair.family, pair.style
        meant = await self._meant(cell, pair, w, sw, sv)
        if meant:
            rec["verdict"], rec["reason"] = "refuted", meant
            return True
        await self._close(rec, send, (t, f, w))
        if rec["verdict"] == "confirmed":
            rec["broadened"] = sorted(st - sv)
            rec["_true"], rec["_false"], rec["_twin"], rec["_base"] = t, f, w, base
        return True

    @staticmethod
    async def _meant(cell, pair, twin, sw, sv) -> str:
        """Why the broadening is the application's own doing, or ""."""
        if sw is not None and sw - sv:
            return ("the syntax-inert twin (each delimiter replaced by a "
                    "letter) broadened as well: a fuzzy or intended "
                    "advanced search, not injected syntax")
        if pair.inert is None:
            return ""
        said = (twin["_out"].body or "") if twin["parser_error"] else ""
        listed = [w for w in g.operator_words(pair.true_value) if re.search(rf"\b{w}\b", said)]
        if listed and g.parser_family(said, True) not in g.STRUCTURED_FAMILIES:
            return f"the application's own answer lists the operators it takes ({', '.join(sorted(listed))})"
        if pair.meant is not None:
            _m, sm = await cell("own_words", pair.meant)
            if sm is not None and sm - sv:
                return "the application takes comparison operators in words of its own: they are meant, not injected"
        return ""

    async def _close(self, rec, send, cells) -> None:
        """The closing proof: the true cell against the false cell and the twin, in turns nobody
        can guess. Sets the verdict."""
        true, false, twin = cells
        method = (send.exchange.method or "GET").upper()
        left = 0
        if method not in _READ_METHODS:
            left = writes_left(self.run_context, self.name, send.finding_id)[0]
        repeats = closing_repeats(method, left)
        if not repeats:
            rec["verdict"] = "incomplete"
            rec["reason"] = (f"a true/false difference was seen in the {true['family']} family, but the write "
                             f"ceiling leaves {left} requests: {_NO_ROOM}")
            return
        send.cap = send.sent + 2 * repeats
        controls = iter(random_order(READ_REPEATS))

        async def same(cell):
            out = await send(cell["value"])
            if not out.ok or throttled(out.status):
                return None
            again = self._cell("closing", "", out)
            if cell["ids"] is None or again["ids"] is None:
                return again["ids"] == cell["ids"] and again["status"] == cell["status"]
            return set(again["ids"]) == set(cell["ids"])

        held = await follows(lambda: same(true), lambda: same(false if next(controls) else twin), repeats)
        rec["closing_repeats"] = repeats
        rec["verdict"] = "confirmed" if held else "incomplete"
        rec["reason"] = "" if held else (
            "the closing proof got no answer to a request" if held is None else
            "the answers did not follow the value when both sides were sent again in a random order")

    # -- verdict ---------------------------------------------------------------
    def _owners(self, exchange, rec):
        """`other_owner_records`: broadened records `authz.owners` declares to an owner
        other than the sender, or None when nothing is declared."""
        ledger = self.ownership or getattr(self.run_context, "ownership", None)
        if ledger is None:
            return None
        from harness.principals import declared_reference
        me = set()
        try:
            session_ref, _h = self.run_context.sessions.bind_headers(
                replay_headers(exchange))
            sess = self.run_context.sessions.get(session_ref) if session_ref else None
            if sess is not None:
                me = {getattr(sess, "principal_id", ""), getattr(sess, "name", "")} - {""}
        except Exception:  # boundary: an unbound capture has no known caller
            me = set()
        parts = urlsplit(exchange.url)
        base = urlunsplit((parts.scheme, parts.netloc, (parts.path or "/").rstrip("/"), "", ""))
        sv = set(rec["_base"]["ids"])
        hits = []
        for r in rec["_true"]["_records"] or []:
            ident = g.identity(r)
            raw_id = g.id_value(r)
            if ident in sv or not raw_id:
                continue
            fact = ledger.lookup(declared_reference(f"{base}/{raw_id}"))
            owner = getattr(fact, "owner_principal_id", "") if fact is not None else ""
            if owner and owner not in me:
                hits.append(ident)
        return {"count": len(hits), "ids": hits}

    @staticmethod
    def _public(rec):
        out = {k: v for k, v in rec.items() if not k.startswith("_")}
        out["cells"] = [{k: v for k, v in c.items() if not k.startswith("_")}
                        for c in rec["cells"]]
        return out

    def _decide(self, finding, exchange, verdicts, coverage):
        where = f"{(exchange.method or 'GET').upper()} {urlsplit(exchange.url).path}"
        tested = tested_inputs(finding, [(v["location"], v["parameter"]) for v in verdicts])
        raw = {"endpoint": where, "inputs": [self._public(v) for v in verdicts],
               "sends_per_input": [v["sends"] for v in verdicts]}
        confirmed = next((v for v in verdicts if v["verdict"] == "confirmed"), None)
        if confirmed:
            cls = g.class_of(confirmed["family"])
            cwe = g.CWE_BY_CLASS[cls]
            owners = self._owners(exchange, confirmed)
            raw |= {"family": confirmed["family"], "style": confirmed["style"]}
            if owners is not None:
                raw["other_owner_records"] = owners
            t, f, w, b = (confirmed["_true"], confirmed["_false"], confirmed["_twin"],
                          confirmed["_base"])
            p, param = confirmed["property"], confirmed["parameter"]
            impact = ""
            if owners and owners["count"]:
                impact = (f" {owners['count']} of the added records are declared to another "
                          f"owner (authz.owners): {', '.join(owners['ids'][:5])}.")
            summary = (
                f"{cls.replace('_', ' ').capitalize()} ({cwe}, {confirmed['family']} family) in "
                f"the {confirmed['location']} input {param!r} of {where}: the always-true value "
                f"{t['value']!r} returned {len(t['ids'])} records, {len(confirmed['broadened'])} "
                f"of them absent from the {len(b['ids'])}-record baseline for {confirmed['value']!r}; the paired always-false value {f['value']!r} returned {f['count']}; "
                f"the syntax-inert twin {w['value']!r} did not broaden. {confirmed['closing_repeats']} times "
                "more each way, in a random order, every answer was the same as its own first one." + impact)
            evidence = (
                f"Baseline {param}={confirmed['value']!r} (sent twice, same records): "
                f"{', '.join(b['ids'])}. Property {p!r} ({confirmed.get('mapped_by', '')}). "
                f"True cell (HTTP {t['status']}): {', '.join(t['ids'])}. False cell (HTTP "
                f"{f['status']}): {', '.join(f['ids']) or 'none'}. Twin (HTTP {w['status']}): "
                f"{', '.join(w['ids'] or []) or 'none'}. Added records: "
                f"{', '.join(confirmed['broadened'])}. {cwe}.")
            result = self._result("confirmed", summary, cls=cls, raw=raw, evidence=evidence,
                                  confidence=0.9, tested=tested)
            return _impact(result, cls, owners).with_artifacts(
                baseline=b["_out"], attack=t["_out"], controls=(f["_out"], w["_out"]))
        open_inputs = [v for v in verdicts if v["verdict"] in ("unavailable", "incomplete")]
        decided = [v for v in verdicts if v["verdict"] in ("negative", "refuted", "lead")]
        lines = "; ".join(f"{v['location']} {v['parameter']!r}: {v['verdict']}"
                          + (f" ({v['reason']})" if v["reason"] else "") for v in verdicts)
        note = coverage_note(coverage, finding)
        if not decided:
            return self._result(
                "inconclusive", f"Unavailable: query-language injection not decided at {where}"
                f" ({lines}). Not a negative.{note}", raw=raw | {"availability": "unavailable"},
                control=coverage or CONTROL_NOT_RUN, limitation=lines, tested=tested)
        leads = [v for v in decided if v["verdict"] == "lead"]
        if leads:
            fams = sorted({c["parser_family"] for v in leads for c in v["cells"]
                           if c.get("parser_family")})
            fam_note = f" (parser named: {', '.join(fams)})" if fams else ""
            return self._result(
                "not_confirmed", f"Lead, not confirmed: at {where} {lines}{fam_note}. A parser "
                f"error shows the value reaches a grammar, not that it controls the query; proof "
                f"gap: no balanced true/false differential.{note}", raw=raw | {"lead": True},
                control=coverage or (PARTIAL_COVERAGE if open_inputs else ""),
                manual=("Check by hand whether a valid balanced predicate pair for the named "
                        "parser changes which records are returned."),
                limitation="parser error without a differential", tested=tested)
        if all(v["verdict"] == "refuted" for v in decided) and not open_inputs:
            return self._result(
                "not_confirmed", f"Refuted at {where}: {lines}.{note}", raw=raw,
                control=coverage or CONTROL_HELD, tested=tested)
        return self._result(
            "not_confirmed", f"No query-language injection observed at {where}: {lines} "
            f"(the values stayed data for the families tried; not a proof of safety).{note}",
            raw=raw, control=coverage or (PARTIAL_COVERAGE if open_inputs else ""),
            limitation=lines if open_inputs else "", tested=tested)


def _impact(result, cls, owners):
    """The structured impact of a confirmation (ValidationResult.impact_facts): the count
    of added records the operator's ownership declaration gives to another owner (with no
    declaration the leg claims no record count), and for LDAP and XPath the true/false
    differential itself (owner answer 2026-12-24, 14), held by the false cell and the
    syntax-inert twin. The generic families claim only the count. Returns `result`."""
    facts = {} if owners is None else {"records": owners["count"]}
    if cls in (g.LDAP_CLASS, g.XPATH_CLASS):
        facts["boolean_differential"] = True
    if facts:
        result.impact_facts = facts
    return result
