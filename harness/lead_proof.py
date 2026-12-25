"""lead_proof.py -- the harness proof call: the one way a lead changes state.

A lead (harness.leads.Lead) is a claim an exploration made. Only `prove` can
move it out of the lead state, and only on the harness's own evidence:

  1. The lead must name a stored baseline and a stored proof exchange (the
     experiment roles baseline and attack). Each is read back from the evidence
     store and its bytes re-hashed against the reference; a missing, unhashed or
     mismatched exchange, or one for another host, leaves it a lead.
  2. Every quote the lead's model text attributes to a response (its `quotes`
     and any quoted span of its explanation) must occur in a stored body;
     a quote found in none leaves it a lead.
  3. With a coded validator (ValidatorRegistry.for_lead), the harness re-runs
     the validator against the stored baseline exchange. The validator sends
     its own attack and control; a confirming proof the harness executed
     (proven live or lab) makes the lead `confirmed`, the normal tier.
  4. With none, and only while unsafe mode is on, the harness replays the
     stored baseline and proof requests through the transport it is given,
     `rounds` times. Every round must reproduce the stored difference (status,
     and the claimed oracle's presence when one is claimed). In each round the
     harness also sends a control it builds itself: the proof request with its
     mutated part restored to the baseline value (the lead never chooses it),
     through the same transport, so the same pin, gates and budget apply. A
     control that shows the proof's result leaves the lead a lead, with the
     control's responses as counterevidence. Before the first send, the
     caller's `approve_sends` (when given) sees every request the replay may
     send; a refusal leaves the lead a lead with nothing sent. A pass makes the lead
     `unsafe-reproduced`, a tier below confirmed: its proof record keeps an
     inconclusive verdict, so it can never confirm a finding. When the control
     cannot be built, or its send is refused or fails, the tier is the same and
     the proof says why no control held.

Anything else leaves the lead a lead, with what argued against it appended to
its counterevidence and each step to its attempt log.

`intake` reads a model's output into leads and notes: a model can propose a
lead but never set its state, and "confirmed" in model text that carries no
structured lead is a note, never a finding.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from harness import leads
from harness.confirmation_gate import (TIER_CONFIRMED, TIER_UNSAFE_REPRODUCED,
                                       tier_reachable)
from harness.evidence import ProofRecord, TestCaseRef, Verdict
from harness.experiment import ATTACK, BASELINE
from harness.proof_assessment import PROVEN_LAB, PROVEN_LIVE, TOOL_REPORTED, proven_by_of

# send(request) -> response: the harness transport a replay goes through. The
# request is {"method", "url", "headers", "body"}; the response carries
# "response_status" and "response_body" (the stored exchange's own keys).
Send = Callable[[dict], Awaitable[dict]]
FetchBlob = Callable[[str], "bytes | None"]
# record_exchange(doc) -> ref: keeps a sent control exchange (the stored-exchange
# keys) and returns its reference for the proof record's control_artifact_ids.
RecordExchange = Callable[[dict], str]
# approve_sends(lead, planned) -> "" or a refusal: asked once per lead before a
# replay starts, with every request the replay may send (all rounds, in order).
# A refusal leaves the lead a lead and nothing is sent.
ApproveSends = Callable[[leads.Lead, list[dict]], Awaitable[str]]

REPLAY_VALIDATOR = "lead_replay"
DEFAULT_ROUNDS = 2
_MIN_EXPLANATION_QUOTE = 8
_QUOTED = re.compile(r'"([^"\n]{%d,})"|`([^`\n]{%d,})`' % (_MIN_EXPLANATION_QUOTE,
                                                            _MIN_EXPLANATION_QUOTE))
_CLAIM = re.compile(r"\b(confirmed|confirms|verified|exploited|proven|reproduced)\b", re.I)
_MODEL_STATE_KEYS = ("state", "confirmed", "proof", "tier", "verdict")


# --------------------------------------------------------------------------- #
# The proof call
# --------------------------------------------------------------------------- #

async def prove(lead: leads.Lead, *, registry: Any = None, unsafe_on: bool = False,
                send: Send | None = None, fetch_blob: FetchBlob | None = None,
                run_context: Any = None, rounds: int = DEFAULT_ROUNDS,
                run_id: str = "",
                record_exchange: RecordExchange | None = None,
                approve_sends: ApproveSends | None = None) -> leads.Lead:
    """The lead after the harness's proof attempt: confirmed, unsafe-reproduced,
    or still a lead with its counterevidence. A proven lead is returned as is."""
    if lead.proven:
        return lead
    docs, problems = _stored_exchanges(lead, fetch_blob or _store_blob)
    if problems:
        return _stay(lead, "stored_exchanges", problems)
    problems = quote_problems(lead, list(docs.values()))
    if problems:
        return _stay(lead, "quotes", problems)
    exchange = _exchange_of(docs[BASELINE])
    validators = (registry.for_lead(lead, exchange, run_context=run_context)
                  if registry is not None else [])
    if validators:
        return await _prove_by_validator(lead, validators, exchange, run_id)
    if not tier_reachable(TIER_UNSAFE_REPRODUCED, unsafe_on=unsafe_on):
        return _stay(lead, "replay", [
            "no coded validator for this lead, and unsafe mode is off: unsafe-reproduced "
            "is reachable only while unsafe mode is on; nothing was sent"])
    if send is None:
        return _stay(lead, "replay", [
            "no coded validator for this lead, and no harness transport was given to "
            "replay its baseline and proof; nothing was sent"])
    return await _prove_by_replay(lead, docs, send, max(1, int(rounds)), run_id,
                                  record_exchange, approve_sends)


def _store_blob(ref: str) -> bytes | None:
    from harness import store
    return store.get_evidence_blob(ref)


def _host(url: str) -> str:
    return (urlsplit(url or "").hostname or "").lower()


def _stored_exchanges(lead: leads.Lead, fetch: FetchBlob) -> tuple[dict, list[str]]:
    """{BASELINE: doc, ATTACK: doc} read back and re-hashed, or the problems."""
    docs: dict[str, dict] = {}
    problems: list[str] = []
    for role, ref in ((BASELINE, lead.baseline_ref), (ATTACK, lead.proof_ref)):
        if not ref:
            problems.append(f"no {role} exchange recorded: a lead without a stored {role} "
                            "cannot be proven")
            continue
        data = fetch(ref)
        if data is None:
            problems.append(f"the {role} exchange {ref[:16]} is not in the evidence store")
            continue
        if hashlib.sha256(data).hexdigest() != ref.lower():
            problems.append(f"the {role} exchange {ref[:16]} does not match its hash")
            continue
        try:
            doc = json.loads(data)
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or not doc.get("url"):
            problems.append(f"the {role} exchange {ref[:16]} is not a stored exchange")
            continue
        if _host(doc["url"]) != _host(lead.url) or not _host(lead.url):
            problems.append(f"the {role} exchange {ref[:16]} is for host "
                            f"{_host(doc['url']) or '?'}, not the lead's {_host(lead.url) or '?'}")
            continue
        docs[role] = doc
    return docs, problems


def quote_problems(lead: leads.Lead, docs: list[dict]) -> list[str]:
    """One problem per quote of the lead's model text found in no stored body."""
    bodies = [_squash(str(d.get(k) or "")) for d in docs
              for k in ("response_body", "request_body")]
    quotes = list(lead.quotes) + [a or b for a, b in _QUOTED.findall(lead.explanation or "")]
    out = []
    for quote in dict.fromkeys(q for q in quotes if q.strip()):
        if not any(_squash(quote) in body for body in bodies):
            out.append(f"quote not found in any stored body: {quote[:120]!r}")
    return out


def _squash(text: str) -> str:
    return " ".join(text.split())


def _exchange_of(doc: dict):
    from harness.models import HttpExchange
    status = doc.get("response_status")
    return HttpExchange(url=str(doc.get("url") or ""), method=str(doc.get("method") or "GET"),
                        request_headers=dict(doc.get("request_headers") or {}),
                        request_body=str(doc.get("request_body") or ""),
                        response_status=status if isinstance(status, int) else None,
                        response_headers=dict(doc.get("response_headers") or {}),
                        response_body=str(doc.get("response_body") or ""))


def _case(lead: leads.Lead, check_id: str, run_id: str) -> TestCaseRef:
    return TestCaseRef.make(run_id=run_id or "lead-proof", request_template_id=lead.lead_id,
                            check_id=check_id, parameter_location=lead.parameter_location,
                            parameter_name=lead.parameter_name, finding_ref=lead.lead_id)


# --------------------------------------------------------------------------- #
# Route 1: a coded validator, against its own control
# --------------------------------------------------------------------------- #

def _harness_confirmed(proof: ProofRecord) -> bool:
    return (proof.confirmed and proof.executed and proof.proven_by in (PROVEN_LIVE, PROVEN_LAB)
            and proof.evidence_source != TOOL_REPORTED)


async def _prove_by_validator(lead: leads.Lead, validators: list, exchange,
                              run_id: str) -> leads.Lead:
    from harness.validators.base import (mechanism_class_of, observed_result_of, proof_artifact_kwargs,
                                         proof_limitation_of, proves_finding_class)
    from harness.validators.registry import lead_finding
    finding = lead_finding(lead)
    attempts: list[dict] = []
    against: list[str] = []
    for validator in validators:
        name = getattr(validator, "name", type(validator).__name__)
        try:
            result = await validator.validate(finding.model_copy(), exchange.model_copy())
        except Exception as e:  # boundary: one validator's failure leaves the lead a lead
            attempts.append({"step": "validator", "validator": name, "outcome": "error",
                             "detail": type(e).__name__})
            against.append(f"{name}: the validator failed ({type(e).__name__})")
            continue
        proof = ProofRecord.from_validation_result(
            case=_case(lead, name, run_id), validator=name, status=result.status,
            confirmed=result.confirmed,
            validator_version=str(getattr(validator, "mechanism_version", "") or ""),
            observed_result=observed_result_of(result), limitation=proof_limitation_of(result),
            **proof_artifact_kwargs(result, target_url=exchange.url))
        attempts.append({"step": "validator", "validator": name,
                         "outcome": proof.verdict.value, "proven_by": proof.proven_by})
        if _harness_confirmed(proof) and not proves_finding_class(validator, result, finding, exchange):
            attempts[-1]["detail"] = f"proved {mechanism_class_of(validator, result)}, not the lead's class"
            against.append(f"{name}: {attempts[-1]['detail']} ({lead.vulnerability_class})")
            continue
        if _harness_confirmed(proof):
            return _promote(lead, TIER_CONFIRMED, proof.to_dict(), attempts)
        if proof.confirmed:
            against.append(f"{name}: confirmed, but proven {proof.proven_by or 'static'}: "
                           "not a proof the harness executed against its own control")
        against.extend(f"{name}: {c}" for c in proof.counterevidence or
                       (f"verdict {proof.verdict.value}, proven {proof.proven_by}",))
    return _stay(lead, "", against, attempts)


# --------------------------------------------------------------------------- #
# Route 2: no coded validator -- replay baseline and proof (unsafe mode only)
# --------------------------------------------------------------------------- #

def difference(baseline: dict, proof: dict, oracle: str = "") -> tuple:
    """What separates a baseline response from a proof response: a status
    change, and the claimed oracle's presence when one is claimed. () = none."""
    facts: list[tuple] = []
    b_status, p_status = baseline.get("response_status"), proof.get("response_status")
    if b_status != p_status:
        facts.append(("status", b_status, p_status))
    if oracle:
        in_b = oracle in str(baseline.get("response_body") or "")
        in_p = oracle in str(proof.get("response_body") or "")
        if in_b != in_p:
            facts.append(("oracle", in_b, in_p))
    return tuple(facts)


def _request_of(doc: dict) -> dict:
    return {"method": str(doc.get("method") or "GET").upper(), "url": str(doc.get("url") or ""),
            "headers": dict(doc.get("request_headers") or {}),
            "body": doc.get("request_body") or None,
            **({"identity": doc["identity"]} if doc.get("identity") else {})}


# --------------------------------------------------------------------------- #
# The harness-built control: the proof request with its mutated part restored
# --------------------------------------------------------------------------- #

_LOCATIONS = {"query": "query", "url": "query", "get": "query",
              "body": "body", "form": "body", "json": "body", "post": "body",
              "header": "header", "headers": "header",
              "cookie": "cookie", "cookies": "cookie", "identity": "identity",
              "path": "path", "method": "method"}
# Headers the transport derives from the rest of the request: never a mutated part.
_DERIVED_HEADERS = frozenset({"content-length", "host"})


def _pairs(text: str, sep: str = "&") -> list[tuple[str, str]]:
    """(decoded key, raw segment) of an &-joined query or form body, in order."""
    out = []
    for seg in (text or "").split(sep):
        if not seg.strip():
            continue
        key = seg.split("=", 1)[0].strip() if sep == ";" else unquote_plus(seg.split("=", 1)[0])
        out.append((key, seg))
    return out


def _header(headers: dict, name: str) -> str:
    return next((str(v) for k, v in headers.items() if k.lower() == name), "")


def _body_kind(request: dict) -> str:
    body = request.get("body")
    if not isinstance(body, str) or not body:
        return "none"
    try:
        if isinstance(json.loads(body), dict):
            return "json"
    except ValueError:
        pass
    ctype = _header(request["headers"], "content-type").lower()
    if "x-www-form-urlencoded" in ctype or (not ctype and "=" in body and " " not in body):
        return "form"
    return "raw"


def request_parts(request: dict) -> dict[tuple, Any]:
    """Every part of a replay request a lead can mutate, keyed by (kind, name):
    the method, the path, each query and form parameter, each top-level JSON
    key, each header (but the transport-derived ones), each cookie and the
    named identity it was sent as."""
    parts: dict[tuple, Any] = {("method", ""): request["method"]}
    if request.get("identity"):     # the named session an explorer sent it as
        parts[("identity", "")] = request["identity"]
    split = urlsplit(request["url"])
    parts[("path", "")] = split.path
    for key, seg in _pairs(split.query):
        parts.setdefault(("query", key), []).append(seg)
    for name, value in request["headers"].items():
        low = name.lower()
        if low == "cookie":
            for key, seg in _pairs(str(value), ";"):
                parts[("cookie", key)] = seg.strip()
        elif low not in _DERIVED_HEADERS:
            parts[("header", low)] = str(value)
    kind = _body_kind(request)
    if kind == "json":
        for key, value in json.loads(request["body"]).items():
            parts[("body", key)] = json.dumps(value, sort_keys=True)
    elif kind == "form":
        for key, seg in _pairs(request["body"]):
            parts.setdefault(("body", key), []).append(seg)
    elif kind == "raw":
        parts[("body", "")] = request["body"]
    return parts


def mutated_parts(lead: leads.Lead, baseline: dict, proof: dict) -> tuple[list[tuple], str]:
    """(the proof's mutated parts, "") or ([], why none can be named). The part
    the lead names, when the proof changed it; else the one part that differs."""
    b_parts, p_parts = request_parts(baseline), request_parts(proof)
    differing = [k for k in dict.fromkeys(list(p_parts) + list(b_parts))
                 if b_parts.get(k) != p_parts.get(k)]
    if not differing:
        return [], "the proof request is the baseline request: there is no mutated part to restore"
    kind = _LOCATIONS.get((lead.parameter_location or "").strip().lower(), "")
    name = (lead.parameter_name or "").strip()
    if kind in ("method", "path", "identity"):
        named = [(kind, "")]
    elif kind:
        named = [(kind, name.lower() if kind == "header" else name)]
    else:
        named = [k for k in differing if k[1] == name] if name else []
    named = [k for k in named if k in differing]
    if named:
        return named, ""
    if len(differing) == 1:
        return differing, ""
    return [], (f"the proof request differs from the baseline in {len(differing)} parts and "
                "the lead names none of them: the harness cannot tell which part to restore")


def _join_pairs(proof_pairs: list, base_pairs: list, key: str, sep: str) -> str:
    """The proof's segments with every `key` segment replaced by the baseline's."""
    out: list[str] = []
    placed = False
    for k, seg in proof_pairs:
        if k != key:
            out.append(seg)
        elif not placed:
            out.extend(s for bk, s in base_pairs if bk == key)
            placed = True
    if not placed:
        out.extend(s for bk, s in base_pairs if bk == key)
    return sep.join(s.strip() if sep != "&" else s for s in out)


def control_request(baseline: dict, proof: dict, parts: list[tuple]) -> dict:
    """The proof request with each of `parts` set back to its baseline value
    (or removed, where the baseline had none). Everything else is the proof's."""
    control = {"method": proof["method"], "url": proof["url"],
               "headers": dict(proof["headers"]), "body": proof["body"],
               **({"identity": proof["identity"]} if proof.get("identity") else {})}
    body_changed = False
    for kind, name in parts:
        if kind == "method":
            control["method"] = baseline["method"]
        elif kind == "identity":
            control.pop("identity", None)
            if baseline.get("identity"):
                control["identity"] = baseline["identity"]
        elif kind == "path":
            s = urlsplit(control["url"])
            control["url"] = urlunsplit(s._replace(path=urlsplit(baseline["url"]).path))
        elif kind == "query":
            s = urlsplit(control["url"])
            query = _join_pairs(_pairs(s.query), _pairs(urlsplit(baseline["url"]).query), name, "&")
            control["url"] = urlunsplit(s._replace(query=query))
        elif kind == "header":
            for k in [k for k in control["headers"] if k.lower() == name]:
                del control["headers"][k]
            control["headers"].update({k: v for k, v in baseline["headers"].items()
                                       if k.lower() == name})
        elif kind == "cookie":
            jar = _join_pairs(_pairs(_header(control["headers"], "cookie"), ";"),
                              _pairs(_header(baseline["headers"], "cookie"), ";"), name, "; ")
            for k in [k for k in control["headers"] if k.lower() == "cookie"]:
                del control["headers"][k]
            if jar:
                control["headers"]["Cookie"] = jar
        elif kind == "body":
            body_changed = True
            control["body"] = _restore_body(baseline, control, name)
    if body_changed:
        for k in [k for k in control["headers"] if k.lower() == "content-length"]:
            del control["headers"][k]
    return control


def _restore_body(baseline: dict, control: dict, name: str) -> str | None:
    kind = _body_kind(control)
    if kind == "json":
        obj = json.loads(control["body"])
        base = json.loads(baseline["body"]) if _body_kind(baseline) == "json" else {}
        if name in base:
            obj[name] = base[name]
        else:
            obj.pop(name, None)
        return json.dumps(obj)
    if kind == "form":
        return _join_pairs(_pairs(control["body"]), _pairs(baseline.get("body") or ""), name, "&")
    return baseline.get("body")


def _part_text(parts: list[tuple]) -> str:
    return ", ".join(f"{kind} {name}".strip() for kind, name in parts)


# --------------------------------------------------------------------------- #
# Route 2 rounds
# --------------------------------------------------------------------------- #

def _shows_proof(base: dict, ctrl: dict, prf: dict, oracle: str, stored: tuple) -> bool:
    """Whether the control shows the proof's result: the claimed oracle as on
    the proof, or (with none claimed) the stored difference from the baseline."""
    if oracle:
        body = str(ctrl.get("response_body") or "")
        return (oracle in body) == (oracle in str(prf.get("response_body") or ""))
    return difference(base, ctrl) == stored


async def _replay_round(docs: dict, send: Send, oracle: str, stored: tuple,
                        control: dict | None) -> dict:
    try:
        base = await send(_request_of(docs[BASELINE]))
        prf = await send(_request_of(docs[ATTACK]))
    except Exception as e:  # boundary: a failed send is a round that did not reproduce
        return {"step": "replay", "outcome": "error", "detail": type(e).__name__}
    base, prf = base or {}, prf or {}
    replayed = difference(base, prf, oracle)
    attempt = {"step": "replay", "outcome": "reproduced" if replayed == stored else "differs",
               "baseline_status": base.get("response_status"),
               "proof_status": prf.get("response_status")}
    if control is None or attempt["outcome"] != "reproduced":
        return attempt
    try:
        ctrl = await send(dict(control, headers=dict(control["headers"])))
    except Exception as e:  # boundary: a refused or failed control is reported, not judged
        attempt.update(control="not_sent", control_detail=str(e)[:200] or type(e).__name__)
        return attempt
    ctrl = ctrl or {}
    body = str(ctrl.get("response_body") or "")
    if _shows_proof(base, ctrl, prf, oracle, stored):
        verdict = "shows_proof"
    elif difference(base, ctrl, oracle):
        verdict = "differs_from_baseline"
    else:
        verdict = "held"
    attempt.update(control=verdict, control_status=ctrl.get("response_status"),
                   _control_response={"response_status": ctrl.get("response_status"),
                                      "response_body": body})
    if oracle:
        attempt["control_oracle_present"] = oracle in body
    return attempt


def planned_sends(base_req: dict, proof_req: dict, control: dict | None,
                  rounds: int) -> list[dict]:
    """Every request a replay may send: per round baseline, proof and (when
    built) the control. The control goes only in a round that reproduced."""
    one = [base_req, proof_req] + ([control] if control is not None else [])
    return [request for _ in range(rounds) for request in one]


async def _prove_by_replay(lead: leads.Lead, docs: dict, send: Send, rounds: int,
                           run_id: str, record_exchange: RecordExchange | None = None,
                           approve_sends: ApproveSends | None = None) -> leads.Lead:
    oracle = lead.claimed_oracle
    stored = difference(docs[BASELINE], docs[ATTACK], oracle)
    if not stored:
        return _stay(lead, "replay", [
            "the stored baseline and proof show no difference the harness can measure "
            "(same status" + (", and the claimed oracle in both or neither)" if oracle else ")")])
    if oracle and not any(fact[0] == "oracle" for fact in stored):
        return _stay(lead, "replay", [
            "the claimed oracle does not separate the stored baseline from the proof"])
    base_req, proof_req = _request_of(docs[BASELINE]), _request_of(docs[ATTACK])
    parts, no_control = mutated_parts(lead, base_req, proof_req)
    control = built = control_request(base_req, proof_req, parts) if parts else None
    attempts: list[dict] = [
        {"step": "control", "outcome": "built", "restored": _part_text(parts),
         "method": built["method"], "url": built["url"]} if built is not None else
        {"step": "control", "outcome": "not_built", "detail": no_control}]
    refusal = (await approve_sends(lead, planned_sends(base_req, proof_req, control, rounds))
               if approve_sends is not None else "")
    if refusal:
        return _stay(lead, "replay_approval", [refusal + "; nothing was replayed"], attempts)
    for _ in range(rounds):
        attempt = await _replay_round(docs, send, oracle, stored, control)
        if attempt.get("control") == "not_sent":
            no_control = no_control or f"the control send was refused or failed: {attempt['control_detail']}"
            control = None  # one refusal ends the control for this lead
        attempts.append(attempt)
    responses = [a.pop("_control_response") for a in attempts if "_control_response" in a]
    hits = sum(1 for a in attempts if a["step"] == "replay" and a["outcome"] == "reproduced")
    if hits < rounds:
        return _stay(lead, "", [f"{rounds - hits} of {rounds} replays did not reproduce the "
                                "stored baseline/proof difference"], attempts)
    ctrl_outcomes = [a["control"] for a in attempts if a.get("control") not in (None, "not_sent")]
    failed = [o for o in ctrl_outcomes if o != "held"]
    restored = _part_text(parts)
    if failed:
        shown = sum(1 for o in failed if o == "shows_proof")
        evidence = "; ".join(
            f"control status {a.get('control_status')}"
            + (f", oracle {'present' if a.get('control_oracle_present') else 'absent'}"
               if oracle else "")
            + f" (baseline {a.get('baseline_status')}, proof {a.get('proof_status')})"
            for a in attempts if a.get("control") in ("shows_proof", "differs_from_baseline"))
        what = ("showed the proof's result" + (" (the claimed oracle)" if oracle else "")
                if shown else "did not match the baseline")
        return _stay(lead, "", [
            f"the harness-built control (the proof with {restored} restored to its baseline "
            f"value) {what} in {len(failed)} of {len(ctrl_outcomes)} sends: not reproduced; "
            f"{evidence}"], attempts)
    held = len(ctrl_outcomes) == rounds
    control_refs: tuple[str, ...] = ()
    if record_exchange is not None and built is not None:
        control_refs = tuple(dict.fromkeys(
            record_exchange({"url": built["url"], "method": built["method"],
                             "request_headers": built["headers"],
                             "request_body": built["body"] or "", **response})
            for response in responses))
    proven_by = proven_by_of(executed=True, target_url=lead.url)
    if held:
        observed_control = (f"; the harness-built control (the proof with {restored} restored "
                            f"to its baseline value) held in {rounds} of {rounds} rounds")
        limitation = ("no coded validator judged this lead: unsafe-reproduced, below confirmed; "
                      "not a confirmation")
        counter: tuple[str, ...] = ("no coded validator judged this lead",)
    else:
        why = no_control or "the control was not sent"
        sent = (f"the harness-built control held in {len(ctrl_outcomes)} of {rounds} rounds, "
                if ctrl_outcomes else "")
        observed_control = f"; no harness-built control held in every round: {sent}{why}"
        limitation = ("no coded validator judged this lead and no harness-built control held "
                      f"in every round ({why}): unsafe-reproduced, below confirmed; "
                      "not a confirmation")
        counter = ("no coded validator judged this lead",
                   f"no harness-built control exchange held in every round: {why}")
    proof = ProofRecord(
        proof_id="", case=_case(lead, REPLAY_VALIDATOR, run_id), validator=REPLAY_VALIDATOR,
        verdict=Verdict.INCONCLUSIVE, executed=True, baseline_artifact_id=lead.baseline_ref,
        attack_artifact_id=lead.proof_ref, control_artifact_ids=control_refs,
        expected_invariant="the stored baseline/proof difference reproduces on replay, and "
                           "the proof with its mutated part restored does not show it",
        observed_result=f"reproduced in {hits} of {rounds} replays: {list(stored)}"
                        + observed_control,
        limitation=limitation, counterevidence=counter,
        confidence_rationale=f"replay reproduced; proven {proven_by}; measured {hits} of {rounds}"
                             + ("; control held" if held else "; no control held"),
        impact_hits=hits, impact_trials=rounds, impact_unit="replays reproduced the difference",
        proven_by=proven_by)
    return _promote(lead, TIER_UNSAFE_REPRODUCED, proof.to_dict(), attempts)


# --------------------------------------------------------------------------- #
# State changes (only here)
# --------------------------------------------------------------------------- #

def _promote(lead: leads.Lead, tier: str, proof: dict, attempts: list[dict]) -> leads.Lead:
    token = leads._PROOF_CALL.set(True)
    try:
        return dataclasses.replace(lead, state=tier, proof=proof,
                                   attempts=lead.attempts + tuple(attempts))
    finally:
        leads._PROOF_CALL.reset(token)


def _stay(lead: leads.Lead, step: str, problems: list[str],
          attempts: list[dict] | tuple = ()) -> leads.Lead:
    logged = list(attempts) + ([{"step": step, "outcome": "refused", "detail": problems}]
                               if step else [])
    counter = tuple(dict.fromkeys(lead.counterevidence + tuple(problems)))
    return dataclasses.replace(lead, counterevidence=counter,
                               attempts=lead.attempts + tuple(logged))


# --------------------------------------------------------------------------- #
# Model output: leads and notes, never findings
# --------------------------------------------------------------------------- #

def claim_notes(text: str, *, has_lead: bool) -> list[str]:
    """Notes for model text that claims a proof. With no structured lead the
    claim is only a note; with one, the lead still waits for the proof call."""
    words = sorted({m.lower() for m in _CLAIM.findall(text or "")})
    if not words:
        return []
    said = ", ".join(repr(w) for w in words)
    if has_lead:
        return [f"model text says {said}; its leads stay unproven until the harness proof call"]
    return [f"model text says {said} with no structured lead: recorded as a note, not a finding"]


def intake(output: Any) -> tuple[list[leads.Lead], list[str]]:
    """(leads, notes) of one model output: a dict with an optional "leads" list
    and free "text", or a plain string. A raw lead the record cannot hold (no
    class or URL) and any state the model set become notes."""
    if isinstance(output, str):
        output = {"text": output}
    if not isinstance(output, dict):
        return [], ["model output is not a mapping or text: ignored"]
    found: list[leads.Lead] = []
    notes: list[str] = []
    for raw in output.get("leads") or []:
        if not isinstance(raw, dict):
            notes.append("a model lead that is not a mapping was ignored")
            continue
        set_keys = [k for k in _MODEL_STATE_KEYS if k in raw]
        if set_keys:
            notes.append(f"model-set {', '.join(set_keys)} dropped: only the harness proof "
                         "call sets a lead's state")
        lead = leads.Lead.from_model(raw)
        if not lead.vulnerability_class or not _host(lead.url):
            notes.append("a model lead without a class or an absolute URL was ignored")
            continue
        found.append(lead)
    text = output.get("text")
    notes += claim_notes(text if isinstance(text, str) else "", has_lead=bool(found))
    return found, notes
