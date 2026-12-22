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
     and the claimed oracle's presence when one is claimed). A pass makes the
     lead `unsafe-reproduced`, a tier below confirmed: its proof record keeps
     an inconclusive verdict, so it can never confirm a finding.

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
from urllib.parse import urlsplit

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
                run_id: str = "") -> leads.Lead:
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
    return await _prove_by_replay(lead, docs, send, max(1, int(rounds)), run_id)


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
    from harness.validators.base import (observed_result_of, proof_artifact_kwargs,
                                         proof_limitation_of)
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
            "body": doc.get("request_body") or None}


async def _replay_round(docs: dict, send: Send, oracle: str, stored: tuple) -> dict:
    try:
        base = await send(_request_of(docs[BASELINE]))
        prf = await send(_request_of(docs[ATTACK]))
    except Exception as e:  # boundary: a failed send is a round that did not reproduce
        return {"step": "replay", "outcome": "error", "detail": type(e).__name__}
    replayed = difference(base or {}, prf or {}, oracle)
    return {"step": "replay", "outcome": "reproduced" if replayed == stored else "differs",
            "baseline_status": (base or {}).get("response_status"),
            "proof_status": (prf or {}).get("response_status")}


async def _prove_by_replay(lead: leads.Lead, docs: dict, send: Send, rounds: int,
                           run_id: str) -> leads.Lead:
    oracle = lead.claimed_oracle
    stored = difference(docs[BASELINE], docs[ATTACK], oracle)
    if not stored:
        return _stay(lead, "replay", [
            "the stored baseline and proof show no difference the harness can measure "
            "(same status" + (", and the claimed oracle in both or neither)" if oracle else ")")])
    if oracle and not any(fact[0] == "oracle" for fact in stored):
        return _stay(lead, "replay", [
            "the claimed oracle does not separate the stored baseline from the proof"])
    attempts = [await _replay_round(docs, send, oracle, stored) for _ in range(rounds)]
    hits = sum(1 for a in attempts if a["outcome"] == "reproduced")
    if hits < rounds:
        return _stay(lead, "", [f"{rounds - hits} of {rounds} replays did not reproduce the "
                                "stored baseline/proof difference"], attempts)
    proven_by = proven_by_of(executed=True, target_url=lead.url)
    proof = ProofRecord(
        proof_id="", case=_case(lead, REPLAY_VALIDATOR, run_id), validator=REPLAY_VALIDATOR,
        verdict=Verdict.INCONCLUSIVE, executed=True, baseline_artifact_id=lead.baseline_ref,
        attack_artifact_id=lead.proof_ref,
        expected_invariant="the stored baseline/proof difference reproduces on replay",
        observed_result=f"reproduced in {hits} of {rounds} replays: {list(stored)}",
        limitation="no coded validator judged this lead and no harness-built control was "
                   "sent: unsafe-reproduced, below confirmed; not a confirmation",
        counterevidence=("no coded validator judged this lead",
                         "no harness-built control exchange was sent"),
        confidence_rationale=f"replay reproduced; proven {proven_by}; measured {hits} of {rounds}",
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
