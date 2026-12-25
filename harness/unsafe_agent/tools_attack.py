"""Tools that test: `fuzz`, `run_check`, and out-of-band callbacks.

`fuzz` puts a bounded list of values into one place of a request (a query, body
or header parameter, or the path) and reports how the answers group, so one step
covers what would take dozens. Each value is an http_send in every respect:
built on the pinned host, one send of the budget, writes confirmed (once for the
whole list) and one at a time.

`run_check` runs the harness's own coded check for a vulnerability class on an
exchange, through the same proof call that judges every lead. The check chooses its
requests, so each write asks the operator as it is about to leave (admission.py). A lead it proves is
recorded as proven by that check; anything else is only a result to read. It is
never proven by replay here.

`callback_url` / `callback_check` use the harness's callback listener, for a
blind server-side request: the listener records a hit on the URL's own token.
"""
from __future__ import annotations

import asyncio
import json
from collections import Counter
from dataclasses import replace
from typing import Any
from urllib.parse import quote, urlsplit

from harness import lead_proof, leads
from harness.unsafe_agent import http_send
from harness.unsafe_agent.admission import current_step
from harness.unsafe_agent.traffic import excerpt

# executor.Executor and executor.StepContext: the executor imports this module through
# toolbox, so naming them here would close an import cycle.
Executor = Any
StepContext = Any

MAX_VALUES = 100
MAX_VALUE_CHARS = 4_000
_AT_ONCE = 5
LOCATIONS = ("query", "body", "header", "path")
MARK = "FUZZ"
_NAMED_ROWS = 40


# -- fuzz --------------------------------------------------------------------

def fuzz_values(args: dict) -> list[str]:
    """The values of a fuzz call: `values`, a `library` category, or a `range`."""
    from harness import payload_library
    found: list[str] = []
    values, numbers = args.get("values"), args.get("range")
    if isinstance(values, list):
        found += [str(v) for v in values if isinstance(v, (str, int, float))]
    if args.get("library"):
        found += [p.value for p in payload_library.payloads(str(args["library"]).lower())]
    if isinstance(numbers, list) and len(numbers) == 2 and all(type(n) is int for n in numbers):
        found += [str(n) for n in range(numbers[0], min(numbers[1] + 1, numbers[0] + MAX_VALUES))]
    return list(dict.fromkeys(v for v in found if len(v) <= MAX_VALUE_CHARS))


def _body_with(body: str, name: str, value: str) -> str:
    """`body` with its parameter `name` set: a JSON object's key (dots go into
    nested objects), else a form parameter."""
    text = body.strip()
    if text.startswith("{") or not text and "." in name:
        try:
            whole = json.loads(text or "{}")
        except ValueError:
            raise http_send.SendRefused("the base's body is not valid JSON") from None
        keys, at = name.split("."), whole
        for key in keys[:-1]:
            at = at.setdefault(key, {})
            if not isinstance(at, dict):
                raise http_send.SendRefused(f"{name!r} does not lead through JSON objects")
        at[keys[-1]] = value
        return json.dumps(whole)
    from urllib.parse import parse_qsl, urlencode
    pairs = dict(parse_qsl(text, keep_blank_values=True))
    return urlencode({**pairs, name: value})


def fuzz_call(ex: "Executor", args: dict, value: str) -> dict:
    """The http_send arguments that carry one fuzz value."""
    location, name = str(args.get("location") or "query"), str(args.get("name") or "")
    call = {k: args[k] for k in ("base_ref", "identity", "method", "path", "query", "headers",
                                 "body") if args.get(k) not in (None, "")}
    if location == "path":
        if MARK not in str(call.get("path") or ""):
            raise http_send.SendRefused(f"for location path, give a path with {MARK} in it")
        return {**call, "path": call["path"].replace(MARK, quote(value, safe="/%"))}
    if location not in LOCATIONS or not name:
        raise http_send.SendRefused(f"fuzz takes a location of {list(LOCATIONS)} and a name")
    if location == "query":
        return {**call, "query": {**(call.get("query") or {}), name: value}}
    if location == "header":
        return {**call, "headers": {**(call.get("headers") or {}), name: value}}
    base = ex.traffic.get(ex.traffic.resolve(str(args.get("base_ref") or ""))) or {}
    body = call.get("body", base.get("request_body") or "")
    return {**call, "body": _body_with(body if isinstance(body, str) else json.dumps(body),
                                       name, value)}


def _table(rows: list[dict]) -> dict:
    """The answers grouped by fingerprint; the groups few values share come first."""
    groups = Counter(r["fingerprint"] for r in rows if r.get("fingerprint"))
    odd = sorted((r for r in rows if r.get("fingerprint")),
                 key=lambda r: (groups[r["fingerprint"]], -r["ms"]))
    seen: Counter = Counter()
    shown: list[dict] = []
    for row in odd:
        seen[row["fingerprint"]] += 1
        if seen[row["fingerprint"]] <= 3 and len(shown) < _NAMED_ROWS:
            shown.append({**row, "same_answer": groups[row["fingerprint"]]})
    return {"answers": len(odd), "distinct_answers": len(groups), "rows": shown,
            "slowest": [{k: r[k] for k in ("value", "ms", "ref")}
                        for r in sorted(odd, key=lambda r: -r["ms"])[:3]]}


def fuzz_requests(ex: "Executor", args: dict, ctx: "StepContext"
                  ) -> list[tuple[str, http_send.Request]]:
    """(value, the request that carries it) for a fuzz call, or SendRefused / ValueError.
    The operator is shown these, and these are what is sent."""
    values = fuzz_values(args)
    if not values:
        raise http_send.SendRefused("fuzz needs values (a list), a library category or a range")
    built = [(v, http_send.build(ex.target, ex.traffic, fuzz_call(ex, args, v))[0])
             for v in values[:MAX_VALUES]]
    identity = ex.identities.named({"identity": built[0][1].identity})
    return [(v, replace(request, identity=identity)) for v, request in built]


async def fuzz(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    values, built = fuzz_values(args), fuzz_requests(ex, args, ctx)
    identity = built[0][1].identity
    slots = asyncio.Semaphore(_AT_ONCE)
    stopped: list[str] = []

    async def one(value: str, request: http_send.Request) -> dict:
        async with slots:
            if stopped or ex.paused is not None:
                return {}
            result = await ex.transmit(request, identity)
        if result.get("refused") and "ref" not in result:
            stopped.append(str(result["refused"]))
            return {}
        doc = ex.traffic.get(result["ref"]) or {}
        return {"value": excerpt(value, 120), "ref": result["ref"][:12],
                "status": result["status"], "length": result["length"], "ms": result["ms"],
                "fingerprint": result["fingerprint"],
                "reflected": value in str(doc.get("response_body") or "")}
    rows = [r for r in await asyncio.gather(*(one(v, r) for v, r in built)) if r]
    ex.growth_from([(d.get("method"), d.get("url"), d.get("response_status"),
                     d.get("response_body")) for d in
                    (ex.traffic.get(ex.traffic.resolve(r["ref"])) or {} for r in rows)], ctx)
    result = {"values": len(built), "left_out": max(0, len(values) - len(built)), **_table(rows)}
    if stopped:
        result["stopped"] = stopped[0]
    return result


# -- coded checks ------------------------------------------------------------

async def run_check(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    ref = ex.traffic.resolve(str(args.get("base_ref") or ""))
    doc = ex.traffic.get(ref)
    vclass = str(args.get("class") or "").strip()
    if doc is None or not vclass:
        return {"refused": "refused: run_check takes a base_ref of this run and a class"}
    if ex.registry is None:
        return {"refused": "refused: this run has no coded checks"}
    lead = leads.Lead.from_model({
        "vulnerability_class": vclass, "url": doc["url"], "method": doc["method"],
        "parameter_location": args.get("location"), "parameter_name": args.get("name"),
        "baseline_ref": ref, "proof_ref": ref, "explanation": "run_check"})
    names = [getattr(v, "name", type(v).__name__) for v in ex.registry.for_lead(
        lead, lead_proof._exchange_of(doc), run_context=ex.run_context)]
    if not names:
        return {"check": vclass, "outcome": "no coded check for this class and exchange here",
                "note": "test it yourself; propose a lead with a baseline and a proof"}
    reason = ex.budgets.sends_spent()
    if reason:
        return {"refused": reason}
    async with ex.check_lock:
        judged = await ex.prove_with_checks(lead)
    step = current_step()
    endpoint = f"{doc['method']} {urlsplit(doc['url']).path or '/'}"
    if judged is None:
        return {"refused": "refused: the sandbox failed during the check"}
    if step.declined and not step.writes and not judged.proven:
        return {"refused": f"{step.declined}; the check sent no write", "check": vclass}
    verdicts = {str(a.get("outcome")) for a in judged.attempts}
    settled = "lead" if judged.proven else "clean" if verdicts == {"controlled_negative"} else "testing"
    ex.notebook.cover(endpoint, vclass.lower(), settled,
                      by="harness", detail=", ".join(names))
    result = {"check": vclass, "checks": names, "state": judged.state,
              "outcome": "proven" if judged.proven else "not proven",
              "details": [excerpt(str(c), 300) for c in judged.counterevidence[:6]]}
    if step.declined:
        result["not_sent"] = step.declined
    if judged.proven:
        ex.keep_lead(judged)
        result["lead_id"] = judged.lead_id
    return result


# -- callbacks ---------------------------------------------------------------

def _listener(ex: "Executor") -> Any:
    return getattr(ex.registry, "collaborator", None)


async def callback_url(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    listener = _listener(ex)
    if listener is None:
        return {"refused": "refused: this run has no callback listener"}
    from harness import config_model
    config = getattr(ex.run_context, "config", None)
    if config_model.section_of(config, "validators").oob_callbacks_enabled is False:
        return {"refused": "refused: callbacks are off (validators.oob_callbacks_enabled)"}
    try:
        token = listener.token()
        url = listener.url(token)
    except OSError as e:
        return {"refused": f"refused: the callback listener could not start ({type(e).__name__})"}
    ex.callbacks[token] = str(args.get("for") or "")[:200]
    return {"url": url, "token": token, "note": "send it to the target, then callback_check; the "
            "target must be able to reach this address"}


async def callback_check(ex: "Executor", args: dict, ctx: "StepContext") -> dict:
    listener = _listener(ex)
    if listener is None or not ex.callbacks:
        return {"refused": "refused: no callback URL was made in this run"}
    return {"callbacks": [{"token": t, "for": what, "hit": bool(listener.was_hit(t))}
                          for t, what in ex.callbacks.items()]}
