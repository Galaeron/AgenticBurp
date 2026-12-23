"""Server-side prototype pollution, non-destructive detection (CWE-1321, WSTG-INJT-22).

A recursive merge that copies a client-supplied `__proto__` key writes onto
`Object.prototype`, which every object in the server process inherits from. That
pollution persists until the process restarts, so this leg uses ONE probe property
whose only effect is response formatting, and sets it back in the same run:

  Object.prototype["json spaces"] = N   (N is 5, 7 or 9, chosen per attempt)

Express reads `app.get("json spaces")` from a plain settings object on every
`res.json()`; when the application never set it, the lookup falls through to
`Object.prototype`, and every JSON response of the process is then indented by N
spaces. Nothing else reads that key: it changes no control flow, authorization,
templating, spawn option, environment or status code. The revert sets it to 0,
which `JSON.stringify` treats as "no indentation" (the key itself stays on the
prototype with a no-op value until the process restarts; a merge cannot delete).

Oracle, one bounded attempt per endpoint (method + templated path) per run:

  1. baseline  GET the endpoint (else its parent path): a non-empty JSON body,
               compact (no indentation). Otherwise nothing is written.
  2. control   the captured JSON body plus an inert key of the same shape,
               {"agb_inert_<hex>": {"json spaces": N}}; the read must not change.
  3. probe     the captured JSON body plus {"__proto__": {"json spaces": N}};
               the read is indented by exactly N spaces.
  4. revert    the captured JSON body plus {"__proto__": {"json spaces": 0}}, sent
               whenever the probe was sent; the read must be compact again.
  5. only when 3 read compact (a clean negative; any other read stops with
     `inconclusive`) and 4 restored the compact read, steps 3-4 again
     with the second shape, {"constructor": {"prototype": {"json spaces": N}}} and
     its revert {"constructor": {"prototype": {"json spaces": 0}}} (a merge that
     filters `__proto__` but follows obj.constructor -> Object.prototype).

Confirmed when 1-4 hold for one shape (the result names it; the revert read decides
`restored`); a `__proto__` confirmation never sends the second shape. A revert that
does not restore the baseline is reported by name (the result, its limitation and
the run's change log), never hidden. Candidates are captured JSON-object writes of
merge/update style: PUT, PATCH, or a POST to an object (not a collection create,
which would make a new object on each write). GET-only endpoints are not probed.

Gated: active validation (registry), `validators.allow_mutating_replay` and a
mutating ceiling of at least 5 for this check
(`validators.mutating_ceiling_by_check.prototype_pollution`: the control plus a probe
and a revert per shape), checked before the first send so every revert is paid for;
a ceiling of 3 (one shape only) is refused, not run short. Every send goes through the run's
transport (scope, gate, budget, pacing, backoff). The passive-only profile forces
both flags off, so it sends nothing.
"""
from __future__ import annotations

import json
import secrets
import uuid
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from harness import guardrails, scope_lock
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import Validator, ValidationResult
from .send_failures import ceiling_guardrail
from .readiness import Refusal

FINDING_CLASS = "prototype_pollution"
CWE = "CWE-1321"
PROBE_PROPERTY = "json spaces"
PROBE_NAME = f'Object.prototype["{PROBE_PROPERTY}"]'
NEUTRAL_VALUE = 0
_INDENTS = (5, 7, 9)
# The two key paths to Object.prototype a recursive merge may follow, tried in order.
SHAPES = ("__proto__", "constructor.prototype")
WRITES_NEEDED = 1 + 2 * len(SHAPES)   # control, then a probe and its revert per shape (5)


def shape_body(shape: str, value) -> dict:
    """The JSON fragment for one shape, carrying only the probe property."""
    if shape == "__proto__":
        return {"__proto__": {PROBE_PROPERTY: value}}
    if shape == "constructor.prototype":
        return {"constructor": {"prototype": {PROBE_PROPERTY: value}}}
    raise ValueError(f"unknown prototype pollution shape {shape!r}")
_PROTO_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_DROP_HEADERS = frozenset({"content-length", "host", "transfer-encoding", "connection"})


def _json_object(text):
    try:
        obj = json.loads(text) if isinstance(text, str) else None
    except (TypeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _path_key(url: str) -> str:
    from harness.engagement import template_object_ids
    return template_object_ids(urlsplit(url or "").path or "/")


def candidate_shape(exchange: HttpExchange) -> str:
    """"" when `exchange` is a probe candidate, else why it is not."""
    method = (exchange.method or "GET").upper()
    if method not in ("PUT", "PATCH", "POST"):
        return "prototype pollution is probed only on a captured JSON write (PUT, PATCH, POST)"
    body = _json_object(exchange.request_body)
    if body is None:
        return "the captured request body is not a JSON object"
    if _PROTO_KEYS & set(body):
        return "the captured body already carries a prototype key; it is not replayed"
    if method == "POST" and _path_key(exchange.url).rstrip("/").split("/")[-1] != "{id}":
        return ("a POST to a collection is a create: each write would make a new object, "
                "so it is not probed")
    return ""


def indentation(text) -> int | None:
    """The indentation of a JSON body: 0 when compact (one line), the leading spaces
    of its first nested line when indented, None when it is not a non-empty JSON
    object or array (an empty one renders the same either way)."""
    if not isinstance(text, str):
        return None
    try:
        doc = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(doc, (dict, list)) or not doc:
        return None
    lines = text.strip().split("\n")
    if len(lines) == 1:
        return 0
    second = lines[1]
    return len(second) - len(second.lstrip(" "))


def _parent(url: str) -> str | None:
    parts = urlsplit(url)
    path = (parts.path or "/").rstrip("/")
    if "/" not in path.strip("/"):
        return None
    return urlunsplit(parts._replace(path=path.rsplit("/", 1)[0], query=""))


class PrototypePollutionValidator(Validator):
    name = "prototype_pollution"
    mechanism_class = FINDING_CLASS
    finding_classes = {
        FINDING_CLASS, "prototype pollution", "server-side prototype pollution",
        "server side prototype pollution", "server_side_prototype_pollution",
        "proto pollution", "__proto__ pollution", "object prototype pollution",
    }
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "2"

    @classmethod
    def readiness(cls, q):
        why = candidate_shape(q.exchange)
        if why:
            return Refusal("unsupported", "unsupported_boundary", why)
        if not q.writes_allowed or (
                q.run_context.gate.mutating_headroom(None, cls.name)[2] < WRITES_NEEDED):
            return Refusal("policy_denied", "mutating_policy_denied",
                           f"the control and a probe and revert per shape need "
                           f"allow_mutating_replay and mutating_ceiling_by_check."
                           f"prototype_pollution >= {WRITES_NEEDED}")
        q.mechanism = "prototype_pollution.json_spaces"
        return None

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 run_context=None):
        self.allowed_hosts = list(allowed_hosts or [])
        self.timeout = timeout
        self.run_context = run_context
        # (run id, origin, method, templated path) already attempted. Shared by the
        # per-dispatch shallow copies (registry.bind_run_context), so each endpoint
        # gets one attempt per run however many findings or cells reach it.
        self._attempted: set[tuple] = set()

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return super().applies(finding, exchange) and not candidate_shape(exchange)

    def claims_class(self, finding: Finding, exchange: Any = None) -> bool:
        return Validator.applies(self, finding, exchange)

    # -- results ---------------------------------------------------------------
    def _result(self, status, summary, evidence="", *, confidence=0.0, raw=None,
                limitation="", control="", guardrail=None):
        raw = {"cwe": CWE, "probe": PROBE_NAME, **(raw or {})}
        return ValidationResult(
            self.name, status, FINDING_CLASS, confidence=confidence,
            summary=summary, evidence=evidence,
            raw_output=json.dumps(raw, sort_keys=True), limitation=limitation,
            control_outcome=control, guardrail=guardrail,
            mechanism_classes=(FINDING_CLASS,) if status == "confirmed" else ())

    def _skip(self, why, guardrail=None):
        return self._result("skipped", why, limitation=why,
                            guardrail=guardrail.to_dict() if guardrail else None)

    # -- dispatch --------------------------------------------------------------
    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        run = self.run_context
        if run is None:
            return self._skip("prototype pollution needs a run context (the run's transport); "
                              "nothing was sent")
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {urlsplit(exchange.url).hostname!r} out of scope; "
                              "nothing was sent", guardrails.make("scope"))
        why = candidate_shape(exchange)
        if why:
            return self._skip(why + "; nothing was sent")
        gate = run.gate
        if not gate.config.active_enabled:
            return self._skip("prototype pollution needs validators.active_enabled; "
                              "nothing was sent", guardrails.make("active_disabled"))
        if not gate.config.allow_mutating_replay:
            return self._skip("a polluting request is a state change; needs "
                              "validators.allow_mutating_replay. Nothing was sent",
                              guardrails.make("mutating_replay_off"))
        ceiling = gate.mutating_headroom(None, self.name)[2]
        if ceiling < WRITES_NEEDED:
            return self._skip(f"the control and a probe and revert for each of "
                              f"{len(SHAPES)} shapes need {WRITES_NEEDED} writes "
                              f"(validators.mutating_ceiling_by_check.{self.name} >= "
                              f"{WRITES_NEEDED}; ceiling is {ceiling}). Nothing was sent",
                              ceiling_guardrail(gate, None, self.name, WRITES_NEEDED))
        from harness.run_context import ScopePolicy
        key = (getattr(run, "run_id", ""), ScopePolicy.origin_of(exchange.url),
               (exchange.method or "POST").upper(), _path_key(exchange.url))
        if key in self._attempted:
            return self._skip(f"{key[2]} {key[3]} was already probed in this run (one "
                              "attempt per endpoint); nothing was sent")
        self._attempted.add(key)
        return await self._attempt(exchange)

    # -- sends -----------------------------------------------------------------
    async def _send(self, method, url, headers, body=None, *, case_ref="", cleanup=False,
                    restore_ref=""):
        """One send through the run's transport, credentials bound to the run's
        session as send_creds binds them. `cleanup` lets the revert and its read
        through after a cancel (allow_cancelled_cleanup)."""
        from harness.run_context import is_identity_credential_header
        run = self.run_context
        hdrs = {k: v for k, v in (headers or {}).items() if k.lower() not in _DROP_HEADERS}
        session_ref = None
        if any(is_identity_credential_header(k) for k in hdrs):
            session_ref, non_cred = run.sessions.bind_headers(hdrs)
            if session_ref is None:
                cred = {k: v for k, v in hdrs.items() if is_identity_credential_header(k)}
                session_ref = f"pp-ephemeral-{uuid.uuid4().hex[:8]}"
                run.sessions.register(session_ref, session_ref, headers=cred,
                                      allowed_origins=[url], ephemeral=True)
                non_cred = {k: v for k, v in hdrs.items() if not is_identity_credential_header(k)}
            hdrs = non_cred
        return await run.target_transport().send(
            method, url, capability=self.name, session_ref=session_ref, headers=hdrs,
            body=body, case_ref=case_ref, max_redirects=0, allow_cancelled_cleanup=cleanup,
            restore_ref=restore_ref)

    async def _read(self, url, headers, case_ref, *, cleanup=False):
        outcome = await self._send("GET", url, headers, case_ref=case_ref, cleanup=cleanup)
        if not outcome.ok or outcome.status is None or not 200 <= outcome.status < 300:
            return outcome, None
        return outcome, indentation(outcome.body)

    async def _write(self, exchange, extra, case_ref, *, cleanup=False, restore_ref=""):
        body = dict(_json_object(exchange.request_body) or {})
        body.update(extra)
        headers = dict(exchange.request_headers or {})
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
        return await self._send((exchange.method or "POST").upper(), exchange.url, headers,
                                json.dumps(body), case_ref=case_ref, cleanup=cleanup,
                                restore_ref=restore_ref)

    async def _attempt(self, exchange) -> ValidationResult:
        from harness import run_changes
        method = (exchange.method or "POST").upper()
        where = f"{method} {urlsplit(exchange.url).path}"
        headers = dict(exchange.request_headers or {})
        read_headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        case_ref = f"{self.name}:{secrets.token_hex(4)}"
        n = _INDENTS[secrets.randbelow(len(_INDENTS))]
        inert = f"agb_inert_{secrets.token_hex(3)}"
        raw = {"endpoint": where, "indent": n, "inert_key": inert}

        # 1. Baseline read: a non-empty, compact JSON body (the endpoint, else its parent).
        read_url, baseline, why = None, None, "no GET of the endpoint or its parent answered"
        for url in [exchange.url, _parent(exchange.url)]:
            if not url:
                continue
            outcome, indent = await self._read(url, read_headers, case_ref)
            if indent == 0:
                read_url, baseline = url, outcome
                break
            if indent is not None:
                why = (f"GET {urlsplit(url).path} is already indented ({indent} spaces); the "
                       f"formatting oracle cannot read a change")
                break
            if outcome.ok:
                why = "no GET of the endpoint or its parent answered a non-empty JSON body"
        if read_url is None:
            return self._result("inconclusive", f"Prototype pollution not probed at {where}: "
                                f"{why}. Nothing was written.", raw=raw,
                                limitation=why, control="not_run")
        read_path = urlsplit(read_url).path

        # 2. Held control: an inert key of the same shape must change nothing.
        control_write = await self._write(exchange, {inert: {PROBE_PROPERTY: n}}, case_ref)
        if not control_write.executed:
            reason = control_write.error or control_write.outcome
            return self._result("inconclusive", f"Prototype pollution not probed at {where}: "
                                f"the control write was not sent ({reason}).", raw=raw,
                                limitation=str(reason), control="not_run",
                                guardrail=guardrails.from_outcome(control_write))
        control_read, control_indent = await self._read(read_url, read_headers, case_ref)
        raw["control"] = {"write_status": control_write.status, "read_indent": control_indent}
        if control_indent != 0:
            text = ("unreadable" if control_indent is None
                    else f"indented by {control_indent} spaces")
            return self._result(
                "inconclusive", f"Prototype pollution inconclusive at {where}: the inert-key "
                f"control already changed GET {read_path} ({text}), so a change after the "
                f"probe would prove nothing. The probe was not sent.", raw=raw,
                limitation="the inert-key control changed the read", control="control_failed")

        # 3./4. Each shape in order: a probe, then its revert (sent whenever the probe
        # was). The next shape only after a clean negative: the probe read compact and
        # the revert read compact. Any other probe read (an unexpected indent, an
        # unreadable or non-JSON read, a non-2xx status) leaves the prototype state
        # unknown, so no further shape is sent.
        tried, confirmed, stop_why = [], None, ""
        for shape in SHAPES:
            rec = await self._try_shape(exchange, shape, n, read_url, read_headers, case_ref)
            tried.append(rec)
            if not rec["sent"]:
                stop_why = f"the {shape} probe write was not sent ({rec['reason']})"
                break
            if rec["indent"] == n:
                confirmed = rec
                break
            if rec["indent"] != 0:
                stop_why = (f"the {shape} probe read was "
                            + (f"indented by {rec['indent']}, not {n} or compact"
                               if rec["indent"] else
                               f"unreadable ({self._read_state(rec['probe_read'])})")
                            + ", so the server's prototype state is unknown")
                break
            if not rec["restored"]:
                stop_why = f"the {shape} revert did not restore the baseline"
                break
        if not tried[0]["sent"]:
            reason = tried[0]["reason"]
            raw["shapes"] = [self._shape_raw(r) for r in tried]
            return self._result("inconclusive", f"Prototype pollution not probed at {where}: "
                                f"the probe write was not sent ({reason}).", raw=raw,
                                limitation=str(reason), control="not_run")
        sent = [r for r in tried if r["sent"]]
        untried = [s for s in SHAPES if s not in {r["shape"] for r in sent}]
        last = sent[-1]
        left = [r["left"] for r in sent if not r["restored"]]
        if last["after_read"] is not None and inert in (last["after_read"].body or ""):
            left.append(f"inert control key {inert!r} stored on the object read at GET {read_path}")
        failed = [r for r in sent if not r["restored"]]
        restored = not failed
        raw |= {"shapes": [self._shape_raw(r) for r in tried],
                "confirmed_shape": confirmed["shape"] if confirmed else None,
                "probe": self._shape_raw(last)["probe"],
                "revert": self._shape_raw(last)["revert"],
                "restored": restored, "left_in_place": left, "stopped": stop_why or None}
        for r in sent:
            detail = (f"{PROBE_NAME} set back to {NEUTRAL_VALUE} through {r['shape']}; "
                      f"GET {read_path} compact again" if r["restored"] else r["left"])
            try:
                run_changes.mark_restore(self.run_context, [r["artifact"]],
                                         ok=r["restored"], detail=detail)
            except Exception:  # boundary: handoff bookkeeping; never decides a result
                pass
        restore_note = (f"Reverted: {PROBE_NAME} set to {NEUTRAL_VALUE} (no indentation) "
                        f"through each shape sent and GET {read_path} verified compact again; "
                        f"the key stays on the prototype with that no-op value until the "
                        f"process restarts."
                        if restored else
                        f"RESTORE FAILED: {failed[0]['left']}. Restart the target process to "
                        f"clear it.")
        for item in (i for i in left if inert in i):
            restore_note += f" Left in place: {item}."
        not_tried = ""
        if untried and not confirmed:
            not_tried = (f" Not tried: {', '.join(untried)} ({stop_why}).")
        evidence = (
            f"Baseline GET {read_path}: compact JSON. Control {where} with the inert key "
            f"{inert!r} = {{{PROBE_PROPERTY!r}: {n}}} (HTTP {control_write.status}): GET "
            f"{read_path} still compact. "
            + " ".join(self._shape_evidence(r, where, read_path, n) for r in sent)
            + f" {restore_note}{not_tried} {CWE}.")
        limitation = "" if restored else failed[0]["left"]
        if not limitation and not_tried:
            limitation = not_tried.strip()
        result_kwargs = dict(raw=raw, limitation=limitation)
        tail = "" if restored else f" {restore_note}"
        if confirmed:
            result = self._result(
                "confirmed",
                f"Server-side prototype pollution ({CWE}) at {where}: the "
                f"{confirmed['shape']} shape in the JSON body set {PROBE_NAME}, indenting "
                f"every JSON response of the process (GET {read_path} by {n} spaces) where an "
                f"inert key of the same shape changed nothing." + tail,
                evidence, confidence=0.9, **result_kwargs)
        elif not untried and all(r["indent"] == 0 for r in sent):
            result = self._result(
                "not_confirmed",
                f"No prototype pollution observed at {where}: neither the __proto__ nor the "
                f"constructor.prototype probe changed GET {read_path} (a merge that drops "
                f"prototype keys, or a server that does not read {PROBE_PROPERTY!r}; not a "
                f"proof of safety)." + tail,
                evidence, **result_kwargs)
        else:
            odd = [r for r in sent if r["indent"] != 0]
            what = "; ".join(
                f"after the {r['shape']} probe GET {read_path} was "
                + (f"indented by {r['indent']}, not {n}" if r["indent"] else "unreadable")
                for r in odd)
            result = self._result(
                "inconclusive",
                f"Prototype pollution inconclusive at {where}: "
                + (what + "." if what else "") + not_tried + tail,
                evidence, **result_kwargs)
        attack = (confirmed or last)["probe_read"]
        return result.with_artifacts(baseline=baseline, attack=attack,
                                     controls=(control_read, last["after_read"]))

    async def _try_shape(self, exchange, shape, n, read_url, read_headers, case_ref):
        """One shape: the probe write and its read, then the revert and its read
        (the revert a cleanup send, through a cancel), whenever the probe was sent."""
        rec = {"shape": shape, "sent": False, "reason": "", "write_status": None,
               "indent": None, "probe_read": None, "artifact": None, "revert_sent": False,
               "revert_status": None, "after_indent": None, "after_read": None,
               "restored": False, "left": ""}
        probe_write = await self._write(exchange, shape_body(shape, n), case_ref)
        rec |= {"sent": bool(probe_write.executed), "write_status": probe_write.status,
                "artifact": probe_write.artifact_id}
        if not probe_write.executed:
            rec["reason"] = str(probe_write.error or probe_write.outcome)
            return rec
        rec["probe_read"], rec["indent"] = await self._read(read_url, read_headers, case_ref)
        revert_write = await self._write(exchange, shape_body(shape, NEUTRAL_VALUE), case_ref,
                                         cleanup=True,
                                         restore_ref=f"{self.name}: revert {PROBE_NAME} ({shape})")
        if revert_write.executed:
            rec["after_read"], rec["after_indent"] = await self._read(
                read_url, read_headers, case_ref, cleanup=True)
        rec |= {"revert_sent": bool(revert_write.executed),
                "revert_status": revert_write.status}
        rec["restored"] = rec["revert_sent"] and rec["after_indent"] == 0
        if not rec["restored"]:
            after = rec["after_indent"]
            state = (f"left at {n} (an indent of {after}; set through the {shape} shape)"
                     if after else f"not verified after the {shape} shape (the revert or "
                     f"its read did not complete)")
            rec["left"] = (f"{PROBE_NAME} {state} in the server process at "
                           f"{urlsplit(exchange.url).netloc}; it lasts until that process "
                           f"restarts")
        return rec

    @staticmethod
    def _read_state(outcome) -> str:
        if outcome is None:
            return "no read"
        if not outcome.ok or outcome.status is None:
            return f"the read did not complete: {outcome.error or outcome.outcome}"
        if not 200 <= outcome.status < 300:
            return f"HTTP {outcome.status}"
        return "not a non-empty JSON body"

    @staticmethod
    def _shape_raw(rec) -> dict:
        return {"shape": rec["shape"],
                "probe": {"sent": rec["sent"], "write_status": rec["write_status"],
                          "read_indent": rec["indent"]},
                "revert": {"sent": rec["revert_sent"], "write_status": rec["revert_status"],
                           "read_indent": rec["after_indent"]},
                "restored": rec["restored"]}

    @staticmethod
    def _shape_evidence(rec, where, read_path, n) -> str:
        indent = rec["indent"]
        seen = ("indented by exactly %d spaces" % n if indent == n else
                "unchanged" if indent == 0 else
                f"indented by {indent}" if indent else "unreadable")
        after = ("compact again" if rec["restored"] else
                 f"indented by {rec['after_indent']}" if rec["after_indent"] else
                 "not verified")
        return (f"Probe {where} with {json.dumps(shape_body(rec['shape'], n))} (HTTP "
                f"{rec['write_status']}): GET {read_path} {seen}. Revert with "
                f"{json.dumps(shape_body(rec['shape'], NEUTRAL_VALUE))} (HTTP "
                f"{rec['revert_status']}): GET {read_path} {after}.")
