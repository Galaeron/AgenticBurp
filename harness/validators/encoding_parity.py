"""Encoding parity: retry a refused write in another body encoding (off by default).

A server that validates a field in its JSON schema may bind the same field from a form
or multipart body through a binder that skips that validation, or apply an allow-list
to one content type only. The write checks send the encoding they captured; this module
retries a write the owning check REFUSED in that encoding, in each other encoding the
body survives (body_encoding.fidelity), at most two:

  1. parity control: the check's own benign write (its baseline or positive-control
     write) sent in the other encoding must succeed and read back as the captured
     encoding's benign write did (`signature`: for every leaf the benign body sent,
     whether the read-back stores it). A server that refuses the encoding, or binds it
     differently, is not retried in it;
  2. the same attack, in that encoding, judged by the owning check's own read-back
     and judge (the oracle that refused it). A confirmation names both encodings;
  3. every write is undone by the owning check's own restore path: a created object is
     deleted and its removal verified, an updated object is written back and verified.

It never runs for an attack the check confirmed or could not judge, only when the run
sets validators.encoding_parity.enabled (false by default), under the owning check's
gates, and while the check's mutating ceiling pays for the extra writes and its restore.
The extra bodies are preflighted through the gate before any of them is sent.

The checks call one function each (small call sites): `retry_update_tamper` and
`retry_creates` (write_integrity), `retry_state` / `state_result` (client_trust) and
`retry_read_write` (sequence). Each takes the check's own send, read, judge and restore
callables; nothing here opens a client or decides scope.
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field as dc_field, replace
from typing import Any

from .body_encoding import (JSON, LABELS, MULTIPART, Encoded, encode, fidelity, new_boundary, others,
                            pairs, with_content_type)

log = logging.getLogger(__name__)
MAX_ENCODINGS = 2


def enabled(validators_cfg) -> bool:
    """validators.encoding_parity.enabled, true only when set to true."""
    cfg = (validators_cfg or {}).get("encoding_parity") if isinstance(validators_cfg, dict) else None
    return isinstance(cfg, dict) and cfg.get("enabled") is True


@dataclass
class Trial:
    kind: str
    outcome: str = ""            # what happened in this encoding, for the evidence


@dataclass
class Retry:
    captured: str
    refused: str = ""            # how the captured encoding's attack was refused
    trials: list = dc_field(default_factory=list)
    hit: Any = None              # the owning check's confirming observation
    hit_kind: str = ""
    wrote: bool = False          # an extra write was sent (the restore must run)
    guardrail: dict | None = None  # G2a: the ceiling that held an encoding back (first met)

    def hold(self, v, case_ref, need: int) -> None:
        """G2a: an encoding not tried because the leg's mutating ceiling could not pay for it."""
        from .send_failures import ceiling_guardrail
        self.guardrail = self.guardrail or ceiling_guardrail(
            v.run_context.gate,
            case_ref, v.name, need).to_dict()

    def note(self) -> str:
        parts = [f"{LABELS[self.captured]}: attack refused ({self.refused})"]
        parts += [f"{LABELS[t.kind]}: {t.outcome}" for t in self.trials]
        return "; encoding_parity=" + " | ".join(parts)

    def tail(self) -> str:
        """The sentence a confirmation's summary ends with: both encodings named."""
        return (f" Encoding parity: refused as {LABELS[self.captured]} ({self.refused}), stored as "
                f"{LABELS[self.hit_kind]} (the benign write in {LABELS[self.hit_kind]} read back as "
                f"the {LABELS[self.captured]} one did).")


def encode_together(trees: list, kind: str) -> list[Encoded]:
    """Each tree in `kind`; multipart bodies share one boundary, so one Content-Type."""
    if kind != MULTIPART:
        return [encode(t, kind) for t in trees]
    b = new_boundary([x for t in trees for kv in pairs(t) for x in kv])
    return [encode(t, kind, boundary=b) for t in trees]


def kinds_for(captured: str, trees: list, authorize=None) -> tuple[list[str], list[Trial]]:
    """The encodings to retry in (fidelity holds for every tree, and the gate's preflight
    allows every encoded body), and a Trial naming why each other encoding is not tried.
    `authorize(Encoded) -> ""` or the refusal's reason; a list of them, one per tree,
    preflights each body with its own (a body sent to its own URL)."""
    kinds, skipped = [], []
    for kind in others(captured):
        why = next((w for w in (fidelity(t, kind) for t in trees) if w), "")
        if why:
            skipped.append(Trial(kind, f"not tried ({why})"))
            continue
        if authorize is not None:
            checks = authorize if isinstance(authorize, list) else [authorize] * len(trees)
            reason = next((r for r in (a(e) for a, e in zip(checks, encode_together(trees, kind))) if r), "")
            if reason:
                skipped.append(Trial(kind, f"not tried (preflight refused: {reason})"))
                continue
        kinds.append(kind)
    return kinds[:MAX_ENCODINGS], skipped


# -- the parity comparison ---------------------------------------------------------

def _leaves(tree, path=()):
    if isinstance(tree, dict) and tree:
        for k, v in tree.items():
            yield from _leaves(v, path + (k,))
    else:
        yield path, tree


def _flat(key) -> str:
    return "".join(ch for ch in str(key).lower() if ch.isalnum())


def _lookup(obj, path) -> tuple[bool, object]:
    cur = obj
    for key in path:
        if not isinstance(cur, dict):
            return False, None
        if key in cur:
            cur = cur[key]
            continue
        match = [k for k in cur if _flat(k) == _flat(key)]
        if not match:
            return False, None
        cur = cur[match[0]]
    return True, cur


def signature(sent: dict, stored, same) -> dict:
    """For every leaf a benign write sent: "same" when the read-back stores it, "differs"
    when it stores something else, "absent" when it does not show it."""
    out = {}
    for path, value in _leaves(sent or {}):
        found, got = _lookup(stored, path) if isinstance(stored, dict) else (False, None)
        out[path] = "absent" if not found else "same" if same(got, value) else "differs"
    return out


def parity_failure(captured_sig: dict, alt_sig: dict) -> str:
    """Why the other encoding's benign write did not bind as the captured one did, or ""."""
    diff = sorted(".".join(map(str, p)) for p in set(captured_sig) | set(alt_sig)
                  if captured_sig.get(p) != alt_sig.get(p))
    if not diff:
        return ""
    shown = ", ".join(f"{d} ({_state(captured_sig, d)} vs {_state(alt_sig, d)})" for d in diff[:3])
    return f"the benign write bound differently: {shown}"


def _state(sig: dict, dotted: str) -> str:
    return next((v for p, v in sig.items() if ".".join(map(str, p)) == dotted), "unsent")


async def _shielded(coro_fn) -> tuple[bool, str]:
    """Run a restore to completion even if the probe is cancelled: (cancelled, failure)."""
    task = asyncio.ensure_future(coro_fn())
    cancelled, failure = False, ""
    try:
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
            await task
    except Exception as exc:  # boundary: reported as a failed restore
        failure = f"restore raised {type(exc).__name__}: {exc}"
    return cancelled, failure


# -- write_integrity: business_rule_tamper on an update --------------------------------

def update_kinds(v, case, method: str, url: str, payload, before, tamper) -> list[str]:
    """The encodings an update tamper may be retried in, preflighted with the check's own
    payloads (none unless validators.encoding_parity.enabled)."""
    if not getattr(v, "encoding_parity", False):
        return []

    def authorize(enc: Encoded) -> str:
        decision = v.run_context.gate.authorize(validator_name=v.name, method=method, url=url, body=enc.body)
        return "" if decision.allowed else decision.reason

    kinds, _ = kinds_for(JSON, [payload(before), payload(tamper)], authorize)
    return kinds


async def retry_update_tamper(v, case, method: str, url: str, payload, key: str, before, in_range,
                              tamper, control_read, attack, attack_read, kinds: list) -> Retry | None:
    """After the captured tamper was refused or not stored: per other encoding, write
    the object's original value (benign; it must read back as the in-range control
    did), then the tamper, each read back. The caller's restore() runs afterwards."""
    from .write_integrity_support import _field_of, _object_of, _ok2xx, _refused, _same_value
    stored = _field_of(_object_of(attack_read), key)[1] if attack_read is not None else None
    if attack is None or not (_refused(attack) or (_ok2xx(attack) and attack_read is not None
                                                   and not _same_value(stored, tamper))):
        return None   # confirmed, or not judged: never retried
    retry = Retry(JSON, refused=f"HTTP {attack.status}" + ("" if _refused(attack) else f", stored {stored!r}"))
    captured_sig = signature(payload(in_range), _object_of(control_read), _same_value)
    for kind in kinds:
        headroom, _, ceiling = v.run_context.gate.mutating_headroom(case.case_ref, v.name)
        if headroom < 3:
            retry.trials.append(Trial(kind, f"not tried (mutating headroom {headroom} < 3: benign, "
                                            f"attack and the restore; ceiling {ceiling})"))
            retry.hold(v, case.case_ref, 3)
            break
        benign_enc, attack_enc = encode_together([payload(before), payload(tamper)], kind)
        alt_case = replace(case, headers=with_content_type(case.headers, benign_enc))
        retry.wrote = True
        benign = await v._send(alt_case, method, url, raw=benign_enc.body)
        b_obj = _object_of(await v._send(case, "GET", url))
        why = (f"the benign write returned HTTP {getattr(benign, 'status', None)}" if not _ok2xx(benign)
               else "the benign write did not read back" if b_obj is None
               else parity_failure(captured_sig, signature(payload(before), b_obj, _same_value)))
        if why:
            retry.trials.append(Trial(kind, f"parity failed ({why}); attack not retried"))
            continue
        sent = await v._send(alt_case, method, url, raw=attack_enc.body)
        a_read = await v._send(case, "GET", url)
        got = _field_of(_object_of(a_read), key)[1]
        if _ok2xx(sent) and _same_value(got, tamper):
            retry.trials.append(Trial(kind, f"parity passed; attack stored {key}={got!r} (HTTP {sent.status})"))
            retry.hit, retry.hit_kind = (sent, a_read, got), kind
            break
        retry.trials.append(Trial(kind, f"parity passed; attack HTTP {getattr(sent, 'status', None)}, "
                                        f"read-back {key}={got!r}"))
    return retry


def update_tamper_result(v, fc, retry: Retry, key, label, in_range, evidence, undone, artifacts):
    sent, a_read, got = retry.hit
    return v._result("confirmed", fc,
                     f"Business-rule tampering: an update stored {key}={got!r} ({label}; an in-range "
                     f"value {in_range!r} was the control)." + retry.tail() + undone,
                     evidence=evidence, confidence=0.9
                     ).with_artifacts(**{**artifacts, "attack": sent})


# -- write_integrity: creates (mass_assignment_create, business_rule_tamper, and (O7)
#    forged_authorship and cross_identity_write) ------------------------------------------

def _without(body: dict, keys: set) -> dict:
    return {k: x for k, x in body.items() if k not in keys}


async def retry_creates(v, case, plan, status: str, control_outcome: str, evidence: str):
    """After the captured attack create was refused or ignored: per other encoding, a
    fresh plan's control create (it must read back as the captured control did, then is
    deleted and verified gone), then its attack create, judged by the check's own judge.
    Every object is deleted and verified gone. (result or None, evidence note)."""
    from .write_integrity_support import (BUSINESS_RULE_TAMPER, CROSS_IDENTITY_WRITE, FORGED_AUTHORSHIP,
                                          MASS_ASSIGNMENT_CREATE, _ok2xx, _pid, _same_value)
    if (not getattr(v, "encoding_parity", False) or status != "not_confirmed"
            or control_outcome != "control_held" or case.unrestorable
            or case.kind not in (MASS_ASSIGNMENT_CREATE, BUSINESS_RULE_TAMPER, FORGED_AUTHORSHIP,
                                 CROSS_IDENTITY_WRITE)):
        return None, ""
    planner = {MASS_ASSIGNMENT_CREATE: v._plan_mass_assignment, BUSINESS_RULE_TAMPER: v._plan_tamper,
               FORGED_AUTHORSHIP: v._plan_authorship, CROSS_IDENTITY_WRITE: v._plan_cross_identity}[case.kind]
    judge = v._judge_mass_assignment if case.kind == MASS_ASSIGNMENT_CREATE else v._judge_reference
    attack = plan.attacks[0]
    run, fc = v.run_context, case.finding.vulnerability_class
    # Two creates and their deletes; a cross-identity attack that lands on another
    # principal's object may need one delete per reader principal (as its variants do).
    need = (3 + len({_pid(r) for r in v._readers(case)}) if case.kind == CROSS_IDENTITY_WRITE else 4)
    urls = [plan.control.url, attack.url]

    def authorize_at(url: str):
        def authorize(enc: Encoded) -> str:
            decision = run.gate.authorize(validator_name=v.name, method="POST", url=url, body=enc.body)
            return "" if decision.allowed else decision.reason
        return authorize
    authorize = [authorize_at(u) for u in urls]

    # Mass assignment adds several privileged fields at once; a boolean one has no single
    # form spelling, so the other encodings carry the ones that do (role="admin", ...).
    lossy = ({f for f, x in plan.forged.items() if fidelity({f: x}, MULTIPART)}
             if case.kind == MASS_ASSIGNMENT_CREATE else set())
    if case.kind == MASS_ASSIGNMENT_CREATE and lossy >= set(plan.forged):
        return None, "; encoding_parity=not tried (no privileged field has a single form spelling)"
    kinds, skipped = kinds_for(JSON, [plan.control.body, _without(attack.body, lossy)], authorize)
    retry = Retry(JSON, refused=f"HTTP {attack.status}" if attack.status and attack.status >= 400
                  else "the read-back ignored it", trials=list(skipped))
    captured_sig = signature(plan.control.body, plan.control.obj, _same_value)
    made: list = []
    owner: dict = {}   # id(made) -> the plan it belongs to (whose sessions delete it first)

    async def attempt():
        for kind in kinds:
            headroom, _, ceiling = run.gate.mutating_headroom(case.case_ref, v.name)
            if headroom < need:
                retry.trials.append(Trial(kind, f"not tried (mutating headroom {headroom} < {need}: two creates "
                                                f"and their deletes; ceiling {ceiling})"))
                retry.hold(v, case.case_ref, need)
                return
            alt = planner(case)
            if isinstance(alt, str):
                return
            alt.variants = []   # the retry sends the plain attack only, never the pollution variants
            owner[id(alt.control)] = owner[id(alt.attacks[0])] = alt
            if lossy:
                alt.attacks[0].body = _without(alt.attacks[0].body, lossy)
                alt.forged = {f: x for f, x in alt.forged.items() if f not in lossy}
                alt.detail = "added " + ", ".join(sorted(alt.forged))
            encs = encode_together([alt.control.body, alt.attacks[0].body], kind)
            for m, e in zip((alt.control, alt.attacks[0]), encs):
                m.label, m.raw = f"{m.label}@{kind}", e.body
            alt_case = replace(case, headers=with_content_type(case.headers, encs[0]))
            made.append(alt.control)
            await v._create(alt_case, alt.control)
            ctl = alt.control
            if _ok2xx(ctl.sent):
                await v._undo(case, ctl)   # the restore path proven on the control first
                if ctl.restored is not True:
                    retry.trials.append(Trial(kind, "the benign create could not be deleted; stopped"))
                    return
            why = (f"the benign create returned HTTP {ctl.status}" if not _ok2xx(ctl.sent)
                   else "the benign create did not read back" if ctl.obj is None
                   else parity_failure(captured_sig, signature(ctl.body, ctl.obj, _same_value)))
            if why:
                retry.trials.append(Trial(kind, f"parity failed ({why}); attack not retried"))
                continue
            made.append(alt.attacks[0])
            await v._create(alt_case, alt.attacks[0])
            verdict, summary, _ = judge(case, alt)
            retry.trials.append(Trial(kind, f"parity passed; attack {verdict} (HTTP {alt.attacks[0].status})"))
            if verdict == "confirmed":
                retry.hit, retry.hit_kind = (alt, summary), kind
                return

    async def cleanup():
        for m in made:
            alt = owner.get(id(m))
            await v._undo(case, m, first=v._deleter(case, alt, m) if alt is not None else None)

    failure, cancelled = "", False
    try:
        await attempt()
    except asyncio.CancelledError:
        cancelled = True
    except Exception as exc:  # boundary: reported as the retry's failure after its cleanup
        failure = f"encoding-parity retry raised {type(exc).__name__}: {exc}"
    finally:
        was_cancelled, restore_failure = await _shielded(cleanup)
        cancelled = cancelled or was_cancelled
        failure = "; ".join(x for x in (failure, restore_failure) if x)
    for m in made:
        v._record(case, m)
    note = retry.note() + ("; parity_restored=" + ",".join(
        f"{m.label}:{'ok' if m.restored else 'FAILED'}" for m in made if m.restored is not None) if made else "")
    if any(m.restored is False for m in made) or "restore raised" in failure:
        left = [m.item or f"an object created at {m.url} (not located)" for m in made if m.restored is not True
                and _ok2xx(m.sent)]
        message = ("RESTORE FAILED: write_integrity's encoding-parity retry could not delete and verify "
                   "the removal of " + "; ".join(left or ["an object it created"]) + " -- remove it manually. "
                   + evidence + note + (" " + failure if failure else ""))
        log.error(message)
        if cancelled:
            raise asyncio.CancelledError(message)
        return _attach(v._result("error", fc, message, evidence=evidence + note), retry), note
    if cancelled:
        raise asyncio.CancelledError
    if failure:
        note += f"; parity_failure={failure}"
    if retry.hit is None:
        return None, note
    alt, summary = retry.hit
    return _attach(v._result("confirmed", fc, summary + "." + retry.tail()
                     + " Every created object was deleted and its removal verified.",
                     evidence=evidence + note, confidence=0.9
                     ).with_artifacts(baseline=alt.control.sent, attack=alt.attacks[0].sent,
                                      controls=[c for c in (alt.control.read, alt.attacks[0].read,
                                                            alt.attacks[0].check) if c is not None]),
                   retry), note


# -- client_trust: a server-owned field on an update, or on a create it deletes ----------

def state_retry_applies(v, run) -> bool:
    """Only for a tamper the check refused or saw not take hold, after a usable control,
    where the check's own restore exists (a write-back of the item, or a delete of the
    created object), and never for a payment source."""
    ctl, tries = run.ctl, run.tries
    return (getattr(v, "encoding_parity", False) and run.cand.family != "payment" and ctl.ok
            and bool(tries) and not any(t.strong or t.weak for t in tries)
            and not run.errors and not run.refresh_failures
            and (run.on_item or (ctl.created and ctl.removed and not run.stateful)))


def _left_for(retry: Retry, v, run, kind: str, used: int, more: int) -> tuple[int, bool]:
    """(the ceiling, whether it leaves too little for `more` writes and the caller's write-back)."""
    left, _, ceiling = v.run_context.gate.mutating_headroom(run.case_ref or None, v.name)
    short = bool(run.case_ref) and left < more + int(run.on_item)
    if short:
        retry.trials.append(Trial(kind, f"not tried (needs {used + more} mutating sends; "
                                        f"validators.mutating_ceiling_by_check.client_trust is {ceiling})"))
        retry.hold(v, run.case_ref, used + more)
    return ceiling, short


async def retry_state(v, client, run) -> Retry:
    """Per other encoding: the untampered body (parity), then each tamper, through the
    check's own _state_write (which deletes what it created); the caller writes an item back."""
    from .client_trust_writes import PARITY_RETRY_DEFAULT_WRITES, _Obs, _same, _with
    cand, fields, kind, ctl, tries = run.cand, run.fields, run.kind, run.ctl, run.tries
    on_item, method, url, gate = run.on_item, run.method, run.url, v.run_context.gate
    trees = [fields] + [_with(fields, cand.path, t) for t in cand.tampers]

    def authorize(enc: Encoded) -> str:
        decision = gate.authorize(validator_name=v.name, method=method, url=url, body=enc.body)
        return "" if decision.allowed else decision.reason

    kinds, skipped = kinds_for(kind, trees, authorize)
    first = next((t for t in tries if t.status is not None), None)
    retry = Retry(kind, refused=(f"HTTP {first.status}" if first is not None and first.refused
                                 else "the read-back did not show it"), trials=list(skipped))
    per_kind = (1 + len(cand.tampers)) * (1 if on_item else 2)
    used = sum(1 + (1 if o.created else 0) for o in [ctl] + tries) + (1 if on_item else 0)
    captured_sig = signature(fields, ctl.obj, _same)
    # No explicit ceiling entry -> the built-in retry default on top of the captured writes.
    explicit = v.name in (getattr(getattr(gate, "config", None), "mutating_ceiling_by_check", None) or {})
    default_ceiling = used + PARITY_RETRY_DEFAULT_WRITES
    for k in kinds:
        ceiling, short = _left_for(retry, v, run, k, used, per_kind)
        if short:
            break
        if not explicit:
            ceiling = default_ceiling
        if used + per_kind > ceiling:
            source = (f"validators.mutating_ceiling_by_check.client_trust is {ceiling}" if explicit else
                      f"no validators.mutating_ceiling_by_check.client_trust entry: the built-in retry "
                      f"default pays for {PARITY_RETRY_DEFAULT_WRITES} more, {ceiling} in all")
            retry.trials.append(Trial(k, f"not tried (needs {used + per_kind} mutating sends; {source})"))
            retry.hold(v, None, used + per_kind)
            break
        used += per_kind
        alt_ctl = _Obs(f"control@{k}", cand.original)
        retry.wrote = True
        await v._state_write(run, client, dict(fields), alt_ctl, k)
        why = (f"the benign write returned {alt_ctl.status or alt_ctl.error}" if not alt_ctl.ok
               else "the benign write left an object it could not delete" if alt_ctl.created and not alt_ctl.removed
               else "the benign write did not read back" if alt_ctl.obj is None or ctl.obj is None
               else parity_failure(captured_sig, signature(fields, alt_ctl.obj, _same)))
        if why:
            retry.trials.append(Trial(k, f"parity failed ({why}); attack not retried"))
            if alt_ctl.created and not alt_ctl.removed:
                break
            continue
        outcome = "parity passed; every tamper refused or not stored"
        for value in cand.tampers:
            obs = _Obs(f"tamper@{k}", value)
            await v._state_write(run, client, _with(fields, cand.path, value), obs, k)
            if obs.created and not obs.removed:
                outcome = "parity passed; a tamper left an object it could not delete"
                break
            obs.strong, obs.weak = v._evidence(cand, obs, alt_ctl, run.session, None, None)
            if obs.strong:
                retry.hit, retry.hit_kind = [alt_ctl, obs], k
                outcome = f"parity passed; attack {cand.key}={value!r} took effect (HTTP {obs.status})"
                break
        retry.trials.append(Trial(k, outcome))
        if retry.hit is not None:
            break
    return retry


def state_result(v, run):
    """The check's own verdict, with a retry's confirmation (judged by the same
    _state_verdict over the other encoding's control and tamper) when one took hold."""
    retry = run.alt
    if retry is None or retry.hit is None:
        result = v._state_verdict(run)
        if retry is not None:
            result.evidence = (result.evidence or "") + retry.note()
            _attach(result, retry)
        return result
    # the other encoding's control
    result = v._state_verdict(replace(run, ctl=retry.hit[0], tries=list(run.tries) + [retry.hit[1]]))
    if result.status == "confirmed":
        result.summary = (result.summary or "") + retry.tail()
    result.evidence = (result.evidence or "") + retry.note()
    return _attach(result, retry)


def _attach(result, retry: Retry):
    """A result keeps its verdict and carries the guardrail that held an encoding
    (its evidence already names the encodings not tried)."""
    from .send_failures import attach_guardrail
    return attach_guardrail(result, retry.guardrail)


# -- sequence: mass assignment on an update built from the object's read ------------------

async def retry_read_write(v, client, method: str, url: str, headers: dict, read_headers: dict,
                           fields: dict, cands: dict, wrote, after_doc, original: dict, ceiling: int,
                           flipped_of, restored_equal, authorize, captured: str = JSON) -> Retry | None:
    """After the captured write (JSON for a read-built one) was refused or flipped nothing:
    per other encoding, the snapshot body (parity: it must read back equal to the snapshot,
    the check its restore must pass), then the attack body, each read back. The caller
    restores."""
    from harness import global_throttle
    if wrote is None or (200 <= wrote.status_code < 300 and flipped_of(after_doc)):
        return None
    if not (wrote.status_code >= 400 or 200 <= wrote.status_code < 300):
        return None
    attack_body = {**fields, **cands}
    kinds, skipped = kinds_for(captured, [fields, attack_body], authorize)
    retry = Retry(captured, refused=f"HTTP {wrote.status_code}" + ("" if wrote.status_code >= 400
                                                              else ", no field flipped"), trials=list(skipped))
    used = 2
    for kind in kinds:
        if used + 2 > ceiling:
            retry.trials.append(Trial(kind, f"not tried (needs {used + 2} mutating sends; "
                                            f"validators.mutating_ceiling_by_check.sequence is {ceiling})"))
            retry.hold(v, None, used + 2)
            break
        used += 2
        benign_enc, attack_enc = encode_together([fields, attack_body], kind)
        alt_headers = with_content_type(headers, benign_enc)
        retry.wrote = True
        await global_throttle.acquire(v.run_context)
        benign = await client.request(method, url, headers=alt_headers, content=benign_enc.body)
        _, doc = await v._read(client, url, read_headers)
        why = (f"the benign write returned HTTP {benign.status_code}" if not 200 <= benign.status_code < 300
               else "" if restored_equal(doc) else "the benign write did not read back equal to the snapshot")
        if why:
            retry.trials.append(Trial(kind, f"parity failed ({why}); attack not retried"))
            continue
        await global_throttle.acquire(v.run_context)
        sent = await client.request(method, url, headers=alt_headers, content=attack_enc.body)
        _, doc = await v._read(client, url, read_headers)
        flipped = flipped_of(doc) if 200 <= sent.status_code < 300 else []
        if flipped:
            retry.trials.append(Trial(kind, f"parity passed; attack stored {flipped} (HTTP {sent.status_code})"))
            retry.hit, retry.hit_kind = (sent, flipped), kind
            break
        retry.trials.append(Trial(kind, f"parity passed; attack HTTP {sent.status_code}, nothing flipped"))
    return retry
