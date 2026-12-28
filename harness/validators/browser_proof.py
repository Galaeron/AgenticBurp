"""The three exchanges a browser-observed XSS confirmation rests on.

browser_xss and dom_xss confirm when a page they load shows a computed product the
payload never carries. Without them they named no exchange, so every such proof
was legacy and accounting kept it a candidate. A confirmation now names:

- attack: the load that showed the product;
- baseline: the captured URL loaded as captured (no payload);
- control: the attack URL with the payload swapped for a benign value.

Each load is recorded through tool_artifacts (case-bound, redacted blobs). The two
extra loads are sent only after an execution was observed, through the same
scope, gate, budget and throttle as the attack load; a run that confirms nothing
sends nothing more. Outside an entered run with a case scope nothing is recorded
and the result is returned as it was (no ids are invented).

The two extra loads are behind validators.structured_proof_controls, default off.
Off: nothing more is sent, only the attack load is named, the verdict and summary
stay as they were, and the proof stays a candidate with a limitation saying so.

A control that also shows the product means the page shows it without the payload:
the confirmation is withdrawn (inconclusive). A baseline or control that did not
load is left unnamed, so the proof stays a candidate.
"""
from __future__ import annotations

import secrets
from dataclasses import asdict, is_dataclass
from urllib.parse import quote, quote_plus

from harness import global_throttle
from harness.tool_artifacts import case_run, record_tool_exchange

from .base import PROOF_CONTROLS_OFF


def benign_url(url: str, payload: str) -> tuple[str, str]:
    """(control URL, benign value): `url` with the payload replaced, in whichever
    encoding the URL carries it, by a fresh alphanumeric value. ("", "") when the
    payload is not found in the URL."""
    from .route_candidates import browser_fragment
    benign = "benign" + secrets.token_hex(4)
    for form in (payload, quote_plus(payload), quote(payload, safe=""), quote(payload),
                 browser_fragment(payload)):
        if form and form in url:
            return url.replace(form, benign), benign
    return "", ""


def _observation(obs) -> dict:
    if hasattr(obs, "evidence_fields"):
        return obs.evidence_fields()
    if is_dataclass(obs) and not isinstance(obs, type):
        return asdict(obs)
    return {k: v for k, v in vars(obs).items() if not k.startswith("_")} if hasattr(obs, "__dict__") else {}


def _loaded(obs) -> bool:
    return bool(obs is not None and not getattr(obs, "load_error", "")
                and not getattr(obs, "cancelled", False)
                and (getattr(obs, "requests_sent", 0) or 0) > 0)


def _shows(obs, expected: str, dialog_messages) -> bool:
    return bool(obs is not None and (any(str(m).strip() == expected for m in getattr(obs, "console", []) or [])
                                     or expected in dialog_messages(obs)))


def _record(rc, case_ref, tool, url, obs, headers) -> str:
    return record_tool_exchange(
        rc, case_ref, tool=tool, url=url,
        request={"url": url, "method": "GET"},
        response={"observation": _observation(obs) if obs is not None else {}},
        complete=_loaded(obs), known_values=tuple((headers or {}).values()))


async def name_browser_proof(result, *, validator, driver, run_context, attack_url: str, attack_obs,
                             captured_url: str, payload: str, expected: str, headers, visit_kw,
                             dialog_messages):
    """Name the attack, baseline and control loads of a confirmed `result`; returns
    the result (possibly withdrawn to inconclusive by its control)."""
    rc, case_ref = case_run(run_context)
    if rc is None:
        return result
    tool = f"{validator.name}.visit"
    attack = _record(rc, case_ref, tool, attack_url, attack_obs, headers)
    if not getattr(validator, "proof_controls", False):
        result.limitation = PROOF_CONTROLS_OFF
        return result.with_artifacts(attack=attack or None)

    async def load(url):
        await global_throttle.acquire(run_context)
        try:
            return await driver.visit(url, wait_ms=validator.wait_ms, headers=headers, **visit_kw)
        except Exception:  # boundary: a load that failed is recorded as incomplete, never as proof
            return None

    base_obs = await load(captured_url)
    baseline = _record(rc, case_ref, tool, captured_url, base_obs, headers)
    control = ""
    control_url, _benign = benign_url(attack_url, payload)
    if control_url and control_url != captured_url:
        control_obs = await load(control_url)
        if _shows(control_obs, expected, dialog_messages):
            _record(rc, case_ref, tool, control_url, control_obs, headers)
            result.status, result.confidence = "inconclusive", 0.0
            result.summary = ("XSS candidate, not confirmed: the benign-value control load also showed "
                              f"the computed product {expected}")
            result.evidence = (f"{result.evidence} Control: loading {control_url[:300]} (the payload "
                               "replaced by a benign value) showed the same product, so the page shows "
                               "it without the payload.")
            return result
        control = _record(rc, case_ref, tool, control_url, control_obs, headers)
    return result.with_artifacts(baseline=baseline or None, attack=attack or None,
                                 controls=(control,) if control else ())


def name_page_proof(result, *, validator, run_context, headers, baseline, attack, controls):
    """Name the loads a browser_messages confirmation rests on. They were all made before the
    verdict (its controls are part of the proof), so nothing more is sent here."""
    rc, case_ref = case_run(run_context)
    if rc is None:
        return result
    tool = f"{validator.name}.visit"

    def record(obs) -> str:
        return _record(rc, case_ref, tool, obs.url, obs, headers)
    return result.with_artifacts(baseline=record(baseline) or None, attack=record(attack) or None,
                                 controls=tuple(filter(None, map(record, controls))))
