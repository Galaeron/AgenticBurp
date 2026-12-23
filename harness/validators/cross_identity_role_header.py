"""Role-header variant of cross_identity's function-level (BFLA) path (owner answer 17,
2026-12-02).

A back end that takes the caller's ROLE from a client-settable request header lets a
low-privilege identity reach an admin function by sending `X-Role: admin`. After the
admin-namespace path did not confirm, each non-privileged identity's GET is sent:

  1. as captured, without a role header: the held control; it must be DENIED (4xx);
  2. with one role header of ROLE_HEADERS set to its privileged value;
  3. on a substantive 2xx at (2), the same header with an unrelated made-up value:
     it must be denied too, so the privileged VALUE opened the function, not the
     header's presence.

Confirmed BFLA only when (1) and (3) are denied and (2) is reached; the anonymous
baseline was already denied (the admin-namespace path skips otherwise). GET only,
every send through the validator's own probe (the run transport). Off by default
(`validators.cross_identity.role_header_variant: false`): then nothing is sent, the
result keeps its verdict and names the switch (an `owner_flag` guardrail, or the run
handoff when the result is a held control, which a guardrail never is).
"""
from __future__ import annotations

import secrets

from harness import guardrails
from .base import ValidationResult

LEG = "cross_identity"
SETTING = "validators.cross_identity.role_header_variant"
# (header, privileged value). X-Auth-Role is left out: the transport reads any
# "auth" header as a credential.
ROLE_HEADERS = (("X-Role", "admin"), ("X-User-Role", "admin"), ("X-Roles", "admin"),
                ("X-Forwarded-Role", "admin"), ("X-Admin", "true"))
_NAMES = ", ".join(h for h, _v in ROLE_HEADERS)


def _denied(probe) -> bool:
    return 400 <= (getattr(probe, "status", 0) or 0) < 500


def _flag():
    setting, decides = guardrails.OWNER_FLAGS[LEG]
    return guardrails.make("owner_flag", setting=setting, consequence=decides,
                           reason="the role-header variant is off; the plain function-level "
                                  "check ran")


async def after_bfla(validator, fc, exchange, idents, anon) -> ValidationResult:
    """The admin-namespace verdict, then (when it did not confirm) the variant."""
    result = await validator._confirm_bfla(fc, exchange, idents, anon)
    if result.confirmed or result.status != "not_confirmed":
        return result
    if getattr(validator, "role_header_variant", False) is not True:
        flag = _flag()
        result.summary = (result.summary or "") + (f" Role headers ({_NAMES}) were not tried: "
                                                   f"{SETTING} is off.")
        if result.guardrail is None and result.control_outcome != "control_held":
            result.guardrail = flag.to_dict()
        else:   # one guardrail per result, and a held control carries none: the handoff
            from harness import run_changes
            run_changes.note_guardrail(validator.run_context, method="GET", url=exchange.url,
                                       capability=LEG, guardrail=flag.to_dict())
        return result
    found, note = await _variant(validator, fc, exchange, idents, anon)
    if found is not None:
        return found
    result.summary = (result.summary or "") + f" Role headers: {note}."
    return result


async def _variant(validator, fc, exchange, idents, anon):
    from .cross_identity_fields import _PRIVILEGED_ROLE, _not_reached
    tried, unsent = 0, 0
    for ident in idents[:validator.max_identities]:
        if _PRIVILEGED_ROLE.search(ident.get("role", "") or ""):
            continue
        ref = ident.get("session_ref")
        base = dict(ident.get("headers") or {})

        async def send(extra=None, _ref=ref, _base=base):
            try:
                probe = await validator._probe(exchange.url, {**_base, **dict(extra or {})}, _ref)
            except Exception:  # boundary: a failed probe is no evidence for either side
                return None
            return None if _not_reached(probe) else probe

        plain = await send()
        if plain is None:
            unsent += 1
            continue
        if not _denied(plain):
            continue   # not refused without a header: nothing for a header to open
        for header, value in ROLE_HEADERS:
            tried += 1
            attempt = await send({header: value})
            if attempt is None:
                unsent += 1
                continue
            if not validator._reached(attempt):
                continue
            control = await send({header: "agbzrole" + secrets.token_hex(3)})
            if control is None:
                unsent += 1
                continue
            if not _denied(control):
                continue   # any value opens it: not the privileged value's doing
            name, role = ident["name"], ident.get("role", "?")
            return ValidationResult(
                validator=validator.name, status="confirmed", finding_class=fc,
                confidence=0.85, 
                summary=(f"Broken function-level authorization via a role header: non-privileged "
                         f"identity {name!r} (role {role!r}) reached {exchange.url} with "
                         f"{header}: {value} while the same request without the header and with "
                         f"an unrelated {header} value were denied (anonymous denied too)."),
                evidence=(f"As {name!r}: without the header -> HTTP {plain.status} (denied); "
                          f"{header}: {value} -> HTTP {attempt.status}; {header}: <made-up value> "
                          f"-> HTTP {control.status} (denied); anonymous -> HTTP {anon.status}. "
                          f"The role came from a client-settable header. CWE-285."),
            ).with_artifacts(baseline=plain, attack=attempt, controls=[control, anon]), ""
    if unsent:
        return None, f"incomplete, {unsent} send(s) not made (not a negative)"
    if not tried:
        return None, "not applicable: no non-privileged identity was denied without a header"
    return None, f"held: none of {_NAMES} opened the function"
