"""The cross-identity checks' verdicts: the per-identity read tally, the
function-level (BFLA) match and verdict, the object-level (BOLA) verdict, the
undeclared-ownership lead, and the write leg's verdict once its restore is
settled. Methods of CrossIdentityValidator, moved verbatim out of
cross_identity_validator.py. No sends, gate or scope checks: every read and
write, and the run's change log, stay in the validator, which calls these with
what came back."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from harness.intermediary_block import throttled
from harness import identity_compare
from harness.access_shown import access_shown
from harness.models import HttpExchange
from .base import ValidationResult
from .cross_identity_fields import _object_body, _principal_for

# The validator's logger: an accepted-but-unapplied write is logged under the
# validator's name, as before the move.
log = logging.getLogger("harness.validators.cross_identity_validator")


@dataclass
class _ReadTally:
    """The per-identity reads of one cross-identity check: how many were
    evaluated, denied or declared entitled, the first match no ownership is
    declared for, and the reads that errored or were not sent (unknowns, never
    denials). One per call, never shared."""
    considered: int = 0
    rejects: int = 0
    authorized: int = 0
    undeclared: tuple | None = None   # first (identity, detail) match with no ownership declared
    errored: int = 0
    unsent: int = 0
    unsent_why: str = ""
    last_error: Exception | None = None
    absent: identity_compare.Probe | None = None   # the read of an object that does not exist
    absent_tried: bool = False
    no_reference: tuple | None = None   # first match between two readers neither of whom is entitled
    absent_why: str = ""
    no_session: list[str] = field(default_factory=list)    # refusals that may be an ended session's
    reached_unproven: dict | None = None   # BFLA: reached, but not proven a real bypass


class _VerdictSteps:
    """The verdict methods, mixed into CrossIdentityValidator."""

    if TYPE_CHECKING:
        name: str

        def _skip(self, fc: str, why: str) -> ValidationResult: ...

        def _blocked(self, fc: str, why: str, evidence: str = "", g=None) -> ValidationResult: ...

        def _object_ref(self, url: str) -> str: ...

        def _ownership_decision(self, principal, url: str, method: str | None = "GET"): ...

        def _ownership_provenance(self, exchange): ...

    def _undeclared_lead(self, fc: str, exchange: HttpExchange, ident: dict, detail: str,
                         function_level: bool = False) -> ValidationResult:
        """A response match with anonymous denied never confirms on its
        own. A resource legitimately shared with every
        authenticated user (a team announcement, a shared catalogue) produces the
        same match, so without declared ownership this is a LEAD, not a
        confirmation -- and not a negative either: status `supported` is neither a
        controlled negative (confirmation_gate) nor tested coverage
        (coverage_tracker), and carries the analyst's next step."""
        ref = self._object_ref(exchange.url)
        kind = "function" if function_level else "object"
        who = f"{ident.get('name')!r} (role {ident.get('role', '?')!r})"
        guidance = (
            f"Establish ownership before treating this as broken access control. "
            f"Identity {who} received materially the same response as the source "
            f"principal at {exchange.url} while the anonymous request was denied, but "
            f"nothing declares who may reach this {kind}. (1) Identify the owning "
            f"principal, e.g. the account that created the {kind} or the owner field in "
            f"its response. (2) Check whether {ident.get('name')!r} is entitled to it: "
            f"explicit sharing, team/organisation membership, or visibility to every "
            f"authenticated user -- any of those is authorized sharing, not BOLA/BFLA. "
            f"(3) Declare the result (owner principal plus the explicitly entitled "
            f"principals, or public) as an ownership fact for this {kind} and re-run the "
            f"cross-identity check; it confirms only when the declaration says the "
            f"accessor is not entitled.")
        return ValidationResult(
            validator=self.name, status="supported", finding_class=fc,
            confidence=0.55,
            summary=f"LEAD (not confirmed): cross-identity read by {ident.get('name')} matched the "
                    f"source principal's response at {exchange.url} with anonymous denied, but "
                    f"ownership of the {kind} was not declared -- authorized sharing (e.g. a "
                    f"resource visible to every logged-in user) cannot be ruled out.",
            evidence=f"Ownership NOT declared for {ref!r}: no owner, share or public fact is "
                     f"known for this {kind}, so the response match is not a confirmed "
                     f"boundary crossing. {detail}",
            control_outcome="inconclusive", manual_verification=guidance)

    @staticmethod
    def _unsent_reason(probe) -> str:
        return getattr(probe, "outcome", "") or throttled(getattr(probe, "status", 0)) or "not sent"

    @staticmethod
    def _incomplete_detail(errored: int, unsent: int, unsent_why: str) -> str:
        parts = []
        if errored:
            parts.append(f"{errored} errored")
        if unsent:
            parts.append(f"{unsent} not sent: {unsent_why}")
        return ", ".join(parts)

    @staticmethod
    def _last_error_note(errored: int, last_error) -> str:
        return f" (last error: {last_error})" if errored else ""

    def _bfla_match(self, fc: str, exchange: HttpExchange, ident: dict, attempt, anon,
                    admin_probe, tally: "_ReadTally") -> ValidationResult | None:
        """A non-admin read that reached the function: confirmed when it matches the
        admin baseline (`admin_probe`, None without one) and a declaration says
        `ident` is not entitled; else counted on `tally`."""
        import harness.principals as _pr
        # Confirm ONLY when the non-admin's response materially MATCHES the
        # admin's -- i.e. it returned the same privileged data, not merely a
        # 2xx on an admin-looking path or a refusal in the same layout -- AND a declaration says this identity
        # is not entitled to the function. The admin namespace is a
        # path-name lead, not a declaration of who may reach the function
        # (a label never declares a route protected); a management
        # view shared with all staff matches the admin's response identically.
        sim = identity_compare.similarity(attempt.body, admin_probe.body) \
            if admin_probe is not None else 0.0
        if admin_probe is None or tally.absent is None or not access_shown(
                (attempt.status, attempt.body), (admin_probe.status, admin_probe.body),
                [(anon.status, anon.body), (tally.absent.status, tally.absent.body)]):
            tally.reached_unproven = ident  # reached, but not proven to be a real bypass
            return None
        detail = (f"Anonymous -> HTTP {anon.status} (denied); {ident['name']!r} -> HTTP "
                  f"{attempt.status} returning content materially matching the admin "
                  f"baseline (similarity {sim:.3f} >= {identity_compare.MATCH_THRESHOLD}).")
        accessor = _principal_for(ident)
        decision = self._ownership_decision(accessor, exchange.url, exchange.method)
        if decision == _pr.AuthzDecision.UNAUTHORIZED:
            return ValidationResult(
                validator=self.name, status="confirmed", finding_class=fc,
                confidence=0.85,
                summary=f"Broken function-level authorization: non-privileged identity "
                        f"{ident['name']!r} (role {ident.get('role','?')!r}) obtained the same "
                        f"privileged response an admin sees at {exchange.url} while anonymous was denied.",
                evidence=f"{detail} The declared entitlement for "
                         f"{self._object_ref(exchange.url)!r} does not include "
                         f"{accessor.id!r}: a non-admin obtained the admin function's "
                         f"privileged data. {self._ownership_provenance(exchange)}"
            ).with_artifacts(baseline=admin_probe, attack=attempt, controls=[anon])
        if decision == _pr.AuthzDecision.AUTHORIZED:
            tally.authorized += 1
        elif tally.undeclared is None:
            tally.undeclared = (ident, detail)
        return None

    def _bfla_verdict(self, fc: str, exchange: HttpExchange, tally: "_ReadTally",
                      have_admin_baseline: bool) -> ValidationResult:
        """The BFLA result when no non-admin read confirmed a bypass."""
        considered, rejects, errored, unsent = tally.considered, tally.rejects, tally.errored, tally.unsent
        if tally.undeclared is not None:
            ident, detail = tally.undeclared
            return self._undeclared_lead(fc, exchange, ident, detail, function_level=True)
        if tally.authorized:
            return ValidationResult(
                validator=self.name, status="not_confirmed", finding_class=fc,
                confidence=0.3,
                summary=f"OBSERVATION (not confirmed): {tally.authorized} principal(s) declared entitled "
                        f"to {exchange.url} reached it; authorized access to the function, not a "
                        f"bypass. All {considered} configured non-privileged principals were evaluated.",
                evidence=f"Declared entitlement authorized {tally.authorized} of {considered} tested "
                         f"principal(s) for {self._object_ref(exchange.url)!r}.",
                control_outcome="inconclusive")
        if considered == 0:
            if unsent:
                return self._blocked(
                    fc, f"function-level authorization NOT tested: {unsent} non-privileged identity "
                        f"request(s) were not sent ({tally.unsent_why}); a refused request is not evidence "
                        f"that the control held",
                    evidence=f"No response was obtained for {exchange.url}; this is not a negative result.")
            if errored:
                return self._skip(fc, f"could not test a function-level bypass: every non-privileged probe "
                                      f"errored ({errored}; last: {tally.last_error}) -- an errored probe is an "
                                      f"unknown, never evidence that the control held")
            return self._skip(fc, "only privileged-role identities are configured -- cannot test a "
                                  "function-level bypass (an admin reaching an admin function is expected). "
                                  "Supply a lower-privilege identity's session to test BFLA")
        if tally.reached_unproven is not None:
            return ValidationResult(
                validator=self.name, status="not_confirmed", finding_class=fc, confidence=0.4,
                summary=f"OBSERVATION (not confirmed): non-privileged identity {tally.reached_unproven['name']!r} "
                        f"reached the admin-namespaced function {exchange.url}, but this leg could not "
                        f"establish it returned the same PRIVILEGED data an admin sees "
                        f"({'no admin baseline configured' if not have_admin_baseline else 'the responses differed'}). "
                        f"An admin namespace is a lead, not proof -- delegated/read-only access may be legitimate.",
                evidence="Supply an admin session for a privileged-data comparison, or verify the returned "
                         "content is genuinely admin-only, before treating this as a confirmed BFLA.",
                control_outcome="inconclusive")
        if errored or unsent:
            # An errored or unsent probe is an UNKNOWN, not a denial. Without this guard it
            # silently drops out of `considered`, so a single remaining denial
            # satisfies rejects==considered and the leg reports "authorization
            # holds" at 0.8 with control_outcome="control_held" -- which the
            # downgrade block in orchestrator_confirm treats as a refutation,
            # turning a network/scope failure into a confident clean bill of
            # health against a real BFLA lead. Report inconclusive, never held.
            incomplete = self._incomplete_detail(errored, unsent, tally.unsent_why)
            return ValidationResult(
                validator=self.name, status="not_confirmed", finding_class=fc, confidence=0.0,
                summary=f"Function-level authorization test INCONCLUSIVE: {rejects} non-privileged "
                        f"identity/identities were denied, but {errored + unsent} probe(s) "
                        f"({incomplete}) could not be "
                        f"evaluated -- 'every non-privileged identity was denied' cannot be asserted.",
                evidence=f"{considered} non-privileged identity/identities tested against {exchange.url} "
                         f"({rejects} denied); {incomplete}"
                         f"{self._last_error_note(errored, tally.last_error)}. An errored or unsent probe "
                         f"is an unknown, not a denial, so this is NOT reported as a held control.",
                control_outcome="inconclusive")
        if tally.no_session:
            return self._no_session_verdict(fc, exchange, tally)
        if rejects == considered:
            return ValidationResult(
                validator=self.name, status="not_confirmed", finding_class=fc, confidence=0.8,
                summary="Function-level authorization holds: every non-privileged identity was denied "
                        "this admin-namespaced function (and anonymous too).",
                evidence=f"{considered} non-privileged identity/identities tested against {exchange.url}; "
                         f"all denied.",
                control_outcome="control_held")
        return self._skip(fc, "function-level comparison inconclusive")

    def _no_session_verdict(self, fc: str, exchange: HttpExchange, tally: "_ReadTally") -> ValidationResult:
        """No held control: some refusals may come from a session that has ended."""
        return ValidationResult(
            validator=self.name, status="inconclusive", finding_class=fc, confidence=0.0,
            summary=f"Cross-identity access control NOT decided at {exchange.url}: "
                    f"{len(tally.no_session)} of {tally.considered} identities were refused, but nothing shows "
                    f"that their sessions still work -- not a negative result.",
            evidence="; ".join(tally.no_session), control_outcome="inconclusive",
            manual_verification="Declare a session probe for that identity, a page that only its login gets "
                                "(session_probe in its login, or transport.session_probe for every identity), "
                                "or renew its session, and re-run.")

    def _write_judgement(self, wc, exchange, evidence: str, restore_sent: bool,
                         restored, failure: str, AuthzDecision) -> ValidationResult:
        """The verdict of a write whose restore was verified (or not needed)."""
        fc, method, attack, after, other = wc.fc, wc.method, wc.attack, wc.after, wc.other
        undone = "original restored" if restore_sent else "object unchanged, no restore needed"
        controls = [after] + ([restored] if restore_sent else [])
        limited = throttled(getattr(attack, "status", 0)) or throttled(getattr(after, "status", 0))
        if failure or limited or attack is None or after is None or not attack.ok or not after.ok:
            return ValidationResult(self.name, "inconclusive" if limited and not failure else "error", fc,
                                    summary=f"Write probe incomplete; {undone}. " + (failure or limited),
                                    evidence=evidence)
        if attack.status in {401, 403} and wc.no_session:
            return ValidationResult(self.name, "inconclusive", fc,
                                    summary=f"Other principal's {method} was refused (HTTP {attack.status}), but "
                                            f"nothing shows that its session still works; {undone}",
                                    evidence=evidence + "; " + wc.no_session, control_outcome="inconclusive")
        if attack.status in {401, 403}:
            return ValidationResult(self.name, "not_confirmed", fc,
                                    summary=f"Other principal's {method} was denied "
                                            f"(HTTP {attack.status}); {undone}",
                                    evidence=evidence, control_outcome="control_held"
                                    ).with_artifacts(baseline=wc.baseline, attack=attack,
                                                     controls=controls)
        persisted = ((after.status in {404, 410}) if method == "DELETE" else
                     (_object_body(after) or {}).get(wc.field) == wc.marker)
        if not 200 <= (attack.status or 0) < 300 or not persisted:
            note = ""
            if 200 <= (attack.status or 0) < 300 and method != "DELETE":
                # NOT restored: a server that scopes the write to the SESSION user
                # applies it to the writer's own record, which this leg cannot
                # locate generically. Surface it so the operator can check.
                note = (f" The server accepted the write without changing this object; if it "
                        f"scopes writes to the session user, {_principal_for(other).id!r}'s own "
                        f"record may now hold {wc.marker} in {wc.field!r} -- check and restore it manually.")
                log.warning("cross_identity write accepted but not applied to %s; the writer's "
                            "own record may hold %s", exchange.url, wc.marker)
            return ValidationResult(self.name, "not_confirmed", fc,
                                    summary=f"{method} as another principal returned HTTP "
                                            f"{attack.status} but the owner read-back did not show "
                                            f"the change; {undone}.{note}",
                                    evidence=evidence).with_artifacts(
                                        baseline=wc.baseline, attack=attack, controls=controls)
        # Confirmed only against a DECLARED boundary: a known owner who is not the
        # writer, or an object declared to a privileged principal (admin-only).
        # Undeclared/shared (catalogue) objects stay a lead.
        denied = self._ownership_decision(_principal_for(other), exchange.url, exchange.method) == AuthzDecision.UNAUTHORIZED
        return ValidationResult(
            self.name, "confirmed" if denied else "supported", fc,
            confidence=0.9 if denied else 0.4,
            summary=(f"Broken object-level write authorization: {_principal_for(other).id!r} "
                     f"{method} persisted on an object declared to another principal; original restored"
                     if denied else
                     f"LEAD: a low-privilege {method} persisted on an object with no declared "
                     f"owner or access expectation; original restored. Verify whether this "
                     f"principal may modify it."),
            evidence=evidence + "; " + self._ownership_provenance(exchange),
        ).with_artifacts(baseline=wc.baseline, attack=attack, controls=controls)

    def _bola_verdict(self, fc: str, exchange: HttpExchange, tally: "_ReadTally") -> ValidationResult:
        """The BOLA result when no read confirmed a crossing."""
        considered, rejects, errored, unsent = tally.considered, tally.rejects, tally.errored, tally.unsent
        if considered == 0:
            if unsent:
                return self._blocked(
                    fc, f"cross-identity access control NOT tested: {unsent} identity request(s) were "
                        f"not sent ({tally.unsent_why}); a refused request is not evidence that the control held",
                    evidence=f"No response was obtained for {exchange.url}; this is not a negative result.")
            if errored:
                return self._skip(fc, f"no configured identity probe completed: every probe errored "
                                      f"({errored}; last: {tally.last_error}) -- cannot test access control")
            return self._skip(fc, "no configured identity probe could be sent")
        if tally.no_reference is not None:
            ident, detail = tally.no_reference
            return ValidationResult(
                validator=self.name, status="not_confirmed", finding_class=fc, confidence=0.3,
                summary=f"OBSERVATION (not confirmed): {ident.get('name')!r} got the same answer as the "
                        f"captured request at {exchange.url}, but neither account may see the object, so "
                        f"both answers may be the same refusal.",
                evidence=detail, control_outcome="inconclusive",
                manual_verification="Register the owner's session and re-run: the check then compares "
                                    "against an answer that is known to be granted.")
        if tally.undeclared is not None:
            # A crossing-shaped match with no ownership declared outranks the other
            # non-confirmations: it is the lead the analyst must resolve.
            ident, detail = tally.undeclared
            return self._undeclared_lead(fc, exchange, ident, detail)
        if tally.authorized:
            return ValidationResult(
                validator=self.name, status="not_confirmed", finding_class=fc,
                confidence=0.3,
                summary=f"OBSERVATION (not confirmed): {tally.authorized} authorized principal(s) reached "
                        f"{exchange.url} with explicit ownership/share/public permission; "
                        f"all {considered} configured principals were still evaluated.",
                evidence=f"OwnershipLedger authorized {tally.authorized} of {considered} tested "
                         f"principal(s) for {self._object_ref(exchange.url)!r}.",
                control_outcome="inconclusive")
        if errored or unsent:
            # An errored or unsent probe is an UNKNOWN, not a denial. Without this guard it
            # silently drops out of `considered`, so a single remaining denial
            # satisfies rejects==considered and the leg reports "access correctly
            # restricted" at 0.8 with control_outcome="control_held" -- which the
            # downgrade block in orchestrator_confirm treats as a refutation,
            # turning a network/scope failure into a confident clean bill of
            # health against a real IDOR/BOLA lead. Report inconclusive, never held.
            incomplete = self._incomplete_detail(errored, unsent, tally.unsent_why)
            return ValidationResult(
                validator=self.name, status="not_confirmed", finding_class=fc, confidence=0.0,
                summary=f"Cross-identity access-control test INCONCLUSIVE: {rejects} identity/identities "
                        f"were denied, but {errored + unsent} probe(s) "
                        f"({incomplete}) could not be "
                        f"evaluated -- 'every other identity was denied' cannot be asserted.",
                evidence=f"{considered} identity/identities evaluated against {exchange.url} "
                         f"({rejects} rejected); {incomplete}"
                         f"{self._last_error_note(errored, tally.last_error)}. An errored or unsent "
                         f"probe is an unknown, not a denial, so this is NOT reported as a "
                         f"restricted/held control.",
                control_outcome="inconclusive")
        if tally.no_session:
            return self._no_session_verdict(fc, exchange, tally)
        if rejects == considered:
            return ValidationResult(
                validator=self.name, status="not_confirmed", finding_class=fc, confidence=0.8,
                summary="Access correctly restricted: every configured other identity, and the anonymous "
                        "baseline, were denied this resource -- the single-exchange access-control hypothesis "
                        "is contradicted by an active cross-identity test.",
                evidence=f"{considered} identity/identities tested against {exchange.url}; all rejected",
                control_outcome="control_held")
        return self._skip(fc, "cross-identity comparison inconclusive (no confirmation, and not every "
                              "identity was cleanly rejected)")
