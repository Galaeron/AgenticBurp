"""One test identity's database row, asked for with another identity's login.

The rules are cross_identity's own: the validator itself decides, on the owner's live answer,
the answer to nobody and the declared or observed owner. Only where its requests go differs:
they are sent by public_backends, inside one project, and count against its limits.
"""
from __future__ import annotations

from dataclasses import replace

from harness import identity_compare
from harness.models import Finding, HttpExchange
from . import public_backend_services as services
from .base import ValidationResult
from .cross_identity_validator import CrossIdentityValidator


class _InProject(CrossIdentityValidator):
    """cross_identity over one project's logins. Never registered."""

    def __init__(self, check, address: str, identities: list[dict], ledger):
        super().__init__(allowed_hosts=[], ownership=ledger, run_context=check.visitor.run)
        self._check, self._address, self._identities = check, address, identities

    def _object_ref(self, url: str) -> str:
        return super()._object_ref(self._address)      # a row is asked for by query, declared by path

    def _run_identities(self, host: str) -> list[dict]:
        return self._identities

    def _anonymous_session_ref(self) -> str | None:
        return self._check.visitor.nobody              # nobody still has the public key

    async def _probe(self, url: str, headers: dict, session_ref: str | None = None) -> identity_compare.Probe:
        def judge(status: int, body: str) -> str:
            rows = services.read_rows(self._check.project, status, body)
            return services.note(rows.kind, rows.count, rows.names)
        out = await self._check.visitor.ask(url, judge, ref=session_ref or "")
        return identity_compare.Probe(out.status or 0, out.body or "", artifact_id=out.artifact_id)


async def read_as_others(check, name: str, known, tokens: dict[str, str]) -> tuple[ValidationResult, HttpExchange] | None:
    """cross_identity's result for `known`'s row, with the exchange it judged; None when the
    owner's own login does not get the row, or the check found nothing to report."""
    from harness.principals import OwnershipFact, OwnershipLedger, declared_reference
    url = services.row_url(check.project, name, known.row_id, known.id_field)
    address = check.object_address(name, known.row_id)
    identities = [check.visitor.identity(who, token, check.known.roles[who].to_principal())
                  for who, token in tokens.items()]
    owner = next(i for i in identities if i["name"] == known.owner)
    reference = declared_reference(address)
    ledger = OwnershipLedger()
    ledger.record(replace(check.ledger.lookup(reference) or OwnershipFact(
        object_ref="", owner_principal_id=known.owner, provenance=f"observed in this run: {known.how}"),
        object_ref=reference))
    leg = _InProject(check, address, identities, ledger)
    own = await leg._probe(url, {}, owner["session_ref"])
    if services.read_rows(check.project, own.status, own.body, known.row_id).kind != services.ROWS:
        return None
    exchange = HttpExchange(url=url, method="GET", request_headers=owner["headers"],
                            response_status=own.status, response_body=own.body)
    finding = Finding(vulnerability_class="idor", confidence=0.5, severity="high", summary=f"{name} read by another identity",
                      evidence="", suggested_test="", basis="derived")
    result = await leg.validate(finding, exchange)
    if check.visitor.ended is not None:      # the validator reads a failed request as no answer
        raise check.visitor.ended
    if result.status not in ("confirmed", "supported"):
        return None
    return result, HttpExchange(url=url, method="GET")
