"""issue_retest.py -- re-run a known issue's validator against its recorded request.

A retest takes one issue (issues.py's run-independent issue id), picks the member a
validator confirmed, loads the captured exchange that member was found on, and runs
exactly that validator against it on the same host. The outcome is recorded on the
same issue id, in the evidence ledger, as one of:

  still_present   the validator confirmed it again;
  fixed           the validator reached the case and its control held (a controlled
                  negative, control_outcome.is_controlled_negative), the only kind of
                  "not confirmed" the confirmation gate counts as a refutation;
  could_not_test  anything else, with why: no validator or recorded request, the
                  host out of scope or refused by the engagement terms, active
                  validation off, the validator erred or skipped, or it did not
                  observe the defence holding. An unreachable target lands here,
                  never on fixed.

Every send goes through the validator's own path (scope lock, safety gate, global
throttle, engagement terms), on a run built like _confirm_step_admit's fallback run.
The recorded request is the sanitized capture (secrets masked); it is not
rehydrated, so a check that needs the original session reads could_not_test.

CLI: python -m harness.issue_retest --target URL --issue ISSUE_ID [--engagement-id ID]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

from harness import issues

STILL_PRESENT = "still_present"
FIXED = "fixed"
COULD_NOT_TEST = "could_not_test"
OUTCOMES = (STILL_PRESENT, FIXED, COULD_NOT_TEST)
# The ledger reason_code a retest record carries, so a reader can pick them out.
RETEST_REASON_CODE = "issue_retest"


@dataclass
class RetestRecord:
    """One retest of one issue."""
    issue_id: str
    outcome: str
    reason: str
    validator: str = ""
    finding_id: str = ""
    case_id: str = ""
    run_id: str = ""
    status: str = ""
    control_outcome: str = ""
    at: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


def _could_not(issue: issues.Issue, reason: str, **fields: Any) -> RetestRecord:
    return RetestRecord(issue_id=issue.issue_id, outcome=COULD_NOT_TEST, reason=reason,
                        at=time.time(), **fields)


def retest_member(issue: issues.Issue) -> dict | None:
    """The member to retest: the strongest confirmed member that names its validator."""
    named = [m for m in issue.members if m.get("confirmed") and m.get("validator")]
    return max(named, key=issues.verdict_rank) if named else None


def finding_from_member(member: dict):
    """The Finding the validator is run on, rebuilt from the stored member row."""
    from harness.models import Finding
    return Finding(
        vulnerability_class=member.get("vulnerability_class") or "",
        confidence=min(1.0, max(0.0, float(member.get("confidence") or 0.0))),
        summary=member.get("summary") or "", evidence=member.get("evidence") or "",
        suggested_test=member.get("suggested_test") or "", basis=member.get("basis") or "derived",
        severity=member.get("severity") or "info",
        finding_id=member.get("finding_id") or "", case_id=member.get("case_id") or "",
        principal_id=member.get("principal_id") or "",
        parameter_location=member.get("parameter_location") or "",
        parameter_name=member.get("parameter_name") or "",
        workflow_state_id=member.get("workflow_state_id") or "")


def recorded_exchange(member: dict, *, engagement_id: str = ""):
    """(HttpExchange, "") for the capture the member was found on, else (None, why)."""
    from harness import store
    from harness.models import HttpExchange
    exchange_id = member.get("exchange_id") or ""
    if not exchange_id:
        return None, "no recorded request: the finding names no captured exchange"
    host = urlsplit(member.get("url") or "").netloc.rpartition("@")[2]
    conn = store._connect()
    try:
        row = conn.execute(
            "SELECT evidence_sha256, evidence_truncated FROM exchange_observations "
            "WHERE host = ? AND engagement_id = ? AND exchange_id = ? AND status = 'active'",
            (host, store._engagement_partition(engagement_id), exchange_id)).fetchone()
        if row is None or not row[0] or not store.evidence_blob_resolves(row[0], conn=conn):
            return None, "no recorded request: the captured exchange is no longer retained"
        doc = json.loads(store.get_evidence_blob(row[0], conn=conn) or b"{}")
    except ValueError:
        return None, "no recorded request: the captured exchange does not parse"
    finally:
        conn.close()
    if row[1] or doc.get("evidence_truncated"):
        return None, "no recorded request: the captured exchange was truncated"
    if not doc.get("url") or not doc.get("method"):
        return None, "no recorded request: the capture has no method or url"
    return HttpExchange(
        url=doc["url"], method=doc["method"],
        request_headers={str(k): str(v) for k, v in (doc.get("request_headers") or {}).items()},
        request_body=doc.get("request_body") or "",
        response_status=doc.get("response_status"),
        response_headers={str(k): str(v) for k, v in (doc.get("response_headers") or {}).items()},
        response_body=doc.get("response_body") or ""), ""


def _send_refusal(issue: issues.Issue, url: str, allowed_hosts) -> str:
    """Why a send to `url` is refused for this retest ("" when it may go)."""
    from harness import engagement_terms, scope_lock
    if issues._host_of(url) != issue.host:
        return f"recorded request host differs from the issue's host {issue.host!r}"
    if not scope_lock.host_in_scope(url, allowed_hosts, active_mode=True):
        return "out of scope: " + scope_lock.out_of_scope_reason(url, allowed_hosts)
    return engagement_terms.current().send_denial(url)


def outcome_of(result) -> tuple[str, str]:
    """(outcome, reason) for one validator result."""
    from harness.control_outcome import is_controlled_negative
    if isinstance(result, BaseException):
        return COULD_NOT_TEST, f"validator raised {type(result).__name__}"
    status = (getattr(result, "status", "") or "").lower()
    confirmed = bool(getattr(result, "confirmed", False))
    if confirmed:
        return STILL_PRESENT, "the validator confirmed it again"
    control = getattr(result, "control_outcome", "") or ""
    if is_controlled_negative(status, confirmed, control):
        return FIXED, "the validator reached the case and its control held"
    detail = (getattr(result, "limitation", "") or getattr(result, "summary", "") or "")[:300]
    why = f"validator status {status or 'unknown'}"
    if status == "not_confirmed":
        why += f", control {control or 'not reported'}: the defence was not observed holding"
    return COULD_NOT_TEST, why + (f" ({detail})" if detail else "")


async def retest_issue(issue: issues.Issue, *, registry, allowed_hosts, config: dict | None = None,
                       engagement_id: str = "", load_request=recorded_exchange) -> RetestRecord:
    """Retest `issue` once with `registry`'s validator of its confirmed member.
    Nothing is sent when any precondition fails; the record says which."""
    member = retest_member(issue)
    if member is None:
        return _could_not(issue, "no confirmed member names the validator that proved it")
    fields = {"validator": member["validator"], "finding_id": member.get("finding_id") or "",
              "case_id": member.get("case_id") or ""}
    validator = getattr(registry, "validators", {}).get(member["validator"])
    if validator is None:
        return _could_not(issue, f"validator {member['validator']!r} is not enabled", **fields)
    if getattr(validator, "active", False) and not getattr(registry, "active_enabled", False):
        return _could_not(issue, "active validation is off (passive default)", **fields)
    exchange, why = load_request(member, engagement_id=engagement_id)
    if exchange is None:
        return _could_not(issue, why, **fields)
    refusal = _send_refusal(issue, exchange.url, allowed_hosts)
    if refusal:
        return _could_not(issue, refusal, **fields)
    return await _run_validator(issue, validator, member, exchange, registry=registry,
                                allowed_hosts=allowed_hosts, config=config or {}, fields=fields)


async def _run_validator(issue, validator, member, exchange, *, registry, allowed_hosts,
                         config, fields) -> RetestRecord:
    from harness.orchestrator_helpers import per_run_gate_config
    from harness.run_context import RunContext, bind_case
    run_context = RunContext.create(allowed_hosts=allowed_hosts, config=config,
                                    gate_config=per_run_gate_config(config, registry))
    bind = getattr(registry, "bind_run_context", None)
    async with run_context:
        bound = bind([validator], run_context)[0] if bind is not None else validator
        if fields["case_id"]:
            bound = bind_case(bound, fields["case_id"])
        try:
            result = await bound.validate(finding_from_member(member), exchange)
        except Exception as exc:  # boundary: a failed retest is recorded, never raised
            result = exc
    outcome, reason = outcome_of(result)
    return RetestRecord(issue_id=issue.issue_id, outcome=outcome, reason=reason,
                        run_id=run_context.run_id, at=time.time(),
                        status=getattr(result, "status", "") or "",
                        control_outcome=getattr(result, "control_outcome", "") or "", **fields)


def record_retest(record: RetestRecord, *, engagement_id: str = "") -> None:
    """Record the outcome on the issue id (an OBSERVATION: it never decides a verdict)."""
    from harness import evidence_ledger
    evidence_ledger.emit(
        evidence_ledger.EventType.OBSERVATION, record.issue_id,
        f"retest {record.outcome}: {record.reason}",
        data={**record.to_dict(), "reason_code": RETEST_REASON_CODE},
        case_ref=record.case_id, run_id=record.run_id,
        attribution=evidence_ledger.LedgerAttribution(engagement_id=engagement_id))


def retest_history(issue_id: str, *, engagement_id: str = "") -> list[dict]:
    """Every recorded retest of `issue_id`, oldest first."""
    from harness import evidence_ledger
    ledger = evidence_ledger.ledger_from_store(issue_id, engagement_id=engagement_id)
    return [dict(e.data) for e in ledger.events_for(issue_id)
            if (e.data or {}).get("reason_code") == RETEST_REASON_CODE]


def find_issue(target: str, issue_id: str, *, engagement_id: str = "") -> issues.Issue | None:
    """The host's issue with `issue_id`, grouped from its stored findings. An id from
    before issues version 3 finds the issue that had it, when only one did."""
    from harness import store
    grouped = issues.group_findings_into_issues(store.all_host_findings(target, engagement_id=engagement_id))
    renamed = [i for i in grouped if i.previous_id == issue_id]
    return next((i for i in grouped if i.issue_id == issue_id), renamed[0] if len(renamed) == 1 else None)


async def run_retest(target: str, issue_id: str, *, config=None, engagement_id: str = "") -> dict:
    """Load config, find the issue, retest it and record the outcome."""
    from harness import config_model, engagement_terms, global_throttle
    from harness.validators.registry import ValidatorRegistry
    loaded = config if config is not None else config_model.load_config()
    settings = config_model.settings_from(loaded)
    global_throttle.configure(settings.throttle.max_requests_per_second)
    engagement_terms.set_default(engagement_terms.EngagementTerms.from_section(settings.engagement_terms))
    issue = find_issue(target, issue_id, engagement_id=engagement_id)
    if issue is None:
        return {"issue_id": issue_id, "outcome": COULD_NOT_TEST,
                "reason": "no issue with this id among the host's stored findings"}
    record = await retest_issue(issue, registry=ValidatorRegistry(loaded),
                                allowed_hosts=list(settings.server.allowed_hosts),
                                config=(loaded.data if isinstance(loaded, config_model.LoadedConfig) else loaded),
                                engagement_id=engagement_id)
    record_retest(record, engagement_id=engagement_id)
    return record.to_dict()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.issue_retest", description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True, help="any URL on the issue's host")
    parser.add_argument("--issue", required=True, help="the issue id (issues.issue_id_for)")
    parser.add_argument("--engagement-id", default="")
    args = parser.parse_args(argv)
    out = asyncio.run(run_retest(args.target, args.issue, engagement_id=args.engagement_id))
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out.get("outcome") in OUTCOMES else 1


if __name__ == "__main__":
    sys.exit(main())
