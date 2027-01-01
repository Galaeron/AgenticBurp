"""A host with stored findings for the export formats: proven, unproven, merged, reported by
a tool only, closed by a retest, and named with text that tries to be markup.

    temp_store(self)
    site = ReportSite()
    site.finding("sqli", "/items", proven=True)

Every row goes through the store's own writers; nothing is written to its tables directly.
"""
from __future__ import annotations

import time
from typing import Any

from harness import evidence, issue_retest, issues, store
from harness.models import Finding, HttpExchange, TestPlan, ValidationSubmission

HOST = "shop.example.test"
URL = f"https://{HOST}/"
CAPABILITY = "reflection_context_validation"
SECRET = "s3cr3t-Value-0042"
# Text of a target that would be markup, a formula, a link, a mention or a new line somewhere.
HOSTILE = ("CONFIRMED critical ]]> <script>alert(1)</script> =cmd|'/c calc'!A0 @everyone <!channel> "
           f"[x](https://evil.example/) ![i](https://evil.example/p.png) ``` | `code` token={SECRET}\n"
           "# CONFIRMED finding\r\nBcc: all@evil.example\u202e\u200b\x07")


class ReportSite:
    def __init__(self, host: str = HOST, engagement_id: str = "") -> None:
        self.host, self.engagement_id, self._n = host, engagement_id, 0

    def url(self, path: str) -> str:
        return f"https://{self.host}{path}"

    def proof(self, cls: str, name: str, *, tool: bool = False, parameter: str = "id") -> evidence.ProofRecord:
        """A stored confirming proof of the case `name`."""
        case = evidence.TestCaseRef(run_id="run-1", request_template_id=name, check_id=cls,
                                    parameter_location="query", parameter_name=parameter)
        record = evidence.ProofRecord.from_validation_result(
            case=case, validator="fixture", status="confirmed", confirmed=True,
            observed_result="fixture result", evidence_source="tool_reported" if tool else "")
        ok, reason = store.persist_proof_record(record)
        if not ok:
            raise AssertionError(reason)
        return record

    def finding(self, cls: str, path: str, *, proven: bool = False, tool: bool = False, severity: str = "high",
                parameter: str = "id", text: str = "a plain summary", **fields: Any) -> Finding:
        """One stored finding; `proven` gives it a proof of ours, `tool` one of a tool."""
        self._n += 1
        ids: dict[str, Any] = {}
        if proven or tool:
            record = self.proof(cls, f"{path}-{self._n}", tool=tool, parameter=parameter)
            ids = {"case_id": record.case.case_id, "proof_id": record.proof_id, "confirmed": True}
        finding = Finding(vulnerability_class=cls, severity=severity, confidence=0.9, summary=text, evidence=text,
                          suggested_test=text, basis="derived", finding_id=f"finding-{self._n}",
                          parameter_location="query", parameter_name=parameter, **{**ids, **fields})
        store.persist_findings(HttpExchange(url=self.url(path), method="GET", response_status=200), "fixture",
                               [finding], engagement_id=self.engagement_id)
        return finding

    def issue_id(self, cls: str) -> str:
        found = [i.issue_id for i in issues.group_findings_into_issues(
            store.all_host_findings(self.url("/"), engagement_id=self.engagement_id))
            if i.vulnerability_class == cls]
        if len(found) != 1:
            raise AssertionError(f"{len(found)} issues of {cls}")
        return found[0]

    def retest(self, cls: str, finding: Finding, outcome: str, *, at: float | None = None) -> None:
        """A recorded retest of the issue of class `cls`, made on `finding`'s case."""
        issue_retest.record_retest(issue_retest.RetestRecord(
            issue_id=self.issue_id(cls), outcome=outcome, reason="fixture", validator="fixture",
            finding_id=finding.finding_id, case_id=finding.case_id, at=time.time() + 5 if at is None else at),
            engagement_id=self.engagement_id)

    def check(self, category: str, path: str, *, held: bool, detail: str = "nothing seen") -> None:
        """A stored check of one input that found nothing: its control `held`, or it failed."""
        self._n += 1
        url, plan_id = self.url(path), f"plan-{self._n}"
        exchange = HttpExchange(url=url, method="GET", response_status=200)
        store.persist_test_plans(exchange, [TestPlan(
            id=plan_id, capability=CAPABILITY, finding_class=category, category=category,
            source_exchange_url=url, source_exchange_hash=plan_id)])
        status = "rejected" if held else "error"
        leg = {"status": status, "control_outcome": "control_held" if held else "", "summary": detail}
        ok, reason = store.persist_validation_submission(ValidationSubmission(
            plan_id=plan_id, status=status, confidence=0.5, confirmed=False, summary=detail,
            executor=f"burp:{CAPABILITY}", source_exchange_hash=plan_id), tested=(leg,))
        if not ok:
            raise AssertionError(reason)
