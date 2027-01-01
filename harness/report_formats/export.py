"""One export by its name: what the route and the command line share."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from harness.report_formats import compliance, defectdojo, junit, pdf, submissions
from harness.report_formats import items as it

JUNIT, DEFECTDOJO, COMPLIANCE, PDF, COMPLIANCE_PDF = "junit", "defectdojo", "compliance", "pdf", "compliance-pdf"
# format -> (what it is, media type, file ending)
FORMATS: dict[str, tuple[str, str, str]] = {
    JUNIT: ("JUnit XML", "application/xml", "junit.xml"),
    DEFECTDOJO: ("DefectDojo Generic Findings Import", "application/json", "defectdojo.json"),
    submissions.HACKERONE: ("HackerOne submission texts", "application/json", "hackerone.json"),
    submissions.BUGCROWD: ("Bugcrowd submission texts", "application/json", "bugcrowd.json"),
    COMPLIANCE: ("Compliance view (no audit)", "text/markdown", "compliance.md"),
    PDF: ("Assessment report as PDF", "application/pdf", "report.pdf"),
    COMPLIANCE_PDF: ("Compliance view as PDF (no audit)", "application/pdf", "compliance.pdf"),
}


@dataclass(frozen=True)
class Export:
    content: bytes
    media_type: str
    filename: str


def filename(host: str, name: str) -> str:
    """The host's own characters are reduced to letters, digits, dots and dashes."""
    return f"{re.sub(r'[^A-Za-z0-9.-]+', '_', host).strip('._') or 'host'}-{FORMATS[name][2]}"


def _markdown_report(url: str, *, config: Any, engagement_id: str, captured_principal: str | None,
                     preface: str) -> str:
    from harness import report_generator
    return report_generator.generate_report_for_host(
        url, config=config, engagement_id=engagement_id, captured_principal=captured_principal,
        preface=preface, prepare=pdf.inert)


def _gather(url: str, scope: dict[str, Any]) -> it.ReportData:
    return it.gather(url, **scope)


async def make(url: str, name: str, *, config: Any = None, engagement_id: str = "",
               captured_principal: str | None = None, preface: str = "",
               data: it.ReportData | None = None) -> Export:
    """The export `name` of `url`'s host. Reads the store off the event loop; sends nothing.
    Raises pdf.NoBrowser for a PDF without a Chromium. `preface` opens the report PDF."""
    import asyncio
    scope = {"config": config, "engagement_id": engagement_id, "captured_principal": captured_principal}
    host = await asyncio.to_thread(it._host_label, url)
    if name == PDF:
        markdown = await asyncio.to_thread(_markdown_report, url, preface=preface, **scope)
        content = await pdf.print_pdf(markdown, f"Security findings report: {host}")
    else:
        if data is None:
            data = await asyncio.to_thread(_gather, url, scope)
        if name == JUNIT:
            content = junit.render(data)
        elif name == DEFECTDOJO:
            content = defectdojo.render(data)
        elif name in (submissions.HACKERONE, submissions.BUGCROWD):
            content = await asyncio.to_thread(submissions.render, data, name)
        else:
            content = await asyncio.to_thread(compliance.render, data)
            if name == COMPLIANCE_PDF:
                content = await pdf.print_pdf(content.decode("utf-8"), f"Compliance view: {host}")
    return Export(content, FORMATS[name][1], filename(host, name))
