"""JUnit XML for a pipeline.

One test case per proven issue (a failure), per proven issue a retest has closed and per
input whose check ran and held (passes), and per check that could not be made (skipped, with
its reason). A host where nothing was tested is an error, so an empty run never reads as a
good one. JUnit has no place for "unproven": those issues are left out and counted in the
suite's properties.

`exit_code` is what a pipeline step ends with under a severity threshold.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Iterator

from harness import __version__
from harness.report_formats import items as it

EXIT_OK, EXIT_ISSUES, EXIT_NOTHING_TESTED = 0, 1, 3     # 2 is argparse's
NOTHING_TESTED = "Nothing was tested on this host: this is not a good result, it is no result."


def _lines(item: it.Item) -> str:
    """What a failure says: identifiers and places, no evidence and no request."""
    from harness import cwe_ids
    out = [f"Issue: {item.issue_id}", f"Class: {item.cls}", f"Severity: {item.severity}"]
    cwe, cvss = cwe_ids.cwe_of_export(item.export), it.cvss_of(item)
    if cwe:
        out.append(f"Weakness: {cwe.id}")
    if cvss:
        out.append(f"CVSS: {cvss['score']} {cvss['vector']}")
    out += [f"Proven at: {place}" for place in item.places]
    if item.unproven_places:
        out.append(f"{item.unproven_places} further place(s) of this issue are not proven.")
    out.append("The evidence is in the assessment report under the issue number.")
    return "\n".join(out)


def _case(cls: str, name: str, outcome: str = "", *, message: str = "", kind: str = "", text: str = "") -> ET.Element:
    case = ET.Element("testcase", classname=it.class_name(cls), name=it.one_line(name, 400), time="0")
    if outcome:
        ET.SubElement(case, outcome, message=it.one_line(message, 600), type=kind).text = it.block(text or message)
    return case


def _cases(data: it.ReportData) -> Iterator[ET.Element]:
    for item in data.of(it.PROVEN):
        yield _case(item.cls, f"{item.title} [{item.issue_id}]", "failure", kind=item.severity,
                    message=f"{item.severity}: {item.title}", text=_lines(item))
    for item in data.of(it.CLOSED):
        yield _case(item.cls, f"{item.title} [{item.issue_id}] (closed by a retest)")
    for entry in data.clean:
        yield _case(entry["vulnerability_class"], f"{entry['target']} ({entry['tested_with']})")
    for entry in data.not_tested:
        why = entry["why"] or "no reason recorded"
        yield _case(entry["vulnerability_class"], entry["target"], "skipped", kind="could not test", message=why,
                    text=f"{why}\n{entry.get('detail') or ''}")
    if not data.anything_tested:
        yield _case("run", "something was tested", "error", kind="nothing tested", message=NOTHING_TESTED)
    if data.run_state:
        yield _case("run", "the newest run finished", "skipped", kind="run state", message=data.run_state)


def _properties(data: it.ReportData) -> dict[str, str]:
    return {"tool": "AgenticBurp", "version": __version__, "engagement_id": data.engagement_id,
            "proven_issues": str(len(data.of(it.PROVEN))), "closed_issues": str(len(data.of(it.CLOSED))),
            "left_out_unproven": str(len(data.of(it.UNPROVEN))),
            "left_out_tool_reported": str(len(data.of(it.TOOL_REPORTED))),
            "clean_results_of_other_scopes": str(data.clean_elsewhere),
            "evidence_digest": data.evidence_digest}


def render(data: it.ReportData) -> bytes:
    """The document, UTF-8."""
    cases = list(_cases(data))
    counts = {"tests": str(len(cases)), **{
        name: str(sum(1 for c in cases if c.find(tag) is not None))
        for name, tag in (("failures", "failure"), ("errors", "error"), ("skipped", "skipped"))}}
    suite = ET.Element("testsuite", {"name": f"AgenticBurp {data.host}", "hostname": data.host, "time": "0", **counts})
    properties = ET.SubElement(suite, "properties")
    for name, value in _properties(data).items():
        ET.SubElement(properties, "property", name=name, value=value)
    suite.extend(cases)
    left_out = it.left_out_line(data)
    if left_out:
        ET.SubElement(suite, "system-out").text = left_out
    root = ET.Element("testsuites", {k: v for k, v in counts.items() if k != "skipped"})
    root.append(suite)
    ET.indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n"


def exit_code(data: it.ReportData, fail_on: str) -> int:
    """EXIT_ISSUES for an open proven issue of severity `fail_on` or above; else
    EXIT_NOTHING_TESTED when nothing was tested or the newest run did not finish; else EXIT_OK."""
    floor = it.SEVERITIES.index(fail_on)
    if any(it.SEVERITIES.index(i.severity) >= floor for i in data.of(it.PROVEN)):
        return EXIT_ISSUES
    return EXIT_OK if data.anything_tested and not data.run_state else EXIT_NOTHING_TESTED
