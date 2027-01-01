"""Proven issues and tested controls by standard, as Markdown.

No audit and no statement of compliance: the first page says so and lists what was not
tested. A control is shown as tested only when a check of one of its classes held or found
something, and even then as tested in part: the harness looks at an application from outside,
and at a few of the many things a control asks for. No control is ever called passed.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from harness.report_formats import compliance_map as cm
from harness.report_formats import items as it


@dataclass
class _Control:
    issues: list[str] = field(default_factory=list)
    held: set[str] = field(default_factory=set)
    attempted: set[str] = field(default_factory=set)


def _results(data: it.ReportData) -> dict[str, dict[str, _Control]]:
    from harness.categories import finding_class
    table = {name: {control: _Control() for control in cm.ALL_CONTROLS[name]} for name in cm.FRAMEWORKS}

    def each(raw_class: str):
        for name, controls in cm.controls_of(finding_class(raw_class)).items():
            for control in controls:
                yield table[name][control]
    for item in data.of(it.PROVEN):
        for row in each(item.export.get("vulnerability_class") or ""):
            row.issues.append(item.issue_id)
    for item in data.of(it.CLOSED):
        for row in each(item.export.get("vulnerability_class") or ""):
            row.held.add(item.cls)
    for entry in data.clean:
        for row in each(entry["vulnerability_class"]):
            row.held.add(it.class_name(entry["vulnerability_class"]))
    for entry in data.not_tested:
        for row in each(entry["vulnerability_class"]):
            row.attempted.add(it.class_name(entry["vulnerability_class"]))
    return table


def _tested(row: _Control) -> bool:
    return bool(row.issues or row.held)


def _first_page(data: it.ReportData, table: dict[str, dict[str, _Control]]) -> list[str]:
    lines = [f"# Compliance view: {it.code(data.host)}", "",
             "**This is no audit, no certificate and no statement of compliance.** It sorts the results of a "
             "technical test by the numbers of common standards. The standards ask for much more than a test "
             "from outside can show. The sorting is our own reading, not the publishers'.", ""]
    if not data.anything_tested:
        lines += ["**Nothing was tested on this host.** Every control below is untested.", ""]
    if data.run_state:
        lines += [f"**The newest run did not finish:** {it.code(data.run_state, 600)}", ""]
    lines += [f"Open proven issues: {len(data.of(it.PROVEN))}. {it.left_out_line(data)}".rstrip(), "",
              "## Not tested", "",
              "No check gave a result for these controls. `*`: a check was planned or tried and reached none.", ""]
    for name, rows in table.items():
        missing = [control + ("*" if row.attempted else "") for control, row in rows.items() if not _tested(row)]
        lines += [f"### {name}: {len(missing)} of {len(rows)}", "", it.code(", ".join(missing) or "none", 4000), ""]
    return lines


def _framework(name: str, rows: dict[str, _Control]) -> list[str]:
    shown = [(control, row) for control, row in rows.items() if _tested(row)]
    if not shown:
        return []
    lines = [f"## {name}", "", "| Control | About | Result | Issues | Classes whose checks held |",
             "|---|---|---|---|---|"]
    for control, row in shown:
        result = f"{len(row.issues)} open proven issue(s)" if row.issues else "tested in part, nothing proven"
        lines.append(f"| {control} | {cm.words_for(name, control)} | {result} "
                     f"| {', '.join(it.code(i) for i in row.issues) or '-'} | {', '.join(sorted(row.held)) or '-'} |")
    return [*lines, ""]


def render(data: it.ReportData) -> bytes:
    """The document, UTF-8."""
    table = _results(data)
    lines = _first_page(data, table)
    for name, rows in table.items():
        lines += _framework(name, rows)
    if data.of(it.PROVEN):
        lines += ["## Open proven issues", "", "| Issue | Class | Severity | Where |", "|---|---|---|---|"]
        for item in data.of(it.PROVEN):
            where = it.code(item.places[0] if item.places else "", 200).replace("|", "%7C")
            lines.append(f"| {it.code(item.issue_id)} | {item.cls} | {item.severity} | {where} |")
        lines.append("")
    lines.append("A class whose checks held was tested on some inputs only; the assessment report lists them.")
    return "\n".join(lines).encode("utf-8") + b"\n"
