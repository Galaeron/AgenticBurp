"""Catalog rows of the checks for a value that changes what leaves the application: a mail (mail_header), a command
to a mail server (mail_command), an exported table (export_formula), an output format (format_string).

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import (
    Check, ExternalRef, _accepts_input, _is_table_export, _is_webmail, _sends_a_mail)


def _ref(cwe: int, name: str) -> ExternalRef:
    return ExternalRef("CWE", f"CWE-{cwe}", f"https://cwe.mitre.org/data/definitions/{cwe}.html", name)


OUTPUT_ROWS: tuple[Check, ...] = (
    Check("AV-MAIL-HEADER-01", "Mail header injection", Phase.ENDPOINT, "mail_header_injection", _sends_a_mail, "mail_header",
          "On a form whose recipients are all declared addresses of the run, put a line break and one harmless header with a "
          "random name, or a second declared address as Bcc, into a field; confirm only when the mail in the run's own mailbox "
          "has it as a header of its own and the same words without the line break do not, three times each in a random order.",
          external_refs=(_ref(93, "Improper Neutralization of CRLF Sequences ('CRLF Injection')"),
                         ExternalRef("WSTG", "WSTG-INJT-10", "https://owasp.org/www-project-web-security-testing-guide/latest/",
                                     "Testing for IMAP SMTP Injection")),
          specific_classes=("mail_header_injection", "mail header injection")),
    Check("WSTG-INJT-10", "IMAP Command Injection", Phase.ENDPOINT, "mail_command_injection", _is_webmail, "mail_command",
          "On a captured webmail read, end the command the value stands in and send a NOOP and the STATUS of a mailbox with a random "
          "name; confirm only when the mail server's verdicts come back with the random tags, and neither blanks for the line "
          "breaks nor the two commands swapped give the same, repeated in a random order.",
          external_refs=(_ref(77, "Improper Neutralization of Special Elements used in a Command ('Command Injection')"),),
          specific_classes=("mail_command_injection", "mail command injection", "imap injection", "imap_injection")),
    Check("WSTG-INJT-21", "Formula in an exported table", Phase.ENDPOINT, "formula_injection", _is_table_export, "export_formula",
          "Make an object of the run with a harmless sum of two random numbers behind =, +, -, @, a tab or a carriage return, "
          "read the export and delete the object; confirm only when the cell is one a spreadsheet computes and the same sum as "
          "plain text stays text, three times each in a random order, in the export of somebody other than the author.",
          external_refs=(_ref(1236, "Improper Neutralization of Formula Elements in a CSV File"),),
          specific_classes=("formula_injection", "formula injection", "csv injection", "csv_injection")),
    Check("WSTG-INJT-13", "Format string injection", Phase.PARAMETER, "format_string", _accepts_input, "format_string",
          "Send a directive that only reads, with a width chosen at random, between two random words; confirm only when exactly that "
          "many padded characters come back between the words and the escaped twin gives none, repeated in a random order. "
          "An error page alone is a lead.",
          external_refs=(_ref(134, "Use of Externally-Controlled Format String"),)),
)
