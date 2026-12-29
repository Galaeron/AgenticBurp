"""Catalog rows of the checks for values that end up as code, as an option of a program or as a
page directive (code_eval, argument_option, page_directives). Import them from
harness.coverage_model, the facade: coverage_model_catalog puts them in CHECK_CATALOG.
"""
from __future__ import annotations

from harness.coverage_model_cells import Phase
from harness.coverage_model_catalog_mail import RESET_ROWS
from harness.coverage_model_checks import Check, ExternalRef, _accepts_input

VALUE_ROWS: tuple[Check, ...] = (
    # P13: values that end up as code, as an option of a program or as a page directive. The
    # first has an internal id because INJT-11's row is the JNDI leg's; WSTG names no test
    # for the second.
    Check("AV-CODE-EVAL-01", "Code evaluation (a value reaches the language's evaluator)", Phase.PARAMETER,
          "code_eval", _accepts_input, "code_eval",
          "Send a product of two random numbers between two random words as an expression of each language, "
          "with the quote breaks a string needs; confirm only when the product comes back between the words, the "
          "multiplication does not, a twin with a mark in place of the operator gives none, and it all "
          "repeats in a random order",
          external_refs=(
              ExternalRef("CWE", "CWE-95", "https://cwe.mitre.org/data/definitions/95.html",
                          "Improper Neutralization of Directives in Dynamically Evaluated Code"),
              ExternalRef("WSTG", "WSTG-INJT-11",
                          "https://owasp.org/www-project-web-security-testing-guide/latest/",
                          "Code Injection"),
          )),
    Check("AV-ARG-OPTION-01", "Option injection into a program", Phase.PARAMETER,
          "argument_injection", _accepts_input, "argument_option",
          "On an input whose name and answer fit a converter, an archiver, a fetch, a version-control or a "
          "lookup tool, ask that program for its version text; confirm only when the letters without the dash do "
          "not show it and an option no program has draws its own error, repeated in a random order",
          external_refs=(
              ExternalRef("CWE", "CWE-88", "https://cwe.mitre.org/data/definitions/88.html",
                          "Improper Neutralization of Argument Delimiters in a Command"),
          )),
    Check("WSTG-INJT-08", "Server-side and edge-side includes", Phase.PARAMETER,
          "page_directive_injection", _accepts_input, "page_directives",
          "Send a directive that prints the date in a random format, one that chooses a branch, and edge-side "
          "elements; confirm only on what the processor writes or a call to the harness's listener, with a twin that "
          "is no directive not doing it, repeated in a random order",
          external_refs=(
              ExternalRef("CWE", "CWE-97", "https://cwe.mitre.org/data/definitions/97.html",
                          "Improper Neutralization of Server-Side Includes (SSI) Within a Web Page"),
          )),
    *RESET_ROWS,        # the password-reset flow, with a mailbox
)
