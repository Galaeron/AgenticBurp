"""Catalog rows about how a server reads an input: its type, and a name sent twice.

Part of harness.coverage_model_catalog, which is full; import CHECK_CATALOG from
harness.coverage_model, not from here.
"""
from __future__ import annotations

from harness.coverage_model_cells import Phase
from harness.coverage_model_catalog_identity import IDENTITY_ROWS
from harness.coverage_model_catalog_oauth import OAUTH_ROWS
from harness.coverage_model_catalog_outputs import OUTPUT_ROWS
from harness.coverage_model_catalog_reset import RESET_ROWS
from harness.coverage_model_checks import Check, ExternalRef, _accepts_input

INPUT_ROWS: tuple[Check, ...] = (
    Check("AV-TYPE-01", "Type confusion of a JSON value", Phase.ENDPOINT,
          "type_confusion", _accepts_input, "type_confusion",
          "Send one JSON field of a read, or the password field of an owned identity's login, as "
          "another type (an array holding it, an object, true, 0; a number as a string); confirm "
          "only when that gets what the right type is refused: a record of somebody else, or a "
          "check passed without the right value. The value as text and the request without "
          "the field are the controls.",
          "Access control vulnerabilities",
          external_refs=(
              ExternalRef("CWE", "CWE-1287", "https://cwe.mitre.org/data/definitions/1287.html",
                          "Improper Validation of Specified Type of Input"),),
          specific_classes=("type_confusion", "type confusion", "type juggling", "type_juggling")),
    Check("WSTG-INJT-04", "HTTP Parameter Pollution", Phase.ENDPOINT,
          "repeated_parameter", _accepts_input, "repeated_parameters",
          "Learn with a harmless pair which of two values of one name the application uses; then "
          "send a value the caller is refused beside an allowed one, in every order and form; "
          "confirm only when the refused value alone is refused and the pair gives its data.",
          "Access control vulnerabilities",
          external_refs=(
              ExternalRef("CWE", "CWE-235", "https://cwe.mitre.org/data/definitions/235.html",
                          "Improper Handling of Extra Parameters"),),
          specific_classes=("repeated_parameter", "repeated parameter", "http parameter pollution",
                            "http_parameter_pollution", "parameter pollution", "parameter_pollution")),
    *RESET_ROWS,        # the password-reset flow, likewise
    *OUTPUT_ROWS,       # values that change a mail, a mail command, an exported table or an output format
    *OAUTH_ROWS,        # finished OAuth flows, in a module of their own
    *IDENTITY_ROWS,     # sessions, names and identifiers, too
)
