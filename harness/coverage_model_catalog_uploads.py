"""Catalog rows of validators.upload_depth: what an uploaded file really does.

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_catalog_outputs import _ref
from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, _accepts_input, _is_file_upload_write

UPLOAD_ROWS: tuple[Check, ...] = (
    Check("AV-UPLOAD-PHOTO-01", "The place in an uploaded picture", Phase.ENDPOINT, "photo_location", _is_file_upload_write,
          "upload_photo",
          "Upload a picture with a made-up place and the same picture without one, read both as a visitor without a session, and "
          "remove them; confirm only when every read of the first holds both coordinates and none of the second does, 8 reads "
          "each in a random order.",
          "File upload vulnerabilities",
          external_refs=(_ref(1230, "Exposure of Sensitive Information Through Metadata"),),
          specific_classes=("photo_location", "photo location", "picture_metadata", "picture metadata")),
    Check("AV-UPLOAD-KINDS-01", "A picture that is also a page", Phase.ENDPOINT, "two_kind_upload", _is_file_upload_write,
          "upload_two_kinds",
          "Upload a valid GIF whose comment holds a harmless script, once named .html and once named .gif, open both in the browser "
          "and remove them; confirm only when every load of the first writes the product of two random numbers on the application's "
          "own origin and no load of the second does, 8 loads each in a random order.",
          "File upload vulnerabilities",
          external_refs=(_ref(434, "Unrestricted Upload of File with Dangerous Type"),),
          specific_classes=("two_kind_upload", "two kind upload", "polyglot upload", "polyglot_upload")),
    Check("AV-UPLOAD-ACTIVE-01", "An uploaded file the server runs", Phase.ENDPOINT, "active_upload", _is_file_upload_write,
          "upload_active",
          "On practice targets only: upload three files in the server's own language that print the product of two random numbers, "
          "and the same three named .txt, and remove them; confirm only when every read of the first gives the product and every "
          "read of the others gives the text, 8 reads each in a random order.",
          "File upload vulnerabilities",
          external_refs=(_ref(434, "Unrestricted Upload of File with Dangerous Type"),),
          specific_classes=("active_upload", "active upload", "executable_upload", "executable upload")),
    Check("AV-UPLOAD-TOOLS-01", "A picture tool that fetches an address", Phase.ENDPOINT, "file_tool_fetch", _is_file_upload_write,
          "upload_tools",
          "On practice targets only: upload SVG files that refer to a random address of our own listener, and others that hold such an "
          "address as text or in a comment, and remove them; confirm only when every one of the first is called and none of the "
          "others, 5 files each.",
          "File upload vulnerabilities",
          external_refs=(_ref(918, "Server-Side Request Forgery (SSRF)"),),
          specific_classes=("file_tool_fetch", "file tool fetch", "svg_fetch", "svg fetch")),
    Check("AV-REMOTE-INCLUDE-01", "A page included from another address", Phase.PARAMETER, "remote_file_inclusion", _accepts_input,
          "remote_include",
          "On practice targets only: point a parameter that names a page at our own listener, which answers with a harmless sum in PHP "
          "as plain text; confirm only when every answer holds the product and every control with bare numbers holds them unchanged, 8 "
          "requests each in a random order.",
          "File path traversal",
          external_refs=(_ref(98, "PHP Remote File Inclusion"),),
          specific_classes=("remote_file_inclusion", "remote file inclusion")),
)
