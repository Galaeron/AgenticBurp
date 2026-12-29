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
    Check("AV-UPLOAD-SETTINGS-01", "A settings file for one folder among the uploads", Phase.ENDPOINT, "upload_server_settings",
          _is_file_upload_write, "upload_settings",
          "On a practice target that can be reset: upload a settings file that gives one made-up extension the type plain text with a random "
          "parameter, and the same text under a harmless name; confirm only when each of 3 settings files shows its own parameter "
          "on a file beside it, which is gone after the removal, and none of 3 harmless ones does, in a random order.",
          "File upload vulnerabilities",
          external_refs=(_ref(434, "Unrestricted Upload of File with Dangerous Type"),),
          specific_classes=("upload_server_settings", "upload server settings", "htaccess upload", "web.config upload")),
    Check("AV-UPLOAD-ARCHIVE-01", "An archive entry that leaves its folder", Phase.ENDPOINT, "archive_path_traversal",
          _is_file_upload_write, "upload_archive",
          "On a practice target that can be reset: upload a ZIP or TAR whose one entry goes one level up under a random name; "
          "confirm only when each of 3 lands there, at an address that did not serve it before, and none of 3 archives without "
          "../ does though it was unpacked, in a random order.",
          "File upload vulnerabilities",
          external_refs=(_ref(22, "Improper Limitation of a Pathname to a Restricted Directory"),),
          specific_classes=("archive_path_traversal", "archive path traversal", "zip slip", "zip_slip", "tar slip")),
    Check("AV-UPLOAD-RACE-01", "A forbidden upload that is served for a moment", Phase.ENDPOINT, "upload_race",
          _is_file_upload_write, "upload_race",
          "On a practice target: upload files that end like a script or a page and hold random words, and read their address during "
          "the upload; confirm only when 2 of 3 are served then, and neither before nor in any of 8 reads after.",
          "File upload vulnerabilities",
          external_refs=(_ref(367, "Time-of-check Time-of-use (TOCTOU) Race Condition"),),
          specific_classes=("upload_race", "upload race", "upload race condition")),
)
