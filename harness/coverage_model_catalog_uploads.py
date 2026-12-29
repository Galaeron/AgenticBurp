"""Catalog rows of validators.upload_depth: what an uploaded file really does.

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_catalog_outputs import _ref
from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, _is_file_upload_write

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
)
