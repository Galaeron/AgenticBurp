"""Catalog rows of the checks for encrypted values (validators.padding_oracle).

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_catalog_outputs import _ref
from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, _accepts_input

CRYPTO_ROWS: tuple[Check, ...] = (
    Check("WSTG-CRYP-02", "Padding oracle", Phase.PARAMETER, "padding_oracle", _accepts_input, "padding_oracle",
          "Change the last byte of the block before the last of an encrypted value in the 16 (or 8) ways of which one gives a right "
          "padding, the rest of that block at random; confirm only when one change alone is answered in another way, and does so 8 of 8 "
          "times against 8 other changes in a random order. Nothing is decrypted.",
          external_refs=(_ref(649, "Reliance on Obfuscation or Encryption of Security-Relevant Inputs without Integrity Checking"),),
          specific_classes=("padding_oracle", "padding oracle")),
)
