"""Catalog rows of the checks for encrypted values (validators.padding_oracle, validators.weak_cipher).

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
    Check("AV-CRYPTO-01", "Weak cryptography in values", Phase.PARAMETER, "weak_cipher", _accepts_input, "weak_cipher",
          "Send one character repeated and look for equal blocks in an encrypted value of the answer (ECB), then two texts that begin alike and "
          "look for the same start (constant IV); each 8 of 8 times against 8 other texts in a random order. A captured value that is a plain "
          "hash of another field counts when a random hash is refused.",
          external_refs=(_ref(327, "Use of a Broken or Risky Cryptographic Algorithm"),),
          specific_classes=("weak_cipher", "weak cipher")),
)
