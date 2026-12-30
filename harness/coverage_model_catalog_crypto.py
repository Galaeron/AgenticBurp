"""Catalog rows of the checks for encrypted values (validators.padding_oracle, validators.weak_cipher)
and for addresses two servers read differently (validators.pseudo_headers), and for requests two parsers read differently (validators.parser_disagreement).

Part of harness.coverage_model_catalog; import CHECK_CATALOG from harness.coverage_model.
"""
from __future__ import annotations

from harness.coverage_model_catalog_outputs import _ref
from harness.coverage_model_cells import Phase
from harness.coverage_model_checks import Check, _accepts_input, _is_denied_get, _read_twice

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
    Check("AV-H2-PSEUDO-01", "HTTP/2 pseudo-headers that disagree", Phase.ENDPOINT, "pseudo_header_bypass", _is_denied_get, "pseudo_headers",
          "Ask for a refused page over HTTP/2 with :path, :authority, :scheme and Host that disagree; confirm only when the answer shows the "
          "content another identity may read, 8 of 8 times against 8 controls (the ordinary request, an address that does not exist) in a "
          "random order. Every address the headers name is checked against the scope first.",
          external_refs=(_ref(444, "Inconsistent Interpretation of HTTP Requests"),),
          specific_classes=("pseudo_header_bypass", "pseudo header bypass")),
    Check("AV-PARSER-01", "Two parsers that read one request differently", Phase.ENDPOINT, "parser_disagreement", _read_twice, "parser_disagreement",
          "Send the caller's own object and one of another identity of the run in one request: a JSON field twice, two Content-Type headers "
          "over a body of both kinds, an address that climbs from one object to the other. Confirm only when the other object alone is "
          "refused, the form gives it, and the same form that names it in both places is refused, each time in a random order.",
          external_refs=(_ref(436, "Interpretation Conflict"),),
          specific_classes=("parser_disagreement", "parser disagreement", "interpretation conflict")),
)
