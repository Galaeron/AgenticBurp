"""A masked value never goes back to the target.

A model on another machine sees `[REDACTED-JWT-1]` where a prompt held a secret
(cloud_redaction), and may repeat it in a payload, a header or a path it proposes. The target
would get the placeholder instead of the value: a wasted, misleading request. `refusal` is asked
by every way out: the run's transport and its bursts, wire sends, the safety gate, the browser's
router, and the unsafe agent's tools before a container starts.

Every model, one on this machine too, sees `[REDACTED-SECRET]` for a field with a secret name
(security.sanitize_for_inference). `proposed` covers that one as well and is asked only about what a
model wrote. In a request the harness builds from a sanitised capture that one marks a field
whose live value the sending session may have: withheld_values fills it in, or refuses the send.
"""
from __future__ import annotations

import base64
import re
from collections.abc import Iterable
from urllib.parse import unquote_plus

# Every kind cloud_redaction gives out (test_unlabelled_secrets compares the two).
KINDS = ("COOKIE", "CREDENTIAL", "BEARER", "JWT", "APIKEY", "SESSION", "PRIVATEKEY", "RANDOM")
REASON = ("the request carries a masked value ([REDACTED-...]): the real one was withheld from the "
          "model, and its placeholder means nothing to the target")

# Without the brackets, which an encoding or a model may change; any case.
_PLACEHOLDER = re.compile(rf"REDACTED-(?:{'|'.join(KINDS)})-[0-9]", re.I)

# What security.py leaves of a secret-named field and of a credential header.
_WITHHELD = re.compile(r"REDACTED(?:-SECRET\b| -- (?:header present|payload and signature))", re.I)


def _encoded_heads() -> tuple[str, ...]:
    """How "REDACTED-" reads inside base64, for each of the three offsets it can start at,
    and in hex."""
    word = b"REDACTED-"
    heads = [base64.b64encode(b"\0" * pad + word)[(0, 2, 3)[pad]:].decode().rstrip("=")[:-1] for pad in range(3)]
    return (*heads, word.hex())


_ENCODED = _encoded_heads()


def carried(*parts: object) -> bool:
    """Whether any of `parts` (text, bytes, or headers as a mapping or pairs) holds a placeholder,
    as it is, percent-encoded, in base64 or in hex."""
    for part in parts:
        if not part:
            continue
        if isinstance(part, dict):
            part = "\n".join(f"{k}: {v}" for k, v in part.items())
        elif isinstance(part, (bytes, bytearray)):
            part = bytes(part).decode("latin-1")
        elif not isinstance(part, str):
            part = "\n".join(map(str, part)) if isinstance(part, Iterable) else str(part)
        for _ in range(3):
            if _PLACEHOLDER.search(part) or any(head in part for head in _ENCODED):
                return True
            if "%" not in part:
                break
            part = unquote_plus(part)
    return False


def proposed(*parts: object) -> bool:
    """Whether something a model wrote repeats any placeholder it may have been shown."""
    return carried(*parts) or any(
        _WITHHELD.search(unquote_plus(p if isinstance(p, str) else str(p))) for p in parts if p)


def refusal(*parts: object) -> str:
    """Why a request made of `parts` is not sent, or ""."""
    return REASON if carried(*parts) else ""
