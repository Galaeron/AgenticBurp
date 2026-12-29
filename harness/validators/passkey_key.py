"""A passkey the test makes itself: an ES256 key that answers a WebAuthn server as an authenticator does
(WebAuthn level 2, 5.8, 6.1 and 6.5; CTAP2's canonical CBOR; from memory). The key lives in memory only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

PRESENT, VERIFIED, ATTESTED = 0x01, 0x04, 0x40


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    text = text.replace("+", "-").replace("/", "_").rstrip("=")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def cbor(value: Any) -> bytes:
    """The few CBOR types an attestation needs."""
    def head(major: int, number: int) -> bytes:
        if number < 24:
            return bytes([major << 5 | number])
        size = 1 if number < 256 else 2 if number < 65536 else 4
        return bytes([major << 5 | {1: 24, 2: 25, 4: 26}[size]]) + number.to_bytes(size, "big")
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(type(value).__name__)


class Passkey:
    """One credential. `counter` goes up with every signature, as an authenticator that counts does."""

    def __init__(self, rp_id: str, origin: str):
        self.rp_id, self.origin = rp_id, origin
        self.id = secrets.token_bytes(32)
        self.counter = 0
        self._key = ec.generate_private_key(ec.SECP256R1())

    def _data(self, flags: int, rp_id: str, counter: int) -> bytes:
        return hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + counter.to_bytes(4, "big")

    def _client(self, kind: str, challenge: str, origin: str) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge.rstrip("="), "origin": origin, "crossOrigin": False},
                          separators=(",", ":")).encode()

    def register(self, challenge: str) -> dict[str, str]:
        """The fields of a registration answer (attestation "none")."""
        numbers = self._key.public_key().public_numbers()
        public = cbor({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")})
        self.counter += 1
        data = (self._data(PRESENT | VERIFIED | ATTESTED, self.rp_id, self.counter) + bytes(16)
                + len(self.id).to_bytes(2, "big") + self.id + public)
        return {"id": b64(self.id), "rawId": b64(self.id),
                "clientDataJSON": b64(self._client("webauthn.create", challenge, self.origin)),
                "attestationObject": b64(cbor({"fmt": "none", "attStmt": {}, "authData": data}))}

    def sign(self, challenge: str, *, origin: str = "", rp_id: str = "", verified: bool = True, counter: int | None = None,
             credential: bytes = b"", spoil: bool = False) -> dict[str, str]:
        """The fields of a login answer; each argument departs from the right one in one point."""
        self.counter += 1
        client = self._client("webauthn.get", challenge, origin or self.origin)
        data = self._data(PRESENT | (VERIFIED if verified else 0), rp_id or self.rp_id,
                          self.counter if counter is None else counter)
        signed = data + hashlib.sha256(client).digest()
        signature = self._key.sign(signed + (b"x" if spoil else b""), ec.ECDSA(hashes.SHA256()))
        name = b64(credential or self.id)
        return {"id": name, "rawId": name, "clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(signature)}


__all__ = ["Passkey", "b64", "cbor", "unb64"]
