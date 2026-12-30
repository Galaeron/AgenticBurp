"""The passkey routes of session_app.SessionApp, checked as WebAuthn asks (level 2, 7.1 and 7.2), with one
word for each check that is left out."""
from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from harness.validators.passkey_key import b64, unb64

if TYPE_CHECKING:
    from .session_app import Answer, SessionApp

RP = "127.0.0.1"
JSON = {"Content-Type": "application/json"}


def _refused(why: str) -> "Answer":
    return 400, JSON, json.dumps({"error": why})


def passkeys(app: "SessionApp", method: str, path: str, data: dict[str, Any], session: dict[str, Any], out: dict[str, str]
             ) -> "Answer":
    user = session.get("user", "")
    if method == "DELETE":
        found = app.keys.pop(path.rpartition("/")[2], None)
        return (204, {}, "") if found else (404, JSON, "{}")
    if path in ("/passkeys/register/options", "/passkeys/login/options"):
        session["login_for"] = str(data.get("username", ""))
        session["challenge"] = b64(app.rng.randbytes(32))
        if path == "/passkeys/register/options":
            return 200, JSON, json.dumps({"publicKey": {
                "challenge": session["challenge"], "rp": {"id": RP, "name": "x"}, "user": {"id": b64(user.encode()), "name": user},
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}]}})
        allowed = [{"type": "public-key", "id": k} for k, v in app.keys.items() if v["user"] == data.get("username")]
        return 200, JSON, json.dumps({
            "challenge": session["challenge"], "rpId": RP, "allowCredentials": allowed,
            "userVerification": "preferred" if app.has("prefers_verification") else "required"})
    sent = data.get("response", {})
    client = json.loads(unb64(sent["clientDataJSON"]))
    if path == "/passkeys/register":
        blob = unb64(sent["attestationObject"])
        auth = blob[blob.index(b"authData") + 10:]
        size = int.from_bytes(auth[53:55], "big")
        cose = auth[55 + size:]
        x, y = cose[10:42], cose[45:77]
        if client["challenge"] != session.pop("challenge", None) or not user:
            return _refused("challenge")
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
        app.keys[b64(auth[55:55 + size])] = {"user": user, "key": public, "counter": int.from_bytes(auth[33:37], "big")}
        return 201, JSON, '{"ok": true}'
    key, auth = app.keys.get(data.get("id", "")), unb64(sent["authenticatorData"])
    if key is None:
        # `trusts_name`: an unknown key signs in whoever was named; `trusts_anybody`: whoever asks is alice.
        who = "alice" if app.has("trusts_anybody") else session.get("login_for") if app.has("trusts_name") else ""
        if who not in app.passwords:
            return _refused("unknown key")
        sid = app.token()
        app.sessions[sid] = {"user": who}
        out["Set-Cookie"] = f"sid={sid}; Path=/; HttpOnly"
        return 200, JSON, '{"ok": true}'
    challenge = session.pop("challenge", None)
    if client["challenge"] != challenge and not app.has("ignores_challenge"):
        return _refused("challenge")
    if client["origin"] != (app.origin or app.base) and not app.has("ignores_origin"):
        return _refused("origin")
    if auth[:32] != hashlib.sha256(RP.encode()).digest() and not app.has("ignores_rp"):
        return _refused("rp")
    if not auth[32] & 4 and not app.has("ignores_verification") and not app.has("prefers_verification"):
        return _refused("verification")
    counter = int.from_bytes(auth[33:37], "big")
    if counter <= key["counter"] and not app.has("ignores_counter"):
        return _refused("counter")
    signed = auth + hashlib.sha256(unb64(sent["clientDataJSON"])).digest()
    # `any_key`: whichever key of the application signed, the id alone says who it is.
    tried = [k["key"] for k in app.keys.values()] if app.has("any_key") else [key["key"]]
    good = app.has("ignores_signature")
    for public in tried:
        try:
            public.verify(unb64(sent["signature"]), signed, ec.ECDSA(hashes.SHA256()))
            good = True
        except InvalidSignature:
            pass
    if not good:
        return _refused("signature")
    key["counter"] = max(counter, key["counter"])
    sid = app.token()
    app.sessions[sid] = {"user": key["user"]}
    out["Set-Cookie"] = f"sid={sid}; Path=/; HttpOnly"
    return 200, JSON, '{"ok": true}'
