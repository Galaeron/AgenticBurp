"""Does the server take a token's key from the token? (validators.jwt_forge.key_sources, off)

Run by jwt_forge after its own forgeries, on a route the token was shown to gate:

  jku, x5u   an RS/PS/ES/EdDSA token signed with a key pair of this check, whose header names an
             address of the harness's own listener. That address serves one fixed document (a key
             set, or a certificate) and only while the case runs.
  kid        an HMAC token whose key name makes a correct lookup fail and a careless one give a
             value known in advance: an empty file for a path, a constant for a query. Nothing
             is written, delayed or read for its content.

The claims stay the captured token's own. Confirmed only when, within one case, the forged token
gets what the captured token gets; the same token signed with a second key, which nobody serves,
and one with a garbage signature are refused; the captured token is accepted before and after;
and, for an address, the listener saw the fetch before the token was accepted. A fetch followed by
a refusal is a lead. GET only, at most MAX_SENDS requests per token and MAX_TOKENS tokens in a run; a
token about to be confirmed is repeated against its controls in a random order on top of that.
"""
from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any

import harness.collaborator as _collab
from harness.access_shown import access_shown, mask_volatile, refusal
from harness.control_outcome import CONTROL_HELD, INCONCLUSIVE
from harness.intermediary_block import throttled
from .base import ValidationResult
from .jwt_forge_validator import _answers_materially_same
from .jwt_weak_secret import DIGESTS

MAX_SENDS = 14
MAX_TOKENS = 3
_CASE_SENDS = 4         # the forged token and its three controls
_LATE_FETCH = 1.0       # a refused token's fetch may still be on its way (seconds)
_KEY_MEMBERS = frozenset({"jwk", "jku", "x5c", "x5u", "x5t", "x5t#s256", "kid", "alg"})
_CURVES = {"ES256": ("SECP256R1", "P-256"), "ES384": ("SECP384R1", "P-384"), "ES512": ("SECP521R1", "P-521")}
ADDRESSES = ("jku", "x5u")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _signed(header: dict, payload: dict, sign) -> str:
    text = ".".join(_b64(json.dumps(part, separators=(",", ":")).encode()) for part in (header, payload))
    return f"{text}.{_b64(sign(text.encode()))}"


# --- the check's own key pairs --------------------------------------------------

@functools.lru_cache(maxsize=16)
def _key_pair(alg: str, which: str) -> Any:
    """A key pair for `alg`, made once per process; None for an algorithm not covered here.
    `which`: "served" (its public half is what the listener serves) or "second" (never served)."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    if alg[:2] in ("RS", "PS") and alg[2:] in ("256", "384", "512"):
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if alg in _CURVES:
        return ec.generate_private_key(getattr(ec, _CURVES[alg][0])())
    return ed25519.Ed25519PrivateKey.generate() if alg == "EdDSA" else None


def _signer(alg: str, key: Any):
    """`sign(data) -> bytes` for `alg`, in the form a JWS carries."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, utils
    if alg == "EdDSA":
        return key.sign
    digest = getattr(hashes, "SHA" + alg[2:])()
    if alg.startswith("RS"):
        return lambda data: key.sign(data, padding.PKCS1v15(), digest)
    if alg.startswith("PS"):
        return lambda data: key.sign(data, padding.PSS(padding.MGF1(digest), digest.digest_size), digest)

    def ecdsa(data: bytes) -> bytes:
        size = (key.curve.key_size + 7) // 8
        r, s = utils.decode_dss_signature(key.sign(data, ec.ECDSA(digest)))
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")
    return ecdsa


def key_set(alg: str, kid: str) -> bytes:
    """The key set served for `jku`: the public half of the served key, nothing else."""
    from cryptography.hazmat.primitives import serialization
    public = _key_pair(alg, "served").public_key()

    def number(n: int, size: int = 0) -> str:
        return _b64(n.to_bytes(size or (n.bit_length() + 7) // 8, "big"))
    if alg == "EdDSA":
        raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        members = {"kty": "OKP", "crv": "Ed25519", "x": _b64(raw)}
    elif alg in _CURVES:
        point, size = public.public_numbers(), (public.curve.key_size + 7) // 8
        members = {"kty": "EC", "crv": _CURVES[alg][1], "x": number(point.x, size), "y": number(point.y, size)}
    else:
        numbers = public.public_numbers()
        members = {"kty": "RSA", "n": number(numbers.n), "e": number(numbers.e)}
    return json.dumps({"keys": [{**members, "use": "sig", "alg": alg, "kid": kid}]}).encode()


@functools.lru_cache(maxsize=16)
def certificate(alg: str) -> bytes:
    """The self-signed certificate served for `x5u`, for the served key (PEM)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    key = _key_pair(alg, "served")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "key-source-check")])
    now = datetime.now(timezone.utc)
    made = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30)).sign(key, None if alg == "EdDSA" else hashes.SHA256()))
    return made.public_bytes(serialization.Encoding.PEM)


# --- the forged tokens (pure) -----------------------------------------------------

@dataclass(frozen=True)
class Forgery:
    """One case's token, and the same token signed with a second key nobody serves."""
    source: str         # jku | x5u | kid
    label: str
    token: str
    second: str


def _bare(header: dict) -> dict:
    return {k: v for k, v in header.items() if k.lower() not in _KEY_MEMBERS}


def address_forgery(header: dict, payload: dict, member: str, url: str, kid: str) -> Forgery:
    alg = str(header.get("alg"))
    head = {**_bare(header), "alg": alg, "kid": kid, member: url}
    token, second = (_signed(head, payload, _signer(alg, _key_pair(alg, which))) for which in ("served", "second"))
    return Forgery(member, f"the address in its {member} header", token, second)


def name_forgeries(header: dict, payload: dict) -> list[Forgery]:
    alg = str(header.get("alg"))
    alg = alg if alg in DIGESTS else "HS256"
    # A constant no key table holds. No blank: some code trims or splits a name.
    absent, constant = "none-" + secrets.token_hex(4), "agb" + secrets.token_hex(14)
    names = [("a path to an empty file", "../../../../../../../../dev/null", b""),
             ("a path to an empty file", "NUL", b""),
             ("a query that returns a constant", f"{absent}' UNION SELECT '{constant}", constant.encode()),
             ("a query that returns a constant", f"{absent}' UNION SELECT '{constant}'-- -", constant.encode())]

    def signed(kid: str, key: bytes) -> str:
        return _signed({**_bare(header), "alg": alg, "kid": kid}, payload,
                       lambda data: hmac.new(key, data, DIGESTS[alg]).digest())
    return [Forgery("kid", f"its key name, {what} (kid={kid!r})", signed(kid, key), signed(kid, secrets.token_bytes(32)))
            for what, kid, key in names]


def _garbage(token: str) -> str:
    """The token with random bytes of the same length for its signature."""
    text, _, signature = token.rpartition(".")
    return f"{text}.{_b64(secrets.token_bytes(max(len(signature) * 3 // 4, 32)))}"


# --- the stage -------------------------------------------------------------------

@dataclass
class _Stage:
    """One token's examination: what may still be sent, and what was learned."""
    leg: Any                # the JwtForgeValidator, for its sends and its reading of answers
    case: Any               # its _JwtCase
    left: int
    before: Any = None      # the captured token's answer now
    refused: list = field(default_factory=list)
    proof: ValidationResult | None = None
    leads: list[str] = field(default_factory=list)
    undecided: list[str] = field(default_factory=list)      # sent, and not settled
    untested: list[str] = field(default_factory=list)       # not sent, or no way to tell
    settled: list[str] = field(default_factory=list)        # refused as it should be

    async def send(self, token: str):
        self.left -= 1
        return await self.leg._jwt_send(self.case, self.case.exchange.url, self.case.headers_with(token))

    def granted(self, answer) -> bool:
        return answer[0] is not None and bool(access_shown(answer, self.before, self.refused))

    def denied(self, answer) -> bool:
        """A real refusal: answered, and not what the token gets. A server error counts only when
        this application refuses a bad signature with that same error, and a success only when it
        says no or is what a bad token gets."""
        status = answer[0]
        if status is None or throttled(status) or self.granted(answer):
            return False
        if 200 <= status < 300:
            shown = (status, mask_volatile(answer[1]))
            return bool(refusal(status, answer[1], self.before[1])) or any(
                _answers_materially_same(shown, (s, mask_volatile(body))) for s, body in self.refused)
        return status < 500 or status == self.case.g_sent[0]


class KeySources:
    """The switched-on check, with the listener it serves its public keys from."""

    def __init__(self, collaborator: Any = None, *, oob_callbacks_enabled: bool = True):
        self._collaborator = collaborator
        self.oob_callbacks_enabled = oob_callbacks_enabled

    def _listener(self, target_url: str) -> tuple[Any, str]:
        """(listener, "") or (None, why no address can be served to this target)."""
        from .jndi_injection_validator import callback_unavailable_reason
        if not self.oob_callbacks_enabled:
            return None, callback_unavailable_reason(oob_enabled=False, advertise_host=None, target_url=target_url)
        try:
            listener = _collab.resolve(self._collaborator)
        except (OSError, ValueError) as exc:
            return None, f"the callback listener could not start ({type(exc).__name__})"
        if _collab.listener_stopped(listener):
            return None, "the callback listener is stopped"
        why = callback_unavailable_reason(oob_enabled=True, target_url=target_url,
                                          advertise_host=getattr(listener, "advertise_host", None))
        return (None, why) if why else (listener, "")

    async def examine(self, leg: Any, case: Any, plain: ValidationResult) -> ValidationResult:
        """`plain` (jwt_forge's own unconfirmed verdict) with what this check found added to it,
        or the confirmation."""
        spent, key = leg.run_context.key_source_tokens, hashlib.sha256(case.token.encode()).hexdigest()
        if key not in spent and len(spent) >= MAX_TOKENS:
            return _noted(plain, untested=[f"key sources: {MAX_TOKENS} other tokens were already tested in this run"])
        left = spent.get(key, MAX_SENDS)
        if left < 1 + _CASE_SENDS:
            return _noted(plain, untested=["key sources: this token had its requests on another route of this run"])
        spent[key] = 0      # held while this runs: the same token on another route is not tested twice
        stage = _Stage(leg, case, left)
        stage.before = await stage.send(case.token)
        if stage.before[0] is None or not leg.accepts(stage.before):
            spent[key] = stage.left
            return _noted(plain, untested=["key sources: the captured token is not accepted now"])
        stage.refused = leg.refusals_of(case, stage.before)
        await self._cases(stage)
        return _verdict(stage, plain)

    async def _cases(self, stage: _Stage) -> None:
        header, payload, url = stage.case.header, stage.case.payload, stage.case.exchange.url
        alg = str(header.get("alg") or "")
        if alg not in DIGESTS and alg.lower() != "none":
            await self._addresses(stage, alg, url)
        for forgery in name_forgeries(header, payload):
            if stage.proof is None:
                await _judge(stage, forgery, None)

    async def _addresses(self, stage: _Stage, alg: str, url: str) -> None:
        listener, why = self._listener(url)
        try:
            if not why and _key_pair(alg, "served") is None:
                why = f"no key of this check fits the algorithm {alg[:12]!r}"
        except ImportError:
            why = "the cryptography package is not installed"
        if why:
            stage.untested.append(f"key by address (jku, x5u): {why}")
            return
        for member in ADDRESSES:
            if stage.proof is not None:
                return
            kid = "key-" + secrets.token_hex(6)
            body, kind = ((key_set(alg, kid), "application/json") if member == "jku"
                          else (certificate(alg), "application/x-pem-file"))
            with listener.document(body, kind) as served:
                await _judge(stage, address_forgery(stage.case.header, stage.case.payload, member, served.url, kid),
                             served)
            if not served.fetched and (unsure := listener.unavailable_reason(url)):
                stage.untested.append(f"{member}: the address was not fetched ({unsure})")


async def _fetched(served: Any) -> bool:
    waited = 0.0
    while not served.fetched and waited < _LATE_FETCH:
        await asyncio.sleep(0.05)
        waited += 0.05
    return served.fetched


async def _judge(stage: _Stage, forgery: Forgery, served: Any) -> None:
    """Send one forged token and, when it is accepted, its controls."""
    if stage.left < _CASE_SENDS:
        stage.untested.append(f"{forgery.source}: the limit of {MAX_SENDS} requests per token was reached")
        return
    answer = await stage.send(forgery.token)
    fetched = served is not None and served.fetched
    if answer[0] is None or throttled(answer[0]):
        stage.undecided.append(f"{forgery.source}: {throttled(answer[0]) or answer[1] or 'no response'}")
        return
    if not stage.granted(answer):
        if served is not None and await _fetched(served):
            stage.leads.append(forgery.source)
        elif stage.denied(answer):
            stage.settled.append(forgery.source)
        else:
            stage.undecided.append(f"{forgery.source}: the forged token got HTTP {answer[0]}")
        return
    second = await stage.send(forgery.second)
    garbage = await stage.send(_garbage(forgery.token))
    after = await stage.send(stage.case.token)
    if stage.granted(second):
        why = "and so was the same token signed with an unrelated key: its signature is not checked, whatever the key"
    elif not stage.denied(second) or not stage.denied(garbage):
        why = "but a control (the same token with a second key, or with a garbage signature) was not refused"
    elif not stage.granted(after):
        why = "but the captured token was not accepted afterwards"
    elif served is not None and not fetched:
        why = "without a fetch of the address: the key did not come from there"
    elif not (repeats := await _repeats(stage, forgery)):
        why = ("but a request of the closing repeats got no answer" if repeats is None else
               "but not every time: this page grants and refuses by turns or by chance")
    else:
        stage.proof = _confirmed(stage, forgery, answer, (second, garbage))
        return
    stage.undecided.append(f"{forgery.source}: a forged token was accepted, {why}")


async def _repeats(stage: _Stage, forgery: Forgery) -> bool | None:
    """The forged token against its two bad ones again, in a random order. Outside the limit
    of MAX_SENDS: it runs only for a token that is about to be confirmed."""
    async def granted(answer) -> bool:
        return stage.granted(answer)
    return await stage.leg.follows_token(
        stage.case, stage.case.headers_with(forgery.token),
        [stage.case.headers_with(forgery.second), stage.case.headers_with(_garbage(forgery.token))], granted)


# --- the words -------------------------------------------------------------------

def _token_note(case: Any) -> str:
    """The captured token named by its header and a hash; never the token."""
    return (f"captured token: header {json.dumps(case.header)[:300]}, "
            f"sha256 {hashlib.sha256(case.token.encode()).hexdigest()[:16]}")


def _confirmed(stage: _Stage, forgery: Forgery, attack: Any, controls: tuple) -> ValidationResult:
    case = stage.case
    fetch = (" The listener of this check saw the server fetch that address, which is in no other request, "
             "before the token was accepted." if forgery.source in ADDRESSES else "")
    return ValidationResult(
        stage.leg.name, "confirmed", "jwt", confidence=0.95,
        summary=f"JWT signature not verified: the server takes the verification key from the token itself "
                f"({forgery.source}), so a token signed with a key of this check was accepted -- any identity "
                f"can be forged.",
        evidence=f"A token with the captured claims, whose key the server found by {forgery.label}, got the captured "
                 f"token's own content (HTTP {attack[0]}) at {case.exchange.url}.{fetch} In the same case: signed with a "
                 f"second key -> HTTP {controls[0][0]} (refused); garbage signature -> HTTP {controls[1][0]} (refused); "
                 f"the captured token was accepted before and after, and all held on every repeat in a random "
                 f"order. {_token_note(case)}. "
                 f"[key sources: {MAX_SENDS - stage.left} requests]",
    ).with_artifacts(baseline=stage.before, attack=attack, controls=controls)


def _noted(plain: ValidationResult, *, untested: list[str]) -> ValidationResult:
    """`plain` saying what this check did not test. Its verdict stands for what was tested."""
    text = "Not tested: " + "; ".join(untested)
    return replace(plain, evidence=f"{plain.evidence} {text}.".strip(),
                   limitation="; ".join(filter(None, (plain.limitation, text))))


def _verdict(stage: _Stage, plain: ValidationResult) -> ValidationResult:
    if stage.proof is not None:
        return stage.proof
    result = plain
    if stage.settled:
        result = replace(result, evidence=f"{result.evidence} Key sources: tokens naming their own key by "
                                          f"{', '.join(dict.fromkeys(stage.settled))} were refused.")
    if stage.undecided:
        text = "Key sources undecided: " + "; ".join(stage.undecided)
        result = replace(result, evidence=f"{result.evidence} {text}.",
                         limitation="; ".join(filter(None, (result.limitation, text))),
                         control_outcome="" if result.control_outcome == CONTROL_HELD else result.control_outcome)
    if stage.leads:
        named = " and ".join(stage.leads)
        result = replace(
            result, control_outcome=INCONCLUSIVE, confidence=min(result.confidence, 0.4),
            summary=f"OBSERVATION (not confirmed): the server fetched an address named in a token's {named} header "
                    f"and then refused the token. It calls addresses a caller chooses. {result.summary}",
            manual_verification=f"Check which addresses the server may fetch for {named}: a caller without a valid "
                                f"token chose this one. {_token_note(stage.case)}.")
    if stage.untested:
        result = _noted(result, untested=stage.untested)
    return replace(result, evidence=f"{result.evidence} [key sources: {MAX_SENDS - stage.left} requests]")


__all__ = ["ADDRESSES", "MAX_SENDS", "MAX_TOKENS", "Forgery", "KeySources", "address_forgery", "certificate",
           "key_set", "name_forgeries"]
