"""Does the server build objects from a serialized Java value of the user's? (validators.deserialization.
execution_proof, off by default)

Run by deserialization_oob. The value is one the passive check recognises by its bytes, in a cookie, a
query or body input, or the whole body, as base64. It is replaced by the one object of
execution_proof_table.py that only looks a name up when it is read; the inert twin differs from it in
the four bytes that say whether there is anything to look up. A call shows that the language's own
reader read the bytes and built the object. It does not show that a command can run.

Not covered: raw bytes in a body (the transport carries text), a value inside another encoding, PHP
and .NET (execution_proof_table.LEFT_OUT says why).
"""
from __future__ import annotations

import base64
import binascii
from typing import Any
from urllib.parse import quote, unquote

from harness.models import Finding, HttpExchange
from .base import ValidationResult
from .deserialization_validator import candidate_values, identify_format
from .execution_proof import NOT_SHOWN, PROVEN, UNTESTED, ExecutionProof, Shown
from .execution_proof_table import JAVA, for_format, left_out_for
from .injection_targets import current_value, mutate, param_targets, replay_headers

__all__ = ["examine", "java_places", "left_out_note"]

_STREAM_START = b"\xac\xed\x00\x05"         # STREAM_MAGIC, STREAM_VERSION
_COOKIE, _WHOLE_BODY = "cookie", "body as a whole"


def _object_text(value: str) -> str | None:
    """The base64 text of a serialized Java object, percent-decoding undone; None for anything else."""
    text = unquote(value.strip())
    if identify_format(text) != JAVA:
        return None
    try:
        raw = base64.b64decode(text.replace("-", "+").replace("_", "/").rstrip("=") + "=" * (-len(text.rstrip("=")) % 4),
                               validate=True)
    except (binascii.Error, ValueError):
        return None                 # something is attached to it, e.g. a signature
    return text if raw.startswith(_STREAM_START) else None


def _cookies(headers: dict[str, str]) -> list[tuple[str, str]]:
    line = next((v for k, v in headers.items() if k.lower() == "cookie"), "")
    return [(n.strip(), v.strip()) for n, sep, v in (p.partition("=") for p in line.split(";")) if sep]


def java_places(exchange: HttpExchange) -> list[tuple[str, str, str]]:
    """(location, name, value) of every value that is a serialized Java object, cookies first."""
    places = [(_COOKIE, n, v) for n, v in _cookies(exchange.request_headers or {})]
    places += [(loc, name, current_value(exchange, loc, name)) for loc, name in param_targets(exchange)]
    places.append((_WHOLE_BODY, "", exchange.request_body or ""))
    return [p for p in places if p[2] and _object_text(p[2]) is not None]


def _written_like(original: str, text: str) -> str:
    """The base64 `text` in the alphabet, padding and percent-encoding of the captured value."""
    plain = unquote(original.strip())
    if "-" in plain or "_" in plain:
        text = text.replace("+", "-").replace("/", "_")
    if not plain.endswith("=") and len(plain) % 4:
        text = text.rstrip("=")
    return quote(text, safe="") if "%" in original else text


def _request(exchange: HttpExchange, loc: str, name: str, original: str, text: str):
    headers, url, body = replay_headers(exchange), exchange.url, exchange.request_body or ""
    value = _written_like(original, text)
    if loc == _COOKIE:
        key = next(k for k in headers if k.lower() == "cookie")
        headers[key] = "; ".join(f"{n}={value if n == name else v}" for n, v in _cookies(headers))
    elif loc == _WHOLE_BODY:
        body = value
    else:
        url, body = mutate(exchange, loc, name, value)
    return (exchange.method or "GET").upper(), url, headers, body


def left_out_note(formats) -> str:
    """One sentence for the formats that have no payload, "" when there is none among them."""
    notes = [f"{name}: {why}" for name in dict.fromkeys(formats) if (why := left_out_for(name))]
    return f"No execution proof exists for {'; '.join(notes)}." if notes else ""


async def examine(leg: Any, proof: ExecutionProof, finding: Finding, exchange: HttpExchange) -> ValidationResult:
    """deserialization_oob's result for the Java objects of one captured request."""
    shown: list[tuple[str, Shown]] = []
    for loc, name, original in java_places(exchange):
        where = f"the {loc} {name!r}" if name else f"the {loc}"

        def build(text: str, loc=loc, name=name, original=original):
            return _request(exchange, loc, name, original, text)
        got = await proof.examine(leg.run_context, exchange, where, for_format(JAVA), build,
                                  case_ref=finding.finding_id or "")
        if got.verdict == PROVEN:
            return _confirmed(leg, where, got)
        shown.append((where, got))
        if got.guardrail:
            break
    if not shown:
        formats = [f for _, v in candidate_values(None, exchange.request_body, None) if (f := identify_format(v))]
        return leg._skip(left_out_note(formats) or "no serialized Java object to replace")
    text = "; ".join(f"{where}: {got.verdict} ({got.reason})" for where, got in shown)
    kept = "; ".join(f"{where}: {got.unrestored}" for where, got in shown if got.unrestored)
    if kept:
        text += f". RESIDUAL STATE: the captured request could not be sent again ({kept})"
    guardrail = next((g.guardrail for _, g in shown if g.guardrail), None)
    if all(got.verdict == UNTESTED for _, got in shown):
        status = "skipped" if guardrail else "inconclusive"
    else:
        status = "not_confirmed" if all(got.verdict == NOT_SHOWN for _, got in shown) else "inconclusive"
    return ValidationResult(
        leg.name, status, "deserialization", confidence=0.0,
        summary=f"Whether the server builds objects from the serialized Java value was not shown. {text}. "
                f"This is not a negative result.",
        evidence=f"{sum(got.requests for _, got in shown)} request(s) with an object that only looks a name up.",
        limitation=text, guardrail=guardrail)


def _confirmed(leg: Any, where: str, got: Shown) -> ValidationResult:
    left = (f" RESIDUAL STATE: the captured request could not be sent again afterwards ({got.unrestored})."
            if got.unrestored else "")
    return ValidationResult(
        leg.name, "confirmed", "deserialization", confidence=0.95, severity="high", severity_cap="high",
        summary=f"Unsafe deserialization confirmed: the server builds objects from the user's bytes (a serialized Java "
                f"object in {where} was read, and looked our name up).",
        evidence=f"{got.sentence} The object is a java.util.HashMap with one java.net.URL key; reading it looks "
                 f"the URL's host up once and does nothing else. This shows that the language's own reader builds "
                 f"what the user sends, not that a command ran: that depends on the classes the application "
                 f"has. {got.requests} requests.{left}",
        raw_output=f"payload: {got.payload}",
        impact_facts={},
    ).with_artifacts(baseline=got.baseline, attack=got.attack, controls=got.controls)
