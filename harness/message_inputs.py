"""What a whole run has to know of SOAP and gRPC-web messages: the names of their fields, for the coverage cases, and the headers
of the protocol, which name no caller and which a capture is not the same request without. Nothing of either while
validators.messages.soap and grpc_web are off."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from harness import grpc_web_body, message_settings, soap_body

_SOAP = frozenset({"soapaction"})
_GRPC = frozenset({"x-grpc-web", "x-user-agent", "grpc-timeout"})
_KEPT = 1000        # characters of one header


def is_protocol_header(name: str) -> bool:
    on = message_settings.current()
    lowered = (name or "").lower()
    return (on.soap and lowered in _SOAP) or (on.grpc_web and lowered in _GRPC)


def protocol_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    """The headers of a message that its request template keeps; an answer in the text form has to be asked for (Accept)."""
    given = {str(k): str(v)[:_KEPT] for k, v in (headers or {}).items()}
    kept = {k: v for k, v in given.items() if is_protocol_header(k)}
    if any(k.lower() in _GRPC for k in kept):
        kept |= {k: v for k, v in given.items() if k.lower() == "accept"}
    return kept


def field_names(body: str, content_type: str) -> list[str] | None:
    """The inputs of a message, or None when `body` is none that is read."""
    on = message_settings.current()
    if on.soap and soap_body.is_soap(body):
        return soap_body.inputs(body)[0]
    if on.grpc_web and grpc_web_body.is_message(body, content_type):
        return grpc_web_body.inputs(body)[0]
    return None


__all__ = ["field_names", "is_protocol_header", "protocol_headers"]
