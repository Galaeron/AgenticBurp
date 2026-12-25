"""What a hosted model service answers besides a reply: a refused key, no credit left, no
provider that keeps nothing, an unsupported response_format, or an error inside an HTTP 200.
Split from ollama_client.py; pure functions over the answer. The service's own words are
matched here and never passed on: an error names the cause and what to change.
"""
from __future__ import annotations

import httpx

from harness import model_access
from harness.ollama_client_errors import (ModelServiceRefusedError, OllamaError,
                                          ResponseFormatRejectedError)

KEY_REFUSED = "key_refused"
OUT_OF_CREDIT = "out_of_credit"
NO_PRIVATE_PROVIDER = "no_private_provider"

_FORMAT_WORDS = ("response_format", "json_object", "json mode", "json_mode", "structured output")
_PRIVACY_WORDS = ("data policy", "data retention", "zdr", "privacy", "data_collection")
_MAX_TEXT = 8000


def embedded_error(data) -> httpx.Response | None:
    """The error a 200 reply carries instead of an answer ({"error": {"code": 402, ...}},
    at the top or in the first choice), as the HTTP response it stands for; else None."""
    if not isinstance(data, dict):
        return None
    choices = data.get("choices")
    choice = choices[0] if isinstance(choices, list) and choices else None
    for holder in (data, choice):
        error = holder.get("error") if isinstance(holder, dict) else None
        code = error.get("code") if isinstance(error, dict) else None
        if type(code) is int and 400 <= code <= 599:
            return httpx.Response(code, json={"error": error})
    return None


def refusal(status: int, host: str, key_variable: str = "") -> ModelServiceRefusedError | None:
    """The error for HTTP 401 (the key, from $`key_variable`, is refused) or 402 (no credit
    is left)."""
    if status == 401:
        key = (f"check the key in ${key_variable}" if key_variable else
               "it wants a key: name the variable that holds it in ollama.api_key_env")
        return ModelServiceRefusedError(f"key refused by the model service {host} (HTTP 401): {key}",
                                        kind=KEY_REFUSED)
    if status == 402:
        return ModelServiceRefusedError(
            f"out of credit at the model service {host} (HTTP 402): add credit to the account or "
            "raise the key's limit", kind=OUT_OF_CREDIT)
    return None


def request_refusal(resp, access: model_access.ModelAccess, model: str, *,
                    sent_format: bool) -> OllamaError | None:
    """The error for a request the service will not serve as it was sent, or None."""
    if resp.status_code not in (400, 403, 404, 422):
        return None
    text = resp.text[:_MAX_TEXT].lower()
    if sent_format and resp.status_code != 403 and any(word in text for word in _FORMAT_WORDS):
        return ResponseFormatRejectedError(
            f"Model '{model}': the service rejected response_format (HTTP {resp.status_code})")
    if access.routing_fields() and any(word in text for word in _PRIVACY_WORDS):
        return ModelServiceRefusedError(
            f"no private provider for model '{model}' at {model_access.host_of(access.base_url)}: "
            "none that neither trains on nor keeps prompts serves it. Choose another model, or "
            "accept such providers with ollama.private_routing: false", kind=NO_PRIVATE_PROVIDER)
    return None


def not_found_message(model: str, access: model_access.ModelAccess) -> str:
    """The text for HTTP 404 on a chat call."""
    if not access.off_machine:
        return f"Model '{model}' not found on this Ollama instance"
    hint = (" (or no provider that neither trains on nor keeps prompts serves it: "
            "ollama.private_routing)" if access.routing_fields() else "")
    return f"Model '{model}' not found at {model_access.host_of(access.base_url)}{hint}"
