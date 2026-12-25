"""OpenAI-compatible remote Provider (P1.1). Never constructed unless
llm_provider.build_provider was explicitly given `provider: openai` in
config AND $OPENAI_API_KEY is set -- see that module for the opt-in
contract. This module never reads the API key itself; the key is passed in
by the caller (already validated), so nothing here can silently pick up an
ambient key and switch providers on its own.
"""
from __future__ import annotations

import copy
import json
import logging
import time

import httpx

from harness.ollama_client import OllamaResult, model_client_options
from harness import cancel_guard
from harness import ollama_client_service as service
from harness import cloud_redaction, llm_recorder, model_access, model_cost, security

log = logging.getLogger("harness.openai_provider")

_DEFAULT_BASE_URL = "https://api.openai.com/v1"
_DEFAULT_TIMEOUT = 60.0


class ProviderCallError(RuntimeError):
    """A remote provider call failed (timeout, HTTP error, bad JSON) -- a
    bounded, honest error, never a hang and never a silent empty result."""


def refuse_status(status: int, ticket: model_cost.Ticket, base_url: str, key_variable: str) -> None:
    """An error reply is not billed; HTTP 401 and 402 are raised as "key refused" and "out
    of credit", and end the run's calls to the service."""
    if status == 200:
        return
    ticket.free()
    refused = service.refusal(status, model_access.host_of(base_url), key_variable)
    if refused is not None:
        ticket.refuse_service(str(refused))
        raise ProviderCallError(str(refused))


class OpenAiProvider:
    name = "openai"

    def __init__(self, *, api_key: str, base_url: str = "", timeout: float = _DEFAULT_TIMEOUT,
                 cost: model_cost.CostPolicy | None = None, private_routing: bool = True,
                 mask_unlabelled: bool = True):
        if not api_key:
            raise ValueError("OpenAiProvider requires a non-empty api_key")
        self._api_key = api_key
        address = (base_url or _DEFAULT_BASE_URL).rstrip("/")
        # Requested and shown without a `user:password@`, which goes as the login instead.
        self._base_url, self._basic = model_access.shown_url(address), model_access.basic_login(address)
        self._timeout = timeout
        self._mask_unlabelled = mask_unlabelled     # ollama.mask_unlabelled_secrets
        # The run's money limit and private routing, as for the model client.
        self.cost = cost or model_cost.CostPolicy()
        self._spend: model_cost.RunSpend | None = None
        self._routing = model_access.ModelAccess(
            self._base_url, private_routing=private_routing).routing_fields()

    def with_spend(self, spend: model_cost.RunSpend) -> "OpenAiProvider":
        """This provider with its calls charged to a run's ledger (model_cost.with_run)."""
        bound = copy.copy(self)
        bound._spend = spend
        return bound

    async def chat_json(
        self, model: str, system_prompt: str, user_prompt: str,
        temperature: float = 0.1, **kw,
    ) -> OllamaResult:
        system_prompt, user_prompt = security.sanitize_for_inference(system_prompt, user_prompt)
        # A remote provider is a cloud model: cookies and tokens never leave the host.
        system_prompt, user_prompt, _counts = cloud_redaction.redact_pair(
            system_prompt, user_prompt, unlabelled=self._mask_unlabelled)
        started = time.monotonic()
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "response_format": {"type": "json_object"},
            **self._routing,
        }
        llm_recorder.note(messages=payload["messages"])   # no-op unless recorded
        headers = {"Authorization": self._basic or f"Bearer {self._api_key}", "Content-Type": "application/json"}
        ticket = await model_cost.admit(self.cost, self._spend, payload)
        try:
            # A cancel anyio swallowed during the call is raised (harness/cancel_guard.py).
            with ticket, cancel_guard.keep_cancel():
                async with httpx.AsyncClient(timeout=self._timeout, **model_client_options(self._base_url)) as client:
                    resp = await client.post(
                        f"{self._base_url}/chat/completions", headers=headers, json=payload)
                    refuse_status(resp.status_code, ticket, self._base_url, "OPENAI_API_KEY")
                    resp.raise_for_status()
                    body = resp.json()
                    failed = service.embedded_error(body)
                    if failed is not None:      # an error inside an HTTP 200
                        refuse_status(failed.status_code, ticket, self._base_url, "OPENAI_API_KEY")
                        raise ProviderCallError(f"openai returned HTTP {failed.status_code}")
                    usage = body.get("usage") or {}
                    charged = ticket.settle(self.cost.cost(
                        model_cost.stated_cost(usage), usage.get("prompt_tokens"),
                        usage.get("completion_tokens")))
        except httpx.TimeoutException as e:
            raise ProviderCallError(f"openai call timed out after {self._timeout}s") from None
        except httpx.HTTPError as e:
            raise ProviderCallError(f"openai call failed: {security.safe_error_summary(e)}") from None

        def count(key):
            value = usage.get(key)
            return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None
        receipt = {"attempted": True, "completed": True, "usable": False,
                   "prompt_tokens": count("prompt_tokens"), "completion_tokens": count("completion_tokens"),
                   "outcome": "error", "wall_ms": (time.monotonic() - started) * 1000.0,
                   **({"cost_usd": charged} if self.cost.tracked else {})}
        try:
            content = body["choices"][0]["message"]["content"]
            llm_recorder.note(reply=content)
            data = json.loads(content)
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as e:
            error = ProviderCallError("openai returned an unparseable response")
            error.inference_usage = receipt
            raise error from None

        receipt.update(usable=True, outcome="ok")
        return OllamaResult(
            data=data,
            prompt_tokens=receipt["prompt_tokens"],
            completion_tokens=receipt["completion_tokens"], measurement=receipt,
        )

    chat_json_metered = chat_json
