"""Anthropic remote Provider (P1.1). Never constructed unless
llm_provider.build_provider was explicitly given `provider: anthropic` in
config AND $ANTHROPIC_API_KEY is set -- see that module for the opt-in
contract. This module never reads the API key itself; the key is passed in
by the caller (already validated).
"""
from __future__ import annotations

import copy
import json
import logging
import re
import time

import httpx

from harness.ollama_client import OllamaResult, model_client_options
from harness.openai_provider import ProviderCallError, refuse_status
from harness import cancel_guard
from harness import cloud_redaction, llm_recorder, model_access, model_cost, security

log = logging.getLogger("harness.anthropic_provider")

_DEFAULT_BASE_URL = "https://api.anthropic.com/v1"
_DEFAULT_TIMEOUT = 60.0
_ANTHROPIC_VERSION = "2023-06-01"


def _extract_json(text: str) -> dict:
    """Anthropic has no `response_format: json_object` mode -- the prompt asks
    for JSON and this extracts the first {...} block, matching
    ollama_client._strip_json_fence's tolerance for incidental prose/fencing."""
    m = re.search(r"\{.*\}", text, re.DOTALL)
    return json.loads(m.group(0) if m else text)


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, *, api_key: str, base_url: str = "", timeout: float = _DEFAULT_TIMEOUT,
                 cost: model_cost.CostPolicy | None = None, mask_unlabelled: bool = True):
        if not api_key:
            raise ValueError("AnthropicProvider requires a non-empty api_key")
        self._api_key = api_key
        address = (base_url or _DEFAULT_BASE_URL).rstrip("/")
        # Requested and shown without a `user:password@`, which goes as a header.
        self._base_url, self._basic = model_access.shown_url(address), model_access.basic_login(address)
        self._timeout = timeout
        self._mask_unlabelled = mask_unlabelled     # ollama.mask_unlabelled_secrets
        self.cost = cost or model_cost.CostPolicy()     # the run's money limit
        self._spend: model_cost.RunSpend | None = None

    def with_spend(self, spend: model_cost.RunSpend) -> "AnthropicProvider":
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
        messages = [{"role": "user", "content": user_prompt}]
        payload = {
            "model": model,
            "system": system_prompt,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": int(kw.get("max_tokens", 4096)),
        }
        llm_recorder.note(messages=[{"role": "system", "content": system_prompt},
                                    *messages])   # no-op unless recorded
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": _ANTHROPIC_VERSION,
            "Content-Type": "application/json",
            **({"Authorization": self._basic} if self._basic else {}),
        }
        ticket = await model_cost.admit(self.cost, self._spend, payload)
        try:
            # A cancel anyio swallowed during the call is raised (harness/cancel_guard.py).
            with ticket, cancel_guard.keep_cancel():
                async with httpx.AsyncClient(timeout=self._timeout, **model_client_options(self._base_url)) as client:
                    resp = await client.post(f"{self._base_url}/messages", headers=headers, json=payload)
                    refuse_status(resp.status_code, ticket, self._base_url, "ANTHROPIC_API_KEY")
                    resp.raise_for_status()
                    body = resp.json()
                    usage = body.get("usage") or {}
                    charged = ticket.settle(self.cost.cost(
                        None, usage.get("input_tokens"), usage.get("output_tokens")))
        except httpx.TimeoutException as e:
            raise ProviderCallError(f"anthropic call timed out after {self._timeout}s") from None
        except httpx.HTTPError as e:
            raise ProviderCallError(f"anthropic call failed: {security.safe_error_summary(e)}") from None

        def count(key):
            value = usage.get(key)
            return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None
        receipt = {"attempted": True, "completed": True, "usable": False,
                   "prompt_tokens": count("input_tokens"), "completion_tokens": count("output_tokens"),
                   "outcome": "error", "wall_ms": (time.monotonic() - started) * 1000.0,
                   **({"cost_usd": charged} if self.cost.tracked else {})}
        try:
            text = "".join(
                block.get("text", "") for block in body.get("content", [])
                if block.get("type") == "text")
            llm_recorder.note(reply=text)
            data = _extract_json(text)
        except (json.JSONDecodeError, TypeError, AttributeError) as e:
            error = ProviderCallError("anthropic returned an unparseable response")
            error.inference_usage = receipt
            raise error from None

        receipt.update(usable=True, outcome="ok")
        return OllamaResult(
            data=data,
            prompt_tokens=receipt["prompt_tokens"],
            completion_tokens=receipt["completion_tokens"], measurement=receipt,
        )

    chat_json_metered = chat_json
