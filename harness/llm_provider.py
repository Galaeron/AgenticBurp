"""Multi-provider / BYO-LLM abstraction (P1.1).

Ollama stays the default for everything. This lets the COORDINATOR role
optionally point at a stronger remote model per config, while the
specialist agents always stay on local Ollama (unchanged --
nothing here touches `agent_manager`/`base_agent`). There is no silent
provider switch: a remote provider is only ever constructed when the
config explicitly names it AND the matching API-key environment variable
is set. Missing either raises immediately -- it never falls back to
Ollama quietly, which would be worse than erroring (a caller who asked for
a specific remote model and got local qwen3:8b without being told).

`Provider.chat_json` is the one abstraction method, matching
`OllamaClient.chat_json_metered`'s real signature and return type
(`OllamaResult`) since that is what every existing caller (coordinator.py)
actually calls. `OllamaProvider` also answers to
`.chat_json_metered(...)` (an alias), so it is a drop-in replacement for
`self.ollama` at every existing call site with ZERO call-site edits.
"""
from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING, Any, Protocol

from harness.ollama_client import OllamaClient, OllamaError, OllamaResult, model_endpoint_refusal
from harness import security
from harness.model_key_env import PROVIDER_KEY_VARIABLES

if TYPE_CHECKING:
    from harness.config_settings import CoordinatorSettings

log = logging.getLogger("harness.llm_provider")


class Provider(Protocol):
    """One method: send a system/user prompt pair to a model, get JSON back
    plus real token usage. Every provider (local or remote) implements
    exactly this, so a caller (coordinator.py) never branches on
    which provider it holds."""

    async def chat_json(
        self, model: str, system_prompt: str, user_prompt: str,
        temperature: float = 0.1, **kw,
    ) -> OllamaResult:
        ...


class ProviderConfigError(ValueError):
    """A remote provider was requested but cannot be constructed (missing
    API key, unknown provider name). Never caught to silently fall back to
    Ollama -- the caller must see this."""


class OllamaProvider:
    """Wraps an existing OllamaClient (or any object exposing
    chat_json_metered) -- the default, local, no-opt-in-required provider."""

    name = "ollama"

    def __init__(self, client: OllamaClient):
        self._client = client

    def with_stage(self, label: str) -> "OllamaProvider":
        """This provider with its calls attributed to the E9 stage `label`."""
        from harness.ollama_client import staged
        return OllamaProvider(staged(self._client, label))

    @property
    def cost(self):
        """The client's cost policy (model_cost.with_run reads it)."""
        return getattr(self._client, "cost", None)

    def with_spend(self, spend) -> "OllamaProvider":
        """This provider with its calls charged to a run's ledger (model_cost.with_run)."""
        return OllamaProvider(getattr(self._client, "with_spend")(spend))

    async def chat_json(
        self, model: str, system_prompt: str, user_prompt: str,
        temperature: float = 0.1, **kw,
    ) -> OllamaResult:
        system_prompt, user_prompt = security.sanitize_for_inference(system_prompt, user_prompt)
        options = {}
        if kw.get("seed") is not None:
            options["seed"] = kw["seed"]
        return await self._client.chat_json_metered(
            model, system_prompt, user_prompt, temperature=temperature, **options)

    # Back-compat alias: every existing caller (coordinator.py's three call
    # sites) calls `.chat_json_metered(...)` on what used to be a
    # bare OllamaClient. Aliasing means this class is a drop-in replacement
    # with no call-site edits required.
    chat_json_metered = chat_json


def _require_env(var_name: str, provider_name: str) -> str:
    key = os.environ.get(var_name, "")
    if not key:
        raise ProviderConfigError(
            f"provider={provider_name!r} was requested but ${var_name} is not set -- "
            f"refusing to silently fall back to Ollama. Set ${var_name} or remove "
            f"'provider: {provider_name}' from config to use the local default.")
    return key


_API_KEY_ENV_VAR = PROVIDER_KEY_VARIABLES


def _role(role_config: Any) -> "CoordinatorSettings":
    """The typed coordinator section: a dict is merged over config.yaml's values
    and parsed strictly (a misspelt or wrong-typed key raises ConfigError)."""
    from harness import config_model
    return config_model.section_from("coordinator", role_config)


def provider_diagnostics(role_config) -> dict:
    """Redacted, safe-to-expose diagnostics for one role's provider config
    (P2.2) -- for a `/settings`-style operator surface. NEVER includes an
    API key value, only whether the env var it would read is present. Pure:
    reads `role_config` and `os.environ` presence only, makes no network call,
    and, given typed settings, never raises (unlike build_provider, this must be
    safe to call just to render a status panel even when a key is missing). A
    dict is parsed strictly, so a misspelt key raises ConfigError."""
    role = _role(role_config)
    provider_name = str(role.provider or "ollama").lower()
    env_var = _API_KEY_ENV_VAR.get(provider_name, "")
    return security.sanitize_data({
        "provider": provider_name,
        "model": role.model,
        "remote": provider_name != "ollama",
        "api_key_env_var": env_var,
        "api_key_present": bool(env_var and os.environ.get(env_var)),
    })


def build_provider(role_config, *, ollama_client: OllamaClient) -> Provider:
    """Build the Provider for one role (the coordinator) from its typed config
    section (`settings.coordinator`; a dict is parsed strictly).

    - No `provider` key, or `provider: ollama` (the default): OllamaProvider
      wrapping `ollama_client` -- exactly today's behavior, zero config
      required.
    - `provider: openai`: requires $OPENAI_API_KEY. Missing -> ProviderConfigError,
      raised immediately, never swallowed into a silent Ollama fallback.
    - `provider: anthropic`: requires $ANTHROPIC_API_KEY, same contract.
    - Anything else: ProviderConfigError (unknown provider name).
    """
    role = _role(role_config)
    provider_name = str(role.provider or "ollama").lower()

    if provider_name == "ollama":
        # The client records its own calls (ollama.record), so no wrapper here.
        return OllamaProvider(ollama_client)
    provider = _build_remote(provider_name, role_config, ollama_client)
    # ollama.record covers a remote role too: its calls never pass OllamaClient,
    # so the client's recorder (None when recording is off) wraps the provider.
    from harness.llm_recorder import Recorder, RecordingProvider
    recorder = getattr(ollama_client, "recorder", None)
    if isinstance(recorder, Recorder):
        return RecordingProvider(provider, recorder)
    return provider


def _shared_rules(provider_name: str, base_url: str, ollama_client) -> tuple[Any, bool, bool]:
    """(cost policy, private routing, unlabelled secrets masked) a remote role shares with the model client: the run's
    money limit covers both. A key goes over https, or plain http to this machine."""
    from harness import model_access, model_cost
    refused = model_access.key_transport_refusal(base_url)
    if refused:
        raise ProviderConfigError(f"provider={provider_name!r}: {refused}")
    access, policy = (getattr(ollama_client, name, None) for name in ("access", "cost"))
    private = access.private_routing if isinstance(access, model_access.ModelAccess) else True
    masked = access.mask_unlabelled if isinstance(access, model_access.ModelAccess) else True
    if not isinstance(policy, model_cost.CostPolicy):
        policy = model_cost.CostPolicy()
    try:
        return policy.for_service(base_url, _API_KEY_ENV_VAR[provider_name]), private, masked
    except ValueError as e:
        raise ProviderConfigError(str(e)) from None


def _build_remote(provider_name: str, role_config, ollama_client=None) -> Provider:
    role = _role(role_config)
    # A remote base_url that IS a link-local or metadata address is refused here;
    # a name resolving there is refused at run start (model_egress).
    refusal = model_endpoint_refusal(role.base_url) if provider_name != "ollama" else ""

    if provider_name in ("openai", "anthropic") and refusal:
        raise ProviderConfigError(refusal)

    if provider_name == "openai":
        from harness.openai_provider import _DEFAULT_BASE_URL, OpenAiProvider
        api_key = _require_env("OPENAI_API_KEY", "openai")
        cost, private, masked = _shared_rules(provider_name, role.base_url or _DEFAULT_BASE_URL, ollama_client)
        return OpenAiProvider(api_key=api_key, base_url=role.base_url, cost=cost,
                              private_routing=private, mask_unlabelled=masked)

    if provider_name == "anthropic":
        from harness.anthropic_provider import _DEFAULT_BASE_URL as ANTHROPIC_URL, AnthropicProvider
        api_key = _require_env("ANTHROPIC_API_KEY", "anthropic")
        cost, _, masked = _shared_rules(provider_name, role.base_url or ANTHROPIC_URL, ollama_client)
        return AnthropicProvider(api_key=api_key, base_url=role.base_url, cost=cost,
                                 mask_unlabelled=masked)

    raise ProviderConfigError(
        f"unknown provider {provider_name!r} -- expected 'ollama', 'openai', or 'anthropic'")
