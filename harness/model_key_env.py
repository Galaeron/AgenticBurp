"""The environment variables that hold model provider keys, and an environment without them.

Only the harness's own model clients read these keys. No process the harness starts (Docker,
the tool containers' command lines, the browser, git, the Windows permission tools) needs one,
so each is started with `without_model_keys()` as its environment.
"""
from __future__ import annotations

import os
from collections.abc import Mapping

# The coordinator's own provider -> the variable its key is read from (llm_provider).
PROVIDER_KEY_VARIABLES = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}

# The variables `ollama.api_key_env` named (model_access.read_key).
_CONFIGURED: set[str] = set()


def add_key_variable(name: str) -> None:
    _CONFIGURED.add(name)


def key_variables() -> frozenset[str]:
    return frozenset(_CONFIGURED) | frozenset(PROVIDER_KEY_VARIABLES.values())


def without_model_keys(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """A copy of `env` (default: this process's environment) without any model key variable.
    Names are compared without case, as Windows does."""
    withheld = {name.upper() for name in key_variables()}
    return {k: v for k, v in (os.environ if env is None else env).items()
            if k.upper() not in withheld}
