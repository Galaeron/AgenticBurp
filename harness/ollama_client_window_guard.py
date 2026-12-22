"""The model-server context-window guard of OllamaClient: the discovered window a call
runs in, the per-call truncation check and the engagement preflight. Split from
ollama_client.py; OllamaClient inherits it, so import nothing from here. It reads its
constants and helpers on their owner modules at call time (a patch goes there).
The probes that ask the server (GET /api/ps, /props, POST /api/show) stay on the
client (transport_inventory lists them there).
"""
from __future__ import annotations

import logging
import time
from typing import Any, Awaitable, Callable

from harness import ollama_client_context, ollama_client_errors, ollama_client_wire

log = logging.getLogger("harness.ollama_client")


class _ContextWindowGuard:
    """Mixin: methods of OllamaClient over its context-window caches and counters.
    The annotations name what OllamaClient.__init__ (or its own methods) provide."""

    api: str
    num_ctx: int | None
    max_output_tokens: int | None
    audit_logger: Any
    model_output_capped_count: int
    model_context_truncated_count: int
    model_context_truncated_by_kind: dict[str, int]
    _context_windows: dict[str, int]
    _context_probed_at: dict[str, float]
    _show_windows: dict[str, int]
    _max_prompt_tokens: dict[str, int]
    _context_warned: set[tuple[str, str]]
    _probe_context_windows: Callable[[], Awaitable[None]]
    _probe_openai_window: Callable[[], Awaitable[None]]
    _probe_show_window: Callable[[str], Awaitable[None]]
    _stage_row: Callable[[str], dict]

    def _context_window_rows(self) -> list[dict]:
        if self.num_ctx:
            return [{"model": "*", "context_length": self.num_ctx, "source": "num_ctx"}]
        return [{"model": key, "context_length": length, "source": self._window_source()}
                for key, length in sorted(self._context_windows.items()) if length]

    async def _cached_lookup(self, key: str, cache: dict, probe, probe_key: str | None = None
                             ) -> int | None:
        """cache[key], looked up when absent at most once per
        _CONTEXT_PROBE_RETRY_SECONDS (0 cached = the server reports none)."""
        if key not in cache:
            probe_key = probe_key or key
            probed_at = self._context_probed_at.get(probe_key)
            if probed_at is None or time.monotonic() - probed_at >= ollama_client_context._CONTEXT_PROBE_RETRY_SECONDS:
                self._context_probed_at[probe_key] = time.monotonic()
                await probe()
        return cache.get(key) or None

    async def discovered_context_window(self, model: str) -> dict:
        """The context window a prompt for `model` is budgeted against.

        {"window", "source", "model_max"}:
        - api "openai": llama-server's GET /props n_ctx, the per-slot window
          ("props"); with ollama.num_ctx also set, the smaller of the two;
        - else ollama.num_ctx when set ("num_ctx");
        - a local Ollama model: the window GET /api/ps reports it loaded with
          ("api_ps"). Not loaded, window is None: it loads at the server's
          default context, which no endpoint reports. model_max is then its
          trained maximum from POST /api/show, an upper bound;
        - a cloud model: POST /api/show's context_length ("api_show").

        Each lookup is cached per model on this client (one client, one
        endpoint); a failed one is retried at most once per
        _CONTEXT_PROBE_RETRY_SECONDS. Never raises."""
        try:
            if self.api == ollama_client_wire.API_OPENAI:
                props = await self._cached_lookup(ollama_client_context._OPENAI_SERVER_KEY, self._context_windows,
                                                  self._probe_openai_window)
                if self.num_ctx and (not props or self.num_ctx <= props):
                    return {"window": self.num_ctx, "source": "num_ctx", "model_max": None}
                return {"window": props, "source": "props" if props else None, "model_max": None}
            if self.num_ctx:
                return {"window": self.num_ctx, "source": "num_ctx", "model_max": None}
            key = ollama_client_context._model_key(model)

            async def show():
                return await self._cached_lookup(key, self._show_windows,
                                                 lambda: self._probe_show_window(model),
                                                 probe_key=f"show:{key}")
            if ollama_client_context.is_cloud_model(model):
                length = await show()
                return {"window": length, "source": "api_show" if length else None,
                        "model_max": length}
            window = await self._cached_lookup(key, self._context_windows,
                                               self._probe_context_windows)
            if window:
                return {"window": window, "source": "api_ps", "model_max": None}
            return {"window": None, "source": None, "model_max": await show()}
        except Exception as e:  # boundary: discovery is advisory: the budget falls back
            log.debug("context window discovery failed: %s", type(e).__name__)
            return {"window": None, "source": None, "model_max": None}

    def _window_key(self, model: str) -> str:
        return ollama_client_context._OPENAI_SERVER_KEY if self.api == ollama_client_wire.API_OPENAI else ollama_client_context._model_key(model)

    def _window_source(self) -> str:
        return "props" if self.api == ollama_client_wire.API_OPENAI else "api_ps"

    async def _context_window(self, model: str, prompt_tokens=None) -> tuple[int | None, str | None]:
        """(window, source) a call to `model` runs in: the configured num_ctx, else
        the window /api/ps reports the model loaded with ("api_ps"). (None, None)
        for a cloud model and when the window is not known. A cached window is
        looked up again when a prompt larger than it came back (the model was
        reloaded), at most once per _CONTEXT_PROBE_RETRY_SECONDS."""
        if ollama_client_context.is_cloud_model(model):
            return None, None
        if self.num_ctx:
            return self.num_ctx, "num_ctx"
        key = self._window_key(model)
        source = self._window_source()
        cached = self._context_windows.get(key)
        if cached == 0:
            return None, None
        if cached and not (isinstance(prompt_tokens, int) and prompt_tokens > cached):
            return cached, source
        probed_at = self._context_probed_at.get(key)
        if probed_at is None or time.monotonic() - probed_at >= ollama_client_context._CONTEXT_PROBE_RETRY_SECONDS:
            self._context_probed_at[key] = time.monotonic()
            await self._probe_context_windows()
            cached = self._context_windows.get(key)
        return (cached, source) if cached else (None, None)

    async def _check_context(self, model, payload, prompt_tokens, completion_tokens,
                             done_reason, measurement, stage: str = "unlabelled", run_id: str = "") -> None:
        """Raise OllamaContextTruncatedError when this call did not fit the model's
        context window (see context_overflow), or a local model's reply stopped
        for length while under ollama.max_output_tokens (so only the window can
        have stopped it); count and report it first. A reply that reached the
        configured output cap raises OllamaOutputCappedError instead. A call too small to fill any
        plausible window, and any cloud-model call, costs no lookup."""
        if ollama_client_context.is_cloud_model(model):
            return
        # The call's own cap: a capped reply's retry asks for more than the setting.
        cap = ollama_client_wire._payload_cap(payload) or self.max_output_tokens
        if (done_reason == "length" and cap
                and isinstance(completion_tokens, int)
                and completion_tokens >= cap):
            self.model_output_capped_count += 1
            measurement["outcome"] = "output_capped"
            err = ollama_client_errors.OllamaOutputCappedError(
                f"Model '{model}': the reply reached its output cap "
                f"({cap} tokens) before it finished; reply discarded")
            self.audit_logger.log_llm_error(model=model, error=err, run_id=run_id)
            log.warning("%s", err)
            raise err
        window = source = kind = None
        prompt_chars = sum(len(m.get("content") or "") for m in payload.get("messages") or []
                           if isinstance(m, dict))
        if isinstance(prompt_tokens, int) and (
                self.num_ctx or prompt_tokens + (completion_tokens or 0)
                >= ollama_client_context._MIN_PLAUSIBLE_WINDOW // 2 - ollama_client_context._WINDOW_SLACK_TOKENS):
            window, source = await self._context_window(model, prompt_tokens)
            # An OpenAI-compatible server refuses an oversized prompt (HTTP 400,
            # see _send_once) instead of cutting it, so the characters-per-token
            # test for a silent cut does not apply: 0 characters disables it.
            kind = ollama_client_context.context_overflow(prompt_tokens, completion_tokens,
                                    0 if self.api == ollama_client_wire.API_OPENAI else prompt_chars, window)
        stopped_for_length = kind is None and done_reason == "length"
        if stopped_for_length:
            kind = "reply"
        if kind is None:
            return
        self.model_context_truncated_count += 1
        self.model_context_truncated_by_kind[kind] += 1
        self._stage_row(stage)["context_truncated"] += 1
        measurement["outcome"] = "context_truncated"
        measurement["context_truncated"] = kind
        larger = ollama_client_context.recommended_num_ctx(max(window or 0, ollama_client_context.ESTIMATED_LARGEST_PROMPT_TOKENS))
        advice = (f"start the server with -c {larger} (per slot) and set ollama.num_ctx: {larger}"
                  if self.api == ollama_client_wire.API_OPENAI else
                  f"set ollama.num_ctx: {larger} in harness/config.local.yaml or use a cloud model")
        if kind == "prompt":
            what = (f"Ollama cut the {prompt_chars}-character prompt to {prompt_tokens} tokens "
                    f"to fit the {window}-token context window ({source})")
        elif not stopped_for_length:
            what = (f"prompt and reply filled the {window}-token context window ({source}): "
                    f"{prompt_tokens}+{completion_tokens} tokens")
        else:
            # Ollama reported the stop, but the counts do not show a full window
            # (unknown window, or one reported larger than the server used).
            what = (f"the reply stopped at the context limit (done_reason length, "
                    f"{prompt_tokens}+{completion_tokens} tokens"
                    + (f", {window}-token window per {source})" if window else ")"))
        truncated = ollama_client_errors.OllamaContextTruncatedError(
            f"Model '{model}': {what}; reply discarded. {advice}",
            kind=kind, window=window, window_source=source)
        self.audit_logger.log_llm_error(model=model, error=truncated, run_id=run_id)
        first = (model, kind) not in self._context_warned
        self._context_warned.add((model, kind))
        log.log(logging.WARNING if first else logging.INFO, "%s", truncated)
        if first:
            ollama_client_context._announce_warning(str(truncated), model=model, context_truncated=kind, window=window,
                                  run_id=run_id)
        raise truncated

    async def context_preflight(self, models) -> dict:
        """Engagement-start check that each local model's context window holds the
        harness's largest prompt: the largest this client has measured, or the
        r3 estimate when it has measured none larger. Logs a WARNING per model
        whose window is smaller. Reads only GET /api/ps; never loads a model or
        changes num_ctx. A model that is not loaded yet is "unknown": the
        per-call guard still checks every call it makes.

        Returns {num_ctx, largest_prompt: {tokens, source}, models: [{model,
        status (ok | too_small | unknown | cloud), context_length, source}],
        warnings: [str]}."""
        measured = max(self._max_prompt_tokens.values(), default=0)
        largest = max(measured, ollama_client_context.ESTIMATED_LARGEST_PROMPT_TOKENS)
        largest_source = "measured" if measured >= ollama_client_context.ESTIMATED_LARGEST_PROMPT_TOKENS else "estimated"
        names = sorted({str(m).strip() for m in models or () if m and str(m).strip()})
        if not self.num_ctx and any(not ollama_client_context.is_cloud_model(m) for m in names):
            await self._probe_context_windows()
        rows: list[dict[str, Any]] = []
        warnings: list[str] = []
        window: int | None
        source: str | None
        for name in names:
            if ollama_client_context.is_cloud_model(name):
                rows.append({"model": name, "status": "cloud", "context_length": None, "source": None})
                continue
            if self.num_ctx:
                window, source = self.num_ctx, "num_ctx"
            else:
                window = self._context_windows.get(self._window_key(name)) or None
                source = self._window_source() if window else None
            status = "unknown" if window is None else ("too_small" if window < largest else "ok")
            rows.append({"model": name, "status": status, "context_length": window, "source": source})
            if status == "unknown":
                rows[-1]["note"] = ("not loaded at run start and ollama.num_ctx is unset: it loads "
                                    "at the Ollama server's default context (4096 on 0.40.13 unless "
                                    f"OLLAMA_CONTEXT_LENGTH is set), smaller than the {largest}-token "
                                    "prompts this harness sends")
            if status != "too_small":
                continue
            basis = ("measured on this server" if largest_source == "measured"
                     else "estimated: the largest prompt of job 0574e29a0799")
            where = (f"ollama.num_ctx is {window}" if source == "num_ctx" else
                     f"model {name} is loaded with a {window}-token context window and "
                     "ollama.num_ctx is unset")
            warnings.append(
                f"Context window too small: {where}, but harness prompts reach {largest} tokens "
                f"({basis}). Ollama cuts a longer prompt to about half the window and still "
                "answers it; on job 0574e29a0799 that cut 88 prompts. The guard now discards "
                "those replies, so the calls fail instead. Set ollama.num_ctx: "
                f"{ollama_client_context.recommended_num_ctx(largest)} in harness/config.local.yaml, or use a cloud model.")
        for warning in warnings:  # announced by run_context_preflight, which knows the run
            log.warning("%s", warning)
        if not warnings and any(r["status"] == "unknown" for r in rows):
            log.info("context preflight: %s not loaded yet; each call is checked as it returns",
                         ", ".join(r["model"] for r in rows if r["status"] == "unknown"))
        return {"num_ctx": self.num_ctx,
                "largest_prompt": {"tokens": largest, "source": largest_source},
                "models": rows, "warnings": warnings}
