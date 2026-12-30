from __future__ import annotations
import json
import logging
import math
import re
import asyncio
import time
import httpx
import dataclasses
import functools
from dataclasses import dataclass
from typing import NoReturn

from harness import prompt_validator
from harness import circuit_breaker
from harness import rate_limiter
from harness import audit_logger
from harness import model_activity
from harness import cancel_guard
from harness import llm_recorder
from harness import model_cost
from harness import ollama_client_service as service

# Parts of this module live in sibling modules; every name stays importable
# from here. The siblings import their owner modules, never this one: a patch that
# must reach a sibling's own call goes on the owner (ollama_client_context, ...).
from harness.ollama_client_errors import (  # noqa: E402
    OllamaError, OllamaModelNotFoundError, OllamaInvalidJSONError, OllamaOutputCappedError,
    OllamaTransientError, OllamaRateLimitedError, OllamaEmptyResponseError,
    OllamaContextTruncatedError, OllamaCloudModelRefusedError, OllamaPacerTimeoutError,
    ModelEndpointRefusedError, ModelServiceRefusedError, ModelCostLimitError,
    ResponseFormatRejectedError,
    BREAKER_EXCLUDED_ERRORS, _TRANSIENT_HTTP_STATUSES, DEFAULT_TRANSIENT_RETRIES,
    MAX_TIMEOUT_RETRIES, _MAX_TRANSIENT_RETRIES, _BACKOFF_BASE_SECONDS, _BACKOFF_CAP_SECONDS,
    _MAX_RETRY_AFTER_SECONDS, _DROPPED_CONNECTION_ERRORS, _retry_after_seconds,
    _is_transient_status, _backoff_delay, _backoff_sleep, _cancellation_requested,
)
from harness.ollama_client_context import (  # noqa: E402
    _WINDOW_SLACK_TOKENS, _MAX_CHARS_PER_TOKEN, _MIN_PLAUSIBLE_WINDOW,
    _CONTEXT_PROBE_RETRY_SECONDS, _CONTEXT_PROBE_TIMEOUT, ESTIMATED_LARGEST_PROMPT_TOKENS,
    _OPENAI_SERVER_KEY, _model_key, context_overflow, recommended_num_ctx, _announce_warning,
    run_context_preflight, context_truncated_count, context_window_error, is_cloud_model,
)
from harness.ollama_client_wire import (  # noqa: E402
    OllamaResult, _strip_json_fence, _VALID_JSON_ESCAPE, _repair_json_escapes, _loads_lenient,
    _INLINE_THINK, _strip_inline_thinking, parse_think_setting, think_setting, API_OLLAMA,
    API_OPENAI, REASONING_EFFORTS, _MAX_OUTPUT_TOKENS_CEILING, _CAPPED_RETRY_FACTOR,
    _payload_cap, _with_cap, parse_backend_settings, backend_options, backend_setting, _number,
    parse_rate_limit, serves_locally, model_client_options, _openai_envelope, _openai_context_error,
    _chat_options,
)
from harness.ollama_client_metrics import (  # noqa: E402
    UNLABELLED, _ClientMetrics, _STAGE_COUNT_FIELDS, _STAGE_MAX_FIELDS, _STAGE_MS_FIELDS,
)
from harness.ollama_client_window_guard import _ContextWindowGuard  # noqa: E402
from harness.model_access import (  # noqa: E402
    access_for, cloud_refusal_reason, host_of, is_openrouter, model_endpoint_refusal, openai_root,
    parse_allow_cloud_models, _resolve_all,
)

log = logging.getLogger("harness.ollama_client")

# E9 profiling label of a model call, passed explicitly: `staged(client, label)`
# gives a view of `client` whose calls carry `label` down to the per-stage metrics
# and the think-mode choice; a call made any other way lands in "unlabelled". The
# label is bookkeeping only: it never reaches the prompt, the payload, or any verdict.


@dataclass(frozen=True)
class _Attempt:
    """One HTTP attempt's model, measurement row, stage label and run id (see _send_once)."""
    model: str
    measurement: dict
    stage: str
    run_id: str
    sent_format: bool = False   # the request carried response_format
    ticket: model_cost.Ticket = dataclasses.field(
        default_factory=lambda: model_cost.Ticket(None))


@dataclass
class _LogicalCall:
    """One logical model call's state across its attempts (see _send_with_retries)."""
    model: str
    measurement: dict
    validated_system: str
    validated_user: str
    stage: str
    run_id: str
    payload: dict
    spend: model_cost.RunSpend | None = None
    retries_done: int = 0
    timeout_retries_done: int = 0
    capped_retried: bool = False


def _add_queue_wait(measurement: dict, started: float) -> None:
    """Add the time since `started` to the call's queue_ms (None until the first wait)."""
    waited_ms = (time.monotonic() - started) * 1000.0
    measurement["queue_ms"] = (
        waited_ms if measurement["queue_ms"] is None
        else measurement["queue_ms"] + waited_ms)


def _raise_pacer_timeout(model, exc) -> NoReturn:
    """The model-call pacer did not admit the call within its bound: nothing was sent."""
    log.warning("Model %s: call not admitted by the model-call pacer within "
                "%gs (ollama.rate_limit); not sent", model, exc.max_wait_seconds)
    raise OllamaPacerTimeoutError(
        f"model call for {model} not admitted by the model-call pacer "
        f"(ollama.rate_limit) within {exc.max_wait_seconds:g}s; nothing was sent",
        max_wait_seconds=exc.max_wait_seconds) from exc


class _StagedClient:
    """`client` with its chat_json/chat_json_metered calls attributed to `label` and
    governed by `breaker` (a run's own, see on_run; None: the shared one) and charged
    to `spend` (a run's ledger, model_cost; None: the process's); every other
    attribute is the client's own (counters stay on the client)."""

    def __init__(self, client: "OllamaClient", label: str, breaker=None, spend=None):
        self._staged_client, self._staged_label = client, str(label or UNLABELLED)
        self._staged_breaker, self._staged_spend = breaker, spend

    def __getattr__(self, name):
        return getattr(self._staged_client, name)

    def with_stage(self, label: str, breaker=None) -> "_StagedClient":
        return _StagedClient(self._staged_client, label, breaker or self._staged_breaker,
                             self._staged_spend)

    def with_spend(self, spend) -> "_StagedClient":
        return _StagedClient(self._staged_client, self._staged_label, self._staged_breaker, spend)

    def _call_options(self) -> dict:
        charged = {} if self._staged_spend is None else {"spend": self._staged_spend}
        return {"stage": self._staged_label, "breaker": self._staged_breaker, **charged}

    async def chat_json(self, *args, **kwargs):
        return await self._staged_client.chat_json(*args, **{**self._call_options(), **kwargs})

    async def chat_json_metered(self, *args, **kwargs):
        return await self._staged_client.chat_json_metered(
            *args, **{**self._call_options(), **kwargs})


def staged(client, label: str, run=None):
    """`client` with its calls attributed to the E9 stage `label`, governed by `run`'s
    own breaker if it has one and charged to `run` (on_run). A client whose class has no
    `with_stage` (a test fake, a remote provider: no per-stage metrics) gets no label."""
    with_stage = getattr(type(client), "with_stage", None)
    return on_run(with_stage(client, label) if with_stage is not None else client, run)


def on_run(client, run):
    """`client` with its model calls governed by `run`'s own Ollama circuit breaker and
    charged to `run` (model_cost), each only when the run has one and the client can carry it."""
    client = model_cost.with_run(client, run)
    breaker = circuit_breaker.run_ollama_breaker(run)
    if breaker is None or not isinstance(
            client, (_StagedClient, OllamaClient, llm_recorder.RecordingProvider)):
        return client
    return client.with_stage(getattr(client, "_staged_label", UNLABELLED), breaker)


class OllamaClient(_ContextWindowGuard, _ClientMetrics):
    """
    Minimal wrapper around Ollama's /api/chat endpoint.
    Docs: https://github.com/ollama/ollama/blob/main/docs/api.md
    """
    # Calls sent to a cloud model, and the secrets redacted from their prompts
    # (class defaults; _redact_for_cloud counts per instance).
    model_cloud_call_count = 0
    backups = None      # backup_models.BackupModels, when the operator listed any
    model_cloud_redacted_count = 0

    def __init__(self, base_url: str, timeout_seconds: float = 120.0,
                 num_ctx: int | None = None, seed: int | None = None,
                 transient_retries: int | None = DEFAULT_TRANSIENT_RETRIES,
                 think: bool | list[str] | None = None, *, api: str | None = None,
                 max_output_tokens: int | None = None, reasoning_effort: str | None = None,
                 allow_cloud_models: bool | None = None, rate_limit: dict | None = None,
                 record: dict | None = None, access: dict | None = None,
                 cost: dict | None = None):
        address = base_url.rstrip("/")
        # Whether this server is off this machine (`ollama.forwards_remote`,
        # `ollama.own_hosts`), its login and private routing (harness/model_access.py).
        self.access = access_for(address, access)
        # Requested and shown without a `user:password@`, which goes as a header.
        self.base_url = self.access.base_url
        # `ollama.max_cost_usd` and `ollama.price_per_million` (harness/model_cost.py).
        self.cost = model_cost.policy_for(cost, self.access)
        # (run id, model) whose service rejected response_format: sent without it.
        self._no_response_format: set[tuple[str, str]] = set()
        # A base_url that IS a link-local or metadata address is refused on every
        # model call (_chat); a name resolving there is refused at run start
        # (model_egress.refuse_model_endpoints).
        self.endpoint_refusal = model_endpoint_refusal(address)
        self.serves_locally = serves_locally(address)
        # `ollama.record` (harness/llm_recorder.py): None (the default) records nothing.
        self.recorder = llm_recorder.from_config(record)
        # `ollama.rate_limit` (see parse_rate_limit), validated before anything else
        # so a bad value refuses the client; applied to the shared pacer below.
        pacer = parse_rate_limit(rate_limit)
        self._init_backend(api, max_output_tokens, reasoning_effort, think, allow_cloud_models)
        self._init_call_options(timeout_seconds, transient_retries, seed, num_ctx)
        self._init_usage_counters()
        self._init_context_guard_state()
        self._init_guards(pacer)

    def _init_backend(self, api, max_output_tokens, reasoning_effort, think,
                      allow_cloud_models) -> None:
        """The wire protocol, output cap, reasoning effort, cloud switch and think mode."""
        # `ollama.api` / `ollama.max_output_tokens` / `ollama.reasoning_effort`
        # (see parse_backend_settings). All unset => the Ollama payload is
        # byte-identical to the one sent before these keys existed.
        self.api, self.max_output_tokens, self.reasoning_effort = parse_backend_settings(
            api, max_output_tokens, reasoning_effort, think)
        # `ollama.allow_cloud_models` (default false). Every model call
        # goes through _chat, which refuses a cloud-suffixed model before any
        # request unless this is true, whichever slot (coordinator, routing,
        # agent override, writeups) or live /settings toggle chose it.
        self.allow_cloud_models = parse_allow_cloud_models(allow_cloud_models)
        self.model_cloud_refused_count = 0
        self._cloud_refusal_warned: set[str] = set()
        # Opt-in thinking mode (`ollama.think`, see
        # parse_think_setting). Default off, so every payload keeps
        # `"think": False` byte-identical unless a config sets it.
        self.think = parse_think_setting(think)

    def _init_call_options(self, timeout_seconds, transient_retries, seed, num_ctx) -> None:
        """The per-request timeout, transient retry bound, seed and context window."""
        self.timeout_seconds = timeout_seconds
        # Max retries (not attempts) after a transient failure; 0 disables.
        # Clamped to [0, _MAX_TRANSIENT_RETRIES] so the retry is always bounded.
        # None => the default, so an unset config value never means "unbounded".
        self.transient_retries = max(0, min(
            int(DEFAULT_TRANSIENT_RETRIES if transient_retries is None else transient_retries),
            _MAX_TRANSIENT_RETRIES))
        # Optional run-level Ollama seed (options.seed), a reproducibility control
        # for the decisive run -- NOT a guarantee of identical output across
        # hardware or Ollama/model versions. Because every model call in the
        # harness (agents, coordinator, allocation) goes through one
        # OllamaClient, setting it here is the single, un-forgettable choke point
        # that seeds EVERY call; a per-call `seed=` on chat_json/_metered still
        # overrides it when a specific call wants a different seed. Gated on
        # `is not None` (NOT truthiness) so a deliberate `seed: 0` is kept, and
        # omitted entirely (payload byte-identical) when no seed is configured.
        self.seed = int(seed) if seed is not None else None
        # Optional per-request Ollama context window (options.num_ctx). Default
        # None => the key is NOT sent, so Ollama keeps its own server/model
        # default and every existing call site is byte-for-byte unchanged. Set
        # it (config.local.yaml's `ollama.num_ctx`) when that default is too
        # small for the harness's prompts: on job 0574e29a0799 Ollama's 4096
        # default cut every prompt over 4,096 tokens (the largest was 8,118),
        # so 16384 is the value to pin for a local model. Too large has a cost
        # too: on a VRAM-limited box a model loaded at 32768 (qwen3:8b, ~10 GB)
        # spills onto CPU and each call runs several times slower. Cloud models
        # ignore it. Never sent unless set, so this cannot change behavior for a
        # caller that leaves it unset; the context guard (context_overflow)
        # reports a call that did not fit either way.
        self.num_ctx = int(num_ctx) if num_ctx else None

    def _init_usage_counters(self) -> None:
        """The client's lifetime call, token, retry and thinking counters."""
        # Pure instrumentation (the ablation cost axis): count
        # model calls and accumulate the real prompt/completion token usage this
        # client already reads off each response for logging. Every model call in
        # the harness (agents, coordinator) goes through one
        # OllamaClient, so these totals capture a whole run's model cost without
        # Run-owned accounting lives in the caller's EffortBudget. These client
        # lifetime counters are diagnostics; token sums are known lower bounds
        # when model_unknown_usage_count is nonzero. model_call_count counts
        # usable JSON responses; attempted/completed/error/cancelled are separate.
        self.model_call_count = 0
        self.model_prompt_tokens = 0
        self.model_completion_tokens = 0
        self.model_attempted_count = 0
        self.model_completed_count = 0
        self.model_error_count = 0
        self.model_cancelled_count = 0
        self.model_unknown_usage_count = 0
        # E6 retry visibility. model_retry_count: resends made after a transient
        # failure (a call retried twice adds 2; one cancelled while backing off
        # adds 0).
        # model_retry_recovered_count: calls that needed >= 1 retry and then
        # returned a usable result. The attempted/error counters above stay
        # per LOGICAL call so run accounting is unchanged by retries.
        self.model_retry_count = 0
        self.model_retry_recovered_count = 0
        # Calls that sent `"think": True`, and the reasoning traces
        # that came back. Counts and lengths only -- the trace text is dropped.
        self.model_think_call_count = 0
        self.model_thinking_trace_count = 0
        self.model_thinking_trace_chars = 0
        # E9: the same usage, split by the active model_stage label. Pure
        # bookkeeping read off values this client already has -- it adds no
        # request and changes no result.
        self.stage_metrics: dict[str, dict] = {}

    def _init_context_guard_state(self) -> None:
        """The context-window guard's counters and per-model window caches."""
        # Context-window guard (see context_overflow). Calls whose reply was
        # discarded because the call did not fit the window, by kind; the window
        # each local model is loaded with, from GET /api/ps (0 = Ollama does not
        # report one, so it is never asked again); when each model's window was
        # last looked up; the largest prompt each model was sent.
        self.model_context_truncated_count = 0
        self.model_context_truncated_by_kind = {"prompt": 0, "reply": 0}
        # Replies discarded because they reached max_output_tokens unfinished; the
        # calls asked once more with a larger cap, and those that then answered.
        self.model_output_capped_count = 0
        self.model_output_capped_retry_count = 0
        self.model_output_capped_recovered_count = 0
        self._context_windows: dict[str, int] = {}
        self.model_cloud_redacted_by_kind: dict[str, int] = {}
        self._context_probed_at: dict[str, float] = {}
        self._max_prompt_tokens: dict[str, int] = {}
        self._context_warned: set[tuple[str, str]] = set()
        # Each model's trained maximum context from POST /api/show
        # (0 = the server answered without one, never asked again).
        self._show_windows: dict[str, int] = {}

    def _init_guards(self, pacer) -> None:
        """The circuit breaker, model-call pacer, prompt validator and audit logger."""
        # Initialize circuit breaker. Uses the shared-registry accessor
        # (not `OllamaCircuitBreaker(...)` directly) so that every
        # OllamaClient instance pointed at the same logical service shares
        # one breaker and its failure state -- otherwise a short-lived
        # client (e.g. one constructed per call) never accumulates
        # failures and the breaker can never trip for that call site,
        # even while a long-lived client's breaker is open. See
        # circuit_breaker.get_ollama_circuit_breaker's docstring.
        self.circuit_breaker = circuit_breaker.get_ollama_circuit_breaker(
            "ollama",
            # Every field spelled out explicitly, matching OllamaCircuitBreaker's
            # own hardcoded defaults exactly -- its merge logic uses `x or default`,
            # so passing a config with any field left at CircuitBreakerConfig's
            # own generic defaults (5/3/30.0/1) would silently override the
            # Ollama-specific ones (3/2/60.0/1) for THOSE fields too, not just
            # excluded_exceptions. Only real change here: exclude
            # BREAKER_EXCLUDED_ERRORS, see each class's docstring for why.
            circuit_breaker.CircuitBreakerConfig(
                failure_threshold=3,
                success_threshold=2,
                timeout_seconds=60.0,
                half_open_max_requests=1,
                excluded_exceptions=BREAKER_EXCLUDED_ERRORS,
                enabled=True,
                # E6 failure-rate rule: also open when >= half of the last 20
                # calls failed, even if never 3 in a row.
                window_size=20,
                failure_rate_threshold=0.5,
            ),
        )

        # The model-call pacer: ONE token limiter for every client in the process
        # (rate_limiter.PACER_NAME), entered before each attempt. With
        # `ollama.rate_limit` set, this client applies it to that shared limiter,
        # so the latest configured client sets the pace for all of them; without
        # it the limiter keeps what it has (the shipped 10-call burst, then one
        # call every 6 s, unless a client applied other values). A model on this
        # machine skips it unless `local_models` is true. The run manifest
        # records the values in force (rate_limiter.pacer_state).
        self.rate_limiter = (rate_limiter.configure_pacer(pacer) if pacer is not None
                             else rate_limiter.get_token_limiter(rate_limiter.PACER_NAME))

        # Initialize prompt validator
        self.prompt_validator = prompt_validator.PromptValidator()

        # Initialize audit logger
        self.audit_logger = audit_logger.get_audit_logger()

    def with_stage(self, label: str, breaker=None) -> _StagedClient:
        """This client with its calls attributed to the E9 stage `label` (see staged)."""
        return _StagedClient(self, label, breaker)

    def with_spend(self, spend) -> _StagedClient:
        """This client with its calls charged to a run's ledger (model_cost.with_run)."""
        return _StagedClient(self, UNLABELLED, None, spend)

    async def _probe_context_windows(self) -> None:
        """One GET /api/ps: cache the context window of every model it lists.
        Best-effort and short-timeout; a failed lookup leaves the cache as it was
        and never fails the model call that asked for it. With api "openai" it is
        GET /props instead (llama-server: one model, one per-slot window)."""
        if self.contact_refusal():
            return
        if self.api == API_OPENAI:
            await self._probe_openai_window()
            return
        try:
            async with httpx.AsyncClient(timeout=_CONTEXT_PROBE_TIMEOUT, **model_client_options(self.base_url, self.access)) as client:
                resp = await client.get(f"{self.base_url}/api/ps")
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:  # boundary: logged at debug
            log.debug("context window lookup (GET /api/ps) failed: %s", e)
            return
        rows = data.get("models") if isinstance(data, dict) else None
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            length = row.get("context_length")
            length = length if type(length) is int and length > 0 else 0
            for name in {row.get("name"), row.get("model")}:
                if isinstance(name, str) and name:
                    self._context_windows[_model_key(name)] = length

    async def _probe_openai_window(self) -> None:
        """llama-server's GET /props: default_generation_settings.n_ctx is the
        window of each slot, the most one request can use. Cached under one
        server key: the server answers for whatever model name a call carries."""
        if self.contact_refusal() or is_openrouter(self.base_url):   # it has no /props
            return
        try:
            async with httpx.AsyncClient(timeout=_CONTEXT_PROBE_TIMEOUT, **model_client_options(self.base_url, self.access)) as client:
                resp = await client.get(f"{openai_root(self.base_url)}/props")
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:  # boundary: logged at debug
            log.debug("context window lookup (GET /props) failed: %s", e)
            return
        settings = data.get("default_generation_settings") if isinstance(data, dict) else None
        length = settings.get("n_ctx") if isinstance(settings, dict) else None
        self._context_windows[_OPENAI_SERVER_KEY] = length if type(length) is int and length > 0 else 0

    async def _probe_show_window(self, model: str) -> None:
        """POST /api/show: the model's trained maximum context from model_info
        (`<architecture>.context_length`). Best-effort, short timeout; a failed
        lookup leaves the cache as it was."""
        if self.contact_refusal():
            return
        try:
            async with httpx.AsyncClient(timeout=_CONTEXT_PROBE_TIMEOUT, **model_client_options(self.base_url, self.access)) as client:
                resp = await client.post(f"{self.base_url}/api/show", json={"model": model})
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:  # boundary: logged at debug
            log.debug("context window lookup (POST /api/show) failed: %s", e)
            return
        info = data.get("model_info") if isinstance(data, dict) else None
        info = info if isinstance(info, dict) else {}
        arch = info.get("general.architecture")
        length = info.get(f"{arch}.context_length") if isinstance(arch, str) else None
        if not (type(length) is int and length > 0):
            length = next((v for k, v in sorted(info.items()) if isinstance(k, str)
                           and k.endswith(".context_length") and type(v) is int and v > 0), 0)
        self._show_windows[_model_key(model)] = length

    def _think_for_call(self, stage: str = UNLABELLED) -> bool:
        """The `think` value for a call made now: on for every call, or only for a
        call whose stage label is listed."""
        if self.think is True:
            return True
        return bool(self.think) and stage in self.think

    def leaves_machine(self, model) -> bool:
        """Whether a prompt to `model` leaves this machine: the server is off it
        (model_access) or the name is a cloud model's."""
        return self.access.off_machine or is_cloud_model(model)

    def contact_refusal(self) -> str:
        """Why no request at all, a model list or window lookup included, may go to
        this server; "" when it may be asked."""
        return self.endpoint_refusal or self.access.refusal(self.allow_cloud_models)

    def _refuse_cloud_model(self, model, run_id: str = "") -> None:
        """Raise OllamaCloudModelRefusedError, before anything is sent or
        counted as an attempt, for a cloud model this client may not use. The
        receipt marks the call as not attempted, so no tokens are settled. A
        client whose base_url is a metadata address refuses every model."""
        if getattr(self, "endpoint_refusal", ""):
            err = ModelEndpointRefusedError(self.endpoint_refusal)
            err.inference_usage = {"prompt_tokens": None, "completion_tokens": None,
                                   "attempted": False, "completed": False, "usable": False,
                                   "outcome": "error", "refused": "model_endpoint"}
            log.warning("%s", err)
            raise err
        if self.allow_cloud_models or not self.leaves_machine(model):
            return
        self.model_cloud_refused_count += 1
        err = OllamaCloudModelRefusedError(
            self.access.refusal(False) or cloud_refusal_reason([model]))
        err.inference_usage = {"prompt_tokens": None, "completion_tokens": None,
                               "attempted": False, "completed": False, "usable": False,
                               "outcome": "error", "refused": "cloud_model"}
        first = model not in self._cloud_refusal_warned
        self._cloud_refusal_warned.add(model)
        log.log(logging.WARNING if first else logging.DEBUG, "%s", err)
        if first:
            self.audit_logger.log_security_event(
                event_type="cloud_model_refused", message=str(err), severity="warning", run_id=run_id)
        raise err

    def _redact_for_cloud(self, system_prompt, user_prompt) -> tuple:
        """The prompt pair with cookies, tokens and the run's session secrets
        replaced (cloud_redaction); counted for the run's metrics."""
        from harness import cloud_redaction
        system_prompt, user_prompt, counts = cloud_redaction.redact_pair(
            system_prompt, user_prompt, unlabelled=self.access.mask_unlabelled)
        self.model_cloud_call_count += 1
        for kind, count in counts.items():
            self.model_cloud_redacted_by_kind[kind] = self.model_cloud_redacted_by_kind.get(kind, 0) + count
        self.model_cloud_redacted_count += sum(counts.values())
        return system_prompt, user_prompt

    def _refuse_spent(self, spend) -> None:
        """Raise, unsent and uncounted, when the run's cost limit or a refused key or account
        ended the calls to this server."""
        err = spend.refusal(self.cost.service) if spend is not None else None
        if err is not None:
            err.inference_usage = {"prompt_tokens": None, "completion_tokens": None,
                                   "attempted": False, "completed": False, "usable": False,
                                   "outcome": "error", "refused": "model_cost"}
            raise err

    async def _chat(self, model, system_prompt, user_prompt, temperature=0.1, seed=None,
                    stage: str = UNLABELLED, breaker=None, spend=None):
        """Keep consumption independent of successful JSON parsing."""
        self._refuse_cloud_model(model, getattr(breaker, "run_id", "") or "")
        if self.cost.tracked:
            spend = spend or model_cost.spend_of(None, self.cost)
            self._refuse_spent(spend)
        if self.leaves_machine(model):
            system_prompt, user_prompt = self._redact_for_cloud(system_prompt, user_prompt)
        with llm_recorder.call_slot(getattr(self, "recorder", None), provider="local",
                                    api=self.api, model=model, stage=stage,
                                    run_id=getattr(breaker, "run_id", "") or None,
                                    known_values=self.access.secret_values) as slot:
            return await self._chat_measured(model, system_prompt, user_prompt, temperature,
                                             seed, slot, stage, breaker, spend)

    async def _chat_measured(self, model, system_prompt, user_prompt, temperature, seed, slot,
                             stage: str, breaker, spend=None):
        """One recorded and measured call (_chat)."""
        started = time.monotonic()
        self.model_attempted_count += 1
        row = self._stage_row(stage)
        row["calls"] += 1
        measurement = {"prompt_tokens": None, "completion_tokens": None,
                       "attempted": True, "completed": False, "usable": False,
                       "queue_ms": None, "connection_ms": None,
                       "generation_ms": None, "wall_ms": None, "outcome": "error"}
        if slot is not None:
            slot["measurement"] = measurement
        # Who is using the model, and when it last worked (harness/model_activity.py):
        # a call waiting for the one local slot counts as in flight.
        activity_owner = model_activity.ACTIVITY.begin()
        try:
            parsed, raw = await self._chat_impl(model, system_prompt, user_prompt, temperature,
                                               measurement, seed=seed, stage=stage, breaker=breaker,
                                               **({} if spend is None else {"spend": spend}))
            measurement["usable"] = True
            measurement["outcome"] = "ok"
            self.model_call_count += 1
            return parsed, raw
        except BaseException as exc:
            if isinstance(exc, asyncio.CancelledError):
                measurement["outcome"] = "cancelled"
                self.model_cancelled_count += 1
                row["cancelled"] += 1
            else:
                self.model_error_count += 1
                row["failed"] += 1
            # This receipt contains only counts/timing/state, never response text.
            setattr(exc, "inference_usage", measurement)
            raise
        finally:
            model_activity.ACTIVITY.end(activity_owner)
            measurement["wall_ms"] = (time.monotonic() - started) * 1000.0
            row["wall_ms"] += measurement["wall_ms"]

    async def _chat_impl(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        measurement: dict | None = None,
        seed: int | None = None,
        stage: str = UNLABELLED, breaker=None, spend=None,
    ) -> tuple[dict, dict]:
        """Shared implementation. Returns (parsed_json_body, raw_response_dict)
        so callers needing usage fields don't have to make a second call.
        
        This method integrates:
        - Prompt validation (prevents injection attacks)
        - Circuit breaker (prevents cascading failures)
        - Rate limiting (prevents overloading)
        - Audit logging (tracks all LLM interactions)
        """
        from harness.security import sanitize_for_inference, safe_error_summary
        # The run this call is made for (its breaker's, "" for the shared one): audit events name it.
        run_id = getattr(breaker, "run_id", "") or ""
        system_prompt, user_prompt = sanitize_for_inference(system_prompt, user_prompt)
        # Validate prompts
        try:
            validated_system = self.prompt_validator.validate_system_prompt(system_prompt)
            validated_user = self.prompt_validator.validate_user_prompt(user_prompt)
        except prompt_validator.ValidationError as e:
            self.audit_logger.log_security_event(
                event_type="prompt_validation_failed",
                message=f"Prompt validation failed: {safe_error_summary(e)}",
                severity="error",
                run_id=run_id,
            )
            raise OllamaError(f"Prompt validation failed: {safe_error_summary(e)}") from e
        
        # Log the prompt
        self.audit_logger.log_llm_prompt(
            model=model,
            system_prompt=validated_system,
            user_prompt=validated_user,
            run_id=run_id,
        )
        
        charged = {} if spend is None else {"spend": spend}
        if self.api == API_OPENAI:
            payload = self._openai_payload(model, validated_system, validated_user, temperature,
                                           seed if seed is not None else self.seed)
            if (run_id, model) in self._no_response_format:
                del payload["response_format"]
            return await self._send_with_retries(f"{openai_root(self.base_url)}/v1/chat/completions", payload,
                                                 model, measurement, validated_system, validated_user,
                                                 stage=stage, breaker=breaker, **charged)
        think = self._think_for_call(stage)
        if think:
            self.model_think_call_count += 1
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": validated_system},
                {"role": "user", "content": validated_user},
            ],
            "format": "json",
            "stream": False,
            # options.num_ctx is included ONLY when self.num_ctx is set (opt-in,
            # see __init__); omitted otherwise so Ollama uses its own default and
            # the payload is unchanged for every caller that never sets it. The
            # same opt-in rule applies to options.seed: it is included exactly
            # when a seed was supplied -- `is not None`, NOT truthiness, so a
            # deliberate `seed: 0` (a valid, reproducible seed) is passed through
            # rather than silently dropped. A reproducibility control, not a
            # guarantee of identical output across hardware or Ollama versions.
            "options": _chat_options(
                temperature, self.num_ctx,
                # Per-call seed overrides the client's run-level default; when the
                # call supplies none, fall back to the client default. `is not
                # None` on both so seed=0 is honored at either level.
                seed if seed is not None else self.seed,
                # ollama.max_output_tokens, opt-in like num_ctx: omitted unless set.
                self.max_output_tokens),
            # Every call site here wants fast, structured JSON classification
            # output, never a reasoning trace -- but a "thinking"-capable
            # model (Qwen3, Gemma 4, etc.) defaults to thinking ON when this
            # is omitted, silently generating a full hidden chain-of-thought
            # before ever producing content. Confirmed directly, live: the
            # exact same trivial one-word prompt against qwen3:8b on this
            # machine went from >130s (timed out) to 6s the moment this was
            # added -- previously misdiagnosed as a circuit-breaker /
            # model-config bug, when the real cause was thinking mode never
            # being disabled. Harmless no-op for non-thinking models
            # (llama3.1:8b, gemma2:9b) -- verified directly too, identical
            # output and latency with or without it.
            # True only when `ollama.think` opts this call in (all
            # calls, or listed model_stage labels); False otherwise.
            "think": think,
        }
        url = f"{self.base_url}/api/chat"
        return await self._send_with_retries(url, payload, model, measurement, validated_system,
                                             validated_user, stage=stage, breaker=breaker, **charged)

    def _openai_payload(self, model, system_prompt, user_prompt, temperature, seed) -> dict:
        """The /v1/chat/completions body. num_ctx is never sent (an OpenAI-compatible
        server's window is fixed when it starts, llama-server -c); the client still
        uses it as the window for the context guard and the prompt budget."""
        payload = {
            "model": model,
            "messages": [{"role": "system", "content": system_prompt},
                         {"role": "user", "content": user_prompt}],
            "stream": False,
            "temperature": temperature,
            # Constrains the final answer to one JSON object, as Ollama's
            # format: json does. Measured on gpt-oss-20b (llama.cpp b12084): 24/24
            # valid agent actions with it, 21/24 without (a stray closing brace).
            "response_format": {"type": "json_object"},
        }
        if seed is not None:
            payload["seed"] = seed
        if self.max_output_tokens:
            payload["max_tokens"] = self.max_output_tokens
        if self.reasoning_effort:
            payload["chat_template_kwargs"] = {"reasoning_effort": self.reasoning_effort}
        payload.update(self.access.routing_fields())
        return payload

    async def _send_with_retries(self, url, payload, model, measurement,
                                 validated_system, validated_user,
                                 stage: str = UNLABELLED, breaker=None, spend=None) -> tuple[dict, dict]:
        """One logical call: breaker, rate limiter and bounded transient retry
        around _send_once, shared by both wire protocols."""
        # Use circuit breaker and rate limiter. `breaker` is the calling run's own
        # (staged(client, label, run=run)); without one, the shared singleton
        # resolved at call time (not self.circuit_breaker, cached at __init__).
        #
        # E6 bounded transient retry: the retry loop lives INSIDE the breaker
        # context on purpose. The breaker sees one call and records one
        # outcome: a retry that recovers is a breaker SUCCESS, and only the
        # final failure (retries exhausted, or a permanent error) counts as a
        # breaker failure. The rate limiter is re-entered per attempt so
        # retries still respect it, and is NOT held during the backoff sleep.
        llm_recorder.note(messages=payload.get("messages"))
        queue_started = time.monotonic()
        breaker = breaker or circuit_breaker.ollama_breaker_for(None, "ollama")
        call = _LogicalCall(model, measurement, validated_system, validated_user, stage,
                            getattr(breaker, "run_id", "") or "", payload, spend)
        async with breaker:
            while True:
                attempt_queue_started = queue_started if call.retries_done == 0 else time.monotonic()
                try:
                    async with rate_limiter.model_call_gate(
                            self.rate_limiter, local=self.serves_locally and not self.leaves_machine(model)):
                        # Admitted by the run's cost limit before it is sent, settled after.
                        ticket = await model_cost.admit(self.cost, spend, call.payload)
                        with ticket:
                            _add_queue_wait(measurement, attempt_queue_started)
                            parsed, data = await self._send_once(
                                url, call.payload, model, measurement, stage=stage,
                                run_id=call.run_id, ticket=ticket)
                except rate_limiter.RateLimitWaitExceeded as exc:
                    # The pacer's bound (ollama.rate_limit.max_wait_seconds): the
                    # wait still counts as queue time; nothing was sent.
                    _add_queue_wait(measurement, attempt_queue_started)
                    _raise_pacer_timeout(model, exc)
                except ResponseFormatRejectedError:
                    self._drop_response_format(call)
                    continue
                except OllamaOutputCappedError:
                    if not self._retry_capped(call):
                        raise
                    continue
                except OllamaTransientError as exc:
                    if not await self._retry_transient(call, exc):
                        raise
                    continue
                self._count_recovery(call)
                return parsed, data

    def _audit_resend(self, call: _LogicalCall) -> None:
        """Each resend is its own audited attempt."""
        self.audit_logger.log_llm_prompt(
            model=call.model,
            system_prompt=call.validated_system,
            user_prompt=call.validated_user,
            run_id=call.run_id,
        )

    def _drop_response_format(self, call: _LogicalCall) -> None:
        """The service rejected response_format: leave it out of this call's resend and,
        for the rest of the run, of every call to the model."""
        self._no_response_format.add((call.run_id, call.model))
        call.payload = {k: v for k, v in call.payload.items() if k != "response_format"}
        log.warning("Model %s: the service rejected response_format; asking without it", call.model)
        self._audit_resend(call)

    def _retry_capped(self, call: _LogicalCall) -> bool:
        """After a reply that reached its cap unfinished: True (payload raised, resend
        audited) when the call may ask once more with a larger cap, else False."""
        larger = (None if call.capped_retried or _cancellation_requested()
                  else self._capped_retry_cap(call.model, call.payload, call.measurement))
        if larger is None:
            return False
        call.capped_retried = True
        log.warning("Model %s: reply reached its %d-token cap unfinished; asking once "
                    "more with %d", call.model, _payload_cap(call.payload), larger)
        call.payload = _with_cap(call.payload, larger)
        self.model_output_capped_retry_count += 1
        self._audit_resend(call)
        return True

    async def _retry_transient(self, call: _LogicalCall, exc: OllamaTransientError) -> bool:
        """After a transient failure: False when no retry is left (logged once a retry
        was made), else back off, count and audit the resend and return True."""
        model = call.model
        retry_after = getattr(exc, "retry_after", None)
        if not self._may_retry(call.retries_done) or (
                getattr(exc, "timeout", False)
                and call.timeout_retries_done >= MAX_TIMEOUT_RETRIES) or (
                retry_after is not None and retry_after > _MAX_RETRY_AFTER_SECONDS):
            if call.retries_done:
                log.warning(
                    "Ollama call for model %s failed after %d transient retr%s (%s); giving up",
                    model, call.retries_done, "y" if call.retries_done == 1 else "ies", exc)
            return False
        call.retries_done += 1
        call.timeout_retries_done += bool(getattr(exc, "timeout", False))
        # A 429's Retry-After is the server's own floor on the wait.
        delay = max(_backoff_delay(call.retries_done), retry_after or 0.0)
        log.warning(
            "Ollama transient failure for model %s (%s); retry %d/%d in %.1fs",
            model, exc, call.retries_done, self.transient_retries, delay)
        # A CancelledError raised while backing off propagates: no
        # further attempt is made once the caller has cancelled.
        await _backoff_sleep(delay)
        # Counted only once the resend is really about to happen.
        self.model_retry_count += 1
        self._stage_row(call.stage)["retried"] += 1
        self._audit_resend(call)
        return True

    def _count_recovery(self, call: _LogicalCall) -> None:
        """A usable reply: count the calls that needed a retry to get it."""
        if call.retries_done:
            self.model_retry_recovered_count += 1
            log.info("Ollama call for model %s recovered after %d transient retr%s",
                     call.model, call.retries_done, "y" if call.retries_done == 1 else "ies")
        if call.capped_retried:
            self.model_output_capped_recovered_count += 1

    def _capped_retry_cap(self, model: str, payload: dict, measurement: dict) -> int | None:
        """The cap a capped reply is asked again with: _CAPPED_RETRY_FACTOR times the
        call's cap, within what the context window leaves after the prompt. None when
        the cap cannot grow (no cap, or the window is already full)."""
        cap = _payload_cap(payload)
        if not cap:
            return None
        larger = min(cap * _CAPPED_RETRY_FACTOR, _MAX_OUTPUT_TOKENS_CEILING)
        window = self.num_ctx or self._context_windows.get(self._window_key(model)) or None
        prompt_tokens = measurement.get("prompt_tokens")
        if window and isinstance(prompt_tokens, int):
            larger = min(larger, window - prompt_tokens - _WINDOW_SLACK_TOKENS)
        return larger if larger > cap else None

    def _may_retry(self, retries_done: int) -> bool:
        """True while another transient retry is allowed: under the configured
        bound, and the calling task has not been cancelled."""
        return retries_done < self.transient_retries and not _cancellation_requested()

    async def _send_once(self, url: str, payload: dict, model: str, measurement: dict,
                         stage: str = UNLABELLED, run_id: str = "",
                         ticket: model_cost.Ticket | None = None) -> tuple[dict, dict]:
        """One HTTP attempt against /api/chat. Transient faults (see
        _is_transient_status and the transport errors below) raise
        OllamaTransientError so the caller's retry loop can recognise them;
        everything else raises exactly what it always did and is never retried."""
        attempt = _Attempt(model, measurement, stage, run_id, "response_format" in payload,
                           ticket or model_cost.Ticket(None))
        try:
            # A cancel anyio swallowed during the call (harness/cancel_guard.py) is
            # raised here, not lost or retried as a transport fault.
            with cancel_guard.keep_cancel():
                async with httpx.AsyncClient(timeout=self.timeout_seconds, **model_client_options(self.base_url, self.access)) as client:
                    resp = await client.post(url, json=payload)
        except (httpx.ConnectError, httpx.TimeoutException, httpx.RemoteProtocolError,
                *_DROPPED_CONNECTION_ERRORS) as e:
            self._raise_transport_fault(e, attempt)
        if resp.status_code != 200:
            self._raise_for_status(resp, attempt)
        data = self._reply_envelope(resp, attempt)
        prompt_tokens, completion_tokens = self._record_reply_usage(data, attempt)
        self._drop_reasoning_trace(data, measurement)
        # Before the empty-body check: a reply that ran out of window often comes
        # back empty, and that is a context fault, not an Ollama one.
        await self._check_context(model, payload, prompt_tokens, completion_tokens,
                                  data.get("done_reason"), measurement, stage, run_id)
        return self._parsed_reply(data, attempt, prompt_tokens, completion_tokens), data

    def _raise_transport_fault(self, e: Exception, attempt: _Attempt) -> NoReturn:
        """A transport error on the POST, audited and raised as OllamaTransientError."""
        from harness.security import safe_error_summary
        model, run_id = attempt.model, attempt.run_id
        if isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)):
            attempt.ticket.free()   # never arrived
        if isinstance(e, httpx.ConnectError):
            self.audit_logger.log_llm_error(
                model=model,
                error=OllamaError(safe_error_summary(e)),
                run_id=run_id,
            )
            raise OllamaTransientError(
                "Could not reach configured Ollama service"
            ) from e
        if isinstance(e, httpx.TimeoutException):
            self.audit_logger.log_llm_error(
                model=model,
                error=e,
                run_id=run_id,
            )
            raise OllamaTransientError(f"Ollama request timed out after {self.timeout_seconds}s",
                                       timeout=True) from e
        if isinstance(e, httpx.RemoteProtocolError):
            self.audit_logger.log_llm_error(
                model=model,
                error=OllamaError(safe_error_summary(e)),
                run_id=run_id,
            )
            raise OllamaTransientError("Ollama closed the connection unexpectedly") from e
        self.audit_logger.log_llm_error(
            model=model,
            error=OllamaError(safe_error_summary(e)),
            run_id=run_id,
        )
        raise OllamaTransientError("Ollama connection dropped mid-request") from e

    def _raise_for_status(self, resp, attempt: _Attempt) -> NoReturn:
        """A non-200 reply, audited and raised as the error its status means."""
        attempt.ticket.free()       # an error reply is not billed
        model, run_id = attempt.model, attempt.run_id
        if self.api == API_OPENAI and resp.status_code == 400 and _openai_context_error(resp):
            self._raise_openai_prompt_too_large(model, attempt.measurement, attempt.stage, run_id)
        refused = service.refusal(
            resp.status_code, host_of(self.base_url), self.access.key.env_name if self.access.key else "") or (
            service.request_refusal(resp, self.access, model, sent_format=attempt.sent_format)
            if self.api == API_OPENAI else None)
        if refused is not None:
            if resp.status_code in (401, 402):
                attempt.ticket.refuse_service(str(refused))
            self.audit_logger.log_llm_error(model=model, error=refused, run_id=run_id)
            raise refused
        if resp.status_code == 429:
            retry_after = _retry_after_seconds(resp.headers.get("retry-after"))
            err: OllamaError = OllamaRateLimitedError(
                "Ollama returned HTTP 429 (rate limited"
                + (f", Retry-After {retry_after:.0f}s)" if retry_after is not None else ")"),
                retry_after=retry_after)
            self.audit_logger.log_llm_error(model=model, error=err, run_id=run_id)
            raise err
        if _is_transient_status(resp.status_code):
            self.audit_logger.log_llm_error(
                model=model,
                error=OllamaError(f"Ollama returned HTTP {resp.status_code}"),
                run_id=run_id,
            )
            raise OllamaTransientError(f"Ollama returned HTTP {resp.status_code}")

        if resp.status_code == 404:
            # Verified directly against a live Ollama instance: this
            # is specifically "model tag doesn't exist" -- see
            # OllamaModelNotFoundError's own docstring for why this
            # must not count as a circuit-breaker failure.
            err = OllamaModelNotFoundError(service.not_found_message(model, self.access))
            self.audit_logger.log_llm_error(model=model, error=err, run_id=run_id)
            raise err

        self.audit_logger.log_llm_error(
            model=model,
            error=OllamaError(f"Ollama returned HTTP {resp.status_code}"),
            run_id=run_id,
        )
        raise OllamaError(f"Ollama returned HTTP {resp.status_code}")

    def _reply_envelope(self, resp, attempt: _Attempt) -> dict:
        """The 200 reply's JSON envelope, in Ollama's shape whichever wire sent it."""
        data = resp.json()
        if not isinstance(data, dict):
            raise OllamaInvalidJSONError("Ollama returned an invalid response envelope")
        if self.api == API_OPENAI:
            failed = service.embedded_error(data)
            if failed is not None:
                self._raise_for_status(failed, attempt)
            data = _openai_envelope(data)
        return data

    def _record_reply_usage(self, data: dict, attempt: _Attempt) -> tuple:
        """Count the reply's token usage and timings on the client, its stage row and
        the measurement; returns (prompt_tokens, completion_tokens), None when unknown."""
        measurement = attempt.measurement

        def count(key):
            value = data.get(key)
            return value if type(value) is int and value >= 0 else None
        prompt_tokens, completion_tokens = count("prompt_eval_count"), count("eval_count")
        measurement.update(prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
                           completed=True)
        charged = attempt.ticket.settle(
            self.cost.cost(data.pop("cost_usd", None), prompt_tokens, completion_tokens))
        if self.cost.tracked:
            measurement["cost_usd"] = measurement.get("cost_usd", 0.0) + charged
        duration = data.get("eval_duration")
        if type(duration) in (int, float) and duration >= 0:
            measurement["generation_ms"] = duration / 1_000_000.0
        data["_inference_measurement"] = measurement
        self.model_completed_count += 1
        self.model_prompt_tokens += prompt_tokens or 0
        self.model_completion_tokens += completion_tokens or 0
        row = self._stage_row(attempt.stage)
        row["completed"] += 1
        row["prompt_tokens"] += prompt_tokens or 0
        row["completion_tokens"] += completion_tokens or 0
        if prompt_tokens is not None:
            row["max_prompt_tokens"] = max(row["max_prompt_tokens"], prompt_tokens)
            model_key = _model_key(attempt.model)
            self._max_prompt_tokens[model_key] = max(self._max_prompt_tokens.get(model_key, 0),
                                                     prompt_tokens)
        for field, key in (("prompt_eval_ms", "prompt_eval_duration"), ("eval_ms", "eval_duration"),
                           ("load_ms", "load_duration")):
            nanos = data.get(key)
            if type(nanos) in (int, float) and nanos >= 0:
                row[field] += nanos / 1_000_000.0
        if prompt_tokens is None or completion_tokens is None:
            self.model_unknown_usage_count += 1
        self.rate_limiter.record_usage(prompt_tokens, completion_tokens)
        return prompt_tokens, completion_tokens

    def _drop_reasoning_trace(self, data: dict, measurement: dict) -> None:
        """A reasoning trace is never the answer and is never kept.
        Ollama returns it as message.thinking (think on) or, for some models,
        inline as a leading <think> block in content. Drop it from the raw
        envelope handed back to callers and keep only its length."""
        message = data.get("message")
        trace_chars = 0
        if isinstance(message, dict):
            thinking = message.pop("thinking", None)
            if isinstance(thinking, str):
                trace_chars += len(thinking)
            if isinstance(message.get("content"), str):
                message["content"], inline_chars = _strip_inline_thinking(message["content"])
                trace_chars += inline_chars
        if trace_chars:
            measurement["thinking_chars"] = trace_chars
            self.model_thinking_trace_count += 1
            self.model_thinking_trace_chars += trace_chars

    def _parsed_reply(self, data: dict, attempt: _Attempt, prompt_tokens, completion_tokens) -> dict:
        """The reply's content as one JSON object, audited; an empty body or one that
        is not a JSON object raises."""
        from harness.security import safe_error_summary
        model, run_id = attempt.model, attempt.run_id
        content = data.get("message", {}).get("content", "")
        llm_recorder.note(reply=content, done_reason=data.get("done_reason"))
        if not content:
            err = OllamaEmptyResponseError("Ollama returned an empty message body")
            self.audit_logger.log_llm_error(model=model, error=err, run_id=run_id)
            raise err

        try:
            parsed = _loads_lenient(_strip_json_fence(content))
            if not isinstance(parsed, dict):
                raise OllamaInvalidJSONError("Model output must be a JSON object")

            # Log the response
            self.audit_logger.log_llm_response(
                model=model, response=content,
                prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
                run_id=run_id,
            )

            return parsed
        except json.JSONDecodeError as e:
            self.audit_logger.log_llm_error(
                model=model,
                error=OllamaError(safe_error_summary(e)),
                run_id=run_id,
            )
            raise OllamaInvalidJSONError(
                f"Model '{model}' did not return valid JSON. "
                "Response content omitted."
            ) from e

    def _raise_openai_prompt_too_large(self, model, measurement, stage: str = UNLABELLED,
                                       run_id: str = ""):
        """llama-server refused the prompt as larger than its window: a context
        fault (counted and raised as one, kept out of the breaker), not an outage."""
        self.model_context_truncated_count += 1
        self.model_context_truncated_by_kind["prompt"] += 1
        self._stage_row(stage)["context_truncated"] += 1
        measurement["outcome"] = "context_truncated"
        measurement["context_truncated"] = "prompt"
        window = self.num_ctx or self._context_windows.get(_OPENAI_SERVER_KEY) or None
        err = OllamaContextTruncatedError(
            f"Model '{model}': the prompt exceeds the server's context window; nothing was "
            "generated. Start llama-server with a larger -c (per slot) and set "
            "ollama.num_ctx to match",
            kind="prompt", window=window,
            window_source="num_ctx" if self.num_ctx else ("props" if window else None))
        self.audit_logger.log_llm_error(model=model, error=err, run_id=run_id)
        log.warning("%s", err)
        raise err

    async def list_models(self) -> list[str]:
        """Model tags Ollama reports via GET /api/tags. Best-effort: returns []
        on any failure (unreachable, bad response) rather than raising -- this
        feeds a UI model picker, where "couldn't list" degrades to an empty
        local list, never a crash. NOTE cloud model tags (e.g. *-cloud) are
        reachable via /api/chat but do NOT appear here -- the server merges
        those in from config (models.cloud); see server.py /models."""
        if self.contact_refusal():
            return []
        url = self._models_url()
        try:
            async with httpx.AsyncClient(timeout=min(self.timeout_seconds, 15.0), **model_client_options(self.base_url, self.access)) as client:
                resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, json.JSONDecodeError, ValueError) as e:
            log.warning("list_models: could not list Ollama models: %s", e)
            return []
        return self._model_names(data)

    def _models_url(self) -> str:
        """GET /api/tags (Ollama) or GET /v1/models (OpenAI-compatible)."""
        return f"{openai_root(self.base_url)}/v1/models" if self.api == API_OPENAI else f"{self.base_url}/api/tags"

    def _model_names(self, data) -> list[str]:
        if self.api == API_OPENAI:
            rows, field = (data.get("data", []) if isinstance(data, dict) else []), "id"
        else:
            rows, field = (data.get("models", []) if isinstance(data, dict) else []), "name"
        return sorted({m.get(field) for m in rows if isinstance(m, dict) and m.get(field)})

    async def health_check(self, timeout: float = 3.0) -> dict:
        """Fast liveness probe for GET /health: is the Ollama backend reachable,
        and which model tags does it report? Best-effort and short-timeout (never
        the full inference timeout) so the health endpoint answers quickly even
        when Ollama is down. Returns {"reachable": bool, "models": [..],
        "error": str|None}. A refused connection (the common 'ollama not running'
        case) resolves near-instantly; `error` carries a short reason otherwise."""
        refused = self.contact_refusal()
        if refused:
            return {"reachable": False, "models": [], "error": refused}
        url = self._models_url()
        try:
            async with httpx.AsyncClient(timeout=timeout, **model_client_options(self.base_url, self.access)) as client:
                resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
        except (httpx.HTTPError, json.JSONDecodeError, ValueError) as e:
            return {"reachable": False, "models": [], "error": f"{type(e).__name__}: {e}"}
        return {"reachable": True, "models": self._model_names(data), "error": None}

    async def chat_json(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        seed: int | None = None,
        stage: str = UNLABELLED, breaker=None, spend=None,
    ) -> dict:
        """
        Calls the model and requires a JSON object back (Ollama's `format: json`
        mode). Returns the parsed dict. Raises OllamaError on failure --
        callers are responsible for turning that into a labeled, degraded
        result rather than pretending the call succeeded.

        `seed`, when supplied, is forwarded to Ollama's options.seed (a
        reproducibility control; `seed=0` is honored, not dropped). `stage` is the
        E9 label the call is counted under, `breaker` the run's own (see staged()).
        """
        ask = self._chat if self.backups is None else functools.partial(self.backups.ask, self)
        parsed, _raw = await ask(model, system_prompt, user_prompt, temperature, seed=seed,
                                      stage=stage, breaker=breaker, spend=spend)
        return parsed

    async def chat_json_metered(
        self,
        model: str,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        seed: int | None = None,
        stage: str = UNLABELLED, breaker=None, spend=None,
    ) -> OllamaResult:
        """
        Same as chat_json, but also returns real token usage
        (prompt_eval_count / eval_count from Ollama's own response) so the
        caller can feed effort.EffortLedger with actual numbers instead of
        the unmeasured priors in effort._DEFAULT_TOKEN_ESTIMATE. Missing or
        invalid counts remain None; successful output can still be used.
        A sanitized measurement receipt accompanies errors as inference_usage,
        so returned counts survive output-parsing failures.

        `seed`, when supplied, is forwarded to Ollama's options.seed.
        """
        ask = self._chat if self.backups is None else functools.partial(self.backups.ask, self)
        parsed, raw = await ask(model, system_prompt, user_prompt, temperature, seed=seed,
                                      stage=stage, breaker=breaker, spend=spend)
        measurement = raw["_inference_measurement"]
        return OllamaResult(data=parsed, prompt_tokens=measurement["prompt_tokens"],
                            completion_tokens=measurement["completion_tokens"], measurement=measurement)

