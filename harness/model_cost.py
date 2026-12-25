"""What the model calls of a run cost, and the limit on it (`ollama.max_cost_usd`).

Cost is what the reply states (usage.cost, as OpenRouter does), else its token counts at
`ollama.price_per_million`. Every run has one `RunSpend`, which all its model calls share,
the coordinator's own provider included; calls made outside any run share one for the
process. A server on this machine without a key, a price or a limit is not tracked.

With a limit, a call is admitted before it is sent (`RunSpend.admit`), so that calls in
flight count too:

- with prices and an output cap (max_output_tokens) the most a call can cost is known: a
  token is at least one byte, so the prompt's bytes at the input price plus the cap at the
  output price. That much is set aside while the call runs, and a call is sent only when
  what is spent, what is set aside and its own maximum stay within the limit;
- otherwise the maximum is unknown and the call runs alone: nothing else is sent until its
  cost is known. The limit can then be passed by that one call.

A call that does not fit waits for the ones in flight. When none is left and it still does
not fit, the run's model calls stop for good (ModelCostLimitError). An attempt that may have
been billed without telling its cost (a timeout, a dropped connection, a cancelled call) is
charged its maximum, else the dearest call seen; a service that never tells stops the run.
"""
from __future__ import annotations

import asyncio
import math
import threading
from dataclasses import dataclass, replace
from typing import Any

import httpx

from harness import model_access
from harness.ollama_client_errors import ModelCostLimitError, OllamaError

_POLL_SECONDS = 0.05
# Room for what a server's chat template adds around the messages.
_TEMPLATE_TOKENS = 256
# Attempts that may have been billed, before any cost is known, until the run stops.
_MAX_UNKNOWN_COSTS = 3


def _amount(value) -> float | None:
    """A finite number of at least 0, else None (a bool is no amount)."""
    if type(value) in (int, float) and math.isfinite(value) and value >= 0:
        return float(value)
    return None


def stated_cost(usage) -> float | None:
    """The cost in US dollars a reply's `usage` states, or None. With the account's own
    provider key (is_byok) what that provider charges is added to the service's fee."""
    if not isinstance(usage, dict):
        return None
    cost = _amount(usage.get("cost"))
    if cost is None or usage.get("is_byok") is not True:
        return cost
    details = usage.get("cost_details")
    upstream = _amount(details.get("upstream_inference_cost")) if isinstance(details, dict) else None
    return None if upstream is None else cost + upstream


@dataclass(frozen=True)
class CostPolicy:
    """The limit and the price of one model server."""
    limit: float | None = None
    price: tuple[float, float] | None = None    # US dollars per million input, output tokens
    states_cost: bool = False                   # its replies carry usage.cost
    tracked: bool = False
    # The host and the key variable: a refused key or account ends the calls made with it
    # (RunSpend.refuse_service), not those another role makes there with its own key.
    service: str = ""

    def for_service(self, base_url: str, key_variable: str) -> "CostPolicy":
        """The same limit and price for the hosted service at `base_url`; ValueError when
        the limit has no price to go by there."""
        return _with_price_source(replace(
            self, states_cost=model_access.is_openrouter(base_url), tracked=True,
            service=_service(base_url, key_variable)), base_url)

    def most(self, payload: dict[str, Any]) -> float | None:
        """The most the call `payload` can cost, or None when nothing bounds it."""
        cap = payload.get("max_tokens") or (payload.get("options") or {}).get("num_predict")
        if self.price is None or type(cap) is not int:
            return None
        texts = [m.get("content") for m in payload.get("messages") or () if isinstance(m, dict)]
        texts.append(payload.get("system"))
        size = sum(len(t.encode("utf-8", "surrogatepass")) for t in texts if isinstance(t, str))
        return self._priced(size + _TEMPLATE_TOKENS, cap)

    def _priced(self, prompt_tokens: int, completion_tokens: int) -> float:
        dollars_in, dollars_out = self.price or (0.0, 0.0)
        return (prompt_tokens * dollars_in + completion_tokens * dollars_out) / 1_000_000.0

    def cost(self, stated, prompt_tokens, completion_tokens) -> float | None:
        """A reply's cost: as stated, else its tokens at the price, else None."""
        if stated is not None or self.price is None:
            return stated
        if type(prompt_tokens) is not int or type(completion_tokens) is not int:
            return None
        return self._priced(prompt_tokens, completion_tokens)


def _service(base_url: str, key_variable: str) -> str:
    return " $".join(part for part in (model_access.host_of(base_url), key_variable) if part)


def _with_price_source(policy: CostPolicy, base_url: str) -> CostPolicy:
    if policy.limit is not None and policy.price is None and not policy.states_cost:
        raise ValueError("invalid ollama config: ollama.max_cost_usd needs a price: "
                         f"{model_access.host_of(base_url) or 'this server'} is not known to state "
                         "the cost of a call, so set ollama.price_per_million: {input: .., output: ..} "
                         "(US dollars per million tokens)")
    return policy


def policy_for(settings: dict[str, Any] | None, access: model_access.ModelAccess) -> CostPolicy:
    """The policy for `access`'s server from the `ollama` cost keys (cost_settings), validated."""
    values = dict(settings or {})
    limit, price = values.pop("max_cost_usd", None), values.pop("price_per_million", None)
    if values:
        raise ValueError(f"unknown model cost setting(s) {sorted(values)}")
    if limit is not None and not _amount(limit):
        raise ValueError("invalid ollama config: ollama.max_cost_usd must be an unquoted number "
                         f"above 0, or null for no limit, got {limit!r}")
    pair = None
    if price is not None:
        if not isinstance(price, dict) or set(price) != {"input", "output"} \
                or any(_amount(v) is None for v in price.values()):
            raise ValueError("invalid ollama config: ollama.price_per_million must be "
                             "{input: .., output: ..}, two unquoted numbers of at least 0 (US "
                             f"dollars per million tokens), got {price!r}")
        pair = (float(price["input"]), float(price["output"]))
    return _with_price_source(CostPolicy(
        limit=None if limit is None else float(limit), price=pair,
        states_cost=model_access.is_openrouter(access.base_url),
        tracked=limit is not None or pair is not None or access.off_machine
        or access.key is not None,
        service=_service(access.base_url, access.key.env_name if access.key else "")), access.base_url)


def cost_settings(ollama) -> dict[str, Any]:
    """The cost keys of the typed `ollama` section, as policy_for takes them."""
    return {"max_cost_usd": ollama.max_cost_usd, "price_per_million": ollama.price_per_million}


class RunSpend:
    """One run's model spending. Safe to share between tasks, event loops and threads."""

    def __init__(self, limit: float | None = None, *, of_run: bool = True):
        self.limit, self.of_run = limit, of_run
        self.spent = self.set_aside = self.dearest = 0.0
        self.calls = self.estimated = self.unknown = self.in_flight = 0
        self.stopped = ""                        # why no further call is sent
        self._alone = False                      # a call of unknown maximum is in flight
        self._services: dict[str, str] = {}      # CostPolicy.service -> why it refuses this run's calls
        self._lock = threading.Lock()

    # -- admission -------------------------------------------------------------
    def refusal(self, service: str = "") -> OllamaError | None:
        """The error of a call to `service` that is no longer sent, or None."""
        from harness.ollama_client_errors import ModelServiceRefusedError
        if self.stopped:
            return ModelCostLimitError(self.stopped)
        if service in self._services:
            return ModelServiceRefusedError(self._services[service])
        return None

    def _try_admit(self, most: float | None) -> bool:
        """True when the call was admitted, False when it must wait; under the lock."""
        if self.stopped or self.limit is None:
            return not self.stopped
        if self.spent >= self.limit:
            self.stopped = (f"model cost limit reached: ${self.spent:.4f} spent of "
                            f"ollama.max_cost_usd ${self.limit:g}; no further model call is sent")
            return False
        if self.in_flight == 0 and most is None:
            return True
        if most is None or self._alone:
            return False
        if self.spent + self.set_aside + most <= self.limit:
            return True
        if self.in_flight == 0:
            self.stopped = (f"model cost limit reached: the next call can cost up to ${most:.4f}, "
                            f"and ${self.spent:.4f} of ollama.max_cost_usd ${self.limit:g} is "
                            "spent; no further model call is sent")
        return False

    async def admit(self, most: float | None, service: str = "") -> "Ticket":
        """Wait until the call may be sent; ModelCostLimitError when it never may."""
        while True:
            with self._lock:
                if service not in self._services and self._try_admit(most):
                    self.in_flight += 1
                    self.set_aside += most or 0.0
                    self._alone = self.limit is not None and most is None
                    return Ticket(self, most, service)
                refused = self.refusal(service)
            if refused is not None:
                raise refused
            await asyncio.sleep(_POLL_SECONDS)

    def refuse_service(self, service: str, why: str) -> None:
        """`service` refuses this run's key or account: later calls to it are not sent."""
        if self.of_run:
            self._services[service] = why

    def carry(self, spent) -> None:
        """Count what an earlier part of this run (before a pause) spent."""
        with self._lock:
            self.spent += _amount(spent) or 0.0

    # -- settling --------------------------------------------------------------
    def _close(self, most: float | None, cost: float | None, outcome: str) -> float:
        """Settle one admitted call; returns what it was charged."""
        with self._lock:
            self.in_flight -= 1
            self.set_aside = max(0.0, self.set_aside - (most or 0.0)) if self.in_flight else 0.0
            if self._alone:
                self._alone = False
            if outcome == "free":
                return 0.0
            self.calls += 1
            if cost is None:
                cost = self._assumed(most, outcome)
            else:
                self.dearest = max(self.dearest, cost)
            self.spent += cost
            return cost

    def _assumed(self, most: float | None, outcome: str) -> float:
        """The charge of a call whose cost is not known."""
        if most is not None:
            self.estimated += 1
            return most
        self.unknown += 1
        if self.limit is not None and (outcome == "answered" or (
                not self.dearest and self.unknown >= _MAX_UNKNOWN_COSTS)):
            self.stopped = self.stopped or (
                "model cost limit cannot be kept: the service does not tell what its calls cost; "
                "set ollama.price_per_million. No further model call is sent")
        return self.dearest

    def snapshot(self) -> dict[str, Any]:
        """The run's cost for its result and manifest. `estimated_calls` were charged their
        maximum, `unknown_cost_calls` the dearest call seen; `stopped` says why calls ended."""
        with self._lock:
            return {"spent_usd": round(self.spent, 6), "limit_usd": self.limit, "calls": self.calls,
                    "estimated_calls": self.estimated, "unknown_cost_calls": self.unknown,
                    "stopped": self.stopped or None,
                    "refused_by": dict(self._services)}


class Ticket:
    """One admitted call. Used as `with ticket:`; unsettled at the end, it is charged as a
    call that may have been billed."""

    def __init__(self, spend: RunSpend | None, most: float | None = None, service: str = ""):
        self.spend, self._most, self._open = spend, most, spend is not None
        self._service = service

    def _close(self, cost: float | None, outcome: str) -> float:
        if not self._open or self.spend is None:
            return 0.0
        self._open = False
        return self.spend._close(self._most, cost, outcome)

    def settle(self, cost: float | None) -> float:
        """The call was answered at `cost` (None: not told); returns what it was charged."""
        return self._close(cost, "answered")

    def free(self) -> None:
        """Nothing was billed: the request never arrived, or was refused."""
        self._close(None, "free")

    def refuse_service(self, why: str) -> None:
        """The service refused this call's key or account: end the run's calls to it."""
        self.free()
        if self.spend is not None:
            self.spend.refuse_service(self._service, why)

    def __enter__(self) -> "Ticket":
        return self

    def __exit__(self, exc_type: type[BaseException] | None, *_: object) -> None:
        never_sent = exc_type is not None and issubclass(
            exc_type, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout))
        self._close(None, "free" if never_sent else "unanswered")


# -- the ledger of a run --------------------------------------------------------

_OUTSIDE_RUNS = RunSpend(of_run=False)
_CREATE = threading.Lock()


def spend_of(run, policy: CostPolicy) -> RunSpend:
    """`run`'s ledger, made on first use; with no run, the process's."""
    if run is None:
        _OUTSIDE_RUNS.limit = policy.limit
        return _OUTSIDE_RUNS
    with _CREATE:
        spend = getattr(run, "_model_spend", None)
        if not isinstance(spend, RunSpend):
            spend = RunSpend(policy.limit)
            run._model_spend = spend
        return spend


def with_run(client, run):
    """`client` with its calls charged to `run`; unchanged for no run, a client that cannot
    carry a ledger (a test fake) or a server that is not tracked."""
    bind = getattr(type(client), "with_spend", None)
    policy = getattr(client, "cost", None) if bind is not None else None
    if run is None or bind is None or not isinstance(policy, CostPolicy) or not policy.tracked:
        return client
    return client.with_spend(spend_of(run, policy))


async def admit(policy: CostPolicy, spend: RunSpend | None, payload: dict[str, Any]) -> Ticket:
    """A ticket for one request; an empty one for a server that is not tracked."""
    if not policy.tracked:
        return Ticket(None)
    return await (spend or spend_of(None, policy)).admit(policy.most(payload), policy.service)


def result_of(run) -> dict[str, Any]:
    """{"model_cost": snapshot} for a run whose model calls are tracked, else {}."""
    spend = getattr(run, "_model_spend", None)
    return {"model_cost": spend.snapshot()} if isinstance(spend, RunSpend) else {}


def errors_of(run) -> list[dict[str, str]]:
    """The run's `errors` entries for model calls that were stopped or refused."""
    cost = result_of(run).get("model_cost") or {}
    rows = [{"phase": "model_cost", "error": cost["stopped"]}] if cost.get("stopped") else []
    return rows + [{"phase": "model_access", "error": why}
                   for _, why in sorted((cost.get("refused_by") or {}).items())]
