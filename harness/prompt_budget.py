"""Fit specialist-agent prompts to the model's context window.

Measured motivation (r3, job 0574e29a0799, gemma4:latest at `ollama.num_ctx` 4096):
capture review sent 2,391 prompts whose system part was 6-10.6k characters and
whose user part reached 10.9k, about three times the other phases' prompts. The
run logged 88 context truncations and 151 empty model responses. Ollama truncates
an oversized prompt from the start, where the agent's instructions are, and a
prompt that only just fits leaves no room for the answer.

`from_config` derives a budget from the configured context: `ollama.num_ctx` when
set, else `prompt_budget.model_context_tokens`, minus `prompt_budget.answer_tokens`
for the answer. Agents use `for_run`, a DiscoveredBudget
resolved before each prompt against the window the model's server reports
(llama-server GET /props n_ctx, Ollama GET /api/ps, POST /api/show for a cloud
model). A smaller reported window overrides the configured one; with neither, the
prompt is fitted to `prompt_budget.unknown_context_tokens`, never sent unfitted.

`fit_agent_prompts` leaves a prompt that fits unchanged. Otherwise it applies the
steps below in order, re-measuring after each, and stops as soon as it fits:

1. drop the retrieved methodology notes (general guidance, not exchange evidence);
2. drop shared rules that do not apply to this agent and exchange;
3. drop specialty sections that nothing in this exchange matches;
4. drop the prior-findings context;
5. shorten the request/response bodies, down to `_MIN_BODY_CHARS`;
6. shorten the specialty text;
7. shorten the bodies further, down to nothing.

Every cut is marked in the prompt itself and listed in the returned record, which
`BaseAgent.run` stores as `AgentReport.prompt_fit`. A prompt still over budget after
step 7 is sent with `fits: False` in that record, never cut further.

Token counts are estimated, not tokenized: the model's tokenizer is not available
offline. `estimate_tokens` was calibrated against gemma4's prompt_eval_count on
fixture prompts (agent system prompts, JSON/HTML capture-review user prompts,
minified JS, base64, hex, prose). It came out at 0.96-1.32 times the real count,
whereas a characters/4 rule undercounts JSON by 40%. Prompts are measured as sent
(after security.sanitize_for_inference), with the fence nonce at its worst case.
"""
from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from itertools import pairwise
from typing import TYPE_CHECKING, Any, Protocol

from harness import prompts

if TYPE_CHECKING:
    from harness.models import HttpExchange
    from harness.config_model import Settings

log = logging.getLogger("harness.prompt_budget")


class PromptAgent(Protocol):
    """What fit_agent_prompts reads from an agent: a specialist agent
    (agents.base_agent.BaseAgent) or one family call (agent_families)."""

    @property
    def name(self) -> str: ...
    @property
    def specialty_prompt(self) -> str: ...
    @property
    def input_body_chars(self) -> int | None: ...
    def _prompt_view(self, exchange: Any) -> Any: ...
    def _system_prompt(self) -> str: ...
    def _compose_system_prompt(self, rules: str, specialty: str) -> str: ...
    _user_prompt: Any

_TOKEN_RE = re.compile(r"[A-Z]?[a-z]{2,6}|[A-Za-z]|\d|[^\sA-Za-z\d]")
# Chat-template tokens around the two messages (measured: 16 for gemma4).
_TEMPLATE_TOKENS = 32
DEFAULT_ANSWER_TOKENS = 1024
# Body characters kept before the specialty text itself is shortened (step 5 -> 6).
_MIN_BODY_CHARS = 800
# Specialty characters always kept when step 6 shortens it.
_MIN_SPECIALTY_CHARS = 400


# The user prompt's fence carries a fresh random hex nonce (base_agent), whose
# estimate would otherwise vary from one build to the next and let a fitted
# prompt land over budget on the build actually sent. Each nonce is counted at
# its worst case instead: one token per hex digit.
_NONCE_RE = re.compile(r"(?<=UNTRUSTED-DATA-)[0-9a-fA-F]+")


def estimate_tokens(text: str) -> int:
    """Approximate model tokens in `text`, leaning high (see module docstring)."""
    text = _NONCE_RE.sub(lambda m: "0" * len(m.group()), text or "")
    return len(_TOKEN_RE.findall(text))


def _sent_tokens(system: str, user: str) -> int:
    """Estimated tokens of a system + user prompt as sent: after the provider-
    boundary sanitizer (security.sanitize_for_inference), which may rewrite them."""
    from harness.security import sanitize_for_inference
    system, user = sanitize_for_inference(system, user)
    return estimate_tokens(system) + estimate_tokens(user)


@dataclass(frozen=True)
class PromptBudget:
    context_tokens: int
    answer_tokens: int
    source: str

    @property
    def prompt_tokens(self) -> int:
        """Estimated tokens the system and user prompts may use together."""
        return max(0, self.context_tokens - self.answer_tokens - _TEMPLATE_TOKENS)

    def record(self, original_tokens: int) -> dict:
        return {"context_tokens": self.context_tokens, "source": self.source,
                "budget_tokens": self.prompt_tokens, "original_tokens": original_tokens}


def _settings(config: Any) -> "Settings":
    """The typed settings: a dict is merged over config.yaml's values and parsed
    strictly (a misspelt or wrong-typed key raises ConfigError)."""
    from harness import config_model
    return config_model.settings_from(config)


def from_config(config) -> PromptBudget | None:
    """The prompt budget the config implies, or None when no context is configured.
    `config` is typed settings, a LoadedConfig or a config dict."""
    settings = _settings(config)
    pb = settings.prompt_budget
    num_ctx = settings.ollama.num_ctx
    if num_ctx:
        context, source = int(num_ctx), "ollama.num_ctx"
    elif pb.model_context_tokens:
        context, source = int(pb.model_context_tokens), "prompt_budget.model_context_tokens"
    else:
        return None
    return PromptBudget(context_tokens=context, answer_tokens=_answer_tokens(pb), source=source)


def _answer_tokens(pb) -> int:
    return max(0, int(pb.answer_tokens))


# The window a prompt is fitted to when none is configured and none is
# discovered: Ollama's default context on 0.40.13 (a model not yet loaded loads
# at it unless OLLAMA_CONTEXT_LENGTH is set). Owner value:
# prompt_budget.unknown_context_tokens.
UNKNOWN_CONTEXT_TOKENS = 4096
_fallback_warned: set[tuple[str, int]] = set()


def _positive_int(value) -> int | None:
    return value if type(value) is int and value > 0 else None


def unknown_context_tokens(config) -> int:
    """`prompt_budget.unknown_context_tokens`; anything but a positive integer
    is a config fault."""
    value = _settings(config).prompt_budget.unknown_context_tokens
    if _positive_int(value) is None:
        raise ValueError("invalid prompt_budget config: unknown_context_tokens must be a "
                         f"positive integer, got {value!r}")
    return value


@dataclass(frozen=True)
class DiscoveredBudget:
    """A prompt budget seeded per call from the context window the
    model's server reports (OllamaClient.discovered_context_window), so no
    prompt is sent unfitted. `configured` (ollama.num_ctx or
    prompt_budget.model_context_tokens) is an operator-declared ceiling: a
    smaller discovered window wins. With neither, the prompt is fitted to
    `fallback_tokens` (capped by the model's trained maximum when /api/show
    reports one), never sent as is."""
    answer_tokens: int
    fallback_tokens: int
    configured: PromptBudget | None = None

    async def resolve(self, client, model: str) -> PromptBudget:
        info = {}
        probe = getattr(client, "discovered_context_window", None)
        if probe is not None:
            try:
                info = await probe(model)
            except Exception as e:  # boundary: discovery is advisory: fall back, never send unfitted
                log.debug("context window discovery failed: %s", type(e).__name__)
        info = info if isinstance(info, dict) else {}
        window = _positive_int(info.get("window"))
        source = info.get("source") if isinstance(info.get("source"), str) else "server"
        configured = self.configured
        model_max = _positive_int(info.get("model_max"))
        if configured is not None:
            if window and window < configured.context_tokens:
                return PromptBudget(window, configured.answer_tokens, f"discovered:{source}")
            if not window and model_max and model_max < configured.context_tokens:
                return PromptBudget(model_max, configured.answer_tokens, "discovered:model_max")
            return configured
        if window:
            return PromptBudget(window, self.answer_tokens, f"discovered:{source}")
        fallback = min(self.fallback_tokens, model_max) if model_max else self.fallback_tokens
        if (str(model), fallback) not in _fallback_warned:
            _fallback_warned.add((str(model), fallback))
            log.warning("context window of %s unknown (ollama.num_ctx unset, none reported): "
                        "prompts are fitted to %d tokens (prompt_budget.unknown_context_tokens). "
                        "Set ollama.num_ctx to the real window.", model, fallback)
        return PromptBudget(fallback, self.answer_tokens,
                            "fallback:prompt_budget.unknown_context_tokens")


def for_run(config) -> DiscoveredBudget:
    """The budget spec agents resolve before each prompt."""
    settings = _settings(config)
    return DiscoveredBudget(answer_tokens=_answer_tokens(settings.prompt_budget),
                            fallback_tokens=unknown_context_tokens(settings),
                            configured=from_config(settings))


async def resolve(budget, client, model: str) -> "PromptBudget | None":
    """A PromptBudget for one call: a DiscoveredBudget is resolved against
    `client`; a PromptBudget (or None, a caller that opted out) is returned as is."""
    if isinstance(budget, DiscoveredBudget):
        return await budget.resolve(client, model)
    return budget


# --- relevance -------------------------------------------------------------

_WORD_RE = re.compile(r"[a-z][a-z0-9]{3,}")
_STOPWORDS = frozenset("""
about above after again against also always another anything appear appears based
because before being below between both cannot could does doing during each either
else even every example field fields from have here however into itself just like
look looks many might more most must never none only other otherwise over same
should show shown since some such than that their them then there these they this
those through under until upon very what when where whether which while will with
within without would your yours
request requests response responses header headers value values parameter parameters
endpoint endpoints application server user users http https test tests testing check
checks vulnerability vulnerabilities security attack attacker attackers potential
possible finding findings report evidence confidence
""".split())

# A software name directly followed by a version ("nginx/1.18.0", "jquery@3.5.1",
# "Express 4.17"): the shared CVE/components rule applies to such an exchange.
_VERSION_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_.+-]*[/@ ]v?\d+\.\d+")
# Agents whose specialty is reporting components keep that rule regardless.
_COMPONENT_AGENTS = frozenset({"recon", "info_disclosure"})
_RELEVANCE_BODY_CHARS = 20000

# Shared-rule bullets that only apply to some agents/exchanges, by their opening
# words in prompts.common_rules(). A bullet not listed here is always kept, so
# a rule added later is never dropped by this module.
_RULE_COMPONENTS = "- Do NOT claim that a specific software version"
_RULE_PARAMETER = "- parameter_name is the exact name"
_RULE_NAMES = {"components_cve": "the rule on CVE claims and component versions",
               "parameter": "the parameter_name/parameter_location rule"}
_HEADING_RE = re.compile(r"^[A-Z][A-Z0-9 /&()\-.,']{3,}:\s*$", re.M)


def _exchange_text(exchange: "HttpExchange") -> str:
    parts = [exchange.method or "", exchange.url or ""]
    for headers in (exchange.request_headers, exchange.response_headers):
        parts.extend(f"{k}: {v}" for k, v in (headers or {}).items())
    parts.append((exchange.request_body or "")[:_RELEVANCE_BODY_CHARS])
    parts.append((exchange.response_body or "")[:_RELEVANCE_BODY_CHARS])
    return "\n".join(parts)


def _words(text: str) -> set[str]:
    return set(_WORD_RE.findall(text.lower())) - _STOPWORDS


def _has_inputs(exchange: "HttpExchange") -> bool:
    from urllib.parse import urlsplit
    parts = urlsplit(exchange.url or "")
    cookie = any(k.lower() == "cookie" for k in (exchange.request_headers or {}))
    return bool(parts.query or exchange.request_body or cookie or re.search(r"\d", parts.path))


def _shows_version(exchange: "HttpExchange") -> bool:
    text = "\n".join(f"{k}: {v}" for k, v in (exchange.response_headers or {}).items())
    text += "\n" + (exchange.response_body or "")[:_RELEVANCE_BODY_CHARS]
    return bool(_VERSION_RE.search(text))


def relevant_rules(rules: str, agent: PromptAgent, exchange: "HttpExchange") -> tuple[str, list[str]]:
    """`rules` without the bullets that do not apply here, and the dropped bullets' keys.

    - the CVE/components rule needs a version banner in the response, unless the
      agent's own specialty is reporting components;
    - the parameter rule needs an input in the request (query, body, cookie or an
      id-like path segment), and never applies to a header-only agent."""
    head, sep, body = rules.partition("\nRules:\n")
    if not sep:
        return rules, []
    bullets = re.split(r"\n(?=- )", body)
    kept, dropped = [], []
    for bullet in bullets:
        # A family call (agent_families) names its members: the components rule
        # stays when any member reports components.
        members = getattr(agent, "member_names", (agent.name,))
        if bullet.startswith(_RULE_COMPONENTS) and _COMPONENT_AGENTS.isdisjoint(members) \
                and not _shows_version(exchange):
            dropped.append("components_cve")
        elif bullet.startswith(_RULE_PARAMETER) and (
                agent.input_body_chars is not None or not _has_inputs(exchange)):
            dropped.append("parameter")
        else:
            kept.append(bullet)
    if not dropped:
        return rules, []
    names = "; ".join(_RULE_NAMES[key] for key in dropped)
    kept[-1] = kept[-1].rstrip("\n")
    kept.append(f"- [Omitted as not applicable to this exchange, to fit the model context "
                f"window: {names}.]\n")
    return head + sep + "\n".join(kept), dropped


def _by_member(text: str, headings: tuple[str, ...]) -> list[str]:
    """`text` cut before each of `headings` (a family's member headings) but the first."""
    starts = sorted({at for h in headings if (at := text.find(h)) >= 0})
    return [text[a:b] for a, b in pairwise([0, *starts[1:], len(text)])]


def relevant_specialty(specialty: str, exchange: "HttpExchange",
                       headings: tuple[str, ...] = ()) -> tuple[str, list[str]]:
    """`specialty` without its headed sections that share no keyword with the
    exchange, and the omitted headings (see omitted_sections_note). With a family's member
    `headings` each member's text is filtered on its own, so a section left out at the end
    of one does not take the start of the next with it.

    Only prompts written as `HEADING:` sections are filtered; the text before the
    first heading is always kept, and a prose-only specialty is returned as is."""
    members = _by_member(specialty, headings)
    if len(members) > 1:
        parts = [relevant_specialty(m, exchange) for m in members]
        dropped = [name for _text, names in parts for name in names]
        return ("".join(text for text, _names in parts), dropped) if dropped else (specialty, [])
    heads = list(_HEADING_RE.finditer(specialty))
    if not heads:
        return specialty, []
    exchange_words = None
    kept = [specialty[:heads[0].start()]]
    omitted = []
    for i, head in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(specialty)
        section = specialty[head.start():end]
        if exchange_words is None:
            exchange_words = _words(_exchange_text(exchange))
        if _words(section) & exchange_words:
            kept.append(section)
        else:
            omitted.append(head.group(0).strip().rstrip(":"))
    if not omitted:
        return specialty, []
    return "".join(kept).rstrip("\n") + "\n", omitted


def omitted_sections_note(omitted: list[str]) -> str:
    if not omitted:
        return ""
    return ("\n[Sections omitted to fit the model context window, because nothing in this "
            "exchange matched them: " + "; ".join(omitted) + ".]\n")


def _shorten(text: str, keep: int) -> str:
    if len(text) <= keep:
        return text
    return (text[:keep].rstrip() + f"\n...[{len(text) - keep} more characters of this "
            "guidance omitted to fit the model context window]\n")


def _shorten_shares(text: str, keep: int, headings: tuple[str, ...]) -> str:
    """`_shorten` for a text of several specialties, one behind each heading: each keeps an
    equal share, and what a short one leaves goes to the others. Cutting the end off instead
    would leave the last specialties out of the prompt altogether."""
    pieces = _by_member(text, headings)
    if len(text) <= keep or len(pieces) < 2:
        return _shorten(text, keep)
    left, shares = keep, [0] * len(pieces)
    for rank, i in enumerate(sorted(range(len(pieces)), key=lambda i: len(pieces[i]))):
        shares[i] = min(len(pieces[i]), left // (len(pieces) - rank))
        left -= shares[i]
    kept = [p if share >= len(p) else p[:share].rstrip() + "...\n" for p, share in zip(pieces, shares, strict=True)]
    return ("".join(kept) + f"\n[{len(text) - keep} more characters of these specialties' guidance "
            "omitted to fit the model context window; report on each of them all the same.]\n")


# --- agent prompts ---------------------------------------------------------

# Character resolution of the length searches below: a cut keeps within this many
# characters of the most that fits, for about half the rebuilds of an exact search.
_SEARCH_STEP = 64


def _largest_fitting(lo: int, hi: int, fits_at) -> int:
    """The largest n in [lo, hi], to within _SEARCH_STEP, for which `fits_at(n)`;
    `fits_at(lo)` is known to hold."""
    while hi - lo > _SEARCH_STEP:
        mid = (lo + hi + 1) // 2
        if fits_at(mid):
            lo = mid
        else:
            hi = mid - 1
    return lo

def _prompt_body_lengths(view) -> dict[str, int]:
    """Body lengths as base_agent._user_prompt cuts them: those of its _prompt_view
    (sanitized, secrets redacted), so a record's original_chars matches the
    "N more characters" marker in the prompt."""
    return {"request_body": len(view.request_body or ""),
            "response_body": len(view.response_body or "")}


def fit_agent_prompts(agent: PromptAgent, exchange: "HttpExchange", body_chars: int,
                      prior_context: str, budget: PromptBudget, *,
                      retrieved: str | None = None) -> tuple[str, str, dict | None]:
    """(system_prompt, user_prompt, record) for `agent` on `exchange`, within
    `budget`. `record` is None when the full prompts already fit. `retrieved` is the
    methodology-notes text an async caller fetched once (BaseAgent.fetch_knowledge);
    every rebuild below reuses it instead of reading the store again."""
    # One sanitized view for every rebuild below: sanitizing a large body is
    # most of the cost of building a user prompt.
    view = agent._prompt_view(exchange)
    system = agent._system_prompt()
    user = agent._user_prompt(view, body_chars, prior_context, retrieved=retrieved)
    original = _sent_tokens(system, user)
    if original <= budget.prompt_tokens:
        return system, user, None
    fit = _PromptFit(agent=agent, view=view, body_chars=body_chars, budget=budget,
                     retrieved=retrieved, original=original, system=system, user=user,
                     rules=prompts.common_rules(), specialty=agent.specialty_prompt,
                     prior=prior_context, body=body_chars)
    if _drop_unneeded_parts(fit, exchange, prior_context):
        return fit.done()
    return _cut_lengths(fit)


@dataclass
class _PromptFit:
    """One fit_agent_prompts call: what is being cut, the prompts last built and the
    record of what was elided."""
    agent: Any
    view: Any
    body_chars: int
    budget: PromptBudget
    retrieved: str | None
    original: int
    system: str
    user: str
    rules: str
    specialty: str
    prior: str
    body: int
    sections: list = field(default_factory=list)
    knowledge: bool = True
    omitted: list = field(default_factory=list)
    elided: list[dict] = field(default_factory=list)
    bodies: dict = field(default_factory=dict)
    longest: int = 0

    def build(self) -> tuple[str, str, int]:
        s = self.agent._compose_system_prompt(
            self.rules, self.specialty + omitted_sections_note(self.sections))
        u = self.agent._user_prompt(self.view, self.body, self.prior,
                                    include_knowledge=self.knowledge,
                                    context_fit=self.body < self.body_chars,
                                    omitted=self.omitted, retrieved=self.retrieved)
        return s, u, _sent_tokens(s, u)

    def fits(self) -> bool:
        self.system, self.user, total = self.build()
        return total <= self.budget.prompt_tokens

    def done(self) -> tuple[str, str, dict]:
        budget = self.budget
        total = _sent_tokens(self.system, self.user)
        record = budget.record(self.original)
        record.update(fitted_tokens=total, fits=total <= budget.prompt_tokens, elided=self.elided,
                      system_prompt_version=hashlib.sha256(self.system.encode()).hexdigest()[:12])
        if not record["fits"]:
            log.warning("%s prompt is still %d estimated tokens over the %d-token budget "
                        "after fitting; sending it anyway", self.agent.name,
                        total - budget.prompt_tokens, budget.prompt_tokens)
        return self.system, self.user, record

    def cut_bodies(self, floor: int) -> bool:
        """Largest body budget in [floor, longest) that fits; True when found."""
        if self.longest <= floor:
            return False
        self.body = floor
        if not self.fits():
            return False

        def fits_at(n: int) -> bool:
            self.body = n
            return self.fits()
        self.body = _largest_fitting(floor, self.longest - 1, fits_at)
        self.fits()
        return True

    def body_record(self) -> None:
        self.elided[:] = [e for e in self.elided if e["part"] not in self.bodies]
        self.elided.extend({"part": part, "original_chars": n, "kept_chars": self.body}
                           for part, n in self.bodies.items() if n > self.body)


def _drop_unneeded_parts(fit: _PromptFit, exchange, prior_context: str) -> bool:
    """Drop, in order, the parts that can go whole; True once the prompts fit."""
    agent = fit.agent
    # 1. methodology notes
    knowledge_tokens = estimate_tokens(fit.user) - estimate_tokens(
        agent._user_prompt(fit.view, fit.body_chars, prior_context, include_knowledge=False))
    if knowledge_tokens > 0:
        fit.knowledge = False
        fit.omitted = ["methodology notes"]
        fit.elided.append({"part": "methodology_notes", "tokens": knowledge_tokens})
        if fit.fits():
            return True

    # 2. shared rules that do not apply
    rules, dropped = relevant_rules(prompts.common_rules(), agent, exchange)
    if dropped:
        fit.rules = rules
        fit.elided.append({"part": "shared_rules", "omitted": dropped})
        if fit.fits():
            return True

    # 3. specialty sections nothing in the exchange matches
    specialty, omitted = relevant_specialty(agent.specialty_prompt, exchange,
                                             getattr(agent, "member_headings", ()))
    if omitted:
        fit.specialty, fit.sections = specialty, omitted
        fit.elided.append({"part": "specialty_sections", "omitted": omitted})
        if fit.fits():
            return True

    # 4. prior findings
    if prior_context:
        fit.prior = ""
        fit.omitted = fit.omitted + ["prior findings on this host"]
        fit.elided.append({"part": "prior_findings",
                           "lines": len([l for l in prior_context.splitlines() if l.strip()])})
        if fit.fits():
            return True
    return False


def _cut_lengths(fit: _PromptFit) -> tuple[str, str, dict]:
    """Shorten the bodies and the specialty text until the prompts fit, or as far as
    they go."""
    fit.bodies = _prompt_body_lengths(fit.view)
    fit.longest = min(fit.body_chars, max(fit.bodies.values()))

    # 5. bodies, down to _MIN_BODY_CHARS
    floor = min(_MIN_BODY_CHARS, fit.longest)
    if fit.cut_bodies(floor):
        fit.body_record()
        return fit.done()
    if fit.longest > floor:
        fit.body = floor
        fit.body_record()

    # 6. specialty text
    if len(fit.specialty) > _MIN_SPECIALTY_CHARS and _cut_specialty_text(fit):
        return fit.done()

    # 7. bodies, down to nothing
    if fit.body > 0 and any(n > 0 for n in fit.bodies.values()):
        fit.cut_bodies(0) or fit.fits()
        fit.body_record()
    else:
        fit.fits()
    return fit.done()


def _cut_specialty_text(fit: _PromptFit) -> bool:
    """Shorten the specialty text to the most that fits, down to
    _MIN_SPECIALTY_CHARS; True when the prompts then fit."""
    full = fit.specialty
    headings = getattr(fit.agent, "member_headings", ())

    def fits_at(n: int) -> bool:
        fit.specialty = _shorten_shares(full, n, headings)
        return fit.fits()
    lo = _MIN_SPECIALTY_CHARS
    if fits_at(lo):
        lo = _largest_fitting(lo, len(full) - 1, fits_at)
    fit.specialty = _shorten_shares(full, lo, headings)
    fit.elided.append({"part": "specialty_text", "original_chars": len(full), "kept_chars": lo})
    return fit.fits()
