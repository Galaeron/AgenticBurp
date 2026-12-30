from __future__ import annotations
import asyncio
import functools
from abc import ABC, abstractmethod
from typing import NamedTuple

from harness.ollama_client import OllamaClient, OllamaError, staged
from harness.models import (HttpExchange, AgentReport, Finding, ComponentCandidate, sanitize_agent_finding,
                            request_body_is_placeholder, session_principal_ids)
from harness import backup_models, knowledge
import secrets

from harness import prompts, security
from harness.prompt_validator import ValidationConfig

# Per-body-field line budget for _user_prompt's trunc() helper, derived
# from (not duplicating) the prompt validator's own max_user_prompt_lines
# so the two stay coordinated -- see trunc()'s comment for the live bug
# this exists to prevent. Reserves a generous fixed allowance for the
# template's own markup/labels, redacted headers, and prior-findings/
# knowledge-retrieval blocks when present, and splits what's left evenly
# between request_body and response_body (the two fields that can
# actually be arbitrarily long).
_PROMPT_OVERHEAD_LINES = 60
_MAX_BODY_LINES = max(10, (ValidationConfig().max_user_prompt_lines - _PROMPT_OVERHEAD_LINES) // 2)


class AgentReplySchemaError(ValueError):
    """A model reply that parsed as JSON but is not the agent reply schema."""


def required_findings(parsed) -> list:
    """The reply's `findings` list. A reply without that key (e.g. `{}`) or with a
    non-list value (`{"findings": {}}`, null, a string) is a schema failure, not
    a clean miss (X08): it must surface as the agent's raw_error instead of an
    empty, healthy-looking report."""
    if not isinstance(parsed, dict) or "findings" not in parsed:
        raise AgentReplySchemaError("model reply has no 'findings' key")
    if not isinstance(parsed["findings"], list):
        raise AgentReplySchemaError("model reply 'findings' is not a list")
    return parsed["findings"]


def _item_fault(error: Exception, model_type) -> str:
    """What was wrong with one reply item, in harness words: the model's own text (values,
    unknown field names) is never repeated."""
    from pydantic import ValidationError
    if not isinstance(error, ValidationError):
        return "not an object"
    faults = []
    for e in error.errors(include_url=False, include_input=False, include_context=False):
        name = str(e["loc"][0]) if e["loc"] else ""
        faults.append(f"{name if name in model_type.model_fields else 'a field'}: {e['type']}")
    return ", ".join(dict.fromkeys(faults))


def reply_items(parsed, principals: frozenset[str] = frozenset()) -> tuple[list, list, list[str]]:
    """(findings, components, dropped) of a model reply, each item validated on its own:
    a malformed one costs itself, not the others. `dropped` has one line per item left out.
    Raises AgentReplySchemaError when the reply is not the schema at all, or when it had
    findings and none of them validates."""
    raw_findings = required_findings(parsed)
    dropped: list[str] = []

    def keep(kind: str, raw_items: list, model_type, build) -> list:
        kept = []
        for number, raw in enumerate(raw_items, 1):
            try:
                kept.append(build(raw))
            except (ValueError, TypeError, AttributeError) as e:     # pydantic's error is a ValueError
                dropped.append(f"{kind} {number} of {len(raw_items)} ({_item_fault(e, model_type)})")
        return kept

    # An agent's raw JSON is untrusted model output -- strip every harness-owned authority
    # field (confirmed, proof_id, case_id, review_verdict, ...) before it becomes a Finding.
    # Only the deterministic validator pipeline (orchestrator_confirm) may set confirmed=True,
    # always alongside a linked proof_id/case_id. vulnerability_class is kept verbatim.
    findings = keep("finding", raw_findings, Finding,
                    lambda f: Finding(**sanitize_agent_finding(f, principals=principals)))
    if raw_findings and not findings:
        raise AgentReplySchemaError(f"no finding of the reply validates: {'; '.join(dropped[:5])}")
    raw_components = parsed.get("components") or []
    if not isinstance(raw_components, list):
        dropped.append("components (not a list)")
        raw_components = []
    components = keep("component", raw_components, ComponentCandidate, lambda c: ComponentCandidate(**c))
    return findings, components, dropped

import re as _re
# Weakness #13: when a body is truncated to a prefix, high-signal security content
# (an HTML XSS sink, a stack trace, a SQL error) that lives BEYOND the prefix would
# be silently lost. These markers let trunc() surface a small excerpt around the
# first such marker in the truncated region so the agent still sees the evidence.
_SIGNAL_RE = _re.compile(
    r"(<script|onerror=|onload=|onmouseover=|javascript:|<iframe|<svg|document\.cookie|"
    r"Traceback \(most recent|Exception|stack trace|SQLSTATE|SQL syntax|ORA-\d|"
    r"fatal error|Warning:|Notice:|<b>Fatal|DEBUG = True|Werkzeug|at [\w.$]+\([\w.]+:\d+\)|"
    r"http-equiv)",
    _re.IGNORECASE)


def _high_signal_slice(body: str, start: int, window: int = 400) -> str:
    """A short excerpt around the first high-signal marker at/after `start`, or ""."""
    if not body or start >= len(body):
        return ""
    m = _SIGNAL_RE.search(body, start)
    if not m:
        return ""
    a = max(start, m.start() - window // 2)
    return body[a:a + window]


# quarantine/fencing layer. _user_prompt already wraps the exchange in a
# random-nonce boundary so a target response can't reliably predict the
# real fence text; this closes the remaining gap -- an attacker doesn't need
# to predict the exact nonce to attempt a breakout, only the SHAPE of it. Any
# substring inside untrusted content that merely *looks like* one of our fence
# markers (right shape, wrong or even right nonce) is neutralized before it is
# placed inside the fenced block, so it can never be mistaken by a downstream
# reader (human or model) for the real, harness-authored boundary. This is
# defense-in-depth alongside the nonce, not a replacement for it.
_FENCE_SHAPE_RE = _re.compile(r"<{2,}\s*UNTRUSTED-DATA-[0-9a-fA-F]+\s*>{2,}", _re.IGNORECASE)


def _neutralize_fence_breakout(s: str) -> str:
    """Defang any fence-shaped token inside untrusted content so it cannot be
    read as the real boundary marker. Neutralization corrupts the delimiter's
    own syntax (splits the angle-bracket run with a zero-width-ish marker)
    rather than deleting the text, so the underlying evidence -- the fact that
    the target tried this -- stays visible to the agent as data."""
    if not s:
        return s
    return _FENCE_SHAPE_RE.sub(lambda m: "[quarantined-fence-marker]" + m.group(0).replace("<", "").replace(">", ""), s)


def new_fence_marker() -> str:
    """A fresh random-nonce boundary marker, the shape _FENCE_SHAPE_RE defangs and
    prompt_budget counts at its worst case. Shared by the passive agents' user
    prompt and the iterative agent's fence (iterative_fence.py)."""
    return f"<<<UNTRUSTED-DATA-{secrets.token_hex(8)}>>>"


PLACEHOLDER_BODY_PROMPT = prompts.section("user_prompt.md", "placeholder_body")


class _PromptView(NamedTuple):
    """An exchange as the user prompt shows it (BaseAgent._prompt_view)."""
    exchange: HttpExchange      # security.sanitized_exchange copy
    url: str
    headers_req: str
    headers_resp: str
    request_body: str
    response_body: str


def _truncate_body(s: str, max_body_chars: int, *, context_fit: bool) -> str:
    """A body cut to the prompt's caps, with a note saying what was cut.

    Two independent caps, both enforced: max_body_chars (config-
    driven, keeps context windows sane) and _MAX_BODY_LINES
    (fixed, keeps this field from blowing the prompt validator's
    own line-count ceiling -- see its definition for why these
    two limits don't otherwise coordinate). Line-count is
    checked AFTER char truncation, not instead of it: found
    live, a source-code response body (path traversal reading
    the app's own .py file) truncated cleanly to max_body_chars
    (6000) but that slice alone was still 218 lines -- source
    code runs far more lines-per-char than prose -- which blew
    the validator's 200-line cap and failed EVERY dispatched
    agent's prompt validation for that exchange, silently
    producing zero findings for a real, live vulnerability."""
    orig = s
    char_truncated = len(s) > max_body_chars
    if char_truncated:
        s = s[:max_body_chars]

    lines = s.split("\n")
    line_truncated = len(lines) > _MAX_BODY_LINES
    if line_truncated:
        s = "\n".join(lines[:_MAX_BODY_LINES])

    if not char_truncated and not line_truncated:
        return s
    notes = []
    if char_truncated and context_fit:
        notes.append(f"{len(orig) - max_body_chars} more characters omitted "
                     "to fit the model context window")
    elif char_truncated:
        notes.append("truncated by character limit")
    if line_truncated:
        notes.append(f"truncated, {len(lines) - _MAX_BODY_LINES} more lines")
    out = s + "\n...[" + "; ".join(notes) + "]"
    # #13: don't let a high-signal sink/error beyond the prefix vanish.
    if char_truncated:
        excerpt = _high_signal_slice(orig, start=max_body_chars)
        if excerpt and excerpt not in s:
            out += "\n...[relevant excerpt from the truncated region]:\n" + excerpt
    return out


def _truncate_and_fence(s: str, max_body_chars: int, *, context_fit: bool) -> str:
    """Neutralization runs AFTER the truncation -- both caps (char and
    line) and the high-signal-slice excerpt are computed against the
    real, un-neutralized body first. Only the already-truncated/sliced
    RESULT is then defanged for fence-shaped tokens, so the caps and
    Weakness #13's excerpt behavior are unchanged."""
    return _neutralize_fence_breakout(_truncate_body(s, max_body_chars, context_fit=context_fit))


class BaseAgent(ABC):
    name: str = "base"

    # P1.14 -- per-agent tactical guide: concrete, ordered "what to actually try
    # on this exchange" steps, distinct from `specialty_prompt` (which describes
    # what the class of bug LOOKS like). Empty by default -- a base/unspecialized
    # agent has no tactics to add, and an empty guide is never silently padded
    # with filler. Each concrete agent overrides this with its own short,
    # numbered playbook. Loaded into the system prompt on every dispatch (see
    # _system_prompt/run below), same lifecycle as specialty_prompt.
    tactical_guide: str = ""

    # E8 -- optional per-agent cap on how many response/request BODY characters
    # this agent's user prompt carries, applied as min(max_body_chars, cap) (see
    # _body_budget). None (the default) means the shared max_body_chars applies
    # unchanged. Only set it on an agent whose verdict is judged from headers
    # (cors, csp): a bigger body adds prompt tokens without adding evidence for
    # it. An agent that reads the body (reflections, debug pages, listings)
    # must leave it None. Truncation itself is unchanged -- a body cut by this
    # smaller budget still gets the _high_signal_slice excerpt.
    input_body_chars: int | None = None

    # Context-window budget (harness/prompt_budget.py), set by AgentManager to a
    # DiscoveredBudget (the window the model's server reports, capped by
    # `ollama.num_ctx` / `prompt_budget.model_context_tokens`, else
    # `prompt_budget.unknown_context_tokens`). An oversized prompt is fitted,
    # with every cut marked in it and recorded in AgentReport.prompt_fit. None
    # (an agent built outside AgentManager) sends the prompts unchanged.
    prompt_budget = None

    def __init__(self, ollama: OllamaClient, model: str, temperature: float = 0.1):
        self.ollama = ollama
        self.model = model
        self.temperature = temperature

    def _body_budget(self, max_body_chars: int) -> int:
        """Body-character budget this agent's prompt uses: the shared
        `max_body_chars`, lowered to `input_body_chars` when the agent sets
        one. Never raises the budget above `max_body_chars`."""
        if self.input_body_chars is None:
            return max_body_chars
        return min(max_body_chars, self.input_body_chars)

    @staticmethod
    def _reported_body_budget(budget: int, max_body_chars: int) -> int | None:
        """What AgentReport.input_body_chars records: the budget actually used,
        only when it differs from the shared `max_body_chars` (None otherwise,
        so an unrestricted agent's report is unchanged)."""
        return budget if budget != max_body_chars else None

    @property
    @abstractmethod
    def specialty_prompt(self) -> str:
        """Vulnerability-class-specific guidance appended to the common rules.
        Built-in agents set it (and `tactical_guide`) from harness/prompts/agents/<name>.md."""
        raise NotImplementedError

    def _system_prompt(self) -> str:
        return self._compose_system_prompt(prompts.common_rules(), self.specialty_prompt)

    def _compose_system_prompt(self, rules: str, specialty: str) -> str:
        """The system prompt from (possibly fitted) shared rules and specialty text."""
        prompt = rules + prompts.section("system_prompt.md", "specialty_heading") + specialty
        if self.tactical_guide:
            prompt += prompts.section("system_prompt.md", "tactical_heading") + self.tactical_guide
        return prompt

    def _prompt_version(self) -> str:
        """Short hash of the exact system prompt, so a persisted finding
        can be traced to precisely which prompt produced it -- automatic,
        never goes stale the way a hand-maintained version string would
        the moment someone edits a prompt and forgets to bump it. Folds in
        the tactical guide too (it's part of _system_prompt), so a guide
        edit bumps the version exactly like a specialty_prompt edit would."""
        import hashlib
        return hashlib.sha256(self._system_prompt().encode()).hexdigest()[:12]

    def _guide_version(self) -> str:
        """Short hash of JUST this agent's tactical_guide text (P1.14's own
        "versioned" requirement) -- independent of prompt_version so a guide
        can be inspected/compared across agents without pulling in the whole
        system prompt. "" (not a hash of "") when there is no guide, so an
        unspecialized agent's absence of tactics is never mistaken for a
        real, empty-string guide that happens to hash to something."""
        if not self.tactical_guide:
            return ""
        import hashlib
        return hashlib.sha256(self.tactical_guide.encode()).hexdigest()[:12]

    def _prompt_view(self, exchange: HttpExchange) -> "_PromptView":
        """The sanitized, redacted parts of `exchange` the user prompt shows.
        prompt_budget.fit_agent_prompts builds one per fit and reuses it across
        its rebuilds: sanitizing a large body dominates the cost of a build."""
        raw = exchange
        exchange = security.sanitized_exchange(raw)       # cached per exchange content

        def build() -> dict:
            headers_req = "\n".join(f"{k}: {v}" for k, v in security.redact_headers(exchange.request_headers).items())
            headers_resp = "\n".join(f"{k}: {v}" for k, v in security.redact_headers(exchange.response_headers).items())
            headers_req = _neutralize_fence_breakout(headers_req)
            headers_resp = _neutralize_fence_breakout(headers_resp)

            # Header redaction above only withholds secrets carried
            # in HEADERS. A secret can also ride in the URL's query string
            # (?token=...) or in a request/response BODY field -- including
            # nested inside another object -- so redact those by FIELD/PARAM
            # NAME the same way, before truncation/fencing. This never touches
            # a non-secret field, so an injection payload elsewhere in the URL
            # or body (e.g. a SQLi/XSS payload in a "q"/"search" param) still
            # reaches the model verbatim -- see security.redact_secrets_in_url/
            # redact_secrets_in_body for the (best-effort, not guaranteed)
            # secret-name-only scope.
            return {
                "url": security.redact_secrets_in_url(exchange.url),
                "headers_req": headers_req,
                "headers_resp": headers_resp,
                "request_body": security.redact_secrets_in_body(exchange.request_body),
                "response_body": security.redact_secrets_in_body(exchange.response_body),
            }

        # The strings above depend only on the exchange's content, not on the
        # agent, so every agent routed this exchange shares one build.
        return _PromptView(exchange=exchange,
                           **security.cached_exchange_view("prompt_view", raw, build))

    def _knowledge_text(self, exchange: HttpExchange,
                        knowledge_members: list[str] | None = None, *, principal: str = "") -> str:
        """The raw methodology notes for this agent's prompt (or, with
        `knowledge_members`, for a family call). Reads stored notes from the store,
        so an async caller runs it through fetch_knowledge.

        Stored legacy/manual notes have no captured-principal attribution. A scoped
        passive analysis uses only the shared built-in methodology; exact-owned
        findings arrive through its filtered prior_context. `principal` is the
        analysis' captured principal (LedgerAttribution.principal), "" when unscoped."""
        include_external = not principal
        if knowledge_members is None:
            return knowledge.retrieve(self.name, exchange, include_external=include_external)
        return knowledge.retrieve_for_family(knowledge_members, exchange,
                                             include_external=include_external)

    async def fetch_knowledge(self, exchange: HttpExchange,
                              knowledge_members: list[str] | None = None, *,
                              principal: str = "") -> str:
        """_knowledge_text read once, in a worker thread (the store is SQLite: a read
        on the event loop blocks every coroutine). Its result is passed to each
        _user_prompt rebuild as `retrieved=`, so prompt fitting reads the store once.
        The captured principal is passed by argument."""
        return await asyncio.to_thread(functools.partial(
            self._knowledge_text, exchange, knowledge_members, principal=principal))

    def _user_prompt(self, exchange: HttpExchange, max_body_chars: int, prior_context: str = "",
                     *, include_knowledge: bool = True, context_fit: bool = False,
                     omitted: list[str] | tuple = (),
                     knowledge_members: list[str] | None = None,
                     retrieved: str | None = None) -> str:
        """`include_knowledge=False` leaves out the methodology notes; `context_fit` marks a
        body cut as made to fit the context window; `omitted` names the parts left
        out for it (prompt_budget.fit_agent_prompts). The defaults are unchanged.
        `exchange` may be a _prompt_view of the exchange, built once for many prompts.
        `knowledge_members` is set only by a family call
        (agent_families.FamilyRunner): the methodology block then covers
        every routed member via knowledge.retrieve_for_family. None (every
        agents-mode call) keeps the per-agent knowledge.retrieve block.
        `retrieved` is that block's raw text, already fetched (fetch_knowledge) by an
        async caller; None reads it here, which reads the store (never on the loop)."""
        view = exchange if isinstance(exchange, _PromptView) else self._prompt_view(exchange)
        exchange = view.exchange
        prior_context = security.sanitize_text(prior_context)

        def trunc_and_fence(s: str) -> str:
            return _truncate_and_fence(s, max_body_chars, context_fit=context_fit)

        headers_req, headers_resp = view.headers_req, view.headers_resp
        exchange_url = view.url
        request_body, response_body = view.request_body, view.response_body

        if request_body_is_placeholder(exchange):
            # r7: a crawler's guessed body ({"name": "probe", ...}) rendered as
            # the request made the model name its keys as vulnerable inputs.
            request_body_text = PLACEHOLDER_BODY_PROMPT
        else:
            request_body_text = trunc_and_fence(request_body) or "(empty)"

        prior_block = ""
        if prior_context:
            prior_block = prompts.render_section("user_prompt.md", "prior_findings",
                                                 prior_context=_neutralize_fence_breakout(prior_context))
        knowledge_block = self._knowledge_block(exchange, include_knowledge=include_knowledge,
                                                knowledge_members=knowledge_members,
                                                retrieved=retrieved)

        # Fence the untrusted region with a FRESH RANDOM nonce per call.
        # A static delimiter (e.g. a literal </exchange-data>) can be spoofed by
        # attacker-controlled response content that simply includes the closing
        # marker followed by its own "instructions", making injected text look
        # like it sits at the trusted level. The nonce is unpredictable and
        # appears only in this harness-authored framing, so content inside the
        # block cannot forge the real boundary. This is a hardening layer on top
        # of prompts.common_rules(), not a security boundary in itself (the real
        # guarantee for the ACTIVE action path is the safety gate / scope).
        fence = new_fence_marker()
        prompt = prompts.render_section(
            "user_prompt.md", "framing",
            fence=fence,
            method=exchange.method,
            url=exchange_url,
            request_headers=headers_req or "(none)",
            request_body=request_body_text,
            response_status=(exchange.response_status if exchange.response_status is not None
                             else "(no response captured)"),
            response_headers=headers_resp or "(none)",
            response_body=trunc_and_fence(response_body) or "(empty)",
            analyst_note=_neutralize_fence_breakout(exchange.analyst_note) or "(none)",
            prior_block=prior_block,
            knowledge_block=knowledge_block,
        )
        if omitted:
            prompt += prompts.render_section("user_prompt.md", "context_fit_note", omitted="; ".join(omitted))
        return prompt

    def _knowledge_block(self, exchange: HttpExchange, *, include_knowledge: bool,
                         knowledge_members: list[str] | None, retrieved: str | None) -> str:
        """The rendered methodology block, or "" when there is none to show."""
        if not include_knowledge:
            retrieved = ""
        else:
            if retrieved is None:
                retrieved = self._knowledge_text(exchange, knowledge_members)
            retrieved = security.sanitize_text(retrieved)
        if not retrieved:
            return ""
        return prompts.render_section("user_prompt.md", "methodology",
                                      retrieved=_neutralize_fence_breakout(retrieved))

    def _emit_hypotheses(self, findings: list[Finding], run_id: str = "",
                         attribution=None) -> None:
        """Record a HYPOTHESIS evidence-ledger event for each finding
        this agent just produced -- the "why was this tested" half of a
        finding's audit trail (evidence_ledger.reconstruct's why_tested).

        INSTRUMENTATION ONLY: this only records; it never changes a
        finding's confidence, severity, or any other field the pipeline
        reads, with one narrow exception explicitly sanctioned by the
        Finding model itself -- `finding_id` ("Producers may supply
        authoritative values" per its docstring in models.py). When a
        finding arrives with no finding_id (the normal case for a
        freshly-parsed agent finding), this stamps one deterministically
        from the finding's own content so the HYPOTHESIS event has a
        stable ref to attach to; orchestrator_confirm._case_for's own
        fallback (`finding.finding_id or evidence._short(...)`) already
        honours a producer-supplied id exactly this way, so a later stage
        setting finding_id first vs. this one first does not change what
        gets computed for an otherwise-identical finding, nor any
        confirmation/severity decision downstream.
        """
        if not findings:
            return
        try:
            from harness import evidence, evidence_ledger
            for idx, finding in enumerate(findings):
                if not finding.finding_id:
                    finding.finding_id = evidence._short(
                        self.name, idx, finding.vulnerability_class, finding.summary,
                        finding.evidence, finding.suggested_test, finding.basis)
                evidence_ledger.emit(
                    evidence_ledger.EventType.HYPOTHESIS, finding.finding_id,
                    f"{self.name}: {finding.vulnerability_class} -- {finding.summary}"[:500],
                    data={
                        "vulnerability_class": finding.vulnerability_class,
                        "confidence": finding.confidence,
                        "severity": finding.severity,
                        "basis": finding.basis,
                        "evidence": (finding.evidence or "")[:1000],
                    },
                    provenance=evidence_ledger.Provenance.capture(
                        model=self.model, prompt_version=self._prompt_version()),
                    run_id=run_id, attribution=attribution,
                )
        except Exception:  # boundary: evidence-ledger bookkeeping; never changes the finding
            pass

    async def run(self, exchange: HttpExchange, max_body_chars: int, prior_context: str = "",
                  effort_budget=None, *, attribution=None) -> AgentReport:
        """
        `attribution` (evidence_ledger.LedgerAttribution) is the analysis this
        call serves: its principal scopes the methodology notes and it owns the
        HYPOTHESIS ledger rows. None outside an analysis.

        `effort_budget` is optional (an effort.EffortBudget) so this
        method still works standalone/in tests without one -- when
        supplied, real token usage from this call is recorded into it
        via chat_json_metered, which is what lets effort.estimate_for_urls
        calibrate against real numbers instead of unmeasured priors.
        """
        # E8: header-only agents carry a smaller body budget than the shared
        # max_body_chars; the report records it (only when it differs) so a
        # reviewer can see the agent was shown a shortened body.
        body_budget = self._body_budget(max_body_chars)
        reported_budget = self._reported_body_budget(body_budget, max_body_chars)
        prompt_fit = None
        try:
            from harness.passive_inference import passive_chat_json
            from harness import prompt_budget
            # AgentManager sets a DiscoveredBudget, resolved here against
            # the window the model's server reports; None (an agent built
            # outside AgentManager) still sends the prompts unfitted.
            budget = await prompt_budget.resolve(self.prompt_budget, self.ollama, self.model)
            retrieved = await self.fetch_knowledge(
                exchange, principal=getattr(attribution, "principal", "") or "")
            if budget is None:
                system_prompt = self._system_prompt()
                user_prompt = self._user_prompt(exchange, body_budget, prior_context,
                                                retrieved=retrieved)
            else:
                try:
                    system_prompt, user_prompt, prompt_fit = prompt_budget.fit_agent_prompts(
                        self, exchange, body_budget, prior_context, budget, retrieved=retrieved)
                except Exception as fit_error:  # boundary: a fitting fault must not cost the agent its run
                    prompt_budget.log.warning("%s prompt fitting failed (%s); sending it unfitted",
                                              self.name, type(fit_error).__name__)
                    system_prompt = self._system_prompt()
                    user_prompt = self._user_prompt(exchange, body_budget, prior_context,
                                                    retrieved=retrieved)
                    prompt_fit = {"fits": False, "error": type(fit_error).__name__, "elided": []}
            parsed = await passive_chat_json(
                staged(self.ollama, self.name), effort_budget, model=self.model,
                system_prompt=system_prompt, user_prompt=user_prompt,
                temperature=self.temperature,
            )
            findings, components, dropped = reply_items(
                parsed, session_principal_ids(getattr(effort_budget, "run", None)))
            self._emit_hypotheses(findings, getattr(effort_budget, "run_id", "") or "",
                                  attribution)
            return AgentReport(agent=self.name, model=backup_models.last_label(self.model), findings=findings, components=components,
                                dropped_items=dropped,
                                prompt_version=self._prompt_version(), guide_version=self._guide_version(),
                                input_body_chars=reported_budget, prompt_fit=prompt_fit)
        except OllamaError as e:
            return AgentReport(agent=self.name, model=self.model, findings=[], raw_error=security.safe_error_summary(e),
                                input_body_chars=reported_budget, prompt_fit=prompt_fit)
        except AgentReplySchemaError as e:  # fixed harness text, no upstream content
            return AgentReport(agent=self.name, model=self.model, findings=[],
                               raw_error=f"{type(e).__name__}: {e}",
                               input_body_chars=reported_budget, prompt_fit=prompt_fit)
        except Exception as e:  # boundary: malformed model output, schema mismatch, etc.
            return AgentReport(
                agent=self.name,
                model=self.model,
                findings=[],
                raw_error=security.safe_error_summary(e),
                input_body_chars=reported_budget,
                prompt_fit=prompt_fit,
            )
