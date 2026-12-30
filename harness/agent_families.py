"""Agent-family routing: the per-agent fan-out collapsed into families
(ablation variant G).

THE DEFAULT: `coordinator.routing_mode: "families"` in harness/config.yaml. The
ablation measured variant G at the per-agent mode's TP (8.8), FP 18.0 vs 19.6,
-23% tokens (one app, one local model). `routing_mode: "agents"`, the full
per-agent fan-out, stays available as the revert state and ablation baseline.

The collapse lives ENTIRELY in the model-call FAN-OUT
(`AgentManager.run_multiple_agents`), NOT in agent SELECTION --
`_choose_agents`/`dispatch` is untouched by this module and stays
byte-for-byte identical in both routing modes. This file only groups the
EXISTING, already-dispatched agent names into families and, when asked,
composes ONE model call for a family instead of one call per member.

- `DEFAULT_FAMILIES`: a reviewable dict grouping existing agent `name`s
  (harness/agents/*.py) into families. This is a SUBSET/GROUPING of
  existing agents -- no new agent module, no new detection class, no new
  prompt content is introduced anywhere in this file. Every member name
  is verified against the live plugin-discovered agent set by
  `verify_family_membership()` (used by harness/test_agent_families.py),
  not just at authoring time.
- `group_dispatched_agents`: splits one exchange's dispatched agent names
  into (routed families, solo fallback agents) -- a family only exists
  for THIS exchange if at least one of its members was actually
  dispatched; a dispatched agent that belongs to no family still runs as
  its own single call, never silently dropped.
- `compose_family_prompt` / `FamilyRunner`: build one system prompt from
  member agents' EXISTING `specialty_prompt`/`tactical_guide` text under
  the shared `prompts.common_rules()`, issue ONE call through the SAME ollama
  client the member agents already use, and parse the findings.

Confirmation parity (hard constraint): downstream routing
(orchestrator_confirm / validators / planner) keys off
`Finding.vulnerability_class` (canonicalized via `categories.canonicalize`),
NEVER off `AgentReport.agent` -- see categories.py's own module docstring
("CANONICAL_CATEGORIES intentionally matches the specialist agent names
... since that mapping (AgentReport.agent) IS reliable ... Category-derived
logic ... should key off this canonical set, not off raw vulnerability_class
strings" -- i.e. the reliable-agent-name property is used for the coverage
ledger, not for finding dispatch). A family call's `AgentReport.agent` is
labeled `"family:<name>"` for observability; each Finding's own
model-authored `vulnerability_class` is preserved verbatim, so a
family-produced finding reaches the identical downstream dispatch as the
same finding produced by its member agent alone.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from harness.agents.base_agent import BaseAgent
    from harness.models import AgentReport, HttpExchange

log = logging.getLogger("harness.agent_families")


# Reviewable grouping of the EXISTING specialist agents into ~6 families,
# following the scoper's proposed split (injection / access_control /
# server_side / config_headers / api_logic / recon_supply). Every name here
# was checked against each agent module's own `name = "..."` class attribute
# (harness/agents/*.py) when this file was written; every one of the 36
# currently-registered agents appears in exactly one family below, and any
# agent added later that isn't listed here simply falls back to running its
# own solo call (see `group_dispatched_agents`) -- it is never dropped.
DEFAULT_FAMILIES: dict[str, list[str]] = {
    "injection": ["sqli", "nosql", "command_injection", "ssti", "xss", "xxe"],
    "access_control": ["idor", "csrf", "oauth", "jwt", "race_condition"],
    "server_side": ["ssrf", "deserialization", "http_request_smuggling",
                     "web_cache_poisoning", "open_redirect", "websocket"],
    "config_headers": ["cors", "csp", "header_injection", "info_disclosure",
                        "crypto"],
    "api_logic": ["api_security", "graphql", "business_logic",
                  "business_logic_enhanced", "ai_security"],
    "recon_supply": ["recon", "subdomain_takeover", "ai_llm", "file_upload"],
}


def verify_family_membership() -> list[str]:
    """Return a list of problems (empty if none): any `DEFAULT_FAMILIES`
    member name that isn't a currently plugin-discovered agent name. Lets a
    test assert the mapping hasn't drifted from the real agent registry,
    rather than trusting the authoring-time comment above."""
    try:
        from harness.agents.plugin import get_plugin_system
        registered = set(get_plugin_system().list_agents())
    except Exception as exc:  # boundary: discovery error is returned as the result's message  # pragma: no cover
        return [f"could not discover registered agents: {exc}"]
    problems = []
    for family, members in DEFAULT_FAMILIES.items():
        for name in members:
            if name not in registered:
                problems.append(f"family {family!r} member {name!r} is not a registered agent")
    return problems


def agent_to_family(families: dict[str, list[str]] | None = None) -> dict[str, str]:
    """Reverse index: agent name -> family name, built fresh each call from
    `families` (defaults to `DEFAULT_FAMILIES`) so a test can pass its own
    mapping without monkeypatching module state."""
    src = DEFAULT_FAMILIES if families is None else families
    out: dict[str, str] = {}
    for family, members in src.items():
        for name in members:
            out[name] = family
    return out


def group_dispatched_agents(
    agent_names: list[str], families: dict[str, list[str]] | None = None,
) -> tuple[dict[str, list[str]], list[str]]:
    """Split one exchange's dispatched `agent_names` into
    (routed_families, solo_agents).

    routed_families: family name -> the subset of its members that are
    actually present in `agent_names` -- a family absent from the dispatch
    never appears here, so a zero-member family costs zero calls.
    solo_agents: dispatched agents that belong to no family (fallback --
    still run as their own single call).

    Order within each family list, and within `solo_agents`, follows
    `agent_names`' own order. This function only classifies; it does not
    dedupe or otherwise alter `agent_names`.
    """
    a2f = agent_to_family(families)
    routed_families: dict[str, list[str]] = {}
    solo_agents: list[str] = []
    for name in agent_names:
        family = a2f.get(name)
        if family is None:
            solo_agents.append(name)
        else:
            routed_families.setdefault(family, []).append(name)
    return routed_families, solo_agents


def compose_family_prompt(members: list["BaseAgent"]) -> str:
    """One system prompt covering every agent in `members`, built ONLY from
    each member's own EXISTING `specialty_prompt`/`tactical_guide` under the
    shared `prompts.common_rules()` -- no new specialty text is authored here. The
    only addition is a short routing instruction telling the model to keep
    each finding's `vulnerability_class` specific to the sub-specialty it
    actually belongs to, which is what preserves confirmation parity."""
    from harness import prompts
    return _compose_family_system_prompt(prompts.common_rules(), _family_specialty(members))


def _family_specialty(members: list["BaseAgent"]) -> str:
    """Every member's headed specialty and tactical guide, in member order:
    the part of the family system prompt after the shared rules and routing
    line, and the part prompt_budget may shorten to fit the context window."""
    from harness import prompts
    parts = []
    for member in members:
        parts.append(prompts.render_section("family_prompt.md", "specialty_heading", name=member.name)
                     + member.specialty_prompt)
        if member.tactical_guide:
            parts.append(prompts.render_section("family_prompt.md", "tactical_heading", name=member.name)
                         + member.tactical_guide)
    return "".join(parts)


def _compose_family_system_prompt(rules: str, specialty: str) -> str:
    from harness import prompts
    # The routing section is one line of text; its file adds a trailing newline
    # for readability, which is not part of the prompt.
    return rules + prompts.section("family_prompt.md", "routing").removesuffix("\n") + specialty


class _FamilyPromptSubject:
    """What prompt_budget.fit_agent_prompts reads from an agent, for one family
    call: the composed system prompt, the primary member's user prompt with
    every member's methodology notes, and the family's member names (for the
    rules that depend on which specialties are present)."""

    def __init__(self, family_name: str, members: list["BaseAgent"]):
        from harness import prompts
        self.name = f"family:{family_name}"
        self.member_names = tuple(m.name for m in members)
        self._primary = members[0]
        self.specialty_prompt = _family_specialty(members)
        # Where each member's text begins, for a cut that leaves none of them out.
        self.member_headings = tuple(prompts.render_section("family_prompt.md", "specialty_heading", name=m.name)
                                     for m in members)
        # Header-only only when every member is: a body-reading member needs
        # the parameter rule (prompt_budget.relevant_rules).
        budgets = [m.input_body_chars for m in members]
        self.input_body_chars = None if any(b is None for b in budgets) else max(budgets)

    def _system_prompt(self) -> str:
        from harness import prompts
        return _compose_family_system_prompt(prompts.common_rules(), self.specialty_prompt)

    def _compose_system_prompt(self, rules: str, specialty: str) -> str:
        return _compose_family_system_prompt(rules, specialty)

    def _prompt_view(self, exchange):
        return self._primary._prompt_view(exchange)

    def _user_prompt(self, exchange, max_body_chars: int, prior_context: str = "", **kw) -> str:
        return self._primary._user_prompt(exchange, max_body_chars, prior_context,
                                          knowledge_members=list(self.member_names), **kw)


async def _fitted_prompts(subject: _FamilyPromptSubject, primary: "BaseAgent", exchange,
                          body_budget: int, prior_context: str, *,
                          principal: str = "") -> tuple[str, str, dict | None]:
    """(system, user, prompt_fit) for a family call, as BaseAgent.run builds
    them: fitted when the primary member carries a run budget, unfitted when
    it does not (an agent built outside AgentManager) or fitting fails. The
    members' methodology notes are read once, off the event loop."""
    from harness import prompt_budget
    budget = await prompt_budget.resolve(primary.prompt_budget, primary.ollama, primary.model)
    retrieved = await primary.fetch_knowledge(exchange, list(subject.member_names),
                                              principal=principal)
    if budget is not None:
        try:
            return prompt_budget.fit_agent_prompts(subject, exchange, body_budget,
                                                   prior_context, budget, retrieved=retrieved)
        except Exception as fit_error:  # boundary: a fitting fault must not cost the family its run
            prompt_budget.log.warning("%s prompt fitting failed (%s); sending it unfitted",
                                      subject.name, type(fit_error).__name__)
            return (subject._system_prompt(),
                    subject._user_prompt(exchange, body_budget, prior_context, retrieved=retrieved),
                    {"fits": False, "error": type(fit_error).__name__, "elided": []})
    return (subject._system_prompt(),
            subject._user_prompt(exchange, body_budget, prior_context, retrieved=retrieved), None)


class FamilyRunner:
    """Issues ONE composed model call for a routed family's dispatched
    `members` and returns ONE `AgentReport`, preserving each finding's own
    model-authored `vulnerability_class` verbatim (confirmation parity).

    Uses the SAME ollama client / model / temperature as the family's member
    agents -- `members[0]` is the "primary" whose `.ollama`/`.model`/
    `.temperature` drive the call, since one model call can only target one
    model. `AgentManager._create_agent` applies `agent_defaults` uniformly
    per agent, so members of one family share the same model/temperature/
    client in the shipped config; this is documented, not hidden, in case an
    operator later gives one family member a distinct override.
    """

    def __init__(self, family_name: str, members: list["BaseAgent"]):
        if not members:
            raise ValueError(f"FamilyRunner for {family_name!r} needs at least one member")
        self.family_name = family_name
        self.members = members
        self._primary = members[0]

    def _system_prompt(self) -> str:
        return compose_family_prompt(self.members)

    def _body_budget(self, max_body_chars: int) -> int:
        """E8: the body budget for the ONE shared family prompt. Every member
        reads the same user prompt, so it must carry as much body as the most
        demanding member needs: the largest of the members' own budgets. A
        member with no `input_body_chars` budgets the full `max_body_chars`,
        so a family that includes a body-reading agent (misconfig, ...) is
        never shortened just because its primary member is header-only."""
        return max(m._body_budget(max_body_chars) for m in self.members)

    async def run(self, exchange: "HttpExchange", max_body_chars: int,
                  prior_context: str = "", effort_budget=None, *,
                  attribution=None) -> "AgentReport":
        from harness.agents.base_agent import AgentReplySchemaError, reply_items
        from harness.models import AgentReport, session_principal_ids
        from harness.ollama_client import OllamaError

        agent = self._primary
        label = f"family:{self.family_name}"
        body_budget = self._body_budget(max_body_chars)
        reported_budget = agent._reported_body_budget(body_budget, max_body_chars)
        prompt_fit = None
        try:
            # Ground every routed member, not just the primary --
            # one built-in note per member under knowledge.FAMILY_NOTE_CAP.
            # The composed prompt is fitted to the context window the
            # same way BaseAgent.run fits a single agent's.
            subject = _FamilyPromptSubject(self.family_name, self.members)
            system_prompt, user_prompt, prompt_fit = await _fitted_prompts(
                subject, agent, exchange, body_budget, prior_context,
                principal=getattr(attribution, "principal", "") or "")
            from harness import backup_models
            from harness.passive_inference import passive_chat_json
            from harness.ollama_client import staged
            parsed = await passive_chat_json(
                staged(agent.ollama, label), effort_budget, model=agent.model,
                system_prompt=system_prompt, user_prompt=user_prompt,
                temperature=agent.temperature,
            )
            findings, components, dropped = reply_items(
                parsed, session_principal_ids(getattr(effort_budget, "run", None)))
            self._emit_hypotheses(findings, getattr(effort_budget, "run_id", "") or "",
                                  attribution)
            return AgentReport(agent=label, model=backup_models.last_label(agent.model),
                                findings=findings, components=components, dropped_items=dropped,
                                input_body_chars=reported_budget, prompt_fit=prompt_fit)
        except OllamaError as e:
            return AgentReport(agent=label, model=agent.model, findings=[], raw_error=str(e),
                                input_body_chars=reported_budget, prompt_fit=prompt_fit)
        except AgentReplySchemaError as e:  # fixed harness text, no upstream content
            return AgentReport(agent=label, model=agent.model, findings=[],
                                raw_error=f"{type(e).__name__}: {e}",
                                input_body_chars=reported_budget, prompt_fit=prompt_fit)
        except Exception as e:  # boundary: malformed model output, schema mismatch, etc.
            return AgentReport(
                agent=label, model=agent.model, findings=[],
                raw_error=f"Family call failed to parse model output: {e}",
                input_body_chars=reported_budget, prompt_fit=prompt_fit,
            )

    def _emit_hypotheses(self, findings: list, run_id: str = "", attribution=None) -> None:
        """Same instrumentation-only HYPOTHESIS event as
        BaseAgent._emit_hypotheses, attributed to the family label instead
        of a single agent name. Never changes a finding's confidence,
        severity, or vulnerability_class."""
        if not findings:
            return
        try:
            from harness import evidence, evidence_ledger
            label = f"family:{self.family_name}"
            for idx, finding in enumerate(findings):
                if not finding.finding_id:
                    finding.finding_id = evidence._short(
                        label, idx, finding.vulnerability_class, finding.summary,
                        finding.evidence, finding.suggested_test, finding.basis)
                evidence_ledger.emit(
                    evidence_ledger.EventType.HYPOTHESIS, finding.finding_id,
                    f"{label}: {finding.vulnerability_class} -- {finding.summary}"[:500],
                    data={
                        "vulnerability_class": finding.vulnerability_class,
                        "confidence": finding.confidence,
                        "severity": finding.severity,
                        "basis": finding.basis,
                        "evidence": (finding.evidence or "")[:1000],
                    },
                    provenance=evidence_ledger.Provenance.capture(
                        model=self._primary.model, prompt_version=label),
                    run_id=run_id, attribution=attribution,
                )
        except Exception:  # boundary: evidence-ledger bookkeeping; never changes the finding
            pass
