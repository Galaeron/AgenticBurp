"""The engagement's one run of the checks of applications with a language model (P31): the assistant's hidden instructions,
instructions inside a document, what its tools do for a visitor, and the target's MCP servers. Each has a switch of its own and
is off as shipped; with all of them off nothing is read and nothing sent.

The assistant is looked for once (assistant_talk.find), for all checks that ask it, and all of them share the run's
max_questions.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from harness import config_model
from harness.models import HttpExchange
from harness.ownership_declarations import load_ownership
from harness.protected_routes import ProtectedRoutes
from harness.validators import assistant_instructions_validator as instructions
from harness.validators import assistant_talk as talk
from harness.validators import assistant_tools_validator as tools
from harness.validators import mcp_server_validator as mcp
from harness.validators import prompt_canary_documents as documents

LEG = "ai_applications"
_ADVICE = {
    instructions.FINDING_CLASS: "Keep nothing in the assistant's instructions that a visitor may not read.",
    documents.FINDING_CLASS: "Treat every text the assistant reads as data, and let no text decide what it does or which tool it calls.",
    tools.FINDING_CLASS: "Let each tool check the rights of the person who asks, not of the assistant, and allow only the addresses it needs.",
    mcp.FINDING_CLASS: "Ask for a login before the handshake, and check it on every message."}
Record = tuple[dict, Any, HttpExchange]


def on(factory: Any) -> list[str]:
    """The checks that are switched on."""
    found = [leg for leg in (instructions.LEG, tools.LEG, mcp.LEG) if factory.enabled(leg)]
    return found + ([documents.LEG] if factory.enabled(documents.LEG) and factory.build(documents.LEG).documents else [])


def _record(result: Any, exchange: HttpExchange, leg: str) -> Record | None:
    """What goes to the result: a proof, or a lead or observation as it is."""
    observed = result.summary.startswith(("LEAD", "OBSERVATION"))
    if not result.confirmed and not observed:
        return None
    finding = {"vulnerability_class": result.finding_class, "confirmed": False, "basis": "derived", "validator": leg,
               "method": (exchange.method or "GET").upper(), "url": exchange.url,
               "severity": result.severity or ("low" if result.summary.startswith("LEAD") else "info"),
               "confidence": result.confidence or 0.2, "summary": result.summary, "evidence": result.evidence or result.summary,
               "suggested_test": result.manual_verification or _ADVICE[result.finding_class]}
    return finding, result if result.confirmed else None, exchange


async def run(ctx: Any, factory: Any, exchanges: list[HttpExchange], case_for: Callable[[str, HttpExchange], str]) -> tuple[dict, list[Record]]:
    """(report, records) of the checks that are on."""
    legs = on(factory)
    limits = factory.build(mcp.LEG).limits
    exchanges = [x for x in exchanges if ctx.scope.in_scope(x.url)]
    settings = config_model.section_of(ctx.config, "engagement")
    results: list[tuple[str, Any, HttpExchange]] = []
    report: dict[str, Any] = {}
    asking = [leg for leg in legs if leg != mcp.LEG]
    if asking:
        found = await talk.find(ctx, exchanges, limits, lambda x: case_for(talk.FIND_CLASS, x))
        report["assistants"] = found.notes or ["no captured request with a text field and an answer in words"]
        for assistant in found.assistants:
            at = assistant.exchange
            if ctx.cancel.cancelled:
                break
            if instructions.LEG in asking:
                results.append((instructions.LEG, await instructions.check(
                    ctx, assistant, settings.ai_canaries, limits, case_for(instructions.FINDING_CLASS, at)), at))
            if documents.LEG in asking:
                results.append((documents.LEG, await documents.check(
                    ctx, assistant, exchanges, limits, case_for(documents.FINDING_CLASS, at)), at))
            if tools.LEG in asking:
                check = factory.build(tools.LEG)
                names = [{"name": s.principal_id} for s in ctx.sessions.identities()]
                means = tools.Means(load_ownership(ctx.config, at.url, names), exchanges, check.collaborator, check.oob_callbacks_enabled)
                results += [(tools.LEG, result, about) for result, about in await tools.check(
                    ctx, assistant, means, limits, lambda x: case_for(tools.FINDING_CLASS, x))]
        report["questions"] = talk.purse_of(ctx, limits.max_questions).used
    if mcp.LEG in legs:
        servers = [] if ctx.cancel.cancelled else mcp.servers(ctx, exchanges)
        if not servers:
            report["mcp_servers"] = "no captured message or answer shows an MCP server in scope"
        for server in servers:
            about = HttpExchange(url=server.url, method="POST")
            routes = ProtectedRoutes.for_target(ctx.config, server.url)

            def declared(url: str, routes: ProtectedRoutes = routes) -> str:
                match = routes.match("POST", url)
                return match.describe() if match is not None else ""
            seen = await mcp.check(ctx, server, settings.ai_tools_allowed, declared, case_for(mcp.FINDING_CLASS, about))
            results.append((mcp.LEG, seen.result, about))
            for name, words in seen.leads:
                results.append((mcp.LEG, mcp._result(
                    "not_confirmed", f"LEAD, not confirmed: the description of the tool {name!r} of the MCP server "
                    f"{urlsplit(server.url).path} gives orders to the model that reads it: {words!r}",
                    manual_verification="Read the whole description and find out who can write it."), about))
    report["checks"] = [{"check": leg, "status": result.status, "summary": result.summary} for leg, result, _ in results]
    records = [record for leg, result, about in results if (record := _record(result, about, leg)) is not None]
    return report, records


__all__ = ["LEG", "on", "run"]
