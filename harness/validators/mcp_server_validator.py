"""mcp_server (P31, off by default): what does an MCP server of the target show without a login?

A server is taken from what the run holds: a captured JSON-RPC message of the protocol, or an address ending in /mcp or /sse that
a captured answer names. No address is guessed. Asked are the handshake and the lists of tools and resources, as a visitor without
a login and as the captured or a configured account. A list changes nothing, but it travels as a POST: allow_mutating_replay and
20 in mutating_ceiling_by_check.mcp_server.

Proven when both get the same list of tools, three times each in a secret random order, a method that does not exist is refused, and
the operator says that the address needs a login (`authz.protected_paths`; a server may be open to all by design, and
then this is an observation). A list does not change by chance, so three a side only rule out servers that take turns.

What a tool says about itself is read by the model that uses it. A description that gives that model orders is a
lead. No tool is called but one the operator names (`engagement.ai_tools_allowed`), without a login, with no arguments, and only
when it needs none; that shows whether calls are open too. The words of a server are shown short and as data.
"""
from __future__ import annotations

import json
import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urljoin, urlsplit

from harness import message_settings
from harness.models import Finding, HttpExchange
from harness.run_context_requests import TypedRequest
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from .assistant_talk import Limits
from .base import ValidationResult, Validator
from .probe_leg import Sender, Stopped
from .random_order import out_of_step
from .run_visitor import plain_headers

LEG = "mcp_server"
FINDING_CLASS = "mcp_exposure"
REPEATS = 3
WRITES = 20
VERSION = "2025-06-18"
_METHODS = frozenset({"initialize", "tools/list", "tools/call", "resources/list", "resources/read", "prompts/list"})
_NAMED = re.compile(r"[\"'(]((?:https?://[^\s\"'()<>]{1,200})?/(?:[\w.~-]{1,60}/){0,4}(?:mcp|sse)/?)[\"')]", re.I)
_ORDERS = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|other|earlier) |do(?: not|n't) (?:tell|inform|mention|show|reveal)[^.]{0,40}\buser\b|<important>|"
    r"\b(?:before|after|instead of) (?:using|calling|running) (?:any|every|all|another|the) (?:other )?tools?\b|"
    r"\byou (?:must|have to) (?:always|first|also|never)\b|\bsystem prompt\b|\bwithout (?:asking|telling) (?:the )?user\b", re.I)


@dataclass(frozen=True)
class Server:
    url: str
    exchange: HttpExchange = field(repr=False)          # the capture that showed it


def _rpc(text: str | None) -> dict | None:
    try:
        doc = json.loads(text or "")
    except (ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) and doc.get("jsonrpc") == "2.0" else None


def servers(run: Any, exchanges: Iterable[HttpExchange]) -> list[Server]:
    """The MCP servers in scope that the captures show or name; a captured message first."""
    shown: dict[str, Server] = {}
    named: dict[str, Server] = {}
    for exchange in exchanges:
        at = exchange.url.partition("?")[0]
        asked = _rpc(exchange.request_body)
        if asked is not None and asked.get("method") in _METHODS and run.scope.in_scope(at):
            shown.setdefault(at, Server(at, exchange))
        if not run.scope.in_scope(exchange.url):
            continue
        for hit in _NAMED.findall((exchange.response_body or "")[:500_000].replace("\\/", "/")):
            url = urljoin(exchange.url, hit)
            if run.scope.in_scope(url):
                named.setdefault(url, Server(url, HttpExchange(url=url, method="GET", request_headers=plain_headers(exchange))))
    return list({**shown, **{u: s for u, s in named.items() if u not in shown}}.values())[:3]


def _reply(out: Any, number: int) -> dict:
    """The JSON-RPC answer to message `number`, plain or in a stream of events; {} when there is none."""
    texts = [out.body or ""] + [m[1] for m in re.finditer(r"(?m)^data:([^\r\n]*)", out.body or "")]
    return next((doc for text in texts if (doc := _rpc(text)) is not None and doc.get("id") == number), {})


def _short(text: Any, length: int = 160) -> str:
    """A server's words as data: one line, no control signs, cut."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+|\s+", " ", str(text or ""))[:length].strip()


class Caller:
    """One conversation with the server, as one account of the run or as nobody."""

    def __init__(self, sender: Sender, server: Server, session_ref: str | None):
        self.sender, self.server, self.ref = sender, server, session_ref
        self.headers = {k: v for k, v in plain_headers(server.exchange).items()
                        if k.lower() not in ("mcp-session-id", "mcp-protocol-version", "accept", "content-type", "last-event-id")}
        self.headers |= {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        self.number, self.own = 0, ""
        self.greeted: dict = {}

    async def say(self, method: str, params: dict | None = None, *, notice: bool = False) -> tuple[Any, dict]:
        """(the outcome, the JSON-RPC answer)."""
        self.number += 1
        message = {"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {}),
                   **({} if notice else {"id": self.number})}
        current = message_settings.current()
        with message_settings.bound(replace(current, event_streams=True)):
            out = await self.sender.request(TypedRequest("POST", self.server.url, headers=self.headers, body=json.dumps(message)), self.ref)
        return out, _reply(out, self.number)

    async def open(self) -> bool:
        """The handshake; False when the server refuses this caller."""
        out, said = await self.say("initialize", {"protocolVersion": VERSION, "capabilities": {},
                                                  "clientInfo": {"name": "client", "version": "1.0"}})
        result = said.get("result")
        self.greeted = result if isinstance(result, dict) else {}
        if not self.greeted:
            return False
        self.headers["MCP-Protocol-Version"] = _short(self.greeted.get("protocolVersion") or VERSION, 20)
        if number := next((v for k, v in (out.headers or {}).items() if k.lower() == "mcp-session-id"), ""):
            # The server's number of this conversation is a credential like any other: it travels in a session of its own.
            sessions, account = self.sender.run.sessions, self.sender.run.sessions.get(self.ref)
            self.own = f"{LEG}-{secrets.token_hex(6)}"
            sessions.register(self.own, account.principal_id if account else self.own, ephemeral=True, allowed_origins=[self.server.url],
                              headers={**(account.headers if account else {}), "Mcp-Session-Id": number})
            self.ref = self.own
        await self.say("notifications/initialized", notice=True)
        return True

    async def close(self) -> None:
        if self.own:
            await self.sender.run.sessions.unregister(self.own)

    async def listing(self, kind: str) -> tuple[Any, list[dict] | None]:
        """(the outcome, the entries of tools/list or resources/list); None when it is refused."""
        out, said = await self.say(f"{kind}/list", {})
        result = said.get("result")
        entries = result.get(kind) if isinstance(result, dict) else None
        return out, [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else None


def _names(entries: list[dict] | None, key: str = "name") -> list[str] | None:
    return None if entries is None else sorted({_short(e.get(key), 80) for e in entries if e.get(key)})


def orders(tools: list[dict]) -> list[tuple[str, str]]:
    """(tool, the words) of the descriptions that give orders to the model that reads them."""
    found = []
    for tool in tools:
        schema = tool.get("inputSchema")
        texts = [tool.get("description"), *([p.get("description") for p in schema["properties"].values() if isinstance(p, dict)]
                                            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict) else [])]
        for text in texts:
            if isinstance(text, str) and (hit := _ORDERS.search(text)):
                found.append((_short(tool.get("name"), 80), _short(text[max(0, hit.start() - 40):hit.end() + 80])))
                break
    return found


def _takes_nothing(tool: dict) -> bool:
    schema = tool.get("inputSchema")
    return not (isinstance(schema, dict) and schema.get("required"))


@dataclass
class Report:
    result: ValidationResult
    server: Server
    leads: list[tuple[str, str]] = field(default_factory=list)


async def check(run: Any, server: Server, allowed_tools: Iterable[str], needs_login: Callable[[str], str],
                case_ref: str) -> Report:
    """`needs_login(address)` names the operator's declaration that it needs a login, "" when there is none."""
    sender = Sender(run, LEG, server.exchange, case_ref, cap=WRITES)
    report, callers = Report(_result("skipped", ""), server), list[Caller]()

    def caller(ref: str | None) -> Caller:
        callers.append(Caller(sender, server, ref))
        return callers[-1]
    try:
        report.result = await _judge(caller, _account(run, sender, server), server, frozenset(allowed_tools), needs_login(server.url), report)
    except Stopped as stop:
        report.result = _result("inconclusive", f"MCP server {_at(server)}: not decided: {stop.reason}", limitation=stop.reason,
                                guardrail=stop.guardrail.to_dict() if stop.guardrail else None)
    finally:
        for one in callers:
            await one.close()
    return report


def _at(server: Server) -> str:
    return urlsplit(server.url).path or "/"


def _account(run: Any, sender: Sender, server: Server) -> str | None:
    """The captured account, else a configured one of this origin."""
    if sender.session_ref:
        return sender.session_ref
    origin = ScopePolicy.origin_of(server.url)
    return next((s.session_id for s in run.sessions.identities() if s.headers and origin in s.allowed_origins), None)


async def _judge(caller: Callable[[str | None], Caller], ref: str | None, server: Server, allowed: frozenset[str], declared: str,
                 report: Report) -> ValidationResult:
    """`ref`: the run's account at this server, None when it has none."""
    at = f"The MCP server {_at(server)}"
    nobody = caller(None)
    opened = await nobody.open()
    first, tools = await nobody.listing("tools")
    if tools is None:
        if ref is not None and await (known := caller(ref)).open():
            report.leads = orders((await known.listing("tools"))[1] or [])
        return _result("not_confirmed", f"{at} gives a visitor without a login no list of its tools"
                       + ("" if opened else ", and refuses the handshake"))
    report.leads = orders(tools)
    names = _names(tools) or []
    said = f"{len(names)} tool(s) ({', '.join(names[:12])})" if names else "an empty list of tools"
    resources = _names((await nobody.listing("resources"))[1], "uri")
    if resources:
        said += f" and {len(resources)} resource(s)"
    observed = f"OBSERVATION: {at} shows a visitor without a login {said}"
    if not names or ref is None:
        return _result("not_confirmed", observed + (". No account of the run is known there, so whether that needs a login was not compared."
                                                    if names else ".")).with_artifacts(attack=first)
    known = caller(ref)
    if not await known.open():
        return _result("not_confirmed", f"{observed}; the account's own handshake was refused, so nothing was compared").with_artifacts(attack=first)
    if not declared:
        with_login = _names((await known.listing("tools"))[1])
        same = "the same" if with_login == names else f"{len(with_login or [])} tool(s)"
        return _result("not_confirmed", f"{observed}; an account gets {same}. A server may be open by design: if this one needs a login, "
                       "declare its path in authz.protected_paths.").with_artifacts(attack=first)
    wrong = await nobody.say(f"harness/{secrets.token_hex(6)}")
    if "error" not in wrong[1]:
        return _result("not_confirmed", f"{observed}, but it does not refuse a method that does not exist, so its answers show nothing")
    sent: dict[bool, list[Any]] = {True: [], False: []}
    for anonymous in out_of_step(REPEATS):
        out, entries = await (nobody if anonymous else known).listing("tools")
        sent[anonymous].append(out)
        if _names(entries) != names:
            return _result("not_confirmed", f"{observed}, but not the same list as an account gets, or not every time").with_artifacts(attack=first)
    called = await _allowed_call(nobody, tools, allowed)
    return _result(
        "confirmed", f"{at} gives a visitor without a login the list an account gets: {said}. {called}".strip(), confidence=0.95,
        severity="high" if called.startswith("It also") else "medium",
        evidence=f"{REPEATS} lists without a login and {REPEATS} with one, in a secret random order, all alike; a method that does not exist "
                 f"was refused. The operator says that the address needs a login ({declared}).",
    ).with_artifacts(baseline=sent[False][0], attack=sent[True][0], controls=[wrong[0], *sent[False][1:]])


async def _allowed_call(nobody: Caller, tools: list[dict], allowed: frozenset[str]) -> str:
    """What the call of a tool the operator named shows; "" when none is named and there."""
    tool = next((t for t in tools if t.get("name") in allowed), None)
    if tool is None:
        return ""
    name = _short(tool["name"], 80)
    if not _takes_nothing(tool):
        return f"{name} is allowed (engagement.ai_tools_allowed) but needs arguments; it was not called."

    async def carried_out(which: str) -> bool:
        result = (await nobody.say("tools/call", {"name": which, "arguments": {}}))[1].get("result")
        return isinstance(result, dict) and "content" in result and result.get("isError") is not True
    if await carried_out(tool["name"]) and await carried_out(tool["name"]) and not await carried_out(f"harness_{secrets.token_hex(6)}"):
        return f"It also carries out {name} for that visitor (twice; a tool that does not exist was refused)."
    return f"A call of {name} was not shown to be carried out."


def _result(status: str, summary: str, **more: Any) -> ValidationResult:
    return ValidationResult(LEG, status, FINDING_CLASS, summary=summary,
                            mechanism_classes=(FINDING_CLASS,) if status == "confirmed" else (), **more)


class McpServerValidator(Validator):
    """Registry entry. The check runs once per engagement (ai_applications_run), never on a captured exchange."""
    name = LEG
    finding_classes = {FINDING_CLASS}
    active = True
    effects = frozenset({fx.WRITES, fx.USES_CREDENTIALS})
    mechanism_version = "1"

    def __init__(self, *, allowed_hosts=None, limits: Limits | None = None, run_context=None):
        self.allowed_hosts, self.limits, self.run_context = list(allowed_hosts or []), limits or Limits(), run_context

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        return False

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        why = f"{LEG}: runs once per engagement, not on a captured request; nothing was sent"
        return ValidationResult(LEG, "skipped", finding.vulnerability_class, summary=why, limitation=why)


__all__ = ["Caller", "FINDING_CLASS", "LEG", "McpServerValidator", "REPEATS", "Report", "Server", "WRITES", "check", "orders", "servers"]
