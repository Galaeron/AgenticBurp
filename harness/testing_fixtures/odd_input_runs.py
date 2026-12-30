"""Runs the checks of P15 on the pages of odd_inputs.py: in a real run against 127.0.0.1, or in
process for the tests that ask several hundred times."""
from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterable
from typing import Any, cast
from urllib.parse import urlencode

from harness.models import Finding, HttpExchange
from harness.principals import OwnershipFact, OwnershipLedger
from harness.run_context import RunContext
from harness.validators.base import ValidationResult, Validator

from .odd_inputs import OWNERS, PEOPLE, TOKENS, App, InProcess, Page, asked, written

GATE = {"active_enabled": True, "allow_mutating_replay": True}
LEGS = ("query_injection", "type_confusion", "repeated_parameters", "parser_disagreement")


def capture(base: str, page: Page, path: str, *, method: str = "GET", query: Iterable[tuple[str, str]] = (),
            body: Any = None, user: str = "alice") -> HttpExchange:
    """A request with the page's own answer to it."""
    url = base + path + ("?" + urlencode(list(query)) if query else "")
    token = next((t for t, who in TOKENS.items() if who == user), "")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    text = ""
    if body is not None:
        text = body if isinstance(body, str) else json.dumps(body)
        headers["Content-Type"] = "application/x-www-form-urlencoded" if isinstance(body, str) else "application/json"
    status, sent, answer = written(page(asked(method, url, headers, text)))
    return HttpExchange(url=url, method=method, request_headers=headers, request_body=text, response_status=status,
                        response_headers=sent, response_body=answer)


def search_capture(base: str, page: Page, in_json: bool, *, method: str = "GET", limit: int = 0) -> HttpExchange:
    """A search for active people, the value in the query or in a JSON object."""
    more = [("limit", str(limit))] if limit else []
    if not in_json and method == "POST":
        return capture(base, page, "/api/people/search", method=method, body=urlencode([("status", "active"), *more]))
    if not in_json:
        return capture(base, page, "/api/people/search", method=method, query=[("status", "active"), *more])
    return capture(base, page, "/api/people/search", method=method, body={"status": "active", **dict((k, int(v)) for k, v in more)})


def finding(cls: str) -> Finding:
    return Finding(vulnerability_class=cls, confidence=0.5, severity="medium", summary=cls, evidence="",
                   suggested_test="", basis="derived", finding_id="f-1")


def ledger(base: str, owners: dict[str, str] | None = None) -> OwnershipLedger:
    out: Any = OwnershipLedger()
    for path, who in (OWNERS if owners is None else owners).items():
        out.declare_pattern(base, None, path.strip("/").split("/"), OwnershipFact("", owner_principal_id=who))
    return cast(OwnershipLedger, out)


def run_many(leg: Callable[[], Validator], exchange: HttpExchange, cls: str, pages: Iterable[Page | None], *,
             gate: dict[str, Any] | None = None, ceiling: int = 20, owners: dict[str, str] | None = None,
             captured: Iterable[HttpExchange] = (), login: dict[str, Any] | None = None,
             identities: bool = True, probe: str = "") -> list[tuple[ValidationResult, int]]:
    """(the result, requests an in-process page got) for each of `pages`; None asks 127.0.0.1. The
    runs share one context, whose counts start anew each time."""
    base = exchange.url.split("/api")[0]
    config = {**GATE, "mutating_ceiling_by_check": {name: ceiling for name in LEGS} if ceiling else {}, **(gate or {})}

    async def go() -> list[tuple[ValidationResult, int]]:
        context = RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=500, gate_config=config,
                                    config={"transport": {"session_probe": {"path": probe}}} if probe else None)
        for token, who in TOKENS.items() if identities else ():
            context.sessions.register(f"identity:{who}", who, {"Authorization": f"Bearer {token}"},
                                      allowed_origins=[base], name=who)
        if login:
            context.sessions.set_login("identity:alice", login, base)
        context.experiment_context = {"captured": list(captured)}
        out = []
        async with context:
            for page in pages:
                stand_in = InProcess(page, context.gate, context.sessions) if page is not None else None
                if stand_in is not None:
                    setattr(context, "target_transport", lambda *a, stand_in=stand_in, **k: stand_in)
                context.probed_inputs.clear()
                context.gate.reset_finding_budget()
                check: Any = leg()
                check.run_context, check.ownership = context, ledger(base, owners)
                result = await check.validate(finding(cls), exchange)
                out.append((result, stand_in.sent if stand_in is not None else 0))
        return out
    return asyncio.run(go())


def run(leg: Callable[[], Validator], exchange: HttpExchange, cls: str, *, page: Page | None = None,
        **options: Any) -> tuple[ValidationResult, int]:
    return run_many(leg, exchange, cls, [page], **options)[0]


def raw(result: ValidationResult) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(result.raw_output)
    return out


__all__ = ["App", "PEOPLE", "capture", "finding", "ledger", "raw", "run", "run_many", "search_capture"]
