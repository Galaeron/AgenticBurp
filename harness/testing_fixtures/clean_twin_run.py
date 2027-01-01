"""Runs captures of the clean twin through the real orchestrator (see clean_twin.py).

Only the model is replaced (fake_model.OverClaimingModel, on the real client). Two things
around it are fixed: the store and cache are temporary, and pages outside the "browser",
"messages", "injected" and "isolation" groups are rendered by a small stand-in for the browser, which executes only what a
browser would. Those groups use Chromium when Playwright is installed, else the stand-in too.
"""
from __future__ import annotations

import asyncio
import json
import re
import unittest
from collections.abc import Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import quote, unquote, urlsplit

import httpx
import yaml

from harness import browser_driver, cache, global_throttle, identity_headers, message_settings, session_import, socket_client
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.testing_fixtures.fake_model import OVER_CLAIMS, OverClaimingModel
from harness.testing_fixtures.fake_store import temp_store

from .clean_twin import HOST, PAGES, TOKENS, USERS, Capture, Twin
from .clean_twin_execution import ZONE, dns_port
from .clean_twin_passwords import LISTED
from .clean_twin_reset import ADDRESSES, mail_folder

_CONFIG = Path(__file__).resolve().parent.parent / "config.yaml"
# Enough writes for every leg that restores what it changed.
_WRITES = ("sequence stored_xss inband_injection nosql csrf file_upload client_trust api_security_validator ssti xxe "
           "prototype_pollution write_integrity saml_signature password_change_session auth_sequence "
           "query_injection type_confusion repeated_parameters "
           "reset_token toctou race_condition_validator rate_limit command_injection business_flow verb_tamper "
           "code_eval argument_option page_directives execution_proof oauth_flow reset_flow "
           "session_puzzling parallel_sessions computable_ids lookalike_name captcha_bypass passkey password_checks "
           "mail_header mail_command export_formula format_string upload_photo upload_two_kinds upload_active upload_tools "
           "upload_settings upload_archive upload_race desync_http2 desync_length request_capture pseudo_headers parser_disagreement "
           "reach_metadata reach_services reach_protocols reach_filter soap_action xml_value stream_event "
           "browser_storage").split()


class _Sinks(HTMLParser):
    """The scripts a browser would run in a page: <script> text and on* handlers."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.code: list[str] = []
        self._script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._script = tag == "script"
        self.code += [value for name, value in attrs if name.startswith("on") and value]

    def handle_endtag(self, tag: str) -> None:
        self._script = False

    def handle_data(self, data: str) -> None:
        if self._script:
            self.code.append(data)


class StandInBrowser:
    """Loads a page and reports the products its scripts would show; honours the content type
    and a script that writes location.hash into the page as HTML."""

    async def visit(self, url: str, wait_ms: int = 0, headers: dict[str, str] | None = None,
                    **_: object) -> browser_driver.ExecutionObservation:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                answer = await client.get(url.split("#", 1)[0], headers=headers or {})
        except httpx.HTTPError as exc:
            return browser_driver.ExecutionObservation(url=url, load_error=type(exc).__name__)
        shown: list[str] = []
        if "html" in answer.headers.get("content-type", ""):
            sinks = _Sinks()
            sinks.feed(answer.text)
            if re.search(r"innerHTML = decodeURIComponent\(location\.hash", answer.text):
                sinks.feed(unquote(urlsplit(url).fragment))
            shown = [str(int(a) * int(b)) for code in sinks.code
                     for a, b in re.findall(r"\((\d+)\*(\d+)\)", code)]
        return browser_driver.ExecutionObservation(url=url, console=shown)


@dataclass
class Outcome:
    """What one run of the twin gave."""
    confirmed: list[tuple[str, str, str]] = field(default_factory=list)     # page, leg, class
    exported: list[str] = field(default_factory=list)       # issues the export calls confirmed
    claims: int = 0                 # findings the model returned
    judged: dict[str, set[str]] = field(default_factory=dict)       # page -> legs that gave a verdict
    sent: int = 0                   # requests the harness sent
    problems: list[str] = field(default_factory=list)       # faults of the twin, failed agents
    said: list[str] = field(default_factory=list)           # page, leg, verdict and its reason: for a failing test


def twin_config(port: int, names: Iterable[str], *, active: bool, legs: Iterable[str] | None = None) -> dict[str, Any]:
    """The shipped config, scoped to the twin. `active` switches the active checks and writes on;
    `legs` leaves only those legs registered. Short waits: a loopback answer needs no more."""
    from harness.validators.factory import MESSAGE_CHECKS, SPECS, SSRF_REACH
    config: dict[str, Any] = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))
    for name in ("autonomous_discovery", "github_advisories", "kev_check", "package_registry_checks"):
        config.setdefault(name, {})["enabled"] = False
    # Every agent is asked in one batch, by its own name: the model claims for each of them.
    config["concurrency"]["early_termination_batch_size"] = 100
    config["coordinator"]["routing_mode"] = "agents"
    config["prompt_budget"]["unknown_context_tokens"] = 200_000
    config["analyze"] = {"max_requests": 20_000}
    config["server"]["allowed_hosts"] = [HOST]
    known = [PAGES[n] for n in names]
    config["authz"] = {"owners": {f"{HOST}:{port}": [
        {"path": path, "owner": who} for p in known for path, who in p.owners.items()]}}
    validators = config["validators"]
    validators.setdefault("crypto", {})["enabled"] = False      # clean_twin.NO_PAGE says why
    if active:
        validators.update(active_enabled=True, allow_mutating_replay=True, max_burst_size=20,
                          mutating_ceiling_by_check={name: 20 for name in _WRITES})
        validators["write_integrity"]["restore_routes"] = [r for p in known for r in p.restore]
        validators["graphql"]["suggestions"] = True
        # Only the pages that take their time: elsewhere it would add requests to every input.
        validators["timing_proof"]["enabled"] = any(p.group == "timing" for p in known)
        execution = any(p.group == "execution" for p in known)
        for name in ("ssti", "deserialization"):
            validators[name]["execution_proof"] = execution
        validators["execution_proof"]["wait_seconds"] = 1.0
        if execution:       # clean_twin_execution.py looks names up at this recorder
            config["collaborator"] = {"dns_zone": ZONE, "dns_port": dns_port()}
        validators["jwt_forge"]["key_sources"] = validators["saml_signature"]["wrapping"] = True
        for name in ("code_eval", "argument_option", "page_directives"):
            validators[name].update(enabled=True, timeout=0.1)   # a loopback fetch ends before its answer
        validators["query_injection"].update(enabled=True, more_languages=True)
        validators["type_confusion"]["enabled"] = validators["repeated_parameters"]["enabled"] = True
        validators["parser_disagreement"]["enabled"] = True
        validators["oauth"]["complete_flows"] = True
        validators["padding_oracle"].update(enabled=True, seconds_between_requests=0.0)
        validators["weak_cipher"].update(enabled=True, seconds_between_requests=0.0)
        validators["pseudo_headers"].update(enabled=True, seconds_between_requests=0.0)
        validators["reset_flow"]["enabled"] = True
        validators["mail_header"]["enabled"] = validators["export_formula"]["enabled"] = True
        for name in ("mail_command", "format_string"):
            validators[name].update(enabled=True, timeout=0.1)
        # clean_twin_reset.py and clean_twin_outputs.py drop their mails in this folder
        if any(p.group.startswith(("reset", "outputs")) for p in known):
            config["mail_sink"].update(enabled=True, folder=mail_folder(), addresses=dict(ADDRESSES), max_mails=100,
                                       seconds_between_mails=0.0, wait_seconds=2.0)
        # The rule that makes a second working session a finding.
        config.setdefault("engagement_terms", {})["one_session_per_account"] = any(p.group == "one_session" for p in known)
        validators["session_identity"].update({k: True for k, v in validators["session_identity"].items() if v is False})
        validators["upload_depth"].update({k: True for k, v in validators["upload_depth"].items() if v is False})
        validators["upload_depth"]["callback_timeout"] = 0.4
        validators["ssrf"].update(dict.fromkeys(SSRF_REACH.values(), True))
        validators["message_checks"].update(dict.fromkeys(MESSAGE_CHECKS.values(), True))
        validators["messages"].update(soap=True, grpc_web=True, event_streams=True, connection_seconds=1.0,
                                      websocket=any(p.group == "protocols" for p in known), read_messages=["getNotice"])
        config.setdefault("engagement", {})["practice_targets"] = [HOST]
        validators["password_checks"].update(enabled=True, pause_seconds=0.0, company="Acme", max_tries_per_login=5)
        config["engagement_terms"]["password_accounts"] = [
            {"login": f"http://{HOST}:{port}/{p.name}/login", "account": LISTED[p.name]} for p in known if p.name in LISTED]
        if any(p.group == "framing" for p in known):
            validators["http_request_smuggling"].update(http2_downgrade=True, ignored_length=True, early_answer=True, request_capture=True)
        if any(p.group == "upload_folders" for p in known):
            config["engagement"]["practice_targets"] = [{"host": HOST, "resettable": True}]
        for name in ("browser_xss", "dom_xss"):
            validators.setdefault(name, {}).update(wait_ms=150, max_visits=3)
        validators["browser_messages"].update(enabled=True, wait_ms=300)
        validators["client_injection"].update(enabled=True, wait_ms=100, max_pages=100)
        validators["browser_isolation"].update(enabled=True, wait_ms=150, max_pages=100)
        validators["browser_storage"].update(enabled=True, wait_ms=100, max_pages=100, **dict.fromkeys(
            ("stored_credentials", "logout", "cached_pages", "script_policy", "service_worker"), True))
        for name in ("command_injection", "ssrf", "xxe", "deserialization_oob"):
            validators.setdefault(name, {})["timeout"] = 1.5
    if legs is not None:
        wanted = set(legs)
        validators["cross_identity"]["auto_arm"] = "cross_identity" in wanted
        for name in SPECS:
            if name not in wanted and name != "cross_identity":
                validators.setdefault(name, {})["enabled"] = False
    return config


def _exchange(client: httpx.Client, base: str, capture: Capture) -> HttpExchange:
    headers = dict(capture.headers)
    if capture.user:
        headers["Authorization"] = f"Bearer {TOKENS[capture.user]}"
    if capture.said:
        client.get(base + capture.path, headers=headers)        # the page is there; the messages are those of the recording
        return _message(base, capture, headers)
    if capture.type:
        headers["Content-Type"] = capture.type
    # A page's own address inside a request: only the running twin knows its port.
    path, body = (text.replace(quote("{base}"), quote(base, safe="")) for text in (capture.path, capture.body))
    answer = client.request(capture.method, base + path, headers=headers, content=body or None)
    return HttpExchange(url=base + path, method=capture.method, request_headers=headers,
                        request_body=body, response_status=answer.status_code,
                        response_headers=dict(answer.headers), response_body=answer.text)


def _message(base: str, capture: Capture, headers: dict[str, str]) -> HttpExchange:
    """The last message sent, as the import makes it of a browser's recording."""
    rows = [{"type": way, "time": 1, "opcode": 1, "data": text} for way, text in capture.said]
    recording = {"log": {"entries": [{"startedDateTime": "2026-12-01T10:00:00Z", "_webSocketMessages": rows,
                                      "response": {"status": 101, "headers": [], "content": {}},
                                      "request": {"url": base.replace("http", "ws", 1) + capture.path, "method": "GET",
                                                  "headers": [{"name": k, "value": v} for k, v in headers.items()]}}]}}
    return session_import.import_recordings([json.dumps(recording).encode()], target=base, allowed_hosts=[HOST], sockets=True).captures[-1].exchange


def captured(twin: Twin, name: str) -> list[HttpExchange]:
    """The page's captures, made now; the twin forgets them."""
    with httpx.Client(timeout=10.0) as client:
        found = [_exchange(client, twin.base, c) for c in PAGES[name].captures(name in twin.vulnerable)]
    twin.forget()
    return found


# Each page is an engagement of its own: its findings are not prior context for the next page.
async def _analyse(orch: Orchestrator, twin: Twin, name: str, agents: list[str], out: Outcome) -> None:
    page = PAGES[name]
    exchanges = captured(twin, name)
    before = len(twin.sent)
    responses = []
    if page.login is None and len(exchanges) == 1:
        # As the Burp extension asks: one capture, a run of its own.
        responses.append(await orch.analyze(exchanges[0], force_agents=agents, engagement_id=name))
    else:
        # As an engagement reviews its captures: one run that knows them all and the accounts.
        from harness.orchestrator_helpers import per_run_gate_config
        from harness.run_context import RunContext
        async with RunContext.create(allowed_hosts=[HOST], config=orch.config,
                                     gate_config=per_run_gate_config(orch.config, orch.validator_registry)) as run:
            for user in USERS:
                run.sessions.register(f"identity:{user}", user, {"Authorization": f"Bearer {TOKENS[user]}"},
                                      allowed_origins=[twin.base], role="user", name=user)
            run.sessions.register("anonymous", "anonymous", allowed_origins=[twin.base])
            if page.login:
                run.sessions.set_login("identity:alice", page.login, twin.base)
            run.experiment_context = {"captured": exchanges}
            for exchange in exchanges:
                responses.append(await orch.analyze(exchange, run_context=run, force_agents=agents,
                                                    engagement_id=name))
    out.sent += len(twin.sent) - before
    for response in responses:
        out.problems += response.agent_errors
        out.judged.setdefault(name, set()).update(
            r.validator for r in response.validation_reports if r.status not in ("skipped", "error"))
        out.said += [f"{name}: {r.validator} {r.status}: {r.summary[:200]}" for r in response.validation_reports]
        out.confirmed += [(name, f.confirmed_by_leg or report.agent, f.vulnerability_class)
                          for report in response.agent_reports for f in report.findings if f.confirmed]


def run_twin(test: unittest.TestCase, names: Iterable[str], *, vulnerable: Iterable[str] = (), active: bool = True,
             legs: Iterable[str] | None = None, claims: Iterable[str] | None = None,
             real_browser: bool = False) -> Outcome:
    """Analyse every capture of the pages `names` with an over-claiming model. `claims` limits the
    model to those labels; `legs` limits the registry."""
    from harness.report_generator import export_issues_for_host
    names, out = list(names), Outcome()
    folder = temp_store(test).parent
    patchers: list[Any] = [mock.patch.object(cache, "_cache", cache.ExchangeCache(db_path=folder / "cache.db"))]
    if not (real_browser and browser_driver.default_driver() is not None):
        patchers.append(mock.patch.object(browser_driver, "default_driver", lambda *a, **k: StandInBrowser()))
    patchers.append(mock.patch.object(socket_client, "QUIET_SECONDS", 0.05))     # the twin answers at once
    for patcher in patchers:
        patcher.start()
        test.addCleanup(patcher.stop)
    stats = global_throttle.throttle.stats()
    test.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                    stats["burst"] if stats["enabled"] else None)
    global_throttle.configure(0)
    test.addCleanup(identity_headers.clear, HOST)
    test.addCleanup(message_settings.set_default, message_settings.MessageSettings())
    for user in USERS:
        identity_headers.set_identity(HOST, user, {"Authorization": f"Bearer {TOKENS[user]}"})
    with Twin(vulnerable) as twin:
        orch = Orchestrator(twin_config(twin.port, names, active=active, legs=legs))
        only = None if claims is None else set(claims)
        table = {agent: tuple(c for c in labels if only is None or c in only)
                 for agent, labels in OVER_CLAIMS.items()}
        model: Any = OverClaimingModel(table).learn(orch.agent_manager.agents)
        model.attach(test, orch.ollama)
        agents = [a for a in orch.agent_manager.agents if table.get(a, ("its own name",))]

        async def go() -> None:
            for name in names:
                await _analyse(orch, twin, name, agents, out)
        asyncio.run(go())
        out.claims = model.claims
        out.exported = [f"{e['title']} ({e['evidence_state']})" for name in names
                        for e in export_issues_for_host(twin.base, engagement_id=name) if e["confirmed"]]
        out.problems += twin.faults
    return out
