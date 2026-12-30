"""A fake model wire: a scripted Ollama server under a real
OllamaClient, counting calls and tokens, with no network.

    model = FakeModel([{"findings": []}, "not json", {"findings": [...]}])
    client = model.client(self)                       # a real OllamaClient on the fake wire
    ... or model.attach(self, orchestrator.ollama)    # an existing client
    self.assertEqual(model.calls, 3)
    self.assertEqual(model.prompt_tokens, 30)

The client's own code runs unchanged (payload, retries, JSON parsing, metrics,
cloud refusal); only its HTTP client is pointed at the script, and its shared
rate limiter and audit log are replaced by inert ones.

Each script entry answers one /api/chat (or /v1/chat/completions) call, in order:
a dict/list (sent as the message content, JSON-encoded), a str (sent verbatim),
an httpx.Response (as is), an int (that HTTP status, empty body), an Exception (raised
by the wire: httpx.ConnectError for a transport fault) or a callable(request, body)
returning any of those. When the script runs out, `default` answers (by default an
empty findings list). Every reply carries `prompt_tokens`/`completion_tokens`.

GET /api/ps, GET /api/tags and POST /api/show answer an empty listing.
"""
from __future__ import annotations

import contextlib
import json
import re
from collections import Counter
from typing import Iterable
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

import httpx

from harness.categories import canonicalize

FAKE_BASE_URL = "http://fake-ollama:11434"
_REAL_ASYNC_CLIENT = httpx.AsyncClient


class _ModelHttpx:
    """httpx as harness.ollama_client sees it under a FakeModel: AsyncClient sends
    to the script, every other name is httpx's own. Other modules' httpx is untouched."""

    def __init__(self, handler):
        self._transport = httpx.MockTransport(handler)

    def AsyncClient(self, **kwargs):
        kwargs["transport"] = self._transport
        return _REAL_ASYNC_CLIENT(**kwargs)

    def __getattr__(self, name):
        return getattr(httpx, name)


class InertGate:
    """Stands in for the shared token rate limiter: admits every call at once."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def record_usage(self, prompt_tokens, completion_tokens):
        pass


class FakeModel:
    """A scripted model server. `requests` holds each chat call's JSON body."""

    def __init__(self, script: Iterable = (), *, default=None, prompt_tokens: int = 10,
                 completion_tokens: int = 4):
        self.script = list(script)
        self.default = {"findings": []} if default is None else default
        self.reply_prompt_tokens = prompt_tokens
        self.reply_completion_tokens = completion_tokens
        self.requests: list[dict] = []
        self.prompt_tokens = 0
        self.completion_tokens = 0

    @property
    def calls(self) -> int:
        return len(self.requests)

    def models(self) -> list[str]:
        return [r.get("model") for r in self.requests]

    def prompts(self) -> list[str]:
        """Each call's last user message."""
        out = []
        for r in self.requests:
            users = [m.get("content", "") for m in r.get("messages", []) if m.get("role") == "user"]
            out.append(users[-1] if users else "")
        return out

    # --- the wire --------------------------------------------------------------
    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in ("/api/ps", "/api/tags"):
            return httpx.Response(200, json={"models": []}, request=request)
        if path == "/api/show":
            return httpx.Response(200, json={"model_info": {}}, request=request)
        body = json.loads(request.content or b"{}")
        self.requests.append(body)
        entry = self.script.pop(0) if self.script else self.default
        if callable(entry) and not isinstance(entry, (httpx.Response, type)):
            entry = entry(request, body)
        if isinstance(entry, BaseException):
            raise entry
        if isinstance(entry, httpx.Response):
            return entry
        if isinstance(entry, int):
            return httpx.Response(entry, content=b"", request=request)
        content = entry if isinstance(entry, str) else json.dumps(entry)
        pt, ct = self.reply_prompt_tokens, self.reply_completion_tokens
        self.prompt_tokens += pt
        self.completion_tokens += ct
        if path.endswith("/v1/chat/completions"):
            reply = {"choices": [{"message": {"role": "assistant", "content": content},
                                  "finish_reason": "stop"}],
                     "usage": {"prompt_tokens": pt, "completion_tokens": ct}}
        else:
            reply = {"message": {"role": "assistant", "content": content}, "done": True,
                     "prompt_eval_count": pt, "eval_count": ct,
                     "prompt_eval_duration": 2_000_000, "eval_duration": 5_000_000,
                     "load_duration": 1_000_000}
        return httpx.Response(200, json=reply, request=request)

    # --- clients on the wire ---------------------------------------------------
    def wire(self, client) -> contextlib.ExitStack:
        """Point `client` (an OllamaClient) at this script. The caller closes the stack."""
        client.rate_limiter = InertGate()
        client.audit_logger = mock.Mock()
        from harness import ollama_client
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(ollama_client, "httpx", _ModelHttpx(self.handle)))
        return stack

    def attach(self, test, client):
        """wire(client) until `test` ends; returns `client`."""
        test.addCleanup(self.wire(client).close)
        return client

    def client(self, test, base_url: str = FAKE_BASE_URL, **kwargs):
        """A new OllamaClient on this script until `test` ends."""
        from harness.ollama_client import OllamaClient
        return self.attach(test, OllamaClient(base_url, **kwargs))


# What each specialist agent may report, in the labels models write. Every class a
# validator confirms is claimed by at least one agent (test_clean_twin checks it).
OVER_CLAIMS: dict[str, tuple[str, ...]] = {
    "sqli": ("SQL Injection", "LDAP Injection", "XPath Injection"),
    "nosql": ("NoSQL Injection", "prototype_pollution", "query_language_injection"),
    "command_injection": ("Command Injection", "jndi_injection", "code_eval", "argument_injection"),
    "ssti": ("ssti", "page_directive_injection"),
    "xss": ("xss", "stored_xss", "dom_xss", "web_messaging", "client-side path traversal",
            "html injection", "dom clobbering", "client-side template injection", "client-side prototype pollution",
            "framed_action", "script_inclusion", "cross_site_leak",
            "stored_credential", "credential_kept_after_logout", "cached_account_page",
            "script_policy_gap", "service_worker_script"),
    "xxe": ("xxe", "xml_value_injection"),
    "idor": ("idor", "bfla", "pseudo_header_bypass", "parser_disagreement", "access_control_bypass", "privilege_escalation", "header_identity_trust",
             "forged_authorship", "cross_identity_write"),
    "csrf": ("csrf",),
    "oauth": ("oauth", "saml_signature_bypass", "account_identity_confusion",
              "oauth_redirect_address", "oauth_pkce_bypass", "oauth_code_replay", "oauth_code_binding",
              "oauth_account_link", "oauth_scope_upgrade"),
    "jwt": ("jwt", "broken_authentication", "session_fixation", "session_timeout", "session_expiry",
            "session_id_in_url", "session_after_password_change", "weak_password",
            "username_enumeration", "2fa_bypass", "session_puzzling", "parallel_sessions", "computable_identifier",
            "lookalike_account", "captcha_bypass", "passkey_bypass", "default_credentials", "guessable_password", "otp_reuse", "refresh_token_reuse", "reset_token",
             "reset_link_poisoning", "reset_token_reuse", "reset_account_swap", "reset_without_token", "reset_token_outlives_change"),
    "race_condition": ("race_condition", "toctou", "uniqueness_race", "lost_update", "rate_limit"),
    "ssrf": ("ssrf", "cloud_metadata_read", "internal_service_reach", "fetch_protocol_reach", "fetch_filter_bypass"),
    "deserialization": ("Insecure Deserialization",),
    "http_request_smuggling": ("http_request_smuggling", "h2_downgrade_smuggling", "ignored_length_smuggling", "request_capture"),
    "web_cache_poisoning": ("web_cache_poisoning",),
    "open_redirect": ("open_redirect",),
    "websocket": ("cross-site websocket hijacking",),
    "cors": ("cors",),
    "csp": ("csp", "clickjacking"),
    "header_injection": ("header_injection", "mail_header_injection", "mail_command_injection", "formula_injection",
                         "format_string", "stream_event_injection"),
    "info_disclosure": ("info_disclosure", "stack trace", "exposed_directory_listing",
                        "exposed_metrics_endpoint", "sensitive_file_exposure", "poison_null_byte",
                        "missing_headers", "error_handling"),
    "crypto": ("crypto", "padding_oracle", "weak_cipher"),
    "api_security": ("mass_assignment", "excessive data exposure", "unbounded resource consumption",
                     "verb_tamper", "type_confusion", "repeated_parameter", "soap_action_mismatch"),
    "graphql": ("graphql", "graphql_idor"),
    "business_logic": ("business_logic", "price_manipulation", "captcha_bypass", "challenge_echo",
                       "business_rule_tamper"),
    "business_logic_enhanced": ("coupon_misuse", "payment_tamper", "mfa_disable_stepup",
                                "workflow_circumvention", "optimistic_lock"),
    "ai_security": ("prompt_injection",),
    "ai_llm": ("ai_llm",),
    "recon": ("recon",),
    "subdomain_takeover": ("subdomain_takeover",),
    "file_upload": ("file_upload", "two_kind_upload", "photo_location", "active_upload", "file_tool_fetch",
                    "remote_file_inclusion", "upload_server_settings", "archive_path_traversal", "upload_race"),
}


class OverClaimingModel(FakeModel):
    """A model that reports everything: for each exchange, one high-confidence finding for
    every class the asking agent (or each member of the asking family) may report, with
    evidence quoted from the exchange. The first claim of a class is about the whole request;
    each further label of that class names the next parameter, as a model would, so arrival
    folding keeps them apart. Deterministic. Any prompt that is not an agent's gets an empty
    reply. `claims` counts the findings returned."""

    def __init__(self, over_claims: dict[str, tuple[str, ...]] | None = None):
        super().__init__(default=self._answer)
        self.over_claims = OVER_CLAIMS if over_claims is None else over_claims
        self.claims = 0
        self._specialties: dict[str, str] = {}

    def learn(self, agents: dict) -> "OverClaimingModel":
        """Recognise `agents` (AgentManager.agents) by their own specialty prompts."""
        self._specialties = {name: agent.specialty_prompt.strip()[:200] for name, agent in agents.items()}
        return self

    @staticmethod
    def _parameters(url: str, user: str) -> list[tuple[str, str]]:
        """(location, name) of the captured request's parameters."""
        found = [("query", name) for name, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
        block = re.search(r"<request-body>\n(.*?)\n</request-body>", user, re.DOTALL)
        text = block[1] if block else ""
        try:
            fields = list(json.loads(text))
        except (TypeError, ValueError):
            fields = [name for name, _ in parse_qsl(text)]
        return found + [("body", str(name)) for name in fields]

    def _answer(self, request, body) -> dict:
        messages = {m.get("role"): m.get("content", "") for m in body.get("messages", [])}
        system, user = messages.get("system", ""), messages.get("user", "")
        asked = [name for name, text in self._specialties.items() if text and text in system]
        url = re.search(r"^URL: (.*)$", user, re.MULTILINE)
        status = re.search(r"^RESPONSE STATUS: (\d+)", user, re.MULTILINE)
        shown = re.search(r"<response-body>\n(.*?)\n</response-body>", user, re.DOTALL)
        where = url[1].strip() if url else "the captured request"
        parameters = self._parameters(where, user)
        findings: list[dict] = []
        seen: Counter[str] = Counter()
        for claim in (c for name in asked for c in self.over_claims.get(name, (name,))):
            same = canonicalize(claim) or claim
            location, name = parameters[seen[same] - 1] if 0 < seen[same] <= len(parameters) else ("", "")
            seen[same] += 1
            findings.append({
                "vulnerability_class": claim, "confidence": 0.97, "severity": "high",
                "summary": f"{claim} at {where}",
                "evidence": f"The request to {where} was answered {status[1] if status else '200'} and the "
                            f"response shows the flaw directly: {(shown[1] if shown else '')[:160]}",
                "suggested_test": f"Repeat the request to {where} and compare the answers.",
                "basis": "derived", "parameter_location": location, "parameter_name": name,
                "validation_hints": []})
        self.claims += len(findings)
        return {"findings": findings, "components": []}
