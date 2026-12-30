"""One web question for an agent, by a search service the operator names (`web_search`, off).

What goes out: the question alone, after the masking every prompt leaving this machine gets
(cloud_redaction), and only while `privacy.external_lookups` allows outside lookups. A
question that names the target is not sent at all: its host or a part of it, the client, an
address, a path, or a word of the target's paths that is no ordinary route word (`refusal`).

What comes back is data from strangers: titles and extracts, cut to `max_chars`, shown to the
agent inside its fence and marked as from outside. It proves nothing.

The service answers GET `url` with `q=<question>` in JSON, a list of results under "results",
"items" or "webPages.value". The key is read like a model's: `key_env` names an environment
variable, and it goes over https (plain http to this machine only), to that origin.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx

from harness import cloud_redaction, model_access

log = logging.getLogger("harness.web_search")

_MAX_QUESTION, _MAX_BYTES, _TIMEOUT = 200, 262_144, 15.0
_ADDRESS = re.compile(r"://|\b\d{1,3}(?:\.\d{1,3}){3}\b|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){3,}|\S@\S|(?:^|\s)/\w|\w/[a-z_{]", re.I)
_WORD = re.compile(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", re.I)
# Route words that name no particular application.
_ORDINARY = frozenset("""api rest graphql v1 v2 v3 user users account accounts login logout register signup auth token
session sessions admin search query order orders product products item items cart basket checkout payment payments file
files upload uploads download image images comment comments post posts message messages note notes ticket tickets report
reports profile settings config status health public private static assets index home new edit delete create update list
get id by me page pages data export import invoice invoices review reviews feedback address addresses card cards wallet
www app web test dev staging com org net io anonymous guest service derived example localhost local http https html php json xml""".split())


@dataclass
class WebSearch:
    """The service of one run and the questions it has left."""
    url: str
    max_questions: int
    max_results: int
    max_chars: int
    key: model_access.ApiKey | None = None
    key_header: str = "Authorization"
    client_name: str = ""
    run: Any = field(default=None, repr=False)      # whose hosts, addresses and accounts are never named
    asked: int = 0
    transport: Any = field(default=None, repr=False)     # tests: an httpx transport

    def refusal(self, question: str, target_url: str, paths: Any = ()) -> str:
        """Why `question` may not go out, or ""."""
        if not question or len(question) > _MAX_QUESTION:
            return f"a question has 1 to {_MAX_QUESTION} characters"
        if self.asked >= self.max_questions:
            return "the run has no web question left"
        if _ADDRESS.search(question):
            return "the question holds an address or a path"
        low = unquote(question).lower()
        hosts, known_paths, accounts = _of_run(self.run)
        hosts.add((urlsplit(target_url).hostname or "").lower())
        words = set(_WORD.findall(low)) | {w for token in _WORD.findall(low) for w in re.split(r"[-_]", token)}
        parts = {p for host in hosts for p in (*re.split(r"[.\-_]", host), *host.split(".")) if len(p) > 2}
        parts |= {p for name in accounts for p in (name, *re.split(r"[^a-z0-9]+", name)) if len(p) > 2}
        named = {self.client_name.lower(), *self.client_name.lower().split("-")} - {""}
        for path in (urlsplit(target_url).path, *paths, *known_paths):
            named |= {s for s in unquote(str(path)).lower().split("/") if len(s) > 2}
        flat = re.sub(r"[^a-z0-9]", "", low)
        if any(h and h in low for h in hosts) or any(n in words or len(n) > 5 and re.sub(r"[^a-z0-9]", "", n) in flat
                                         for n in (parts | named) - _ORDINARY if re.search(r"[a-z0-9]", n)):
            return "the question names the target"
        return ""

    async def ask(self, question: str, target_url: str, paths: Any = ()) -> tuple[bool, str]:
        """(answered, text): the results as text, or why there are none."""
        question = " ".join(str(question or "").split())
        refused = self.refusal(question, target_url, paths)
        if refused:
            return False, f"not sent: {refused}"
        _, masked, _ = cloud_redaction.redact_pair("", question)
        self.asked += 1
        headers = {"Accept": "application/json"}
        if self.key is not None:
            headers[self.key_header] = (self.key.bearer if self.key_header.lower() == "authorization"
                                        else self.key.secret_values[0])
        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=False, trust_env=True,
                                         transport=self.transport) as client:
                async with client.stream("GET", self.url, params={"q": masked}, headers=headers) as answer:
                    if answer.status_code != 200:
                        return False, f"the search service answered {answer.status_code}"
                    raw = b""
                    async for piece in answer.aiter_bytes():
                        raw += piece
                        if len(raw) > _MAX_BYTES:
                            return False, "the search service's answer is too large"
            doc = httpx.Response(200, content=raw).json()
        except (httpx.HTTPError, ValueError) as e:
            return False, f"the search service did not answer ({type(e).__name__})"
        text = "\n".join(_shown(r) for r in _results(doc)[:self.max_results])
        return (True, text[:self.max_chars]) if text else (False, "the search found nothing")


def _of_run(run: Any) -> tuple[set[str], list[str], set[str]]:
    """(hosts, paths, account names) the run knows, lower case."""
    if run is None:
        return set(), [], set()
    from harness import listed_accounts
    hosts = {(urlsplit(o if "//" in o else f"//{o}").hostname or "").lstrip("*.").lower() for o in map(str, getattr(run.scope, "allowed_hosts", None) or getattr(run.scope, "hosts", ()) or ())}
    names: set[str] = set()
    for s in run.sessions.identities():
        body = (getattr(s, "login", None) or {}).get("body")
        fields, _ = listed_accounts.login_fields(body, "")
        key = listed_accounts.key_of(fields, listed_accounts.USER_KEYS)
        names |= {str(n).lower() for n in (s.name, s.principal_id, getattr(s.principal, "tenant", ""), fields.get(key) if key else "") if n}
    state = getattr(run, "surface", None)
    return hosts - {""}, [ep.path for ep in list(getattr(state, "endpoints", {}).values())], names


def _results(doc: Any) -> list[dict[str, Any]]:
    if isinstance(doc, dict):
        pages = doc.get("webPages")
        doc = doc.get("results") or doc.get("items") or (pages.get("value") if isinstance(pages, dict) else None)
    return [r for r in doc if isinstance(r, dict)] if isinstance(doc, list) else []


def _shown(result: dict[str, Any]) -> str:
    def first(*names: str) -> str:
        return next((" ".join(re.sub(r"<[^>]+>", " ", str(result[n])).split()) for n in names if result.get(n)), "")
    return f"- {first('title', 'name')[:150]}: {first('content', 'snippet', 'description')[:400]} [{first('url', 'link')[:200]}]"


def problems(settings: Any) -> str:
    """Why the `web_search` settings cannot be used, or "" (also while it is off)."""
    cfg = settings.web_search
    if not cfg.enabled:
        return ""
    if urlsplit(cfg.url).scheme not in ("http", "https") or not urlsplit(cfg.url).hostname or "@" in cfg.url:
        return "web_search.url names no search service"
    if min(cfg.max_questions, cfg.max_results, cfg.max_chars) < 1:
        return "web_search.max_questions, max_results and max_chars are at least 1"
    if not re.fullmatch(r"[A-Za-z0-9-]{1,40}", cfg.key_header):
        return "web_search.key_header is no header name"
    refused = model_access.model_endpoint_refusal(cfg.url)
    return "web_search.url points at a metadata service" if refused else ""


def of(settings: Any, transport: Any = None) -> WebSearch | None:
    """The run's search, or None while it, or every outside lookup, is off."""
    cfg = settings.web_search
    if not cfg.enabled or not settings.privacy.external_lookups:
        return None
    why = problems(settings)
    if why:
        raise ValueError(why)
    return WebSearch(cfg.url, cfg.max_questions, cfg.max_results, cfg.max_chars,
                     model_access.read_key(cfg.key_env, cfg.url), cfg.key_header, settings.engagement.client,
                     transport=transport)


def for_run(settings: Any, run: Any) -> WebSearch | None:
    """One WebSearch a run, so that its agents share the number of questions."""
    if not settings.web_search.enabled:
        return None
    if getattr(run, "web_search", None) is None:
        run.web_search = of(settings)
        if run.web_search is not None:
            run.web_search.run = run
    found: WebSearch | None = run.web_search
    return found
