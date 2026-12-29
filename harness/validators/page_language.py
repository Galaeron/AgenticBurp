"""The language an application's pages are written in, as its own captured answers show it. Nothing is sent."""
from __future__ import annotations

import re
from collections import Counter
from typing import Any
from urllib.parse import urlsplit

from harness.models import HttpExchange
from harness.run_context_scope import ScopePolicy
from .probe_inputs import captured

__all__ = ["page_language"]

# Languages of upload_probe_files.LANGUAGES. ASP.NET also answers for .asp, so its signs come first.
_NAMES = (("aspx", r"\.as[phm]x\Z"), ("asp", r"\.asp\Z"), ("jsp", r"\.(?:jspx?|do|action)\Z"), ("php", r"\.(?:php\d?|phtml)\Z"))
_POWERED = (("aspx", r"\basp\.net\b"), ("jsp", r"\b(?:jsp|servlet)\b"), ("php", r"\bphp\b"))
_COOKIES = (("aspx", r"\basp\.net_sessionid="), ("asp", r"\baspsessionid\w+="), ("jsp", r"\bjsessionid="), ("php", r"\bphpsessid="))


def _signs(exchange: HttpExchange) -> set[str]:
    def text(headers: Any, *names: str) -> str:
        return " ".join(str(v) for k, v in (headers or {}).items() if k.lower() in names)
    read = ((_NAMES, urlsplit(exchange.url).path), (_POWERED, text(exchange.response_headers, "x-powered-by", "server")),
            (_COOKIES, text(exchange.request_headers, "cookie") + " " + text(exchange.response_headers, "set-cookie")))
    return {language for table, words in read for language, sign in table if re.search(sign, words, re.I)}


def page_language(run: Any, exchange: HttpExchange) -> str:
    """The language most captures of the exchange's own origin show; "" when none does, or two as often."""
    home, votes = ScopePolicy.origin_of(exchange.url), Counter[str]()
    for c in [exchange, *(c for c in captured(run) if c is not exchange)]:
        if ScopePolicy.origin_of(c.url) == home:
            votes.update(_signs(c))
    best = votes.most_common(2)
    return "" if not best or len(best) == 2 and best[0][1] == best[1][1] else best[0][0]
