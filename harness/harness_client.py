"""One client of the running harness for programs: the MCP server and the check of a change.

It speaks to the harness's own API with an account's token and to nothing else. The token comes
from the environment (HARNESS_ACCOUNT_TOKEN) or a private file, never from the command line. It
goes to this machine over plain HTTP or elsewhere over HTTPS only, is never sent on to where an
answer redirects, and no proxy of the environment sees it.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

TOKEN_ENV = "HARNESS_ACCOUNT_TOKEN"
MOST_BYTES = 20_000_000
_TOKEN = re.compile(r"avt_[A-Za-z0-9_-]{20,100}")


class HarnessError(Exception):
    """The harness gave no usable answer. `status` is its HTTP status, 0 for none."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def token_of(path: str = "") -> str:
    """The account's token from `path` or the environment; HarnessError when it is none."""
    if path:
        place = Path(path)
        try:
            if os.name != "nt" and place.stat().st_mode & 0o077:
                raise HarnessError("the token file is open to other users of this machine; chmod 600 it")
            text = place.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            raise HarnessError("the token file cannot be read") from None
    else:
        text = os.environ.get(TOKEN_ENV, "")
    if not _TOKEN.fullmatch(text.strip()):
        raise HarnessError(f"no account token: put one of `python -m harness.team_accounts add NAME --tool` in {TOKEN_ENV}")
    return text.strip()


def _checked_address(address: str) -> str:
    try:
        parts = urlsplit(address)
        host, _ = parts.hostname or "", parts.port
    except ValueError:
        raise HarnessError("--server is no address") from None
    local = host in ("127.0.0.1", "localhost", "::1")
    if not host or parts.username is not None or parts.query or parts.fragment \
            or parts.scheme not in (("http", "https") if local else ("https",)):
        raise HarnessError("--server is http://127.0.0.1:PORT on this machine, or an https address")
    return address.rstrip("/")


class HarnessClient:
    def __init__(self, server: str, token: str, *, timeout: float = 60.0):
        self._server, self._token, self._timeout = _checked_address(server), token, timeout
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def ask(self, method: str, *path: str, body: dict | None = None, query: dict | None = None) -> Any:
        """The answer of one route; each part of `path` is one segment, whatever it holds."""
        address = "/".join([self._server, *(quote(part, safe="") for part in path)]) + (f"?{urlencode(query)}" if query else "")
        request = urllib.request.Request(address, method=method, data=None if body is None else json.dumps(body).encode(), headers={
            "Authorization": f"Bearer {self._token}", "Accept": "application/json", "Content-Type": "application/json"})
        try:
            with self._opener.open(request, timeout=self._timeout) as answer:
                data, kind = answer.read(MOST_BYTES + 1), answer.headers.get_content_type()
        except urllib.error.HTTPError as e:
            raise HarnessError(self._why(e), e.code) from None
        except (OSError, ValueError) as e:      # URLError, a timeout, a broken answer
            raise HarnessError(f"no answer from the harness ({type(e).__name__})") from None
        if len(data) > MOST_BYTES:
            raise HarnessError("the harness's answer is too large")
        text = data.decode("utf-8", "replace")
        if kind != "application/json":
            return text
        try:
            return json.loads(text)
        except ValueError:
            raise HarnessError("the harness's answer is broken") from None

    @staticmethod
    def _why(error: urllib.error.HTTPError) -> str:
        try:
            detail = json.loads(error.read(20_000)).get("detail")
        except (OSError, ValueError, AttributeError):
            detail = None
        said = detail if isinstance(detail, str) else ""
        return f"the harness refused ({error.code}): {said[:300]}".rstrip(": ")

    def account(self) -> dict:
        """The account behind the token; HarnessError unless it is one for a program."""
        team = self.ask("GET", "ui", "api", "overview").get("team") or {}
        if team.get("tool") is not True or team.get("role") not in ("reader", "tester"):
            raise HarnessError("this token is not a program's: make one with `python -m harness.team_accounts add NAME --tool`")
        return team
