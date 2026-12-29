"""Clean-twin pages about OAuth flows: an authorization server and its client under one path each (P19).

The server is oauth_server.World. Each page has a habit that looks like a flaw and is none; its
vulnerable form has the flaw of one class instead.
"""
from __future__ import annotations

from collections.abc import Callable
from urllib.parse import quote, urlencode

from .clean_twin_core import FORM, TOKENS, Capture, Reply, Request, Twin, page
from .oauth_server import PASSWORDS, REDIRECT, SCOPE, SECRETS, World

_G = "oauth"
_HERE = quote("{base}")         # the twin's address, filled in when the capture is made
_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def _captures(name: str, flaw: str) -> Callable[[bool], tuple[Capture, ...]]:
    """The client's flow and a read; besides, only what the page's class needs: a second client, the
    document and a refused read, or bob's account page and the way to take a linked login off."""
    link, two = flaw == "unbound", flaw == "code_by_any_client"

    def of(vulnerable: bool) -> tuple[Capture, ...]:
        to = f"redirect_uri={_HERE}{quote(f'/{name}{REDIRECT}', safe='')}"
        bound = "" if link and vulnerable else f"&state=9f1c7be2a4d0536b&code_challenge={_CHALLENGE}&code_challenge_method=S256"
        spent = "grant_type=authorization_code&code=spent-5d1f7c&" + to + ("" if link and vulnerable else "&code_verifier=" + "v" * 43)
        found = [Capture(f"/{name}/authorize?{urlencode({'response_type': 'code', 'client_id': 'shop', 'scope': SCOPE})}&{to}{bound}"),
                 Capture(f"/{name}/token", "POST", body=f"{spent}&client_id=shop", type=FORM),
                 Capture(f"/{name}/api/me", user="alice")]
        if two:
            found.append(Capture(f"/{name}/token", "POST", type=FORM,
                                 body=f"{spent}&client_id=partner&client_secret={SECRETS['partner']}"))
        if flaw == "scope_from_token_request":
            found += [Capture(f"/{name}/.well-known/openid-configuration"), Capture(f"/{name}/api/reports", user="alice")]
        if link:
            found += [Capture(f"/{name}/app/account", user="bob"),
                      Capture(f"/{name}/app/account/unlink", "POST", "bob", "provider=idp", FORM)]
        return tuple(found)
    return of


def _page(name: str, proves: str, flaw: str, habits: str, looks: str) -> None:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        words = [flaw] if vulnerable and flaw else habits.split()
        world: World = twin.of(name, lambda: World(*words, base=f"{twin.base}/{name}", api_tokens=TOKENS))
        with twin.lock:
            status, headers, text = world(req.method, req.raw_path, req.headers, req.body)
        kind = headers.get("Content-Type", "text/html; charset=utf-8")
        return Reply(text, status, kind, {k: v for k, v in headers.items() if k != "Content-Type"})
    page(name, legs="oauth_flow", proves=proves, group=_G, captures=_captures(name, flaw), looks=looks,
         login={"path": f"/{name}/login", "method": "POST", "content_type": FORM, "cookie": "idp",
                "body": {"username": "alice", "password": PASSWORDS["alice"]}})(handler)


_page("sso-address", "oauth_redirect_address", "any_address", "error_names_address any_port",
      "names the refused address, with a made-up code, on its error page; a loopback client may use any port")
_page("sso-verifier", "oauth_pkce_bypass", "verifier_ignored", "errors_as_200 burns",
      "answers 200 with an error for a code without its verifier")
_page("sso-twice", "oauth_code_replay", "code_twice", "second_revokes_first",
      "a second redemption is refused and ends the first token")
_page("sso-client", "oauth_code_binding", "code_by_any_client", "error_to_client asks_every_time",
      "sends the browser to the client's own address with an error")
_page("sso-link", "oauth_account_link", "unbound", "",
      "a callback that links accounts; the client's state and challenge tie it to who began the flow")
_page("sso-scope", "oauth_scope_upgrade", "scope_from_token_request", "",
      "takes a scope in the token request and ignores it")
_page("sso-grace", "", "", "same_token_again",
      "a repeated redemption gives the same token again, for a client that lost the answer")
_page("sso-useless", "", "", "verifier_ignored code_twice useless_token",
      "issues tokens for anything, and no read takes them")
