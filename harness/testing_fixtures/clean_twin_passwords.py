"""Clean-twin pages with a login for validators.password_checks (P22): password_app.PasswordApp under one path each.

Each listed account has a name of its own: the tries of an account are counted for the whole host.
"""
from __future__ import annotations

from .clean_twin_core import FORM, TOKENS, Capture, Reply, Request, Twin, page
from .password_app import PasswordApp
from .session_app import PASSWORDS

# page -> the account engagement_terms.password_accounts lists for its login
LISTED = {"door-changed": "chief", "door-guest": "keeper"}


def _page(name: str, proves: str, habits: str, flaw: str, looks: str) -> None:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        def build() -> PasswordApp:
            app = PasswordApp(*(flaw if vulnerable and flaw else habits).split(), own=("alice", PASSWORDS["alice"]), name=LISTED[name],
                              password="Acme123" if vulnerable and proves else "Changed-Since-41")
            app.api_tokens = {t: u for u, t in TOKENS.items()}
            return app
        app: PasswordApp = twin.of(name, build)
        with twin.lock:
            status, headers, text = app(req.method, req.raw_path.removeprefix(f"/{name}"), req.headers, req.body)
        return Reply(text.replace("href='/", f"href='/{name}/"), status, "text/html; charset=utf-8", headers)
    page(name, legs="password_checks", proves=proves, group="passwords", looks=looks,
         captures=(Capture(f"/{name}/login", "POST", body="username=carol&password=x", type=FORM), Capture(f"/{name}/profile", user="alice")),
         login={"path": f"/{name}/login", "method": "POST", "content_type": FORM, "cookie": "sid",
                "body": f"username=alice&password={PASSWORDS['alice']}"})(handler)


_page("door-changed", "guessable_password", "", "", "has a listed account whose password was changed")
_page("door-guest", "", "guest", "", "opens a guest's session for any name and password")
