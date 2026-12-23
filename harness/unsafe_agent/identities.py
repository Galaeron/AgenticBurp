"""The identities an agent may send as.

An identity is a name; its credentials stay with the harness, in the run's session
manager, bound to the pinned origin. The agent picks one by name
(`"identity": "alice"` on a send) and never sees or writes a credential header.

They come from the operator (the identities registered for the host, and the
run's own session, `default`) or from the target: `adopt_session` keeps the
session a stored answer set (its cookies, or a token field of its JSON body)
under a new name, so an agent that logged in or signed up can go on as that
account. Adopted identities are also offered to the harness's cross-identity
check for the length of the run.

`anonymous` sends without credentials.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

DEFAULT, ANONYMOUS = "default", "anonymous"
MAX_IDENTITIES = 12
_NAME = re.compile(r"[A-Za-z0-9_.@-]{1,40}\Z")
_TOKEN = re.compile(r"[\x21-\x7e]{8,8192}\Z")


@dataclass
class Identities:
    """Names -> the run's session references. `cookies` holds, by exchange
    reference, the cookies an answer set (never shown to the model)."""
    origin: str = ""
    sessions: Any = None            # the run's SessionManager (None: no identities)
    default_ref: str | None = None
    lease: Any = None               # identity_headers.Lease of the run
    names: dict[str, str] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, dict[str, str]] = field(default_factory=dict)
    bodies: dict[str, str] = field(default_factory=dict)

    # -- choosing one ----------------------------------------------------------

    def named(self, args: dict) -> str:
        """The identity a call names ("" for the run's default); ValueError for
        one that does not exist."""
        name = str(args.get("identity") or "").strip()
        if name in ("", DEFAULT):
            return ""
        if name != ANONYMOUS and name not in self.names:
            raise ValueError(f"no identity {name!r}; known: {self.known()}")
        return name

    def session_ref(self, name: str) -> str | None:
        """The session a send as `name` uses; an unknown name raises."""
        if name in ("", DEFAULT):
            return self.default_ref
        return None if name == ANONYMOUS else self.names[name]

    def headers(self, name: str) -> dict:
        """The credential headers of `name`, for the harness's own browser only."""
        session = self.sessions.get(self.session_ref(name)) if self.sessions else None
        return dict(session.headers) if session else {}

    def known(self) -> list[str]:
        return [DEFAULT, ANONYMOUS, *sorted(self.names)]

    # -- adding one ------------------------------------------------------------

    def add(self, name: str, headers: dict, *, source: str, role: str = "user") -> None:
        ref = f"unsafe-agent:{name}"
        self.sessions.register(ref, name, dict(headers), allowed_origins=[self.origin], role=role)
        self.names[name], self.sources[name] = ref, source

    def add_registered(self, host: str) -> None:
        """The identities the operator registered for `host`."""
        from harness import identity_headers
        for row in identity_headers.identities_for_host(host, lease=self.lease):
            if _NAME.match(row["name"]) and row["name"] not in (DEFAULT, ANONYMOUS):
                self.add(row["name"], row["headers"], source="operator", role=row["role"])

    def observe(self, ref: str, headers: dict | None, body: str) -> None:
        """Keep what an answer set, for adopt_session."""
        from harness.run_context_requests import split_set_cookie
        jar: dict[str, str] = {}
        for name, value in (headers or {}).items():
            if name.lower() != "set-cookie":
                continue
            for line in split_set_cookie(str(value)):
                key, sep, content = line.split(";", 1)[0].partition("=")
                if sep and key.strip():
                    jar[key.strip()] = content.strip()
        if jar:
            self.cookies[ref] = jar
        if body.lstrip().startswith("{") and len(body) <= 64_000:
            self.bodies[ref] = body

    def adopt(self, args: dict, resolve: Any) -> dict:
        """The adopt_session tool: {"name", "ref", "token_field"?}."""
        name, ref = str(args.get("name") or ""), resolve(str(args.get("ref") or ""))
        if not _NAME.match(name) or name in (DEFAULT, ANONYMOUS):
            return {"refused": "refused: name an identity with letters, digits and _ . @ -"}
        if self.sources.get(name) == "operator":
            return {"refused": f"refused: {name!r} is one of the operator's identities"}
        if not ref or self.sessions is None:
            return {"refused": "refused: ref names no exchange of this run"}
        if name not in self.names and len(self.names) >= MAX_IDENTITIES:
            return {"refused": f"refused: at most {MAX_IDENTITIES} identities"}
        headers: dict[str, str] = {}
        path = args.get("token_field")
        if path:
            token = _field(self.bodies.get(ref, ""), str(path))
            if not _TOKEN.match(token):
                return {"refused": f"refused: the answer has no token at {path!r}"}
            headers["Authorization"] = f"Bearer {token}"
        if ref in self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies[ref].items())
        if not headers:
            return {"refused": "refused: that answer set no cookie; name the JSON field that "
                               "holds its token with token_field"}
        self.add(name, headers, source="adopted")
        from harness import identity_headers
        if self.lease is not None:
            from urllib.parse import urlsplit
            identity_headers.set_identity(urlsplit(self.origin).hostname or "", name, headers,
                                          lease=self.lease)
        return {"identity": name, "holds": sorted(headers), "known": self.known()}


def _field(body: str, path: str) -> str:
    """The string at a dotted path of a JSON body ("" when there is none)."""
    try:
        value: Any = json.loads(body)
    except ValueError:
        return ""
    for key in path.split("."):
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, str) else ""
