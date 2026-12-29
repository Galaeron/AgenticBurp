"""How a site sets its login cookie, stated by the operator (validators.browser_isolation.stated_cookies).

The frame and cross-site checks must know a cookie's SameSite, Secure and Partitioned. They take them from a
Set-Cookie line the run saw. Where no run sees one (a single sign-on, a login by hand), the operator may state them, per
origin and cookie name:

    stated_cookies:
      "https://shop.example":
        session: {same_site: "None", secure: true}

A statement is never proof: what a run saw always wins, and a result that rests on a statement is a lead.
Never a cookie's value: only its name and attributes.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Annotated, Any
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, StrictBool, StrictStr, model_validator

from harness.scope_lock import parse_scope_url

_NAME = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,200}")        # a token, as RFC 6265 has it
_SAME_SITE = {"strict": "Strict", "lax": "Lax", "none": "None"}


def _same_site(value: str) -> str:
    if value not in ("", *_SAME_SITE.values()):
        raise ValueError('same_site is "Strict", "Lax", "None" or "" (the site does not say it)')
    return value


class StatedCookie(BaseModel):
    """The attributes of one cookie. A browser refuses SameSite=None and Partitioned without Secure."""
    model_config = ConfigDict(extra="forbid", frozen=True)
    same_site: Annotated[StrictStr, AfterValidator(_same_site)]
    secure: StrictBool = False
    partitioned: StrictBool = False

    @model_validator(mode="after")
    def _a_browser_keeps_it(self) -> "StatedCookie":
        if not self.secure and (self.same_site == "None" or self.partitioned):
            raise ValueError("a browser keeps no cookie with SameSite=None or Partitioned that is not Secure")
        return self

    def __str__(self) -> str:
        return ", ".join([f"SameSite={self.same_site or 'not set'}", "Secure" if self.secure else "not Secure",
                          *(["Partitioned"] if self.partitioned else [])])

    def line(self, name: str) -> str:
        """The statement as the Set-Cookie line it stands for, without a value."""
        return "; ".join([f"{name}=set", "Path=/", "HttpOnly", *([f"SameSite={self.same_site}"] if self.same_site else []),
                          *(["Secure"] if self.secure else []), *(["Partitioned"] if self.partitioned else [])])


def _checked(stated: dict[str, dict[str, StatedCookie]]) -> dict[str, dict[str, StatedCookie]]:
    seen: set[str] = set()
    for origin, cookies in stated.items():
        split, parsed = urlsplit(origin), parse_scope_url(origin)
        if parsed is None or split.scheme not in ("http", "https") or "*" in origin or "@" in origin or split.path \
                or split.query or split.fragment or origin != origin.strip():
            raise ValueError(f"{origin!r} is no origin: write scheme, host and port only, like \"https://shop.example\"")
        if parsed.origin in seen:
            raise ValueError(f"{origin!r} is stated twice")
        seen.add(parsed.origin)
        if not cookies:
            raise ValueError(f"{origin!r} states no cookie")
        for name, rule in cookies.items():
            if not _NAME.fullmatch(name):
                raise ValueError(f"{name!r} is no cookie name")
            if name.lower().startswith(("__secure-", "__host-")) and not rule.secure:
                raise ValueError(f"a browser keeps no cookie named {name!r} that is not Secure")
    return stated


StatedCookies = Annotated[dict[str, dict[str, StatedCookie]], AfterValidator(_checked)]


def stated_for(stated: Mapping[str, Mapping[str, Any]] | None, url: str) -> dict[str, StatedCookie]:
    """{cookie name: what the operator states} for the origin of `url`."""
    here = parse_scope_url(url)
    for origin, cookies in (stated or {}).items():
        there = parse_scope_url(origin)
        if here is not None and there is not None and there.origin == here.origin:
            return dict(cookies)
    return {}


def attributes(line: str) -> StatedCookie:
    """What a Set-Cookie line says, in the same words; also of a cookie a browser refuses."""
    parts = {k.strip().lower(): v.strip() for k, _, v in (a.partition("=") for a in line.split(";")[1:])}
    return StatedCookie.model_construct(
        same_site=_SAME_SITE.get(parts.get("samesite", "").lower(), ""), secure="secure" in parts,
        partitioned="partitioned" in parts)


__all__ = ["StatedCookie", "StatedCookies", "attributes", "stated_for"]
