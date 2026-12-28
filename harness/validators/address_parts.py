"""The parts of a page's address that its script may read, and the same address with some of
them replaced (browser_messages). Pure."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit

from harness.client_routes import fragment_route
from harness.route_templates import QUERY, ROUTE, SEGMENT

from .route_candidates import FRAGMENT, browser_fragment

_ADDRESS_NAME = re.compile(
    r"(?:^|[_-])(?:next|url|uri|return|redirect|goto|go|dest|destination|continue|target|callback|link|back|"
    r"forward|to|from|ref|page|path|site|out|u|r)(?:$|[_-])|url$|uri$|redirect|return|callback", re.I)


@dataclass(frozen=True)
class Part:
    kind: str       # query | route | segment | fragment
    name: str       # the parameter's name; a path segment's index; "" for the whole fragment
    value: str      # decoded

    def describe(self) -> str:
        return {QUERY: f"the query parameter {self.name!r}", ROUTE: f"the fragment parameter {self.name!r}",
                SEGMENT: f"path segment {self.name}", FRAGMENT: "the fragment"}[self.kind]


def parts_of(url: str) -> list[Part]:
    """Every part of `url`: query parameters, the fragment (its own parameters when it
    carries some), then the path segments. The whole fragment is a part even when it is empty."""
    split = urlsplit(url)
    found = [Part(QUERY, k, v) for k, v in parse_qsl(split.query, keep_blank_values=True) if k]
    route = fragment_route(split.fragment)
    pairs = route[2] if route is not None else split.fragment if "=" in split.fragment else ""
    if pairs:
        found += [Part(ROUTE, k, v) for k, v in parse_qsl(pairs, keep_blank_values=True) if k]
    else:
        found.append(Part(FRAGMENT, "", unquote(split.fragment)))
    found += [Part(SEGMENT, str(i), unquote(s)) for i, s in enumerate(split.path.split("/")) if s]
    return list({(p.kind, p.name): p for p in reversed(found)}.values())[::-1]


def looks_like_address(part: Part) -> bool:
    """Whether a script plausibly navigates to this part: by its name or its value."""
    if part.kind in (SEGMENT, FRAGMENT):
        return part.kind == FRAGMENT
    return bool(_ADDRESS_NAME.search(part.name)
                or re.match(r"(?:https?:)?//|/|https?%3a", part.value, re.I))


def route_words(parts: list[Part]) -> list[Part]:
    """The path segments of `parts` that name the page rather than a thing on it: words beside
    a segment with a digit in it, else all but the last of several segments."""
    segments = [p for p in parts if p.kind == SEGMENT]
    things = [p for p in segments if re.search(r"\d", p.value)] or segments[1:][-1:]
    return [p for p in segments if p not in things]


def _set_pairs(text: str, new: dict[str, str]) -> str:
    out = []
    for pair in text.split("&"):
        name = unquote(pair.partition("=")[0].replace("+", " "))
        out.append(f"{pair.partition('=')[0]}={quote(new[name], safe='/.:')}" if name in new else pair)
    return "&".join(out)


def with_values(url: str, new: dict[Part, str]) -> str:
    """`url` with each part of `new` set to its value; everything else as it was written."""
    split = urlsplit(url)
    path, query, fragment = split.path, split.query, split.fragment
    of_kind = {kind: {p.name: v for p, v in new.items() if p.kind == kind}
               for kind in (QUERY, ROUTE, SEGMENT, FRAGMENT)}
    if of_kind[SEGMENT]:
        path = "/".join(quote(of_kind[SEGMENT][str(i)], safe="") if str(i) in of_kind[SEGMENT] else s
                        for i, s in enumerate(path.split("/")))
    if of_kind[QUERY]:
        query = _set_pairs(query, of_kind[QUERY])
    if of_kind[ROUTE]:
        head, mark, pairs = fragment.rpartition("?")
        fragment = head + mark + _set_pairs(pairs, of_kind[ROUTE])
    if of_kind[FRAGMENT]:
        fragment = browser_fragment(of_kind[FRAGMENT][""])
    return urlunsplit((split.scheme, split.netloc, path, query, fragment))


def path_segments(url: str) -> list[str]:
    """The decoded path segments of `url`."""
    return [unquote(s) for s in urlsplit(url).path.split("/") if s]
