"""The parameter names hidden_params tries, and the random names it compares them with.

Three sources: WORDS (our own list, at most 200), the names the run already knows (JSON
response fields, form and script names, parameters of other routes; those of sibling
routes first), and nothing guessed beyond that.

A name is sent only when it is plain (NAME: letters, digits, `_` and `-`, at most 40) and
does not read as an act. The shared classifier (destructive_urls) decides the second,
strictly: a name is judged as a path segment too, where every verb counts, so `pay` and
`do_delete` are held like `delete`. engagement.discovery_state_changing admits what it
admits everywhere: action words, never one that deletes or ends the session.

Target text is hostile: every pattern here is linear and every source is capped.
"""
from __future__ import annotations

import json
import re
import secrets
import string
from collections.abc import Iterable, Iterator
from urllib.parse import parse_qsl

from harness import destructive_urls

__all__ = ["NAME", "WORDS", "held", "json_names", "known_names", "near_miss", "random_like", "random_value"]

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,39}")
MAX_KNOWN = 150
_MAX_SOURCE = 200_000       # characters read of one body
_MAX_PER_SOURCE = 200       # names taken from one body

WORDS: tuple[str, ...] = tuple("""
    q query search keyword term filter sort order orderby sortby dir direction asc desc limit offset page
    pagesize per_page size count max min from to since until date year month day id ids uid user userid
    user_id account account_id customer customer_id owner group org org_id team project role type kind
    category tag status state level parent parent_id ref source src origin channel file filename path
    folder document doc attachment image img template theme layout view style include page_id module
    component widget section tab url uri link next return returnurl return_url redirect redirect_uri
    redirect_url back continue goto target destination callback cb jsonp host domain site server port
    proxy debug test dev trace verbose log preview draft internal admin is_admin raw show hidden all full
    details detail expand extended fields select columns embed with depth format output out xml json csv
    download print export lang language locale country region currency tz version ver v api_version build
    env environment config option options settings feature flag flags variant name title description text
    content message msg comment subject body data payload input value val key code number index row col
    table db database schema where email first_name last_name profile cache
    """.split())

_ALPHABET = "bcdfghjkmnpqrstvwxz"         # no vowels: a random name or value spells no word
_FORM_NAME = re.compile(r"<(?:input|select|textarea|button)\b[^<>]{0,2000}?\sname\s{0,5}=\s{0,5}[\"']?"
                        r"([A-Za-z_][A-Za-z0-9_-]{0,39})(?![A-Za-z0-9_.\[-])", re.IGNORECASE)
_SCRIPT_READ = re.compile(r"(?:searchParams|URLSearchParams\([^()]{0,80}\)|params|query)\s{0,3}\.\s{0,3}"
                          r"(?:get|has|set|append)\(\s{0,3}[\"']([A-Za-z_][A-Za-z0-9_-]{0,39})[\"']")


def held(name: str, *, allow_actions: bool = False) -> str:
    """The word that makes `name` read as an act, or "" when it may be sent."""
    for address in (f"/{name}", f"/?{name}=x", f"/?action={name}"):
        found = destructive_urls.withheld(address, allow_actions=allow_actions, guessed=True)
        if found is not None:
            return found.word
    return ""


def random_like(name: str, taken: Iterable[str] = ()) -> str:
    """A random name with the length, case and separators of `name`, none of `taken`."""
    known = {t.lower() for t in taken}
    made = name
    for _ in range(20):
        made = "".join(
            secrets.choice(string.digits) if c.isdigit()
            else secrets.choice(_ALPHABET.upper() if c.isupper() else _ALPHABET) if c.isalpha() else c
            for c in name)
        if made.lower() not in known:
            break
    return made


def near_miss(name: str, turn: int, taken: Iterable[str] = ()) -> str:
    """By turns: two random names, `name` with another first letter, with another last one.
    A page that prints part of any name shows for a near miss what it shows for the name."""
    if turn % 4 < 2 or len(name) < 3:
        return random_like(name, taken)
    for _ in range(20):
        made = (random_like(name[0]) + name[1:] if turn % 4 == 2 else name[:-1] + random_like(name[-1]))
        if made != name and made not in taken and not held(made):
            return made
    return random_like(name, taken)


def random_value() -> str:
    return secrets.choice(_ALPHABET) + "".join(secrets.choice(_ALPHABET + string.digits) for _ in range(9))


def json_names(body: str) -> Iterator[str]:
    """The field names of a JSON body, breadth first."""
    if (body or "")[:200].lstrip()[:1] not in ("{", "[") or len(body) > _MAX_SOURCE:
        return
    try:
        level = [json.loads(body)]
    except (ValueError, RecursionError):
        return
    seen = 0
    while level:
        deeper: list = []
        for node in level:
            if isinstance(node, dict):
                yield from (k for k in node if isinstance(k, str))
                deeper.extend(node.values())
            elif isinstance(node, list):
                deeper.extend(node[:20])
            seen += 1
            if seen > 5_000:
                return
        level = [n for n in deeper if isinstance(n, (dict, list))]


def _of_text(body: str) -> Iterator[str]:
    text = (body or "")[:_MAX_SOURCE]
    for pattern in (_FORM_NAME, _SCRIPT_READ):
        yield from (m[1] for m in pattern.finditer(text))


def _of_endpoint(endpoint) -> Iterator[str]:
    """Names one endpoint of the engagement shows: what its captures sent and answered."""
    variants = list(getattr(endpoint, "capture_variants", None) or [])[:10]
    templates = [getattr(endpoint, "template", None)] + [v.get("template") for v in variants]
    for template in templates:
        if isinstance(template, dict):
            yield from (k for k, _ in parse_qsl(str(template.get("query") or "")[:20_000], keep_blank_values=True))
            sent = str(template.get("body") or "")[:20_000]
            if sent.lstrip()[:1] in ("{", "["):
                yield from json_names(sent)
            elif "=" in sent and not sent.lstrip().startswith("<"):
                yield from (k for k, _ in parse_qsl(sent, keep_blank_values=True))
    for variant in variants:
        body = str(variant.get("response_body") or "")
        yield from json_names(body)
        yield from _of_text(body)


def _folder(path: str) -> str:
    return path.rstrip("/").rpartition("/")[0]


class KnownNames:
    """The names of a whole engagement state, read once."""

    def __init__(self, state) -> None:
        self._by_path: list[tuple[str, list[str]]] = []
        for endpoint in list(state.endpoints.values()):
            names: list[str] = []
            for name in _of_endpoint(endpoint):
                if NAME.fullmatch(name) and name not in names:
                    names.append(name)
                    if len(names) >= _MAX_PER_SOURCE:
                        break
            if names:
                self._by_path.append((endpoint.path, names))
        routes = getattr(state, "client_routes", None)
        for route in (routes.routes() if routes is not None else []):
            names = [n for n in route.params if NAME.fullmatch(str(n))][:_MAX_PER_SOURCE]
            if names:
                self._by_path.append((route.path, names))

    def near(self, path: str) -> list[str]:
        """The names for an endpoint at `path`: its own and its siblings' first."""
        folder = _folder(path)
        def distance(entry: tuple[str, list[str]]) -> int:
            return 0 if entry[0] == path else 1 if _folder(entry[0]) == folder else 2
        ordered = [n for _, names in sorted(self._by_path, key=distance) for n in names]
        return list(dict.fromkeys(ordered))[:MAX_KNOWN]


def known_names(state) -> KnownNames:
    return KnownNames(state)
