"""What browser_storage reads before and between its visits: which stored texts may be a credential and how
one is sent alone, whose text an answer holds, and what a script policy or a worker's address leaves open.
Nothing here sends anything."""
from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, quote, urljoin, urlsplit

from harness.browser_driver_storage import Stored, insert_at
from harness.models import HttpExchange
from harness.security import is_credential_header, is_identity_credential_header

from .probe_inputs import with_query

MAX_CANDIDATES = 5
_JWT = re.compile(r"eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*")
_OPAQUE = re.compile(r"[\w.~+/=|:%-]{16,6000}")
_TELLING = re.compile(r"token|jwt|auth|session|access|secret|sid\b|bearer|credential|refresh|login", re.I)
_WORD = re.compile(r"[^\s<>\"'`,;{}\[\]()=&]{3,}")


# -- stored texts ----------------------------------------------------------------------

def kind_of(text: str) -> str:
    return "a signed token (JWT)" if _JWT.fullmatch(text) else "an opaque token"


def candidates(stored: Iterable[Stored]) -> list[Stored]:
    """The stored texts shaped like a credential, the likeliest first, each value once."""
    found: dict[str, tuple[int, Stored]] = {}
    for one in stored:
        text = re.sub(r"^(?:Bearer|Token)\s+", "", one.value.strip())
        if not _OPAQUE.fullmatch(text) or "://" in text:
            continue
        if not (re.search(r"\d", text) and re.search(r"[A-Za-z]", text)):
            continue
        rank = (0 if _JWT.fullmatch(text) else 2) - (1 if _TELLING.search(one.key) else 0)
        found.setdefault(text, (rank, Stored(one.store, one.key, text)))
    return [one for _rank, one in sorted(found.values(), key=lambda pair: pair[0])[:MAX_CANDIDATES]]


def alone(token: str, headers: dict) -> tuple[str, Callable[[str], dict]]:
    """How `token` is sent with nothing else of the login: where the captured request itself carries it,
    else as a bearer token. (words for a report, a function from a value to the headers)."""
    plain = {k: v for k, v in headers.items() if not is_credential_header(k)}
    for name, value in headers.items():
        if name.lower() == "cookie":
            for part in str(value).split(";"):
                cookie, eq, held = part.strip().partition("=")
                if eq and held == token:
                    return f"as the cookie {cookie}", lambda v, c=cookie: {**plain, "Cookie": f"{c}={v}"}
        elif is_identity_credential_header(name) and token in str(value):
            before, _, after = str(value).partition(token)
            return f"in the header {name}", lambda v, n=name, b=before, a=after: {**plain, n: f"{b}{v}{a}"}
    return "as a bearer token", lambda v: {**plain, "Authorization": f"Bearer {v}"}


def altered(token: str) -> str:
    """The same shape with four other characters, away from the end, where an encoding may ignore a change."""
    start = token.rfind(".", 0, len(token) - 8) + 1
    places = [i for i in range(start, len(token) - 2) if token[i].isalnum()]
    out = list(token)
    for i in secrets.SystemRandom().sample(places, min(4, len(places))):
        same = "0123456789" if out[i].isdigit() else "abcdefghijklmnopqrstuvwxyz"
        new = secrets.choice([c for c in same if c != out[i].lower()])
        out[i] = new.upper() if out[i].isupper() else new
    return "".join(out)


def words(text: str | None) -> set[str]:
    return set(_WORD.findall((text or "")[:500_000]))


def without_echo(found: set[str], *sent: str) -> set[str]:
    """Without the words that only repeat what was sent: a page that prints a header is no account page."""
    return {w for w in found if not any(w in one or one in w for one in sent if one)}


# -- the script policy -----------------------------------------------------------------

def directives(policy: str) -> dict[str, list[str]]:
    """The directives of one policy text; of several policies (a comma) the first with a script rule."""
    chosen: dict[str, list[str]] = {}
    for one in policy.split(","):
        read: dict[str, list[str]] = {}
        for part in one.split(";"):
            name, *values = part.split() or [""]
            if name:
                read.setdefault(name.lower(), values)
        if script_rule(read) is not None:
            return read
        chosen = chosen or read
    return chosen


def script_rule(found: dict[str, list[str]]) -> list[str] | None:
    return next((found[n] for n in ("script-src-elem", "script-src", "default-src") if n in found), None)


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.policy, self.nonces, self.scripts, self.inline = "", [], [], []     # type: ignore[var-annotated]
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        given = {k: v or "" for k, v in attrs}
        if tag == "meta" and given.get("http-equiv", "").lower() == "content-security-policy" and not self.policy:
            self.policy = given.get("content", "")
        if tag == "script":
            self._in_script = not given.get("src")
            if given.get("nonce"):
                self.nonces.append(given["nonce"])
            if given.get("src"):
                self.scripts.append(given["src"])

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.inline.append(data)


@dataclass(frozen=True)
class PageScripts:
    policy: str
    nonces: tuple[str, ...]
    sources: tuple[str, ...]
    inline: str


def page_scripts(html: str) -> PageScripts:
    page = _Page()
    page.feed(html[:500_000])
    return PageScripts(page.policy, tuple(page.nonces), tuple(page.scripts), "\n".join(page.inline))


@dataclass(frozen=True)
class Form:
    """One way past a policy: a name for the report and the markup an injection would leave."""
    name: str
    why: str
    markup: str

    def into(self, place: str) -> Callable[[str], str]:
        return lambda html: insert_at(html, self.markup, place)


_CALLBACK = re.compile(r"callback|jsonp|cb|jsoncallback|call", re.I)
_LOADER_NAME = re.compile(r"""dataset\.(\w{2,30})|getAttribute\(\s*["'](data-[\w-]{1,30})["']|\[(data-[\w-]{1,30})\]""")


def jsonp_addresses(captured: Iterable[HttpExchange]) -> list[tuple[str, str]]:
    """[(address, parameter)] of captured reads whose answer calls the function the address names."""
    out = []
    for one in captured:
        if (one.method or "GET").upper() != "GET":
            continue
        for name, value in parse_qsl(urlsplit(one.url).query, keep_blank_values=True):
            if _CALLBACK.fullmatch(name) and value and re.match(
                    rf"\s*(?:/\*.*?\*/\s*)?(?:typeof\s+{re.escape(value)}|{re.escape(value)}\s*\()", one.response_body or "", re.S):
                out.append((one.url, name))
    return list(dict.fromkeys(out))[:3]


def with_value(url: str, name: str, value: str) -> str:
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    return with_query(url, [(k, value if k == name else v) for k, v in pairs])


def open_forms(policy: dict[str, list[str]], scripts: PageScripts, call: str, *, our_script: Callable[..., str],
               earlier_nonces: Iterable[str], jsonp: Iterable[tuple[str, str]], own_scripts: str) -> list[Form]:
    """The forms this policy may leave open. The browser decides which one it really does."""
    rule = [v.lower() for v in script_rule(policy) or []]
    forms: list[Form] = []
    if "*" in rule or "http:" in rule or "https:" in rule:
        forms.append(Form("a wildcard source", "the policy admits scripts of any host",
                          f'<script src="{our_script(call)}"></script>'))
    if "data:" in rule:
        forms.append(Form("data: as a source", "the policy admits scripts written into an address",
                          f'<script src="data:text/javascript,{quote(call)}"></script>'))
    repeated = [n for n in scripts.nonces if n in set(earlier_nonces)]
    if repeated:
        forms.append(Form("a nonce that stays the same", "the nonce of an earlier load is still good",
                          f'<script nonce="{repeated[0]}">{call}</script>'))
    relative = [s for s in scripts.sources if not re.match(r"(?:[a-z][a-z0-9+.-]*:|//)", s, re.I)]
    if "base-uri" not in policy and relative:
        root = "{0.scheme}://{0.netloc}/".format(urlsplit(our_script(call)))
        for one in relative[:10]:
            our_script(call, urlsplit(urljoin(root, one)).path)
        forms.append(Form("no base-uri", "a <base> tag moves the page's own relative scripts to another host",
                          f'<base href="{root}">'))
    for address, name in jsonp:
        moved = with_value(address, name, f"{call}//")
        forms.append(Form(f"a JSONP address ({urlsplit(address).path})", "an allowed address answers with the script it is asked for",
                          f'<script src="{moved.replace("&", "&amp;")}"></script>'))
    if "'strict-dynamic'" in rule:
        names: list[str] = []
        for a, b, c in _LOADER_NAME.findall(own_scripts):
            names.append(b or c or "data-" + re.sub(r"([A-Z])", lambda m: "-" + m[1].lower(), a))
        for name in list(dict.fromkeys(names))[:3]:
            forms.append(Form(f"a trusted loader that reads {name}", "'strict-dynamic' trusts what a trusted script loads, and one "
                              "takes the address from the page", f'<div id="agb" {name}="{our_script(call)}"></div>'))
    return forms


__all__ = ["Form", "PageScripts", "alone", "altered", "candidates", "directives", "jsonp_addresses", "kind_of", "open_forms",
           "page_scripts", "script_rule", "with_value", "without_echo", "words"]
