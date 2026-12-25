"""JS API harvest (driver_capture.api_harvest): server API paths, and the input
names their call sites build, read from the SPA crawl's same-origin scripts.

The SPA crawl keeps the run origin's script bodies for its client-route work
(client_routes.declared_views, read_names_of). The passive crawler mines the
bundles an HTML page names (crawler.py, js_endpoint_extractor), but neither
reads the lazy chunks a bundler's runtime only declares (webpack's chunk-file
map, Vite's dependency list): a view nobody opened never loads its chunk, and
the API calls in it stay unknown. This module, off by default:

  1. finds the chunk files a bundler runtime declares in the crawl's scripts
     (`chunk_urls`: webpack's `__webpack_require__.u` with its public path,
     Vite's `__vite__mapDeps` list, literal `import("./x.js")`) and fetches the
     ones the browser never loaded -- GET only, same origin and in scope, through
     the run's transport (scope, gate, budget, pins), at most `max_chunks` files
     and `max_chunk_bytes` bytes in all;
  2. extracts API path candidates from every body (`api_candidates`: quoted and
     template literals that look like same-origin paths, plus
     js_endpoint_extractor's call shapes), with the method the call site shows
     and the input names it builds (a literal query, an axios/HttpClient
     `params` object, a `data`/`body`/`json` object, `new URLSearchParams({..})`).
     Static assets, off-origin URLs, the router's client routes and the
     routes the crawl already captured are left out;
  3. probes each GET candidate ONCE, as the crawling identity, through the same
     transport, and keeps it only when the answer says the route exists -- the
     route_feed rule: 2xx with a non-HTML body (an SPA answers unknown paths
     with its HTML shell) or 401/403. A kept candidate becomes a capture, so it
     reaches the engagement as every browser capture does (engagement_builder:
     seed capture -> endpoint, template, worklist). A candidate whose call site
     shows a write method is listed, never sent: the write checks own writes.
  4. optionally (`infer_required`), when a GET probe answers 400/422 with an
     error that names a missing field ("'q' is required", "missing parameter
     q"), sends the same GET again with that name added, at most twice per
     candidate and within `max_probes`.

Fail closed: nothing is sent without an owning RunContext, with
validators.active_enabled off, or to a URL the run's scope refuses (an empty
scope refuses every URL). Never executes target JavaScript: the runtime's
chunk-file expression is read by a small parser that understands string
literals, the chunk id and `{...}[id]` maps, and gives up on anything else.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlencode, urljoin, urlsplit

from harness import destructive_urls

log = logging.getLogger("harness.js_api_harvest")

CAPABILITY = "js_api_harvest"
_MAX_BODY_SCAN = 5_000_000        # per script, as the router keeps (_SCRIPT_BODY_BYTES)
_MAX_CANDIDATES = 400
_MAX_RESPONSE_KEPT = 20_000
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class HarvestConfig:
    enabled: bool = False
    max_chunks: int = 40
    max_chunk_bytes: int = 10_000_000
    max_probes: int = 60
    infer_required: bool = False
    max_seeds: int = 60

    @classmethod
    def from_capture_config(cls, capture_config) -> "HarvestConfig":
        """From the driver_capture section: typed settings, a dict merged over
        config.yaml's values, or None (off)."""
        if capture_config is None:
            return cls()
        if isinstance(capture_config, dict):
            from harness import config_model
            capture_config = config_model.typed_section("driver_capture", capture_config)
        return cls(enabled=capture_config.api_harvest,
                   max_chunks=max(0, capture_config.api_harvest_max_chunks),
                   max_chunk_bytes=max(0, capture_config.api_harvest_max_chunk_bytes),
                   max_probes=max(0, capture_config.api_harvest_max_probes),
                   infer_required=capture_config.api_harvest_infer_required,
                   max_seeds=max(0, capture_config.api_harvest_max_seeds))


# ---------------------------------------------------------------------------
# 1. Chunk files a bundler runtime declares
# ---------------------------------------------------------------------------

_STR = r"""(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')"""
# webpack 5: `r.u=e=>...`, `__webpack_require__.u = (chunkId) => {return ...}`,
# `o.u=function(e){return ...}`; webpack 4: `function jsonpScriptSrc(e){return ...}`.
_WEBPACK_U = re.compile(
    r"""(?:\b([A-Za-z_$][\w$]*)\.u\s*=\s*(?:\(\s*([A-Za-z_$][\w$]*)\s*\)|([A-Za-z_$][\w$]*))\s*=>"""
    r"""\s*(\{\s*return\b)?"""
    r"""|\b([A-Za-z_$][\w$]*)\.u\s*=\s*function\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{\s*return\b"""
    r"""|function\s+jsonpScriptSrc\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{\s*return\b)""")
_PUBLIC_PATH = r"""\b{var}\.p\s*=\s*({str})"""
_VITE_DEPS = re.compile(r"""__vite__mapDeps\b""")
_STRING_ARRAY = re.compile(r"""\[\s*((?:""" + _STR + r"""\s*,\s*)*""" + _STR + r""")\s*,?\s*\]""")
_DYNAMIC_IMPORT = re.compile(r"""\bimport\s*\(\s*(""" + _STR + r""")\s*\)""")
_SCRIPT_FILE = re.compile(r"""\.m?js(?:\?[^#]*)?$""", re.IGNORECASE)
_MAP_ENTRY = re.compile(r"""(?:"([^"\\]{1,200})"|'([^'\\]{1,200})'|([\w$]{1,200}))\s*:\s*(""" + _STR + r""")""")


def _unquote(literal: str) -> str:
    return literal[1:-1].replace("\\/", "/")


def _expression(text: str, start: int) -> str:
    """The expression starting at `start`, up to the first `;`, `,` or closing
    bracket at depth 0 (strings skipped)."""
    depth, i, n = 0, start, min(len(text), start + 20_000)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch in ";," and depth == 0:
            break
        i += 1
    return text[start:i].strip()


def _split_top(expr: str, sep: str) -> list[str]:
    parts, depth, cur, i = [], 0, [], 0
    while i < len(expr):
        ch = expr[i]
        if ch in "\"'`":
            j = i + 1
            while j < len(expr) and expr[j] != ch:
                j += 2 if expr[j] == "\\" else 1
            cur.append(expr[i:j + 1])
            i = j + 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if expr.startswith(sep, i) and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            i += len(sep)
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur).strip())
    return parts


def _close_of(text: str, start: int) -> int:
    """Index of the bracket closing the one at `start` (strings skipped), or -1."""
    depth, i = 0, start
    while i < len(text):
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < len(text) and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        depth += ch in "([{"
        depth -= ch in ")]}"
        if depth == 0:
            return i
        i += 1
    return -1


def _strip_parens(term: str) -> str:
    term = term.strip()
    while term.startswith("(") and _close_of(term, 0) == len(term) - 1:
        term = term[1:-1].strip()
    return term


def _object_map(text: str) -> dict | None:
    """`{12:"a1",x:"b2"}` -> {"12": "a1", "x": "b2"}; None when not that shape."""
    text = text.strip()
    if not (text.startswith("{") and text.endswith("}")):
        return None
    inner = text[1:-1].strip()
    if not inner:
        return {}
    out = {}
    for part in _split_top(inner, ","):
        m = _MAP_ENTRY.fullmatch(part.strip())
        if m is None:
            return None
        out[m.group(1) or m.group(2) or m.group(3)] = _unquote(m.group(4))
    return out


def _terms(expr: str, var: str, pvars: list):
    """Parse a chunk-file expression into terms: ("s", text) a literal, ("id",) the
    chunk id, ("map", {..}, fallback) a lookup (fallback: `||id` given). A
    `X.p` term (the public path) is left out and X added to `pvars`. None when a
    term is anything else."""
    expr = _strip_parens(expr.strip())
    out: list[tuple] = []
    for term in _split_top(expr, "+"):
        term = _strip_parens(term)
        if re.fullmatch(_STR, term):
            out.append(("s", _unquote(term)))
        elif term == var:
            out.append(("id",))
        elif re.fullmatch(r"[A-Za-z_$][\w$]*\.p", term):
            pvars.append(term[:-2])     # the public path, applied by the caller
        else:
            alts = _split_top(term, "||")
            lookup = _strip_parens(alts[0])
            m = re.fullmatch(r"(\{.*\})\s*\[\s*" + re.escape(var) + r"\s*\]", lookup, re.DOTALL)
            mapping = _object_map(m.group(1)) if m else None
            if mapping is None or len(alts) > 2 or (len(alts) == 2 and alts[1] != var):
                return None
            out.append(("map", mapping, len(alts) == 2))
    return out


def _webpack_files(body: str) -> list[tuple[str, str | None]]:
    """(chunk file, public path or None) for each chunk a webpack runtime maps."""
    files: list[tuple[str, str | None]] = []
    for m in _WEBPACK_U.finditer(body):
        pvar = m.group(1) or m.group(5)
        var = m.group(2) or m.group(3) or m.group(6) or m.group(7)
        pvars: list = [pvar] if pvar else []
        terms = _terms(_expression(body, m.end()), var, pvars)
        if not terms:
            continue
        maps = [t for t in terms if t[0] == "map"]
        ids = sorted({k for t in maps if not t[2] for k in t[1]}
                     or {k for t in maps for k in t[1]})
        public = None
        for name in pvars:
            pm = re.search(_PUBLIC_PATH.format(var=re.escape(name), str=_STR), body)
            if pm:
                public = _unquote(pm.group(1))
                break
        for chunk_id in ids:
            pieces: list[str] = []
            for t in terms:
                if t[0] == "s":
                    pieces.append(t[1])
                elif t[0] == "id":
                    pieces.append(chunk_id)
                else:
                    value = t[1].get(chunk_id)
                    if value is None and not t[2]:
                        break
                    pieces.append(value if value is not None else chunk_id)
            else:
                files.append(("".join(pieces), public))
    return files


_WEBPACK_PUBLIC_ANY = re.compile(r"""(?:\b__webpack_require__\.p|\b__webpack_public_path__)\s*=\s*(""" + _STR + r""")""")


def asset_folders(body: str, script_url: str, chunks=()) -> set[str]:
    """Normalized paths of the folders a bundle serves its files from: the
    script's own folder, each webpack public path (`X.p` of a chunk runtime,
    `__webpack_require__.p`, `__webpack_public_path__`; "auto" is the script's
    folder) and the folder of every chunk file it declares (`chunks`, resolved;
    this covers Vite's base). An asset folder is not an API route, so none of
    them is a harvest candidate. "/" is never one."""
    from harness.engagement import normalize_path
    text = (body or "")[:_MAX_BODY_SCAN]
    urls = [urljoin(script_url, ".")]
    publics = [_unquote(m.group(1)) for m in _WEBPACK_PUBLIC_ANY.finditer(text)]
    for m in _WEBPACK_U.finditer(text):
        name = m.group(1) or m.group(5)
        pm = re.search(_PUBLIC_PATH.format(var=re.escape(name), str=_STR), text) if name else None
        if pm:
            publics.append(_unquote(pm.group(1)))
    urls.extend(urljoin(script_url, p) for p in publics if p not in ("", "auto"))
    urls.extend(urljoin(c, ".") for c in chunks or ())
    origin = f"{urlsplit(script_url).scheme}://{urlsplit(script_url).netloc}"
    out = set()
    for url in urls:
        parts = urlsplit(url)
        if f"{parts.scheme}://{parts.netloc}" != origin:
            continue
        folder = normalize_path(parts.path or "/")
        if folder != "/":
            out.add(folder)
    return out


def _vite_files(body: str) -> list[str]:
    out: list[str] = []
    for m in _VITE_DEPS.finditer(body):
        arr = _STRING_ARRAY.search(body, m.end(), m.end() + 400)
        if arr is None:
            continue
        out.extend(_unquote(s) for s in re.findall(_STR, arr.group(1)))
    return out


def chunk_urls(body: str, script_url: str) -> list[str]:
    """The script files a bundler runtime or a literal dynamic import in `body`
    names, resolved: webpack chunks against the runtime's public path (`X.p`,
    else the runtime script's folder, webpack's "auto"), Vite dependencies
    against the app base (the folder above the script's `assets/`), a literal
    `import("./x.js")` against the script. Script files only (not CSS); order
    kept, no duplicates. Origin and scope are the caller's to check."""
    text = (body or "")[:_MAX_BODY_SCAN]
    base_dir = urljoin(script_url, ".")
    found: list[str] = []
    for name, public in _webpack_files(text):
        if public in (None, "auto") or public == "":
            root = base_dir
        else:
            root = urljoin(script_url, public)
        found.append(urljoin(root if root.endswith("/") else root + "/", name))
    for dep in _vite_files(text):
        first = dep.split("/", 1)[0]
        if dep.startswith("/"):
            found.append(urljoin(script_url, dep))
        elif first and urlsplit(base_dir).path.rstrip("/").endswith("/" + first):
            found.append(urljoin(urljoin(base_dir, ".."), dep))
        else:
            found.append(urljoin(script_url, "/" + dep))
    for m in _DYNAMIC_IMPORT.finditer(text):
        found.append(urljoin(script_url, _unquote(m.group(1))))
    out, seen = [], set()
    for url in found:
        url = url.split("#", 1)[0]
        if url in seen or not _SCRIPT_FILE.search(urlsplit(url).path or ""):
            continue
        seen.add(url)
        out.append(url)
    return out


# ---------------------------------------------------------------------------
# 2. API path candidates and the names their call sites build
# ---------------------------------------------------------------------------

@dataclass
class ApiCandidate:
    path: str                      # normalized template (/api/x/{id})
    method: str = "GET"            # GET unless the call site shows another
    query_names: list = field(default_factory=list)
    body_names: list = field(default_factory=list)
    call_site: bool = False        # seen in a request call or with a params/body object
    script: str = ""               # path of the script it was read from

    def to_dict(self) -> dict:
        return {"method": self.method, "path": self.path, "query": list(self.query_names),
                "body": list(self.body_names), "call_site": self.call_site,
                "script": self.script}


# A quoted or template literal that starts as a site path or a same-origin URL.
_LITERAL = re.compile(r"""(["'`])((?:https?://[A-Za-z0-9.\-]+(?::\d+)?)?/(?!/)[^"'`\s<>\\]{1,300}?)\1""")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_\-.\[\]]{0,40}")
_CALL_BEFORE = re.compile(
    r"""(?:\b(?:fetch|axios|ajax|request|\$http)|\.(get|post|put|patch|delete|head|request|ajax))"""
    r"""\s*\(\s*(?:["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*)?(?:[\w$.]+\s*\+\s*)?$""", re.IGNORECASE)
_OPEN_BEFORE = re.compile(r"""\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*$""", re.IGNORECASE)
_URL_KEY_BEFORE = re.compile(r"""\burl\s*:\s*(?:[\w$.]+\s*\+\s*)?$""")
_METHOD_AFTER = re.compile(r"""\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["']""", re.IGNORECASE)
_PARAMS_AFTER = re.compile(r"""\b(params|query|searchParams)\s*:\s*\{|new\s+URLSearchParams\s*\(\s*\{""")
_BODY_AFTER = re.compile(r"""\b(data|body|json)\s*:\s*(?:JSON\.stringify\s*\(\s*)?\{""")
_API_SEGMENT = re.compile(r"(?i)(?:^|/)(?:api|rest|graphql|gql|rpc|ajax|json|service|services|"
                          r"internal|admin|v\d+)(?:/|$)")


def _object_keys(text: str, start: int) -> list[str]:
    """Top-level keys of the object literal whose `{` is at `start - 1`."""
    depth, i, n = 1, start, min(len(text), start + 2000)
    while i < n and depth:
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        depth += ch in "([{"
        depth -= ch in ")]}"
        i += 1
    if depth:
        return []
    keys = []
    for part in _split_top(text[start:i - 1], ","):
        part = part.strip()
        if not part or part.startswith("..."):
            continue
        key = _split_top(part, ":")[0].strip()
        if key[:1] in "\"'" and key[-1:] == key[:1]:
            key = key[1:-1]
        if _NAME.fullmatch(key) and key not in keys:
            keys.append(key)
    return keys[:20]


def _query_names(literal: str) -> list[str]:
    names = []
    for part in literal.partition("?")[2].split("&"):
        name = part.split("=", 1)[0]
        if _NAME.fullmatch(name or "") and name not in names:
            names.append(name)
    return names


def _call_site(body: str, start: int, end: int) -> tuple[str | None, list, list, bool]:
    """(method or None, query names, body names, is a call site) around a literal."""
    before = body[max(0, start - 80):start]
    after = body[end:end + 300]
    nxt = _LITERAL.search(after)
    if nxt:
        after = after[:nxt.start()]
    method, call = None, False
    m = _OPEN_BEFORE.search(before)
    if m:
        method, call = m.group(1).upper(), True
    else:
        m = _CALL_BEFORE.search(before)
        if m:
            call = True
            method = (m.group(2) or (m.group(1) if (m.group(1) or "").lower() in
                                     ("get", "post", "put", "patch", "delete") else "") or "")
            method = method.upper() or None
        elif _URL_KEY_BEFORE.search(before):
            call = True
    mm = _METHOD_AFTER.search(after)
    if mm and (call or method is None):
        method = mm.group(1).upper()
    query, body_names = [], []
    pm = _PARAMS_AFTER.search(after)
    if pm:
        query = _object_keys(after, pm.end())
        call = True
    bm = _BODY_AFTER.search(after)
    if bm:
        body_names = _object_keys(after, bm.end())
        call = True
    return method, query, body_names, call


def api_candidates(body: str, script_url: str, *, origin: str, exclude=()) -> list[ApiCandidate]:
    """API path candidates in one script body. `origin` is the run origin: an
    absolute URL elsewhere is never a candidate. `exclude` holds normalized paths
    (client routes, routes already captured) to leave out."""
    from harness.engagement import normalize_path
    from harness.js_endpoint_extractor import _looks_like_endpoint, _normalize, extract_call_shapes
    text = (body or "")[:_MAX_BODY_SCAN]
    excluded = set(exclude or ())
    found: dict[tuple, ApiCandidate] = {}
    script = urlsplit(script_url).path or "/"

    def add(path: str, method: str | None, query, body_names, call: bool) -> None:
        norm = normalize_path(_normalize(path))
        if norm in excluded or not _looks_like_endpoint(norm) or len(found) >= _MAX_CANDIDATES:
            return
        key = ((method or "GET").upper(), norm)
        cand = found.get(key)
        if cand is None:
            cand = found[key] = ApiCandidate(path=norm, method=key[0], script=script)
        cand.call_site = cand.call_site or call
        cand.query_names.extend(n for n in query if n not in cand.query_names)
        cand.body_names.extend(n for n in body_names if n not in cand.body_names)

    for m in _LITERAL.finditer(text):
        literal = m.group(2)
        if literal.startswith("http"):
            parts = urlsplit(literal)
            if f"{parts.scheme}://{parts.netloc}" != origin:
                continue        # off-origin: never a candidate
            literal = parts.path + (f"?{parts.query}" if parts.query else "")
        literal = re.sub(r"\$\{[^}]*\}", "{id}", literal)
        if "(" in literal or ")" in literal:
            continue
        method, query, body_names, call = _call_site(text, m.start(), m.end())
        if (method or "GET") == "GET":
            # A GET has no body: jQuery/axios-config `data` on a GET is its query.
            query, body_names = query + body_names, []
        add(literal, method, _query_names(literal) + query, body_names, call)
    for shape in extract_call_shapes(text):
        add(shape.path, shape.method, [], [], True)
    return list(found.values())


def _priority(cand: ApiCandidate) -> tuple:
    return (not cand.call_site, not _API_SEGMENT.search(cand.path), cand.path)


# ---------------------------------------------------------------------------
# 3-4. Fetch, probe, infer
# ---------------------------------------------------------------------------

_REQUIRED = (
    re.compile(r"""["'`]?([A-Za-z_][\w.\-]{0,40})["'`]?\s+(?:is|are)\s+(?:a\s+)?(?:required|missing|mandatory)""",
               re.IGNORECASE),
    re.compile(r"""(?:missing|required)\s+(?:query\s+|request\s+)?(?:parameter|param|field|argument|property|key)s?"""
               r"""\s*[:=]?\s*["'`]?([A-Za-z_][\w.\-]{0,40})""", re.IGNORECASE),
    re.compile(r"""["'`]?([A-Za-z_][\w.\-]{0,40})["'`]?\s+(?:must be (?:provided|present|specified|set)|"""
               r"""must not be (?:empty|null|blank)|may not be (?:empty|null))""", re.IGNORECASE),
)
_NOT_A_NAME = frozenset({"the", "a", "an", "this", "that", "field", "fields", "parameter", "parameters",
                         "param", "params", "value", "values", "argument", "query", "body", "request",
                         "it", "input", "property", "key", "error", "message", "is", "are", "required",
                         "missing", "one", "which", "following", "data"})


def inferred_required(body: str) -> list[str]:
    """Field names an error body says are required or missing (GET query use only)."""
    names = []
    for rx in _REQUIRED:
        for m in rx.finditer((body or "")[:20_000]):
            name = m.group(1)
            if name.lower() not in _NOT_A_NAME and name not in names:
                names.append(name)
    return names[:3]


from harness.route_feed import route_exists  # noqa: E402  (the one "route exists" rule)


def _ctype(headers: dict | None) -> str:
    return next((str(v).lower() for k, v in (headers or {}).items()
                 if k.lower() == "content-type"), "")


@dataclass
class HarvestResult:
    scripts: int = 0
    chunks_declared: int = 0
    chunks_fetched: list = field(default_factory=list)     # chunk paths
    chunk_bytes: int = 0
    chunk_skips: dict = field(default_factory=dict)        # reason -> count
    candidates: list = field(default_factory=list)         # ApiCandidate
    probes: list = field(default_factory=list)             # {"path","status","kept","reason",...}
    write_candidates: list = field(default_factory=list)   # listed, never sent
    exchanges: list = field(default_factory=list)
    refused: str = ""                                      # why nothing was sent
    stopped_by: str = ""
    # GET candidates for SurfaceDiscovery (discovery_seeds): probed and not kept
    # ("rejected"), or never probed because max_probes was reached ("unprobed").
    seed_candidates: list = field(default_factory=list)    # {"path", "why"}
    # The answer to a rejected probe that sent no query, with the session and
    # headers it was sent with, so discovery can read it instead of re-sending
    # the identical GET (SurfaceDiscovery prior_responses).
    seed_responses: list = field(default_factory=list)
    asset_folders: list = field(default_factory=list)      # excluded from candidates

    def skip(self, reason: str) -> None:
        self.chunk_skips[reason] = self.chunk_skips.get(reason, 0) + 1

    def stats(self) -> dict:
        return {"scripts": self.scripts, "chunks_declared": self.chunks_declared,
                "chunks_fetched": list(self.chunks_fetched)[:100], "chunk_bytes": self.chunk_bytes,
                "chunk_skips": dict(self.chunk_skips), "candidates": len(self.candidates),
                "probed": len(self.probes),
                "verified": [p["path"] for p in self.probes if p.get("kept")][:100],
                "probes": list(self.probes)[:100],
                "write_candidates": list(self.write_candidates)[:50],
                "discovery_seed_candidates": len(self.seed_candidates),
                "asset_folders": list(self.asset_folders)[:50],
                "refused": self.refused, "stopped_by": self.stopped_by}


def _refusal(run_context, start_url: str) -> str:
    if run_context is None:
        return "owning RunContext required"
    cfg = getattr(getattr(run_context, "gate", None), "config", None)
    if not getattr(cfg, "active_enabled", False):
        return "validators.active_enabled is off"
    if not run_context.scope.in_scope(start_url):
        return "start URL out of scope (empty scope sends nothing)"
    return ""


def _stop(run_context) -> str:
    from harness.spa_navigation import _budget_spent
    if run_context.cancel.cancelled:
        return "cancelled"
    if _budget_spent(run_context.budget):
        return "budget"
    return ""


async def _get(run_context, url: str, session_ref, extra: dict):
    from harness.run_context import TypedRequest
    return await run_context.target_transport().execute(
        TypedRequest("GET", url, headers=dict(extra)), capability=CAPABILITY,
        session_ref=session_ref)


def _probe_url(origin: str, cand: ApiCandidate, names) -> str:
    path = re.sub(r"\{[^}/]*\}", "1", cand.path)
    query = urlencode([(n, "1") for n in names])
    return f"{origin}{path}" + (f"?{query}" if query else "")


def _probeable(result: HarvestResult, cand: ApiCandidate) -> bool:
    """Whether `cand` may be probed: a GET that does not look state-changing. One that does
    is recorded and handed to discovery, which lists it (or requests it when the operator
    allows that)."""
    if cand.method != "GET":
        return False
    if destructive_urls.state_change(cand.path) is None:
        return True
    result.probes.append({"path": cand.path, "names": list(cand.query_names), "status": None,
                          "kept": False, "reason": "state_changing_not_requested", "inferred": []})
    result.seed_candidates.append({"path": cand.path, "why": "unprobed"})
    return False


async def harvest(sources, *, start_url: str, run_context, headers: dict | None = None,
                  config: HarvestConfig, exclude=(), known=()) -> HarvestResult:
    """Run the harvest over `sources` [(script URL, body)] the crawl kept.
    `headers` is the crawling identity (bound to its registered session; never
    sent without one). `exclude` holds normalized client-route paths and
    `known` (METHOD, normalized path) routes the crawl already captured."""
    from harness.run_context import ScopePolicy
    result = HarvestResult()
    origin = ScopePolicy.origin_of(start_url)
    refusal = _refusal(run_context, start_url)
    session_ref, extra = None, {}
    if not refusal:
        from harness.run_context import is_identity_credential_header
        session_ref, extra = run_context.sessions.bind_headers(dict(headers or {}))
        if session_ref is None and any(is_identity_credential_header(k) for k in extra):
            refusal = "credentials with no registered session"
    result.refused = refusal
    bodies = [(u, b) for u, b in (sources or ()) if isinstance(b, str)
              and ScopePolicy.origin_of(u) == origin]
    result.scripts = len(bodies)
    loaded = {u for u, _ in bodies}

    # 1. Lazy chunks the runtime declares and the browser never loaded.
    queue: list[str] = []
    for url, body in bodies:
        for chunk in chunk_urls(body, url):
            if chunk not in queue:
                queue.append(chunk)
    result.chunks_declared = len(queue)
    i = 0
    while i < len(queue):
        chunk = queue[i]
        i += 1
        if chunk in loaded:
            result.skip("already_loaded")
            continue
        if ScopePolicy.origin_of(chunk) != origin:
            result.skip("off_origin")
            continue
        if refusal:
            result.skip("refused")
            continue
        if not run_context.scope.in_scope(chunk):
            result.skip("out_of_scope")
            continue
        if len(result.chunks_fetched) >= config.max_chunks:
            result.skip("max_chunks")
            continue
        if result.chunk_bytes >= config.max_chunk_bytes:
            result.skip("max_chunk_bytes")
            continue
        stop = _stop(run_context)
        if stop:
            result.stopped_by = stop
            break
        out = await _get(run_context, chunk, session_ref, extra)
        loaded.add(chunk)
        if out.outcome == "budget_exhausted":
            result.stopped_by = "budget"
            break
        if not out.ok or not (200 <= (out.status or 0) < 300):
            result.skip(f"fetch_{out.outcome}" if not out.ok else "fetch_status")
            continue
        if "html" in _ctype(out.headers):
            result.skip("fetch_html")     # the SPA's shell in a missing chunk's place
            continue
        text = (out.body or "")[:min(_MAX_BODY_SCAN,
                                     max(0, config.max_chunk_bytes - result.chunk_bytes))]
        result.chunk_bytes += len(text.encode("utf-8", "replace"))
        result.chunks_fetched.append(urlsplit(chunk).path)
        bodies.append((chunk, text))
        for more in chunk_urls(text, chunk):
            if more not in queue:
                queue.append(more)
                result.chunks_declared += 1

    # 2. Candidates from every body. The bundle's asset folders (public path,
    # script and chunk folders) are not API routes and never candidates.
    folders: set[str] = set()
    for url, body in bodies:
        folders |= asset_folders(body, url, chunk_urls(body, url))
    result.asset_folders = sorted(folders)
    exclude = set(exclude or ()) | folders
    merged: dict[tuple, ApiCandidate] = {}
    for url, body in bodies:
        for cand in api_candidates(body, url, origin=origin, exclude=exclude):
            have = merged.get((cand.method, cand.path))
            if have is None:
                merged[(cand.method, cand.path)] = cand
                continue
            have.call_site = have.call_site or cand.call_site
            have.query_names.extend(n for n in cand.query_names if n not in have.query_names)
            have.body_names.extend(n for n in cand.body_names if n not in have.body_names)
    known_routes = {(str(m).upper(), p) for m, p in (known or ())}
    result.candidates = sorted((c for c in merged.values() if (c.method, c.path) not in known_routes),
                               key=_priority)
    for cand in result.candidates:
        if cand.method in _WRITE_METHODS:
            result.write_candidates.append(cand.to_dict())

    # 3-4. One GET probe per GET candidate (and, optionally, error-driven retries).
    probes = 0
    for cand in result.candidates:
        if refusal or result.stopped_by or not _probeable(result, cand):
            continue
        if probes >= config.max_probes:
            result.stopped_by = "max_probes"
            break
        sent_before = probes
        names = list(cand.query_names)
        entry = {"path": cand.path, "names": list(names), "status": None, "kept": False,
                 "reason": "", "inferred": []}
        for attempt in range(3 if config.infer_required else 1):
            url = _probe_url(origin, cand, names)
            if not run_context.scope.in_scope(url):
                entry["reason"] = "out_of_scope"
                break
            if probes >= config.max_probes:
                entry["reason"] = entry["reason"] or "max_probes"
                break
            stop = _stop(run_context)
            if stop:
                result.stopped_by = stop
                break
            out = await _get(run_context, url, session_ref, extra)
            probes += 1
            if out.outcome == "budget_exhausted":
                result.stopped_by = "budget"
                break
            entry["status"] = out.status
            if not out.ok:
                entry["reason"] = out.outcome
                break
            if route_exists(out.status, out.headers):
                entry["kept"], entry["reason"], entry["names"] = True, "exists", list(names)
                result.exchanges.append(_exchange(url, headers, out, cand))
                break
            learned = ([n for n in inferred_required(out.body) if n not in names]
                       if config.infer_required and out.status in (400, 422)
                       and "html" not in _ctype(out.headers) else [])
            if not learned or attempt == 2:
                entry["reason"] = "html_shell" if (200 <= (out.status or 0) < 300) else "not_found_or_error"
                if probes == sent_before + 1 and not names:
                    result.seed_responses.append({"url": url, "session_ref": session_ref,
                                                  "headers": dict(extra), "outcome": out})
                break
            entry["inferred"].extend(learned)
            names.extend(learned)
        if entry["status"] is not None or entry["reason"]:
            result.probes.append(entry)
        if not entry["kept"] and entry["reason"] in ("html_shell", "not_found_or_error", "max_probes"):
            result.seed_candidates.append({"path": cand.path, "why": "rejected"})
    if result.stopped_by == "max_probes":
        tried = {p["path"] for p in result.probes}
        result.seed_candidates.extend({"path": c.path, "why": "unprobed"} for c in result.candidates
                                      if c.method == "GET" and c.path not in tried)
    log.info("js_api_harvest: %d script(s), %d chunk(s) declared, %d fetched, %d candidate(s), "
             "%d probed, %d verified%s", result.scripts, result.chunks_declared,
             len(result.chunks_fetched), len(result.candidates), len(result.probes),
             sum(1 for p in result.probes if p["kept"]),
             f" (refused: {refusal})" if refusal else "")
    return result


def _exchange(url: str, headers: dict | None, out, cand: ApiCandidate) -> dict:
    return {
        "url": url, "method": "GET",
        # The crawling identity, as a browser capture carries it (engagement_builder
        # binds the capture to its role by these headers).
        "request_headers": {"Accept": "application/json, text/plain, */*", **dict(headers or {})},
        "request_body": "",
        "response_status": out.status,
        "response_headers": {k: v for k, v in (out.headers or {}).items() if k.lower() != "set-cookie"},
        "response_body": (out.body or "")[:_MAX_RESPONSE_KEPT],
        "analyst_note": (f"driver_capture: js_api_harvest candidate from {cand.script} "
                         f"verified by GET (status {out.status})"),
    }


async def harvest_crawl(crawl, *, start_url: str, run_context, headers: dict | None,
                        capture_config: dict | None) -> HarvestResult:
    """engagement_builder's entry: harvest one SPA crawl's kept scripts, leaving
    out its client routes and the routes it already captured, and record the
    stats on the crawl (`crawl.api_harvest`). The kept bodies are dropped."""
    from harness.client_routes import declared_views
    from harness.engagement import normalize_path
    config = HarvestConfig.from_capture_config(capture_config)
    sources = list(getattr(crawl, "scripts", None) or [])
    exclude: set = set()
    for _url, body in sources:
        paths, _hint = declared_views(body)
        exclude.update(normalize_path("/" + p.lstrip("/")) for p in paths)
    for view in list(getattr(crawl, "views", None) or []) + list(getattr(crawl, "links", None) or []):
        path = urlsplit(view).path or "/"
        if path != "/":
            exclude.add(normalize_path(path))
    known = {(str(e.get("method") or "GET").upper(), normalize_path(str(e.get("url") or "")))
             for e in getattr(crawl, "exchanges", None) or []}
    result = await harvest(sources, start_url=start_url, run_context=run_context,
                           headers=headers, config=config, exclude=exclude, known=known)
    try:
        crawl.scripts = []
        crawl.api_harvest = result.stats()
    except AttributeError:
        pass
    return result


def discovery_seeds(results, *, base_url: str, in_scope, max_seeds: int) -> tuple[list, list]:
    """The harvest's GET candidates that SurfaceDiscovery should decide: those the
    route_exists probe rejected, then those left unprobed at max_probes, across
    `results` (one HarvestResult per crawling identity). Each is a path relative
    to `base_url` with every `{name}` slot as `{id}` (discovery fills `{id}` with
    1, as the harvest's probe did); a path off `base_url`'s origin or path, or one
    `in_scope(url)` refuses, is left out. At most `max_seeds`. Returns (paths,
    prior responses): the second holds the answers of rejected probes that sent
    exactly the URL discovery will send, for discovery to read instead of
    sending it again. Write-method candidates are never seeds."""
    from harness.run_context import ScopePolicy
    origin = ScopePolicy.origin_of(base_url)
    own = (urlsplit(base_url).path or "").rstrip("/")
    paths: list[str] = []
    for why in ("rejected", "unprobed"):
        for result in results or ():
            for seed in getattr(result, "seed_candidates", None) or ():
                if seed.get("why") != why or len(paths) >= max(0, int(max_seeds)):
                    continue
                path = re.sub(r"\{[^}/]*\}", "{id}", str(seed.get("path") or ""))
                if not path.startswith("/") or "?" in path or "#" in path:
                    continue
                if own:
                    if path != own and not path.startswith(own + "/"):
                        continue
                    path = path[len(own):] or "/"
                url = origin + own + path.replace("{id}", "1")
                if not origin or ScopePolicy.origin_of(url) != origin or not in_scope(url):
                    continue
                if path not in paths:
                    paths.append(path)
    wanted = {origin + own + p.replace("{id}", "1") for p in paths}
    prior = [r for result in results or () for r in getattr(result, "seed_responses", None) or ()
             if r.get("url") in wanted]
    return paths, prior
