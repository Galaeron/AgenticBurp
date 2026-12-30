"""public_backend_settings.py -- the hosted databases and file stores a page talks to itself.

A pure reader: it takes texts the run already holds (scripts, pages, captured requests and
answers) and returns the projects they name, the key every visitor gets, and the tables,
collections, paths and buckets the texts name. It sends nothing and guesses no name.

A key that is not public (a Supabase `service_role` token, read from the token's own claims,
an `sb_secret_` key, a service account's private key) is kept as a masked value and the place
it was seen, never as itself, so no later code can use it by mistake.

`Project.admits(url)` says whether an address belongs to that project. Some services answer
for many customers on one host; there the first path parts must be the project's own.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

from harness.token_text import JWT_RE, jwt_claims, masked, value_mark

SUPABASE, REALTIME, FIRESTORE = "supabase", "firebase_realtime", "firestore"
S3, GCS, AZURE, FIREBASE_STORAGE = "s3", "google_storage", "azure_blob", "firebase_storage"
SUPABASE_STORAGE = "supabase_storage"
DATABASES = frozenset({SUPABASE, REALTIME, FIRESTORE})
LABEL = {SUPABASE: "Supabase project", REALTIME: "Firebase Realtime Database", FIRESTORE: "Firestore project",
         S3: "S3 bucket", GCS: "Google Cloud Storage bucket", AZURE: "Azure Blob container",
         FIREBASE_STORAGE: "Firebase Storage bucket", SUPABASE_STORAGE: "Supabase Storage bucket"}

# Services with one host for every customer whose address the settings do not spell out.
ORIGINS = {FIRESTORE: "https://firestore.googleapis.com",
           FIREBASE_STORAGE: "https://firebasestorage.googleapis.com"}

# Every host that answers for all customers of its service, in this one place. There the
# project's or bucket's name must also be declared, for that service (Project.entry).
SHARED_HOSTS = {FIRESTORE: re.compile(r"^firestore\.googleapis\.com$"),
                FIREBASE_STORAGE: re.compile(r"^firebasestorage\.googleapis\.com$"),
                GCS: re.compile(r"^storage\.googleapis\.com$"),
                S3: re.compile(r"^s3[.-](?:[a-z0-9.-]+\.)?amazonaws\.com(?:\.cn)?$")}

MAX_TEXT = 5_000_000        # characters read of one text
MAX_NAMES = 200             # kept per project; the check asks far fewer

_HINT = re.compile(r"supabase|firebase|firestore|amazonaws|storage\.googleapis|blob\.core\.windows"
                   r"|createClient|service_role|sb_secret_|PRIVATE KEY", re.I)
_URL = re.compile(r"https?://[^\s\"'`<>\\(){}|^]+", re.I)
_SUPABASE_HOST = re.compile(r"^([a-z0-9]{15,40})\.supabase\.(?:co|in|net)$")
_REALTIME_HOST = re.compile(r"^([a-z0-9-]+)(?:\.[a-z0-9-]+)?\.(?:firebaseio\.com|firebasedatabase\.app)$")
_S3_VIRTUAL = re.compile(r"^([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3[.-](?:[a-z0-9.-]+\.)?amazonaws\.com(?:\.cn)?$")
_GCS_VIRTUAL = re.compile(r"^([a-z0-9][a-z0-9._-]{1,220}[a-z0-9])\.storage\.googleapis\.com$")
_AZURE_HOST = re.compile(r"^([a-z0-9]{3,24})\.blob\.core\.windows\.net$")
_CREATE = re.compile(r"createClient\)?\s*\(\s*[\"'`](https?://[^\"'`\s]+)[\"'`]\s*,\s*[\"'`]([^\"'`\s]{20,})[\"'`]")
_NEW_KEY = re.compile(r"\bsb_(publishable|secret)_[A-Za-z0-9_-]{10,}")
_PEM = re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[A-Za-z0-9+/=\s\\]{40,}")
_FIREBASE_BLOCK = re.compile(r"\{[^{}]{0,2000}?\b(?:projectId|databaseURL|storageBucket)\b[^{}]{0,2000}\}")
_FIELD = r"[\"']?\b%s\b[\"']?\s*:\s*[\"'`]([^\"'`\s]{1,300})[\"'`]"
_API_KEY, _PROJECT_ID, _DATABASE_URL, _STORAGE_BUCKET = (
    re.compile(_FIELD % name) for name in ("apiKey", "projectId", "databaseURL", "storageBucket"))
_PROJECT_NAME = re.compile(r"^[a-z0-9][a-z0-9.:_-]{1,220}$")
_GOOGLE_KEY = re.compile(r"^AIza[A-Za-z0-9_-]{20,}$")

# Names as the providers' own libraries take them. `.from("x")` alone is also Array.from and
# Buffer.from: a table is one only when a query follows.
_NAME = r"[\"'`]([A-Za-z0-9_][A-Za-z0-9_ -]{0,62})[\"'`]"
_TABLE = re.compile(r"\.from\(\s*" + _NAME + r"\s*\)\s*\.(?:select|insert|update|upsert|delete)\b")
_STORE = re.compile(r"\bstorage\s*\.from\(\s*" + _NAME)
_COLLECTION = re.compile(r"(?:\bcollection\(\s*[\w$.()]+\s*,\s*|\.collection\(\s*|\bdoc\(\s*[\w$.()]+\s*,\s*)"
                         r"[\"'`]([A-Za-z0-9_][A-Za-z0-9_-]{0,99})(?=[\"'`/])")
# The last part of a path when it is a record's id, not a list's name.
_RECORD = re.compile(r"\d+|-[A-Za-z0-9_-]{15,}|[A-Za-z0-9_-]{20,}")
_REFERENCE = re.compile(r"(?:\bref\(\s*[\w$.()]+\s*,\s*|\.ref\(\s*)[\"'`]/?([A-Za-z0-9_][A-Za-z0-9_/-]{0,199})")


def decoded_segments(path: str) -> list[str] | None:
    """The path's parts as a server may read them, or None when two servers could read them
    in different ways (dot parts, a backslash, a control character, an encoded slash that is
    no part of an object's name is left to the caller)."""
    text = path or ""
    for _ in range(4):
        plain = unquote(text)
        if plain == text:
            break
        text = plain
    else:
        return None
    if "\\" in text or any(ord(c) < 32 or ord(c) == 127 for c in text):
        return None
    if any(part.split(";")[0] in (".", "..") for part in text.split("/")):
        return None
    return [unquote(part) for part in path.split("/")[1:]]


@dataclass(frozen=True)
class Project:
    """One customer's database or bucket at one address."""
    kind: str
    origin: str                    # scheme://host[:port]
    name: str                      # project reference, project id or bucket
    prefix: tuple[str, ...] = ()   # what every path in this project starts with
    shared: bool = False           # the host answers for other customers too

    @property
    def host(self) -> str:
        return (urlsplit(self.origin).hostname or "").lower()

    @property
    def entry(self) -> str:
        """How this project is written in shared_projects: a name counts for one service only."""
        return f"{self.kind}/{self.name}"

    @property
    def label(self) -> str:
        return f"{LABEL[self.kind]} {self.name}"

    def admits(self, url: str) -> bool:
        """Whether `url` is an address inside this project."""
        try:
            parts = urlsplit(url)
            origin = f"{parts.scheme}://{parts.netloc}".lower()
        except ValueError:
            return False
        segments = decoded_segments(parts.path)
        if origin != self.origin.lower() or segments is None:
            return False
        if "ns" in parse_qs(parts.query, keep_blank_values=True):   # names another Realtime Database
            return False
        return tuple(segments[:len(self.prefix)]) == self.prefix


@dataclass(frozen=True)
class Secret:
    """A key that must never be in a visitor's hands. `shown` is masked."""
    what: str
    shown: str
    source: str
    project: str = ""
    mark: str = field(default="", repr=False)       # token_text.value_mark: for this process, in no output

    def as_dict(self) -> dict:
        return {k: v for k, v in vars(self).items() if k != "mark"}

    def same(self, other: Secret) -> bool:
        """The same value; for one read back from a record, which has no mark, the same mask at the same source."""
        if self.mark and other.mark:
            return (self.what, self.mark) == (other.what, other.mark)
        return (self.what, self.shown, self.source) == (other.what, other.shown, other.source)


@dataclass
class Seen:
    """What the texts say about one project."""
    project: Project
    sources: list[str] = field(default_factory=list)
    key: str = ""                                        # the public key; "" when none was seen
    names: list[str] = field(default_factory=list)       # tables, collections, paths, Supabase buckets

    def add_names(self, names: Iterable[str]) -> None:
        for name in names:
            if name and name not in self.names and len(self.names) < MAX_NAMES:
                self.names.append(name)

    def add_source(self, source: str) -> None:
        if source and source not in self.sources and len(self.sources) < 5:
            self.sources.append(source)


def key_kind(value: str) -> str:
    """"public", "secret" or "" (not a project key: a user's own token, or unreadable)."""
    text = (value or "").strip()
    if text.startswith("sb_publishable_"):
        return "public"
    if text.startswith("sb_secret_"):
        return "secret"
    role = (jwt_claims(text) or {}).get("role") if JWT_RE.fullmatch(text) else None
    return {"anon": "public", "service_role": "secret"}.get(role, "") if isinstance(role, str) else ""


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


def _bucket_at(host: str, origin: str, segments: list[str]) -> Project | None:
    """The bucket a file store's address belongs to."""
    first = segments[0] if segments else ""
    for pattern, kind in ((_S3_VIRTUAL, S3), (_GCS_VIRTUAL, GCS)):
        if match := pattern.match(host):
            return Project(kind, origin, match[1])
    if SHARED_HOSTS[S3].match(host) or SHARED_HOSTS[GCS].match(host):
        kind = GCS if SHARED_HOSTS[GCS].match(host) else S3
        ok = _PROJECT_NAME.match(first) and not (kind == GCS and first in ("storage", "upload", "v0", "download"))
        return Project(kind, origin, first, (first,), shared=True) if ok else None
    if _AZURE_HOST.match(host):
        ok = _PROJECT_NAME.match(first) and len(segments) > 1
        return Project(AZURE, origin, first, (first,)) if ok else None
    if SHARED_HOSTS[FIREBASE_STORAGE].match(host) and segments[:2] == ["v0", "b"] and len(segments) > 2:
        return Project(FIREBASE_STORAGE, origin, segments[2], ("v0", "b", segments[2]), shared=True)
    return None


def project_at(url: str) -> Project | None:
    """The project an address belongs to, or None when it names none."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        _ = parts.port
    except ValueError:
        return None
    segments = decoded_segments(parts.path)
    if parts.username is not None or segments is None:
        return None
    origin = _origin(url)
    if match := _SUPABASE_HOST.match(host):
        return Project(SUPABASE, origin, match[1])
    if match := _REALTIME_HOST.match(host):
        return Project(REALTIME, origin, match[1])
    if SHARED_HOSTS[FIRESTORE].match(host) and segments[:2] == ["v1", "projects"] and len(segments) > 2:
        return Project(FIRESTORE, origin, segments[2], ("v1", "projects", segments[2]), shared=True)
    return _bucket_at(host, origin, segments)


def names_in_address(project: Project, url: str) -> list[str]:
    """The table, collection, path or Supabase bucket an address inside `project` asks for."""
    segments = decoded_segments(urlsplit(url).path) or []
    if project.kind == SUPABASE and segments[:2] == ["rest", "v1"] and len(segments) == 3:
        return [segments[2]] if re.fullmatch(r"[A-Za-z0-9_][\w -]{0,62}", segments[2]) else []
    if project.kind == FIRESTORE and segments[3:4] == ["databases"] and segments[5:6] == ["documents"]:
        return [segments[6]] if len(segments) > 6 and re.fullmatch(r"[\w-]{1,100}", segments[6]) else []
    if project.kind == REALTIME and segments and segments[-1].endswith(".json"):
        parts = [*segments[:-1], segments[-1][:-len(".json")]]
        if len(parts) > 1 and _RECORD.fullmatch(parts[-1]):    # one record: the path above it is the list
            parts.pop()
        ok = all(re.fullmatch(r"[\w-]{1,100}", p) for p in parts) and len(parts) <= 8
        return ["/".join(parts)] if ok else []
    return []


class Found:
    """Everything the texts of one run name. Feed it with `mine` and `mine_address`."""

    def __init__(self) -> None:
        self.projects: dict[Project, Seen] = {}
        self.secrets: list[Secret] = []
        # Names of texts that name no project of that kind (an application split in many files).
        self.loose: dict[str, list[str]] = {}
        self._loose_keys: list[str] = []

    # -- reading ---------------------------------------------------------------------
    def _see(self, project: Project, source: str) -> Seen:
        seen = self.projects.setdefault(project, Seen(project))
        seen.add_source(source)
        return seen

    def _secret(self, what: str, value: str, source: str, project: str = "") -> None:
        found = Secret(what, masked(value), source, project, value_mark(value))
        if not any(found.same(s) for s in self.secrets) and len(self.secrets) < 20:
            self.secrets.append(found)

    def mine_address(self, url: str, source: str) -> Project | None:
        """One address, of a text or of a captured request."""
        project = project_at(url)
        if project is not None:
            self._see(project, source).add_names(names_in_address(project, url))
        return project

    def mine(self, text: str, source: str) -> None:
        """One script, page or answer."""
        text = (text or "")[:MAX_TEXT]
        names = self._names(text)
        if not _HINT.search(text) and not any(names.values()):
            return
        text = text.replace("\\/", "/").replace("&amp;", "&").replace("\\u0026", "&")
        here = [p for p in (self.mine_address(m[0].rstrip(".,;:"), source) for m in _URL.finditer(text)) if p]
        here += self._firebase(text, source)
        here += self._keys(text, source, [p for p in here if p.kind == SUPABASE])
        for kind, found in names.items():
            owners = {p for p in here if p.kind == kind}
            if len(owners) == 1:
                self.projects[owners.pop()].add_names(found)
            elif not owners:                       # two projects in one text: nobody can say whose
                kept = self.loose.setdefault(kind, [])
                kept.extend(n for n in found if n not in kept and len(kept) < MAX_NAMES)

    @staticmethod
    def _names(text: str) -> dict[str, list[str]]:
        return {SUPABASE: list(dict.fromkeys(_TABLE.findall(text))),
                FIRESTORE: list(dict.fromkeys(_COLLECTION.findall(text))),
                REALTIME: list(dict.fromkeys(n.strip("/") for n in _REFERENCE.findall(text)))}

    def _firebase(self, text: str, source: str) -> list[Project]:
        out: list[Project] = []
        for block in _FIREBASE_BLOCK.finditer(text):
            def value(pattern, inside=block[0]):
                match = pattern.search(inside)
                return match[1] if match else ""
            key, project_id, bucket = value(_API_KEY), value(_PROJECT_ID), value(_STORAGE_BUCKET)
            if _PROJECT_NAME.match(project_id):
                project = Project(FIRESTORE, ORIGINS[FIRESTORE], project_id,
                                  ("v1", "projects", project_id), shared=True)
                seen = self._see(project, source)
                seen.key = seen.key or (key if _GOOGLE_KEY.match(key) else "")
                out.append(project)
            if _PROJECT_NAME.match(bucket):
                out.append(self._see(Project(FIREBASE_STORAGE, ORIGINS[FIREBASE_STORAGE], bucket,
                                             ("v0", "b", bucket), shared=True), source).project)
            if (database := project_at(value(_DATABASE_URL))) is not None and database.kind == REALTIME:
                out.append(self._see(database, source).project)
        return out

    def _keys(self, text: str, source: str, projects: list[Project]) -> list[Project]:
        """The Supabase keys of a text, each given to the project it belongs to; the projects
        only a createClient call names."""
        named: list[Project] = []
        for url, key in _CREATE.findall(text):
            if urlsplit(url).hostname and key_kind(key):
                known = project_at(url)
                project = known or Project(SUPABASE, _origin(url), (urlsplit(url).hostname or "").lower())
                named.append(self._see(project, source).project)
                self.offer_key(key, source, project)
        for match in [*JWT_RE.finditer(text), *_NEW_KEY.finditer(text)]:
            kind = key_kind(match[0])
            if not kind:
                continue
            ref = (jwt_claims(match[0]) or {}).get("ref") if match[0].startswith("eyJ") else None
            own = [p for p in self.projects if p.kind == SUPABASE and p.name == ref] if ref else []
            only = own or (list(dict.fromkeys([*projects, *named])) if not ref else [])
            self.offer_key(match[0], source, only[0] if len(only) == 1 else None)
        for match in _PEM.finditer(text):
            self._secret("a private key", match[0].split("-----")[2].strip() or match[0], source)
        return named

    def offer_key(self, value: str, source: str, project: Project | None) -> str:
        """Take one key: a public one is kept for its project, a secret one only reported."""
        kind = key_kind(value)
        if kind == "secret":
            self._secret("a Supabase service_role key" if value.startswith("eyJ") else "a Supabase secret key",
                         value, source, project.name if project else "")
        elif kind == "public" and project is not None:
            seen = self._see(project, source)
            seen.key = seen.key or value
        elif kind == "public" and value not in self._loose_keys and len(self._loose_keys) < 20:
            self._loose_keys.append(value)
        return kind

    # -- the result ------------------------------------------------------------------
    def merge(self, other: "Found") -> None:
        for project, seen in other.projects.items():
            mine = self.projects.setdefault(project, Seen(project))
            mine.key = mine.key or seen.key
            mine.add_names(seen.names)
            for source in seen.sources:
                mine.add_source(source)
        for secret in other.secrets:
            if not any(secret.same(s) for s in self.secrets):
                self.secrets.append(secret)
        for kind, names in other.loose.items():
            kept = self.loose.setdefault(kind, [])
            kept.extend(n for n in names if n not in kept)
        self._loose_keys.extend(k for k in other._loose_keys if k not in self._loose_keys)

    def joined(self, earlier: "Found | None") -> "Found":
        """This one with what an earlier crawl found, that one's order first."""
        if earlier is None:
            return self
        earlier.merge(self)
        return earlier

    def settled(self) -> list[Seen]:
        """The projects, with what other texts name given to a project when the run knows
        exactly one of that kind. With two, nobody can say whose a name is: it is left out."""
        for kind in (SUPABASE, FIRESTORE, REALTIME):
            seen = [s for p, s in self.projects.items() if p.kind == kind]
            if len(seen) == 1:
                seen[0].add_names(self.loose.get(kind, []))
            if kind != SUPABASE:
                continue
            for one in seen:
                keys = [k for k in self._loose_keys if (jwt_claims(k) or {}).get("ref") == one.project.name
                        or (len(seen) == 1 and not k.startswith("eyJ"))]
                one.key = one.key or (keys[0] if keys else "")
        return list(self.projects.values())

    # -- the run journal ---------------------------------------------------------------
    def to_dict(self) -> dict:
        return {"projects": [{**vars(s.project), "prefix": list(s.project.prefix), "sources": s.sources,
                              "key": s.key, "names": s.names} for s in self.projects.values()],
                "secrets": [s.as_dict() for s in self.secrets], "loose": self.loose, "loose_keys": self._loose_keys}

    @classmethod
    def from_dict(cls, data: dict | None) -> "Found":
        out = cls()
        for row in (data or {}).get("projects") or []:
            project = Project(row["kind"], row["origin"], row["name"], tuple(row["prefix"]), row["shared"])
            out.projects[project] = Seen(project, list(row["sources"]), row["key"], list(row["names"]))
        out.secrets = [Secret(**s) for s in (data or {}).get("secrets") or []]
        out.loose = {k: list(v) for k, v in ((data or {}).get("loose") or {}).items()}
        out._loose_keys = list((data or {}).get("loose_keys") or [])
        return out


def collector(run_context) -> Found | None:
    """A reader for the crawl of a run with validators.public_backends on; None (nothing is
    collected) otherwise. Reads the run's own config snapshot."""
    config = getattr(run_context, "config", None)
    section = ((config.get("validators") or {}) if isinstance(config, dict) else {}).get("public_backends")
    return Found() if isinstance(section, dict) and section.get("enabled") is True else None
