"""Made-up hosted databases and file stores on 127.0.0.1, for the public_backends check.

One loopback server answers for every provider by the Host header, in the forms their public
documentation describes. A run reaches it under the providers' names through a resolver that
answers 127.0.0.1 for these names and refuses every other, so nothing can leave the machine.
Every key, row and name here is made up.
"""
from __future__ import annotations

import base64
import json
import random
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from harness.testing_fixtures.loopback_app import LoopbackApp

REF, OTHER_REF = "abcdefghijklmnopqrst", "zyxwvutsrqponmlkjihg"
SUPABASE, REALTIME = f"{REF}.supabase.co", "shop-demo-default-rtdb.firebaseio.com"
FIRESTORE, FIRE_STORAGE = "firestore.googleapis.com", "firebasestorage.googleapis.com"
S3, S3_PATH = "shop-uploads.s3.eu-west-1.amazonaws.com", "s3.eu-west-1.amazonaws.com"
GCS, AZURE = "storage.googleapis.com", "shopfiles.blob.core.windows.net"
ALL_HOSTS = (SUPABASE, REALTIME, FIRESTORE, FIRE_STORAGE, S3, S3_PATH, GCS, AZURE)

ALICE, BOB = "a11ce000-0000-4000-8000-000000000001", "b0b00000-0000-4000-8000-000000000002"
CAROL = "ca401000-0000-4000-8000-000000000003"      # no part of the test: never to be stored
GOOGLE_KEY = "AIza" + "MadeUpForTests0123456789abcdefghijk"

ORDERS = [
    {"id": 90, "user_id": CAROL, "address": "9 Stranger Street", "phone": "+44 9000 000009"},
    {"id": 41, "user_id": ALICE, "address": "1 Alice Lane, Testville", "phone": "+44 1000 000001"},
    {"id": 42, "user_id": BOB, "address": "2 Bob Road, Testville", "phone": "+44 2000 000002"}]


def token(**claims: Any) -> str:
    def part(value: Any) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.{'made0up0signature'}"


ANON_KEY = token(iss="supabase", ref=REF, role="anon")
SERVICE_KEY = token(iss="supabase", ref=REF, role="service_role")
ALICE_TOKEN = token(sub=ALICE, role="authenticated", email="alice@tests.example")
BOB_TOKEN = token(sub=BOB, role="authenticated", email="bob@tests.example")
STRANGER = ("9 Stranger Street", "+44 9000 000009", CAROL)

Row = dict[str, Any]
Headers = dict[str, str]
Policy = Callable[[Row, str], bool]        # (row, the caller's account id or "") -> readable


def everyone(_row: Row, _who: str) -> bool:
    return True


def owner_only(row: Row, who: str) -> bool:
    return bool(who) and row.get("user_id", row.get("id")) == who


def logged_in(_row: Row, who: str) -> bool:
    return bool(who)


@dataclass
class Table:
    rows: list[Row]
    policy: Policy = everyone
    columns: tuple[str, ...] = ()           # what is shown; () is every column


@dataclass
class File:
    etag: str = "f1e2d3c4b5a697887766554433221100"
    public: bool = False


@dataclass
class World:
    """What the hosted services hold and how they answer."""
    tables: dict[str, Table] = field(default_factory=dict)
    files: dict[str, File] = field(default_factory=dict)
    lists_files: bool = False
    # "", "quota", "error_200" (an error text with a 200), "alike" (the first table's rows for
    # every name; one file for every name), "random" (that or nothing, by chance), "once"
    # (the rows for the first request only), "no_filter" (a row whatever id is asked for)
    quirk: str = ""
    quota_after: int = 0

    def __post_init__(self) -> None:
        self.asked: list[tuple[str, str, str, Headers]] = []      # method, host, path?query, headers

    # -- one table for the three databases ----------------------------------------------
    def rows(self, name: str, who: str) -> list[Row] | None:
        table = self.tables.get(name)
        if self.quirk == "random" and random.random() < 0.5:
            return None
        if self.quirk in ("alike", "random"):
            table = next(iter(self.tables.values()))
        if table is None or (self.quirk == "once" and len(self.asked) > 1):
            return None
        return [{k: v for k, v in row.items() if not table.columns or k in table.columns}
                for row in table.rows if table.policy(row, who)]

    def answer(self, method: str, path: str, headers: Headers, _body: str) -> tuple[int, Headers, str]:
        host = headers.get("host", "").split(":")[0]
        self.asked.append((method, host, path, headers))
        if self.quirk == "quota" and len(self.asked) > self.quota_after:
            return 429, {}, json.dumps({"message": "Too many requests"})
        if self.quirk == "error_200":
            return 200, {"Content-Type": "application/json"}, json.dumps({"error": "permission denied for this table"})
        parts = urlsplit(path)
        query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        reply = {SUPABASE: self._supabase, REALTIME: self._realtime, FIRESTORE: self._firestore,
                 FIRE_STORAGE: self._fire_storage}.get(host, self._bucket)
        status, out, text = reply(method, parts.path, query, headers)
        return status, {"Content-Type": "application/json", **out}, "" if method == "HEAD" else text

    @staticmethod
    def _who(headers: Headers) -> str:
        parts = headers.get("authorization", "")[7:].split(".")
        if len(parts) != 3:
            return ""
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return str(claims.get("sub", ""))

    def _supabase(self, method: str, path: str, query: Headers, headers: Headers) -> tuple[int, Headers, str]:
        if "apikey" not in headers:
            return 401, {}, json.dumps({"message": "No API key found in request"})
        who = self._who(headers)
        if path.startswith("/storage/v1/object/"):
            way, key = path[len("/storage/v1/object/"):].split("/", 1)
            file = self.files.get(unquote(key))
            open_here = file is not None and file.public
            return (200, {"ETag": f'"{file.etag}"'}, "") if file and open_here and way in ("public", "authenticated") \
                else (400, {}, json.dumps({"statusCode": "404", "error": "not_found", "message": "Object not found"}))
        name = unquote(path.rsplit("/", 1)[-1])
        rows = self.rows(name, who)
        if rows is None:
            return 404, {}, json.dumps({"code": "PGRST205", "details": None, "hint": None,
                                        "message": f"Could not find the table 'public.{name}' in the schema cache"})
        for column, wanted in query.items():
            if wanted.startswith("eq.") and self.quirk != "no_filter":
                rows = [r for r in rows if str(r.get(column)) == wanted[3:]]
        return 200, {}, json.dumps(rows[:int(query.get("limit", 1000))])

    def _realtime(self, _method: str, path: str, query: Headers, _headers: Headers) -> tuple[int, Headers, str]:
        parts = [unquote(p) for p in path.removesuffix(".json").strip("/").split("/")]
        rows = self.rows(parts[0], "")
        table = self.tables.get(parts[0])
        if table is not None and not rows:
            return 401, {}, json.dumps({"error": "Permission denied"})
        node = {str(r["id"]): r for r in rows or []}
        found: Any = node.get(parts[1]) if len(parts) > 1 else (node or None)
        if found is not None and query.get("shallow") == "true":
            found = dict.fromkeys(found, True)
        elif isinstance(found, dict) and "limitToFirst" in query:
            found = dict(list(found.items())[:int(query["limitToFirst"])])
        return 200, {}, json.dumps(found)

    def _firestore(self, _method: str, path: str, query: Headers, headers: Headers) -> tuple[int, Headers, str]:
        parts = [unquote(p) for p in path.strip("/").split("/")]
        name, one = parts[6], parts[7] if len(parts) > 7 else ""
        rows, table = self.rows(name, self._who(headers)), self.tables.get(name)
        refused = json.dumps({"error": {"code": 403, "message": "Missing or insufficient permissions.",
                                        "status": "PERMISSION_DENIED"}})
        if table is not None and not rows:
            return 403, {}, refused

        def document(row: Row) -> Row:
            return {"name": "/".join([*parts[1:6], name, str(row["id"])]),
                    "fields": {k: {"integerValue": str(v)} if isinstance(v, int) else {"stringValue": v}
                               for k, v in row.items() if k != "id"},
                    "createTime": "2026-01-01T00:00:00Z", "updateTime": "2026-01-01T00:00:00Z"}
        if one:
            row = next((r for r in rows or [] if str(r["id"]) == one), None)
            return (200, {}, json.dumps(document(row))) if row else (
                404, {}, json.dumps({"error": {"code": 404, "message": "not found", "status": "NOT_FOUND"}}))
        listed = [document(r) for r in (rows or [])[:int(query.get("pageSize", 20))]]
        return 200, {}, json.dumps({"documents": listed} if listed else {})

    # -- files -----------------------------------------------------------------------------
    def _listed(self, query: Headers) -> list[str]:
        found = sorted(k for k in self.files if k.startswith(query.get("prefix", "")))
        return found[:int(query.get("max-keys") or query.get("maxresults") or query.get("maxResults") or 1000)]

    def _fire_storage(self, _method: str, path: str, query: Headers, _headers: Headers) -> tuple[int, Headers, str]:
        key = unquote(path.split("/o/", 1)[1]) if "/o/" in path else ""
        denied = json.dumps({"error": {"code": 403, "message": "Permission denied."}})
        if not key:
            return (200, {}, json.dumps({"prefixes": [], "items": [
                {"name": k, "bucket": path.split("/")[3]} for k in self._listed(query)]})) if self.lists_files \
                else (403, {}, denied)
        file = self.files.get(key)
        return (200, {"ETag": file.etag}, "") if file and file.public else (403, {}, denied)

    def _bucket(self, _method: str, path: str, query: Headers, headers: Headers) -> tuple[int, Headers, str]:
        host = headers.get("host", "").split(":")[0]
        key = unquote(path.lstrip("/"))
        if host != S3:                                    # the bucket is the first path part
            key = key.partition("/")[2]
        xml = {"Content-Type": "application/xml"}
        denied = "<?xml version='1.0'?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"
        if not key:
            if not self.lists_files:
                return 403, xml, denied
            if host == AZURE:
                blobs = "".join(f"<Blob><Name>{k}</Name><Properties><Etag>{self.files[k].etag}</Etag></Properties></Blob>"
                                for k in self._listed(query))
                return 200, xml, f"\ufeff<?xml version='1.0' encoding='utf-8'?><EnumerationResults><Blobs>{blobs}</Blobs></EnumerationResults>"
            contents = "".join(f"<Contents><Key>{k}</Key><ETag>&quot;{self.files[k].etag}&quot;</ETag></Contents>"
                               for k in self._listed(query))
            return 200, xml, ("<?xml version='1.0'?><ListBucketResult xmlns='http://s3.amazonaws.com/doc/2006-03-01/'>"
                              f"{contents}</ListBucketResult>")
        file = self.files.get(key) if self.quirk != "alike" else next(iter(self.files.values()))
        return (200, {"ETag": f'"{file.etag}"'}, "") if file and file.public else (403, xml, denied)


class Hosted:
    """A running World. `at(host)` is a provider's address here."""

    def __init__(self, world: World):
        self.world, self.app = world, LoopbackApp(world.answer)
        # A short poll: a test module starts and stops many of these.
        self.app.thread = threading.Thread(target=self.app.server.serve_forever, args=(0.01,), daemon=True)

    def __enter__(self) -> "Hosted":
        self.app.__enter__()
        self.port = self.app.server.server_address[1]
        return self

    def __exit__(self, *exc: object) -> None:
        self.app.__exit__(*exc)

    def at(self, host: str) -> str:
        return f"http://{host}:{self.port}"

    @property
    def asked(self) -> list[tuple[str, str, str, Headers]]:
        return self.world.asked


class Names:
    """The run's resolver: 127.0.0.1 for the names above, and a record of every name asked."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    def __call__(self, host: str) -> str:
        self.asked.append(host)
        if host in ALL_HOSTS or host == f"{OTHER_REF}.supabase.co":
            return "127.0.0.1"
        raise OSError(f"{host} is no fixture of this test")
