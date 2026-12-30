"""Start a run from a session somebody recorded: browser HAR, Postman collection or Burp XML.

    python -m harness.session_import FILE ... --target URL [--environment FILE]
        [--name ID=NAME ...] [--drop ID ...] [--check-sessions] [--out FILE]

A person who has browsed the application once hands the recording over; its requests become the
captures a run starts from (`seed_exchanges`) and its logins the run's roles. The preview says
what is taken and what is left out and why, before anything is used. `--out` writes the body of
`POST /engagement/{host}/investigate`: it holds the credentials, so only its owner can read it.

Importing sends nothing. The scope is the harness's own (server.allowed_hosts): a file never adds
to it. The recording itself is not stored. No credential appears in the preview, a log or an
error; an identity is shown by the kind of its credential and a short keyed mark.
`--check-sessions` sends one request per identity to transport.session_probe, with active checks on.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import re
import sys
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from harness import scope_lock, security, session_import_postman
from harness import session_import_readers as readers
from harness.engagement import _STATIC_ASSET
from harness.engagement_builder import MAX_SEED_CAPTURES, register_role_sessions
from harness.models import HttpExchange
from harness.path_keys import normalize_path
from harness.role_crawl import RoleSession
from harness.session_import_identity import Capture, Identity, bound, group, hands_out, per_request_scheme, plain
from harness.session_import_readers import (MAX_BODIES, MAX_BODY, MAX_ENTRIES, UNREADABLE, Entry, ImportRefused,
                                            host_named)

log = logging.getLogger("harness.session_import")

ANONYMOUS = "anonymous"
NOT_KNOWN = "not known"
MAX_FILES = 10

# Every reason a request is left out for, as the preview words it.
REASONS = {
    "out_of_scope": "outside server.allowed_hosts",
    "other_origin": "in scope, but another origin than the target of this run",
    "static_file": "static file",
    "not_http": "not http or https",
    UNREADABLE: "unreadable",
    "bad_header": "a header name or value no request can carry (a line break, a control character)",
    "over_limit": "over a limit",
    "duplicate": "the same request again",
    "missing_variable": "a variable without a value",
    "unsupported_auth": "a kind of authentication that cannot be sent again",
    "credential_in_url": "a login in the address, which no role can hold",
    "before_sign_in": "sent before somebody signed in with the same session id",
    "expired_identity": "sent by an identity whose session has ended",
    "dropped_identity": "sent by an identity you dropped",
}
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}")
_METHOD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
_STATIC_TYPE = re.compile(r"^\s*(?:image|font|audio|video)/|^\s*text/css|javascript|ecmascript", re.I)
# Set by whoever sends the request, or meant for a proxy on the way.
_NOT_KEPT = re.compile(r"(?i):.*|host|connection|content-length|transfer-encoding|keep-alive|upgrade|te|trailer|proxy-.*")
_MAX_HEADERS = 65_536   # characters of one message's headers together
_SHOWN = 100            # rows of one list in the preview
_LABEL = re.compile(r"[^\x00-\x1f\x7f]{1,64}")


@dataclass
class Choice:
    """What the operator says about one identity."""
    name: str = ""
    role: str = "user"
    drop: bool = False


@dataclass
class Imported:
    """The recordings of one import, read, checked and grouped. Holds the credentials."""
    target: str
    captures: list[Capture] = field(default_factory=list)
    identities: list[Identity] = field(default_factory=list)
    left_out: Counter = field(default_factory=Counter)
    hosts: Counter = field(default_factory=Counter)
    origins: Counter = field(default_factory=Counter)
    missing: Counter = field(default_factory=Counter)
    auth_kinds: Counter = field(default_factory=Counter)
    formats: list[str] = field(default_factory=list)
    entries: int = 0
    scripts: int = 0
    unanswered: int = 0
    notes: list[str] = field(default_factory=list)
    sessions: dict[str, str] = field(default_factory=dict)      # identity -> what the session probe said


# --- one entry -----------------------------------------------------------------------

def _merged(lines: list[tuple[str, str]], *, answer: bool = False) -> dict[str, str] | None:
    """Header lines as the capture's dict; None when one cannot be a header."""
    out: dict[str, str] = {}
    spelled: dict[str, str] = {}
    values: dict[str, list[str]] = {}
    for name, value in lines:
        if not answer and _NOT_KEPT.fullmatch(name):
            if _breaks(value):
                return None
            continue
        if name.startswith(":"):
            continue
        if not _TOKEN.fullmatch(name) or _breaks(value):
            return None
        lower = name.lower()
        spelled.setdefault(lower, name)
        values.setdefault(lower, []).append(value)
    if len(values.get("authorization", ())) > 1:
        return None
    for lower, found in values.items():
        joint = "\n" if lower == "set-cookie" else "; " if lower == "cookie" else ", "
        out[spelled[lower]] = joint.join(found)
    return out


def _size(headers: dict[str, str]) -> int:
    return sum(len(n) + len(v) for n, v in headers.items())


def _breaks(value: str) -> bool:
    return any((ord(c) < 32 and c != "\t") or ord(c) == 127 for c in value)


class _Importer:
    """Checks every entry of the files against the target, the scope and the limits."""

    def __init__(self, target: str, allowed_hosts: Any) -> None:
        self.out = Imported(target)
        self.allowed = allowed_hosts
        self.origin = scope_lock.parse_scope_url(target)
        self.room = MAX_BODIES

    def add(self, entries: Iterable[Entry]) -> None:
        taken: list[tuple[float | None, Capture]] = []
        for entry in entries:
            self.out.entries += 1
            capture, reason = self._capture(entry)
            if capture is None:
                self.out.left_out[reason] += 1
            else:
                taken.append((entry.order, capture))
        if all(order is not None for order, _ in taken):
            taken.sort(key=lambda row: row[0] or 0.0)
        self.out.captures += [capture for _, capture in taken]

    def _place(self, entry: Entry) -> str:
        """Why the entry's address is not the run's; "" when it is."""
        out = self.out
        scheme = entry.url.lstrip()[:32].partition(":")[0].lower()
        if scheme not in ("http", "https"):
            return "not_http" if re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme) and ":" in entry.url[:32] else UNREADABLE
        url = scope_lock.parse_scope_url(entry.url)
        if url is None:
            return UNREADABLE
        if not scope_lock.host_in_scope(entry.url, self.allowed, active_mode=True):
            out.hosts[plain(host_named(entry.url))] += 1
            return "out_of_scope"
        if self.origin is None or url.origin != self.origin.origin:
            out.origins[plain(url.origin)] += 1
            return "other_origin"
        return ""

    def _capture(self, entry: Entry) -> tuple[Capture | None, str]:
        out = self.out
        if entry.refused:
            out.auth_kinds.update([plain(entry.detail)] if entry.detail else [])
            return None, entry.refused
        if entry.missing:
            out.missing.update(plain(name) for name in entry.missing)
            return None, "missing_variable"
        entry.url = entry.url.partition("#")[0]
        reason = self._place(entry)
        if reason:
            return None, reason
        method = entry.method.upper()
        if not _METHOD.fullmatch(method) or method == "CONNECT":
            return None, UNREADABLE
        headers, answer = _merged(entry.headers), _merged(entry.answer_headers, answer=True)
        if headers is None or answer is None:
            return None, "bad_header"
        path = urlsplit(entry.url).path
        if method in ("GET", "HEAD") and (_STATIC_ASSET.search(path) or _STATIC_TYPE.search(entry.answer_type)):
            return None, "static_file"
        scheme = per_request_scheme(headers)
        if scheme:
            out.auth_kinds[scheme] += 1
            return None, "unsupported_auth"
        if len(entry.body) > MAX_BODY or len(entry.url) > 16_384 or max(map(_size, (headers, answer))) > _MAX_HEADERS:
            return None, "over_limit"
        body, completeness = entry.answer_body(self.room) if entry.status is not None else ("", "unknown")
        self.room -= len(body)
        exchange = HttpExchange(
            url=entry.url, method=method, request_headers=headers, request_body=entry.body,
            response_status=entry.status, response_headers=answer if entry.status is not None else {},
            response_body=body, captured_at=entry.at, capture_source="session_import",
            completeness=completeness if entry.body_known else "truncated",     # type: ignore[arg-type]
            analyst_note=_note(entry))
        cookies = [v for n, v in entry.answer_headers if n.lower() == "set-cookie"]
        return Capture(exchange, cookies, entry.body_known), ""


def _note(entry: Entry) -> str:
    note = "imported from a recorded session"
    if entry.status is None:
        note += "; the recording holds no answer to this request, which says nothing about what the target answers"
    if not entry.body_known:
        note += "; the request had a body that the recording does not hold"
    return note


# --- the whole import -------------------------------------------------------------------

def read_file(data: bytes, environment: bytes | None = None, *, room: int = MAX_ENTRIES, sockets: bool = False) -> readers.Reading:
    """The reading of one file. Its format is recognised from the content, never from its
    name. At most `room` entries are looked at."""
    text = readers.decode_file(data)
    start = text.lstrip("\ufeff \t\r\n")[:1]
    if start == "<":
        return readers.read_burp(text, room)
    if start not in ("{", "["):
        raise ImportRefused("the file is not a HAR file, a Postman collection or a Burp XML export")
    document = readers.parse_json(text)
    if isinstance(document.get("log"), dict) and isinstance(document["log"].get("entries"), list):
        return readers.read_har(document["log"], room, sockets=sockets)
    if isinstance(document.get("item"), list):
        return session_import_postman.read(
            document, readers.parse_json(readers.decode_file(environment)) if environment is not None else {}, room)
    if isinstance(document.get("requests"), list) and "order" in document:
        raise ImportRefused("this is a Postman collection v1: export it again as v2.1")
    if isinstance(document.get("values"), list):
        raise ImportRefused("this is a Postman environment: pass it beside the collection, not as a recording")
    raise ImportRefused("the file is JSON, but not a HAR file or a Postman collection v2")


def refuse_target(target: str, allowed_hosts: Any) -> None:
    if scope_lock.parse_scope_url(target) is None:      # not quoted: it may hold a password
        raise ImportRefused("the target is not an http(s) URL with a valid host and without a user name")
    reason = scope_lock.refusal_reason(target, allowed_hosts)
    if reason:
        raise ImportRefused(f"the target is not in scope: {reason}")


def import_recordings(files: list[bytes], *, target: str, allowed_hosts: Any, environment: bytes | None = None,
                      now: float | None = None, sockets: bool = False) -> Imported:
    """Read recordings for a run on `target`. ImportRefused when a file cannot be read at all or
    the target is not in the harness's own scope. Sends nothing, stores nothing."""
    refuse_target(target, allowed_hosts)
    if not 0 < len(files) <= MAX_FILES:
        raise ImportRefused(f"give 1 to {MAX_FILES} files")
    importer = _Importer(target, allowed_hosts)
    out = importer.out
    for number, data in enumerate(files, 1):
        try:
            reading = read_file(data, environment, room=MAX_ENTRIES - out.entries, sockets=sockets)
        except ImportRefused as exc:
            raise ImportRefused(f"file {number}: {exc}") from None
        importer.add(reading.entries)
        out.formats.append(reading.format)
        out.scripts += reading.scripts
        out.left_out["over_limit"] += reading.over
        out.entries += reading.over
        out.notes += reading.notes
    if environment is not None and "postman" not in out.formats:
        raise ImportRefused("an environment file goes with a Postman collection")
    out.identities, notes = group(out.captures, time.time() if now is None else now)
    out.notes += notes
    _add_notes(out)
    kept = []
    for capture in out.captures:
        if capture.left_out:
            out.left_out[capture.left_out] += 1
        else:
            kept.append(capture)
    out.captures = _without_duplicates(kept, out.left_out)
    out.unanswered = sum(c.exchange.response_status is None for c in out.captures)
    log.info("session import: %d of %d request(s) taken, %d identities", len(out.captures), out.entries,
             len(out.identities))
    return out


def _add_notes(out: Imported) -> None:
    if out.scripts:
        out.notes.append(f"The collection holds {out.scripts} script(s). They were not run: what they would "
                         "have set or signed is missing.")
    if out.captures and not out.identities:
        out.notes.append("No request carries a login. Browsers leave cookies and Authorization out of a HAR file "
                         "unless you export it with sensitive data.")
    if out.auth_kinds:
        out.notes.append("Authentication that cannot be sent again: " + ", ".join(sorted(out.auth_kinds)[:20]))


def _without_duplicates(captures: list[Capture], left_out: Counter) -> list[Capture]:
    """One capture for each identity, method, address and body: the last one with an answer."""
    last: dict[tuple, Capture] = {}
    for capture in captures:
        ex = capture.exchange
        key = (id(capture.owner), ex.method, ex.url, ex.request_body)
        if key in last:
            left_out["duplicate"] += 1
            if ex.response_status is None and last[key].exchange.response_status is not None:
                continue
            del last[key]
        last[key] = capture
    return list(last.values())


def _choose(captures: list[Capture], limit: int) -> list[Capture]:
    """At most `limit` captures, for the most variety: first one of every method and route, then
    one of each for every identity, then the rest. An answered success stands for its route."""
    if len(captures) <= limit:
        return captures
    order = sorted(range(len(captures)), key=lambda i: not 200 <= (captures[i].exchange.response_status or 0) < 300)
    rounds: list[list[int]] = [[], [], []]
    routes: set[tuple] = set()
    owners: set[tuple] = set()
    for index in order:
        route = _route(captures[index])
        owner = (*route, id(captures[index].owner))
        rounds[0 if route not in routes else 1 if owner not in owners else 2].append(index)
        routes.add(route)
        owners.add(owner)
    return [captures[i] for i in sorted([i for one in rounds for i in sorted(one)][:limit])]


def _route(capture: Capture) -> tuple[str, str]:
    return capture.exchange.method, normalize_path(capture.exchange.url)


# --- what the operator decided -------------------------------------------------------------

@dataclass
class Selection:
    """The part of an import that a run would get after the operator's choices."""
    captures: list[Capture]
    names: dict[str, Choice]            # the identities that stay
    left_out: Counter
    lost_routes: list[tuple[str, str]]  # routes no kept capture stands for


def select(imported: Imported, choices: dict[str, Choice] | None = None) -> Selection:
    """Apply the operator's names and drops. An expired identity, or one the session probe
    refused, never stays. ImportRefused for a choice that cannot be meant."""
    choices = dict(choices or {})
    known = {i.key for i in imported.identities} | {ANONYMOUS}
    if set(choices) - known:
        raise ImportRefused("no such identity in this recording: " + ", ".join(
            sorted(plain(k) for k in set(choices) - known)[:5]))
    names: dict[str, Choice] = {}
    reasons: dict[str, str] = {}
    for identity in imported.identities:
        choice = choices.get(identity.key, Choice())
        if identity.expired or imported.sessions.get(identity.key, "").startswith("refused"):
            reasons[identity.key] = "expired_identity"
        elif choice.drop:
            reasons[identity.key] = "dropped_identity"
        else:
            name = choice.name.strip() or identity.key
            if not _LABEL.fullmatch(name) or not _LABEL.fullmatch(choice.role.strip() or "user"):
                raise ImportRefused("a name or role is one line of at most 64 characters")
            names[identity.key] = Choice(name, choice.role.strip() or "user")
    taken = [c.name for c in names.values()] + [ANONYMOUS]
    if len(set(taken)) < len(taken):
        raise ImportRefused("two identities have the same name: give each its own, or drop one")
    if any(c.role.lower() == ANONYMOUS for c in names.values()):
        raise ImportRefused("an identity with a login cannot have the role anonymous")
    if choices.get(ANONYMOUS, Choice()).drop:
        reasons[ANONYMOUS] = "dropped_identity"
    left_out = Counter(imported.left_out)
    # A dropped identity's sign-in goes with it: sent again, it would log that user in.
    dropped = {v.rpartition(" ")[2] for c in imported.captures if c.owner and reasons.get(c.owner.key) == "dropped_identity"
               for v in c.credentials.values()}
    captures = []
    for capture in imported.captures:
        reason = reasons.get(capture.owner.key if capture.owner else ANONYMOUS)
        if not reason and dropped and hands_out(capture, dropped):
            reason = "dropped_identity"
        if reason:
            left_out[reason] += 1
        else:
            captures.append(capture)
    chosen = _choose(captures, MAX_SEED_CAPTURES)
    left_out["over_limit"] += len(captures) - len(chosen)
    routes = {_route(c) for c in chosen}
    return Selection(chosen, names, left_out, sorted({_route(c) for c in captures} - routes))


def run_inputs(imported: Imported, selection: Selection) -> dict[str, Any]:
    """The body of POST /engagement/{host}/investigate for this import. Holds credentials."""
    roles: list[dict[str, Any]] = [
        {"role": selection.names[i.key].role, "name": selection.names[i.key].name, "headers": i.headers()}
        for i in imported.identities if i.key in selection.names]
    if any(c.owner is None for c in selection.captures):
        roles.insert(0, {"role": ANONYMOUS, "headers": {}})
    return {"base_url": imported.target, "roles": roles,
            "seed_exchanges": [bound(c).model_dump() for c in selection.captures]}


# --- the preview --------------------------------------------------------------------------

def _shown_path(path: str, secrets: list[str]) -> str:
    """A route for a person: a segment that is or may be a secret is not shown."""
    def one(segment: str) -> str:
        segment = segment.partition(";")[0]
        mixed = re.search(r"\d", segment) and re.search(r"[A-Za-z]", segment)
        hidden = len(segment) > 64 or (len(segment) >= 16 and mixed and "{" not in segment)
        return "{value}" if hidden or any(s in segment for s in secrets) else segment
    return plain("/".join(map(one, path.split("/"))), 300)


def _most(count: Counter) -> dict[str, int]:
    return dict(count.most_common(_SHOWN))


def preview(imported: Imported, selection: Selection) -> dict[str, Any]:
    """What a person decides on. No credential value is in it."""
    values = {v.rpartition(" ")[2] for c in imported.captures for v in c.credentials.values()}
    secrets = [v for v in values if len(v) >= 6]
    routes: Counter = Counter(_route(c) for c in selection.captures)
    rows = [{"method": m, "route": _shown_path(p, secrets), "requests": n}
            for (m, p), n in sorted(routes.items(), key=lambda row: (row[0][1], row[0][0]))]
    sent = Counter(c.owner.key if c.owner else ANONYMOUS for c in imported.captures)
    return {
        "target": imported.target, "formats": imported.formats, "entries": imported.entries,
        "taken": len(selection.captures), "requests": rows,
        "without_answer": sum(c.exchange.response_status is None for c in selection.captures),
        "left_out": [{"reason": r, "text": REASONS[r], "requests": n}
                     for r, n in sorted(selection.left_out.items()) if n],
        "routes_not_taken": [{"method": m, "route": _shown_path(p, secrets)}
                             for m, p in selection.lost_routes[:_SHOWN]],
        "out_of_scope_hosts": _most(imported.hosts), "other_origins": _most(imported.origins),
        "missing_variables": _most(imported.missing), "scripts": imported.scripts,
        "anonymous_requests": sent[ANONYMOUS],
        "identities": [{
            "id": i.key, "credentials": i.shown(), "requests": sent[i.key], "expired": i.expired,
            "session": imported.sessions.get(i.key, ""), "kept": i.key in selection.names,
            "name": selection.names[i.key].name if i.key in selection.names else "",
        } for i in imported.identities],
        "notes": imported.notes,
    }


# --- do the sessions still work? --------------------------------------------------------------

async def check_sessions(imported: Imported, run_context: Any) -> None:
    """Ask transport.session_probe once for each identity that has not ended by its own dates,
    through the run's transport. Without a named page nothing is sent: "not known"."""
    from harness import retest_session
    probe = run_context.transport_settings().session_probe
    live = [i for i in imported.identities if not i.expired]
    if probe is None or not probe.path:
        imported.sessions = {i.key: f"{NOT_KNOWN}: transport.session_probe names no page" for i in live}
        return
    roles = [RoleSession("user", i.headers(), name=i.key) for i in live]
    refs = register_role_sessions(run_context, imported.target, roles) or []
    for identity, ref in zip(live, refs, strict=True):
        exchange = HttpExchange(url=imported.target, method="GET", request_headers=identity.headers())
        found = await retest_session.check(run_context, exchange, ref)
        verdict = NOT_KNOWN if found.verdict == retest_session.UNCLEAR else found.verdict
        imported.sessions[identity.key] = f"{verdict}: {plain(found.why, 200)}" if found.why else verdict


# --- the command --------------------------------------------------------------------------------

def _print_preview(seen: dict[str, Any]) -> None:
    print(f"{seen['taken']} of {seen['entries']} recorded requests taken for {seen['target']}"
          f" ({', '.join(seen['formats'])})")
    for row in seen["requests"]:
        print(f"  {row['method']:7} {row['route']}  x{row['requests']}")
    if seen["without_answer"]:
        print(f"  {seen['without_answer']} of them without a recorded answer")
    print("Left out:" if seen["left_out"] else "Nothing left out.")
    for row in seen["left_out"]:
        print(f"  {row['requests']:6}  {row['text']}")
    for title, key in (("Hosts outside the scope", "out_of_scope_hosts"), ("Other origins", "other_origins"),
                       ("Variables without a value", "missing_variables")):
        if seen[key]:
            print(f"{title}: " + ", ".join(f"{name} ({n})" for name, n in seen[key].items()))
    if seen["routes_not_taken"]:
        print("Routes left out by the limit: " + ", ".join(f"{r['method']} {r['route']}" for r in seen["routes_not_taken"]))
    print(f"Identities: {len(seen['identities'])}, and {seen['anonymous_requests']} requests without a login")
    for one in seen["identities"]:
        shown = "; ".join(f"{c['kind']} [{c['mark']}]" for c in one["credentials"])
        state = "dropped, " + (one["expired"] or one["session"] or "as asked") if not one["kept"] else one["session"]
        name = f" = {one['name']}" if one["name"] and one["name"] != one["id"] else ""
        print(f"  {one['id']}{name}: {one['requests']} requests, {shown}" + (f" ({state})" if state else ""))
    for note in seen["notes"]:
        print(f"Note: {note}")


def _choices(names: list[str], drops: list[str]) -> dict[str, Choice]:
    out = {key: Choice(drop=True) for key in drops}
    for text in names:
        key, sep, name = text.partition("=")
        if not sep or not name.strip() or key in out:
            raise ImportRefused("--name takes ID=NAME, once for each identity that is not dropped")
        out[key] = Choice(name)
    return out


async def _probe_from_command(imported: Imported, loaded: Any) -> None:
    from harness.run_context import RunContext
    gate = {"active_enabled": True, "allow_mutating_replay": False}
    async with RunContext.create(allowed_hosts=loaded.typed.server.allowed_hosts, config=loaded.data, gate_config=gate,
                                 timeout=float(loaded.typed.runs.request_timeout_seconds)) as run_context:
        await check_sessions(imported, run_context)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.session_import",
                                     description="Start a run from a recorded session (HAR, Postman, Burp XML).")
    parser.add_argument("files", nargs="+", metavar="FILE")
    parser.add_argument("--target", required=True, metavar="URL", help="the application, in server.allowed_hosts")
    parser.add_argument("--environment", metavar="FILE", help="a Postman environment")
    parser.add_argument("--name", action="append", default=[], metavar="ID=NAME", help="name an identity of the preview")
    parser.add_argument("--drop", action="append", default=[], metavar="ID", help="leave an identity out ('anonymous' too)")
    parser.add_argument("--check-sessions", action="store_true",
                        help="send one request per identity to transport.session_probe (needs validators.active_enabled)")
    parser.add_argument("--out", metavar="FILE", help="write the run's request body, credentials included")
    args = parser.parse_args(argv)
    from harness.config_model import ConfigError, load_config
    try:
        loaded = load_config()
        data = [Path(name).read_bytes() for name in args.files]
        environment = Path(args.environment).read_bytes() if args.environment else None
        imported = import_recordings(data, target=args.target, allowed_hosts=loaded.typed.server.allowed_hosts,
                                     environment=environment, sockets=loaded.typed.validators.messages.websocket is True)
        choices = _choices(args.name, args.drop)
        select(imported, choices)       # a choice that cannot be meant is refused before anything is sent
        if args.check_sessions:
            if loaded.typed.validators.active_enabled is not True:
                raise ImportRefused("--check-sessions sends requests: it needs validators.active_enabled")
            asyncio.run(_probe_from_command(imported, loaded))
        selection = select(imported, choices)
        _print_preview(preview(imported, selection))
        if args.out:
            security.write_private_credential_file(
                Path(args.out).absolute(), json.dumps(run_inputs(imported, selection), indent=1))
            print(f"Written: {args.out}. It holds the credentials of the recording; delete it after the run has started.")
    except (ImportRefused, ConfigError) as exc:
        print(f"Not imported: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Not imported: {exc.filename or 'file'}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
