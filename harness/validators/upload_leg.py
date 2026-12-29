"""What the checks of validators.upload_depth share: an upload of the run's own harmless file, the way it is found again,
and the way it goes away.

A check starts only when the way back is known: a captured DELETE of one object of the collection the upload goes to, or a
practice target its operator can put back (practice_targets.can_be_reset). An id or address that the captures name, or that two
files of the run share, is never deleted: such an upload may have replaced somebody's object. After a removal a read shows that
the file is gone. A file that stays is named with its address in the first line of the result, and nothing more is uploaded.

Every upload and every removal is a write of the check's own ceiling. Reads are not.
"""
from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlsplit

import httpx

from harness import guardrails, practice_targets
from harness.models import Finding, HttpExchange
from harness.run_context_requests import TypedRequest, binary_request
from harness.run_context_scope import ScopePolicy
from . import effects as fx
from .base import ValidationResult
from .file_upload_validator import FileUploadValidator, _serving_candidates
from .probe_inputs import captured
from .probe_leg import Stopped
from .run_visitor import IdentityLeg, PlacedSender, Settings, plain_headers
from .write_integrity_support import _created_id

SECTION = "upload_depth"
MOST_FILES, MOST_BYTES, MOST_PLACES = 12, 65_536, 10
_FILES = re.compile(r"/(?:files?|uploads?|images?|media|documents?|attachments?|photos?|pictures?|assets?)/?\Z", re.I)
_NAMED = re.compile(r"""[^\s"'<>\\]+""")


@dataclass(frozen=True)
class UploadSettings(Settings):
    """The numbers of validators.upload_depth."""
    max_files: int = MOST_FILES
    max_bytes: int = MOST_BYTES
    callback_timeout: float = 5.0

    @classmethod
    def of(cls, section: Any) -> "UploadSettings":
        def number(name: str, least: float, most: float) -> Any:
            value = getattr(section, name, None)
            usable = isinstance(value, (int, float)) and not isinstance(value, bool)
            return min(max(value if usable else getattr(cls, name), least), most)     # type: ignore[type-var]
        return cls(max_files=int(number("max_files", 1, MOST_FILES)), max_bytes=int(number("max_bytes", 1024, MOST_BYTES)),
                   callback_timeout=float(number("callback_timeout", 0.05, 60)))


def _path(url: str) -> str:
    return urlsplit(url).path.rstrip("/")


def _place(url: str, base: str = "") -> str:
    """One spelling of an address: its path and its query."""
    try:
        at = urlsplit(urljoin(base, url))
    except ValueError:
        return ""
    return unquote(at.path.rstrip("/")) + (f"?{unquote(at.query)}" if at.query else "")


def _same_site(a: str, b: str) -> bool:
    return ScopePolicy.origin_of(a) == ScopePolicy.origin_of(b)


def is_upload(exchange: HttpExchange) -> bool:
    """A captured file upload the application took."""
    status = exchange.response_status
    return ((exchange.method or "").upper() in ("POST", "PUT") and status is not None and 200 <= status < 400
            and FileUploadValidator._captured_multipart(exchange) is not None)


def removal_shape(run: Any, upload: HttpExchange) -> HttpExchange | None:
    """A captured DELETE of one object below the upload's address, or beside it in a collection of files."""
    at, best = _path(upload.url), None
    for c in captured(run):
        if (c.method or "").upper() != "DELETE" or not _same_site(c.url, upload.url) or urlsplit(c.url).query:
            continue
        above, _, last = _path(c.url).rpartition("/")
        if not last or not above:
            continue
        if above == at:
            return c
        if best is None and above == at.rpartition("/")[0] and _FILES.search(above):
            best = c
    return best


@dataclass
class Stored:
    """One uploaded file of the run."""
    name: str
    data: bytes
    out: Any
    id: str = ""
    url: str = ""           # where it was found again
    got: Any = None         # the read that found it
    gone: Callable[[], Awaitable[bool]] | None = None       # shows that it is gone, where a read of its address cannot
    shared: bool = False    # its id or address is also another object's, so no DELETE may name it
    maybe: str = ""         # an address the check itself expects it at
    sought: bool = False    # every place it may be served from was read, and none served it

    @property
    def mark(self) -> str:
        """What an answer that names this file holds: its random stem, or the whole name where that is a fixed one."""
        stem = self.name.rpartition(".")[0]
        return stem if stem.startswith("probe-") else self.name


def bytes_of(out: Any) -> bytes:
    return out.body_bytes if out.body_bytes is not None else (out.body or "").encode()


def header(out: Any, name: str) -> str:
    return next((str(v) for k, v in (out.headers or {}).items() if k.lower() == name), "")


class _FormReader:
    """What fetch_source_form asks of a client, over the check's own sender."""

    def __init__(self, sender: PlacedSender) -> None:
        self.sender = sender

    async def request(self, method: str, url: str, **_: Any) -> httpx.Response:
        out = await self.sender.request(TypedRequest(method, url), self.sender.session_ref, counted=False)
        response: httpx.Response = out.to_httpx_response(method, url)
        return response


@dataclass
class Uploads:
    """The files of one dispatch."""
    leg: "UploadLeg"
    sender: PlacedSender
    exchange: HttpExchange
    shape: HttpExchange | None
    resettable: bool
    kept: list[Stored] = field(default_factory=list)
    left: list[str] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)     # a DELETE was accepted, and no read can show what it did
    _given: set[str] = field(default_factory=set)
    _taken: set[str] = field(default_factory=set)      # addresses the captures name: somebody's objects
    _place: int = 0         # which of the possible addresses held the last file that was found

    def __post_init__(self) -> None:
        for c in captured(self.sender.run):
            if (c.method or "").upper() in ("POST", "PUT") and _path(c.url) == _path(self.exchange.url):
                self._given.add(_created_id(SimpleNamespace(body=c.response_body, headers=c.response_headers)))
            if c.response_status is not None and c.response_status < 400:
                named = [c.url, *_NAMED.findall((c.response_body or "").replace("\\/", "/")),
                         *(v for k, v in (c.response_headers or {}).items() if k.lower() == "location")]
                self._taken |= {_place(word, c.url) for word in named if "/" in word}
        self._given.add(_created_id(SimpleNamespace(body=self.exchange.response_body, headers=self.exchange.response_headers)))

    async def _form(self) -> tuple[str, str, dict[str, str]]:
        """(address, file field, other fields): the page's own form with a fresh token, else the captured upload's."""
        sender = self.sender
        reader = FileUploadValidator(allowed_hosts=self.leg.allowed_hosts, run_context=sender.run)
        # A captured body is a multipart with a file in it: no field of it names a page.
        asked = self.exchange.model_copy(update={"request_body": ""})
        found = await reader._upload_form_from_source(_FormReader(sender), asked, self.exchange.request_headers or {}, [])
        if found is not None and _same_site(found[0], self.exchange.url) and _path(found[0]) == _path(self.exchange.url):
            return found[0], found[1], found[2]
        name, extra = FileUploadValidator._captured_multipart(self.exchange) or ("file", {})
        return self.exchange.url, name, extra

    @property
    def _sent(self) -> set[Any]:
        """The names this check uploaded in this run."""
        names: set[Any] = self.sender.run.probed_inputs.setdefault(f"{SECTION}:{self.leg.name}", set())
        return names

    def room(self) -> int:
        """How many more files this check may upload in this run."""
        assert isinstance(self.leg.settings, UploadSettings)
        return self.leg.settings.max_files - len(self._sent)

    async def put(self, name: str, data: bytes, kind: str) -> Stored | None:
        """Upload one file; None when the application refused it."""
        settings, sender = self.leg.settings, self.sender
        assert isinstance(settings, UploadSettings)
        if self.left or self.unverified:
            raise Stopped("a file stayed on the target, or may have, so nothing more is uploaded")
        if len(data) > settings.max_bytes:
            raise Stopped(f"the file is larger than validators.{SECTION}.max_bytes")
        if self.room() <= 0:
            raise Stopped(f"this check already uploaded {settings.max_files} files in this run (validators.{SECTION}.max_files)")
        url, part, extra = await self._form()
        built = httpx.Request("POST", url, data=extra, files={part: (name, data, kind)})
        headers = {k: v for k, v in sender.headers.items() if k.lower() not in ("content-type", "content-length")}
        before = sender.sent
        self._sent.add(name)
        try:
            out = await sender.request(binary_request(self.exchange.method.upper(), url, {
                **headers, "Content-Type": built.headers["content-type"]}, built.read()), sender.session_ref)
        except Stopped:
            if sender.sent == before:
                self._sent.discard(name)
            else:                       # it went out, and nobody knows what became of it
                self.left.append(f"{name}, if the application kept it")
            raise
        if out.status >= 400:
            return None
        self.kept.append(Stored(name, data, out, _created_id(out)))
        return self.kept[-1]

    def places(self, stored: Stored) -> list[str]:
        """Where the file may be served, on this run's hosts; the kind of place that held the last one first."""
        url, body = self.exchange.url, (stored.out.body or "").replace("\\/", "/")
        named = [urljoin(url, word) for word in _NAMED.findall(body) if stored.mark in word and "/" in word]
        named += [stored.maybe] if stored.maybe else []
        named += _serving_candidates(stored.out.to_httpx_response("POST", url), url, stored.name)
        if location := header(stored.out, "location"):
            named.append(urljoin(url, location))
        if stored.id:
            named.append(f"{urljoin(url, _path(url))}/{quote(stored.id, safe='')}")
        out = [u for u in dict.fromkeys(named) if self.sender.run.scope.in_scope(u)][:MOST_PLACES]
        first = self._place if self._place < len(out) else 0
        return out[first:first + 1] + out[:first] + out[first + 1:]

    async def read(self, url: str, *, visitor: bool = False) -> Any:
        """`visitor`: without anybody's session."""
        sender = self.sender
        return await sender.request(TypedRequest("GET", url, headers={} if visitor else {
            k: v for k, v in plain_headers(self.exchange).items() if k.lower() not in ("content-type", "origin")}),
            None if visitor else sender.session_ref, counted=False)

    async def find(self, stored: Stored, fits: Callable[[Any], bool]) -> bool:
        """The address that serves the file, judged by `fits`."""
        places = self.places(stored)
        served: tuple[str, Any] | None = None
        for url in places:
            got = await self.read(url)
            if got.status < 400 and fits(got):
                stored.url, stored.got = url, got
                if url != places[0]:
                    self._place = places.index(url)
                return True
            if not served and got.status < 400 and stored.data in bytes_of(got):
                served = (url, got)
        # It is there, though not as the check hoped: the read after its removal asks this address.
        stored.url, stored.got = served or (stored.url, stored.got)
        stored.sought = True
        return False

    async def _seek(self, stored: Stored) -> None:
        """A file nobody looked for, or whose search was cut short, is looked for before its removal is judged."""
        if stored.url or stored.sought or stored.gone is not None:
            return
        try:
            await self.find(stored, lambda got: bytes_of(got) == stored.data or stored.mark in unquote(got.final_url or ""))
        except Stopped:
            pass

    def _told(self, stored: Stored) -> str:
        """How a file that stayed is named."""
        if stored.url:
            return stored.url
        maybe = "" if stored.sought else next(iter(self.places(stored)), "")
        return f"{stored.name} (uploaded to {_path(self.exchange.url)}){maybe and f', perhaps at {maybe}'}"

    def _address(self, stored: Stored) -> str:
        """What the captured DELETE is asked for this file; "" when it cannot be said for certain."""
        if self.shape is None or stored.shared:
            return ""
        above, _, last = self.shape.url.rpartition("/")
        by_name = "." in unquote(last)
        served = unquote(_path(stored.url).rpartition("/")[2]) if stored.url else stored.name
        key = served if by_name else stored.id
        if not key or key in self._given or by_name and stored.mark not in key:
            return ""
        if _path(above) != _path(self.exchange.url) and stored.mark not in (stored.out.body or ""):
            return ""           # beside the upload's address: only an object whose answer names our file
        url = f"{above}/{quote(key, safe='')}"
        if _place(url) in self._taken:
            return ""
        self._given.add(key)
        return url

    async def _answers(self, url: str) -> bool:
        try:
            return bool((await self.read(url)).status < 400)
        except Stopped:
            return False

    async def _is_gone(self, stored: Stored, url: str) -> bool:
        if stored.gone is not None:
            return await stored.gone()
        now = await self.read(url)
        return now.status in (404, 410) or bool(stored.got is not None and now.status < 300 and stored.data not in bytes_of(now)
                                                and bytes_of(now) != bytes_of(stored.got))

    async def remove(self, stored: Stored) -> bool:
        """Take one file away and read that it is gone; else its address is noted. A file no DELETE reaches may have gone with
        another one, or the application took it away itself: a read of the address that served it says so. One that no place
        served is gone when the address of the DELETE answered before and no longer does; else an accepted DELETE is not verified."""
        self.kept = [s for s in self.kept if s is not stored]
        await self._seek(stored)
        twins = [s for s in self.kept if s.id and s.id == stored.id or s.url and s.url == stored.url]
        for s in (stored, *twins):
            s.shared = s.shared or bool(twins) or bool(s.url) and _place(s.url) in self._taken
        judged, accepted = bool(stored.url) or stored.gone is not None, False
        try:
            if url := self._address(stored):
                assert self.shape is not None
                judged = judged or await self._answers(url)
                out = await self.sender.request(TypedRequest("DELETE", url, headers=plain_headers(self.shape), restore_ref=stored.name),
                                                self.sender.session_ref, counted=False, cleanup=True)
                accepted = out.status < 400
            if judged and (url or stored.url) and await self._is_gone(stored, stored.url or url):
                self._given.discard(unquote(url.rpartition("/")[2]))     # free again: an application may give it to the next file
                return True
        except Stopped:
            pass
        (self.unverified if accepted and not stored.url else self.left).append(self._told(stored))
        return False

    async def clear(self) -> None:
        for stored in list(self.kept):
            await self.remove(stored)


class UploadLeg(IdentityLeg):
    """A check that uploads files of its own to a captured upload."""
    cwe = "CWE-434"
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS})
    needs_reset = False         # its files can land where no captured DELETE reaches

    def __init__(self, *, allowed_hosts: Any = None, run_context: Any = None, ownership: Any = None,
                 settings: UploadSettings | None = None):
        super().__init__(allowed_hosts=allowed_hosts, run_context=run_context, ownership=ownership,
                         settings=settings or UploadSettings())

    @classmethod
    def readiness(cls, q: Any) -> Any:
        from .readiness import Refusal
        if not is_upload(q.exchange):
            return Refusal("unsupported", "unsupported_boundary", "needs a captured file upload the application took")
        return cls.writes_refusal(q)

    async def examine(self, up: Uploads) -> ValidationResult:
        raise NotImplementedError

    def _refused(self, exchange: HttpExchange) -> str:
        """Why this target or this upload is not asked, "" when it is."""
        run, reset = self.run_context, practice_targets.can_be_reset(self.run_context, exchange.url)
        if self.name in practice_targets.PRACTICE_ONLY and (why := practice_targets.refusal(run, exchange.url)):
            return why
        if self.needs_reset and not reset:
            return "it needs a practice target marked resettable (engagement.practice_targets)"
        if not reset and (exchange.method or "").upper() != "POST":
            return "the captured upload replaces the object at its address, and the target is not marked resettable"
        if not reset and removal_shape(run, exchange) is None:
            return "no captured DELETE shows how an uploaded file goes away, and the target is not marked resettable"
        return ""

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        if not is_upload(exchange):
            return self._skip("the capture is no file upload the application took")
        if held := self._held_back(finding, exchange):
            return held
        if why := self._refused(exchange):
            return self._skip(why, guardrails.make("policy_other", reason=why))
        if not self._once((exchange.method, exchange.url.split("?")[0])):
            return self._skip("this upload already has its verdict in this run")
        run = self.run_context
        up = Uploads(self, self._open(finding, exchange), exchange, removal_shape(run, exchange),
                     practice_targets.can_be_reset(run, exchange.url))
        try:
            result = await self.examine(up)
        except Stopped as stopped:
            result = self._not_tested(stopped.reason, stopped.guardrail)
        finally:
            await up.clear()
        told = " ".join(f"{what}: {', '.join(files)}." for what, files in (
            ("LEFT CHANGED", up.left), ("REMOVAL NOT VERIFIED", up.unverified)) if files)
        if told:
            result.summary, result.evidence = f"{told} {result.summary}", f"{told}\n{result.evidence}"
        else:
            result.evidence += " Every file it uploaded was removed again."
        return result


__all__ = ["SECTION", "Stored", "UploadLeg", "UploadSettings", "Uploads", "bytes_of", "header", "is_upload", "removal_shape"]
