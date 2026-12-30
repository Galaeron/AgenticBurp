"""How long and how large one answer of a target may be (transport.max_seconds_per_answer, transport.max_answer_bytes).

A timeout of a socket covers one read or one write. These two limits cover the whole send: from the moment it starts until the
last byte of the answer, and every byte of the body, counted after its Content-Encoding is undone and while it is read. Each way
of sending uses them: the clients of a run (`forward`, below every httpx client for target traffic), the synchronised burst, the
byte-exact and HTTP/2 senders, the messages over a WebSocket.

An answer past a limit is no answer. The send raises AnswerTooSlow or AnswerTooLarge, so its outcome is an `error` that says the
answer was cut, without status and without body: nothing can be read out of it, neither a proof nor its absence.

The sender binds the limits of its run (`for_run`); a proof by delay adds the seconds it asks the target to wait. Outside a run
the defaults hold.
"""
from __future__ import annotations

import asyncio
import contextlib
import contextvars
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass, replace
from typing import Any, TypeVar

import httpx

_PIECE = 65_536
# The extension of an answer that was read for a while on purpose (a stream of events, messages over a socket) and had not ended:
# why. Such an answer is there and can be read; that something is missing in it says nothing.
CUT = "answer_cut"
_T = TypeVar("_T")


class AnswerCut(httpx.TransportError):
    """The target's answer was cut at a limit of ours, or did not end in time."""


class AnswerTooSlow(AnswerCut):
    pass


class AnswerTooLarge(AnswerCut):
    pass


@dataclass(frozen=True)
class AnswerLimits:
    seconds: float = 60.0
    max_bytes: int = 33_554_432

    def until(self) -> float:
        """The moment (of the running loop's clock) at which a send that starts now is given up."""
        return asyncio.get_running_loop().time() + self.seconds

    def too_slow(self, seconds: float | None = None) -> AnswerTooSlow:
        return AnswerTooSlow(f"the answer was cut: the send had not ended after {seconds or self.seconds:g} s")

    def too_large(self) -> AnswerTooLarge:
        return AnswerTooLarge(f"the answer was cut: more than {self.max_bytes} bytes (transport.max_answer_bytes)")


_CURRENT: contextvars.ContextVar[AnswerLimits | None] = contextvars.ContextVar("answer_limits", default=None)


def current() -> AnswerLimits:
    return _CURRENT.get() or AnswerLimits()


@contextlib.contextmanager
def bound(limits: AnswerLimits) -> Iterator[AnswerLimits]:
    token = _CURRENT.set(limits)
    try:
        yield limits
    finally:
        _CURRENT.reset(token)


def of(run: Any, wait_seconds: float | None = None) -> AnswerLimits:
    """The limits of `run`'s config. A value that is no positive number gives the default: there is no "without end"."""
    usual = AnswerLimits()
    read = getattr(run, "transport_settings", None)
    settings = read() if callable(read) else None

    def positive(name: str, default: float) -> float:
        value = getattr(settings, name, None)
        return value if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < float("inf") else default
    return AnswerLimits(float(positive("max_seconds_per_answer", usual.seconds)) + max(0.0, wait_seconds or 0.0),
                        int(positive("max_answer_bytes", usual.max_bytes)) or usual.max_bytes)


def for_run(run: Any, wait_seconds: float | None = None) -> contextlib.AbstractContextManager[AnswerLimits]:
    return bound(of(run, wait_seconds))


async def ended_by(until: float, work: Awaitable[_T], limits: AnswerLimits, seconds: float | None = None) -> _T:
    """`work`, given up at `until` with AnswerTooSlow. A timeout of `work` itself stays what it is."""
    timer = asyncio.timeout_at(until)
    try:
        async with timer:
            return await work
    except TimeoutError:
        if timer.expired():
            raise limits.too_slow(seconds) from None
        raise


# --- undoing a Content-Encoding in pieces -------------------------------------------------------------------------------

class _Zlib:
    def __init__(self, gzip: bool) -> None:
        self._raw_too, self._head = not gzip, b""       # "deflate" is sent with and without its header of two bytes
        self._z = zlib.decompressobj(zlib.MAX_WBITS | 16 if gzip else zlib.MAX_WBITS)

    def pieces(self, data: bytes) -> Iterator[bytes]:
        if self._z.eof or not data:
            return
        try:
            out = self._z.decompress(data, _PIECE)
        except zlib.error:
            if not self._raw_too:
                raise
            self._z = zlib.decompressobj(-zlib.MAX_WBITS)
            out = self._z.decompress(self._head + data, _PIECE)
        self._head += data[:2]
        self._raw_too = self._raw_too and len(self._head) < 2
        while out:
            yield out
            out = self._z.decompress(self._z.unconsumed_tail, _PIECE)

    def end(self) -> None:
        pass            # what a cut-off body held is kept, as httpx keeps it


class _Brotli:
    def __init__(self, module: Any) -> None:
        self._b = module.Decompressor()
        self._step = getattr(self._b, "process", None) or self._b.decompress
        self._limited = hasattr(self._b, "can_accept_more_data")

    def pieces(self, data: bytes) -> Iterator[bytes]:
        if not self._limited:           # an older package: so few bytes at a time that one step stays small
            for at in range(0, len(data), 16):
                yield self._step(data[at:at + 16])
            return
        if data:
            yield self._step(data, output_buffer_limit=_PIECE)
            while not self._b.can_accept_more_data():
                yield self._step(b"", output_buffer_limit=_PIECE)

    def end(self) -> None:
        if hasattr(self._b, "finish"):
            self._b.finish()


class _Zstd:
    """Four bytes can stand for a block of 128 KB, and the package has no limit for one step: few bytes at a time."""

    def __init__(self, module: Any) -> None:
        self._new = lambda: module.ZstdDecompressor().decompressobj()
        self._z, self._fed = self._new(), False

    def pieces(self, data: bytes) -> Iterator[bytes]:
        for at in range(0, len(data), 64):
            left = data[at:at + 64]
            while left:
                if self._z.eof:
                    self._z = self._new()
                self._fed = True
                yield self._z.decompress(left)
                left = self._z.unused_data if self._z.eof else b""

    def end(self) -> None:
        if self._fed and not self._z.eof:
            raise ValueError("Zstandard data is incomplete")


def _optional(name: str) -> Any:
    try:
        return __import__(name)
    except ImportError:
        return None


def _stage(coding: str) -> Any:
    """What undoes `coding`; None for one that nothing here can undo."""
    if coding in ("gzip", "x-gzip", "deflate"):
        return _Zlib(coding != "deflate")
    if coding == "br" and (module := _optional("brotli") or _optional("brotlicffi")):
        return _Brotli(module)
    if coding == "zstd" and (module := _optional("zstandard")):
        return _Zstd(module)
    return None


class Decoder:
    """Undoes the codings of a body while it is read; more than `limits.max_bytes` at any stage is AnswerTooLarge.

    It takes the place of httpx's own decoder (decode, flush), which holds whatever one chunk unpacks to. A coding nobody can
    undo leaves the body as it came, as httpx does; `unknown` names it."""

    def __init__(self, codings: list[str], limits: AnswerLimits) -> None:
        named = [c for c in codings if c != "identity"]
        stages = [_stage(c) for c in named]
        self.unknown = [c for c, stage in zip(named, stages) if stage is None]
        self._stages = [s for s in reversed(stages) if s is not None]
        self._limits, self._counts = limits, [0] * len(self._stages)

    def _undo(self, number: int, data: bytes) -> Iterator[bytes]:
        if number == len(self._stages):
            yield data
            return
        for piece in self._stages[number].pieces(data):
            self._counts[number] += len(piece)
            if self._counts[number] > self._limits.max_bytes:
                raise self._limits.too_large()
            if piece:
                yield from self._undo(number + 1, piece)

    def decode(self, data: bytes) -> bytes:
        try:
            return b"".join(self._undo(0, data))
        except AnswerCut:
            raise
        except Exception as error:  # boundary: zlib, brotli and zstandard have errors of their own
            raise httpx.DecodingError(str(error)) from error

    def flush(self) -> bytes:
        try:
            for stage in self._stages:
                stage.end()
        except Exception as error:  # boundary: as in decode
            raise httpx.DecodingError(str(error)) from error
        return b""


def decoder_for(headers: Any, limits: AnswerLimits) -> Decoder:
    """The decoder of an answer with `headers` (httpx.Headers, or pairs)."""
    pairs = headers.multi_items() if hasattr(headers, "multi_items") else headers
    said = [c.strip().lower() for k, v in pairs if k.lower() == "content-encoding" for c in v.split(",")]
    return Decoder([c for c in said if c], limits)


def read_whole(answer: httpx.Response, limits: AnswerLimits) -> httpx.Response:
    """`answer`, whose raw bytes are here already, read with the limits."""
    answer._decoder = decoder_for(answer.headers, limits)       # type: ignore[assignment]  # httpx has no public place for one
    answer.read()
    return answer


# --- below an httpx client ----------------------------------------------------------------------------------------------

class _LimitedStream(httpx.AsyncByteStream):
    def __init__(self, inner: Any, until: float, limits: AnswerLimits) -> None:
        self._inner, self._until, self._limits = inner, until, limits

    async def __aiter__(self) -> AsyncIterator[bytes]:
        chunks, seen = self._inner.__aiter__(), 0
        while True:
            try:
                chunk = await ended_by(self._until, chunks.__anext__(), self._limits)
            except StopAsyncIteration:
                return
            seen += len(chunk)
            if seen > self._limits.max_bytes:
                raise self._limits.too_large()
            yield chunk

    async def aclose(self) -> None:
        await self._inner.aclose()


async def forward(send: Callable[[httpx.Request], Awaitable[httpx.Response]], request: httpx.Request) -> httpx.Response:
    """`send(request)` of an httpx transport, the answer and its body under the current limits."""
    limits = current()
    until = limits.until()
    answer = await ended_by(until, send(request), limits)
    if isinstance(answer.stream, httpx.AsyncByteStream) and not hasattr(answer, "_content"):
        answer.stream = _LimitedStream(answer.stream, until, limits)
        answer._decoder = decoder_for(answer.headers, limits)       # type: ignore[assignment]
    return answer


class _LimitedTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await forward(self._inner.handle_async_request, request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def limit_client(client: httpx.AsyncClient) -> httpx.AsyncClient:
    """`client`, built elsewhere, under the limits of whoever sends with it."""
    if isinstance(getattr(client, "_transport", None), httpx.AsyncHTTPTransport):
        client._transport = _LimitedTransport(client._transport)
        client._mounts = {at: _LimitedTransport(t) if isinstance(t, httpx.AsyncHTTPTransport) else t for at, t in client._mounts.items()}
    return client


def note(run: Any, why: str, *, lost: bool) -> None:
    """Tell the dispatch that `run` is a view of (run_context_requests.CaseRun) that an answer was cut. `lost`: nothing is left of it."""
    for notes in getattr(run, "cut_answers", ()):
        notes.append((why, lost))


def judged(result: Any, notes: list[tuple[str, bool]]) -> Any:
    """`result` of one dispatch in which the answers of `notes` were cut: a "not confirmed" becomes inconclusive, for what the cut
    answer held is not known. A control that held stands when no answer was lost: it rests on whole answers."""
    if not notes or getattr(result, "status", "") != "not_confirmed":
        return result
    lost = [why for why, gone in notes if gone]
    if not lost and getattr(result, "control_outcome", "") == "control_held":
        return result
    why = f"{len(notes)} answer(s) were not whole: {(lost or [notes[0][0]])[0]}"
    return replace(result, status="inconclusive", control_outcome="", summary=f"{result.summary} Not decided: {why}.".strip(), limitation=why)


__all__ = ["CUT", "AnswerCut", "AnswerLimits", "AnswerTooLarge", "AnswerTooSlow", "Decoder", "bound", "current", "decoder_for", "ended_by",
           "for_run", "forward", "judged", "limit_client", "note", "of", "read_whole"]
