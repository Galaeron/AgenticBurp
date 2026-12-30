"""The addresses an operator took out of a run while it goes on (run_steering.leave_out).

The run's target policy holds one `LeftOut` and asks it at every send, the browser's and the
tools' included, so an address is out for every sender from that moment on. It can only take
away. A send that puts back what an earlier one changed still goes out (`undoing`).
"""
from __future__ import annotations

import contextlib
import threading
from collections.abc import Iterator
from contextvars import ContextVar
from urllib.parse import urlsplit

REASON = "the operator left this address out of the run"
_UNDOING: ContextVar[bool] = ContextVar("leave_out_undoing", default=False)


class LeftOut:
    def __init__(self) -> None:
        self._forms: set[str] = set()
        self._lock = threading.Lock()

    def add(self, path: str) -> None:
        with self._lock:
            self._forms.add(_form(path))

    @property
    def forms(self) -> list[str]:
        with self._lock:
            return sorted(self._forms)

    def names(self, path: str) -> bool:
        return bool(self._forms) and _form(path) in self._forms

    def denial(self, url: str) -> str:
        return REASON if self._forms and not _UNDOING.get() and self.names(urlsplit(url).path or "/") else ""


def _form(path: str) -> str:
    from urllib.parse import unquote

    from harness.engagement import normalize_path
    return normalize_path(unquote(path or "/")).lower().rstrip("/") or "/"


def is_undoing() -> bool:
    return _UNDOING.get()


@contextlib.contextmanager
def undoing() -> Iterator[None]:
    token = _UNDOING.set(True)
    try:
        yield
    finally:
        _UNDOING.reset(token)
